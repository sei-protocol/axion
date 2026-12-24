//! Live terminal dashboard (`axion status --watch`) built on `ratatui` + `crossterm`.
//!
//! Decouples HTTP polling from rendering via a background tokio task so slow or
//! unreachable nodes never freeze keyboard input (`q`, `Ctrl-C`, `p`, `r`, `Tab`).
//! Honors `NO_COLOR` and always restores terminal state on exit or panic.

use std::collections::VecDeque;
use std::io::{self, Stdout};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crossterm::event::{self, Event, KeyCode, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::symbols;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Clear, Paragraph, Row, Sparkline, Table, Wrap};
use ratatui::{Frame, Terminal};
use tokio::sync::{mpsc, Notify};

use crate::cli::CliErr;
use crate::status::{collect_status_snapshot, fmt_bytes, PrevSample, StatusSnapshot};

const HISTORY_LEN: usize = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tab {
    Overview,
    ConsensusPeers,
    Execution,
    StorageRpc,
}

impl Tab {
    fn index(self) -> usize {
        match self {
            Self::Overview => 0,
            Self::ConsensusPeers => 1,
            Self::Execution => 2,
            Self::StorageRpc => 3,
        }
    }

    fn next(self) -> Self {
        match self {
            Self::Overview => Self::ConsensusPeers,
            Self::ConsensusPeers => Self::Execution,
            Self::Execution => Self::StorageRpc,
            Self::StorageRpc => Self::Overview,
        }
    }

    fn prev(self) -> Self {
        match self {
            Self::Overview => Self::StorageRpc,
            Self::ConsensusPeers => Self::Overview,
            Self::Execution => Self::ConsensusPeers,
            Self::StorageRpc => Self::Execution,
        }
    }
}

pub(crate) struct AppState {
    pub latest: Option<StatusSnapshot>,
    pub tx_history: VecDeque<u64>,
    pub mgas_history: VecDeque<u64>,
    pub tab: Tab,
    pub paused: bool,
    pub show_help: bool,
    pub no_color: bool,
    pub interval: Duration,
}

impl AppState {
    pub(crate) fn new(interval: Duration, no_color: bool) -> Self {
        Self {
            latest: None,
            tx_history: VecDeque::with_capacity(HISTORY_LEN),
            mgas_history: VecDeque::with_capacity(HISTORY_LEN),
            tab: Tab::Overview,
            paused: false,
            show_help: false,
            no_color,
            interval,
        }
    }

    pub(crate) fn push_sample(&mut self, snap: StatusSnapshot) {
        if let Some(tps) = snap.throughput.tx_per_s {
            if self.tx_history.len() == HISTORY_LEN {
                self.tx_history.pop_front();
            }
            self.tx_history.push_back(tps.max(0.0).round() as u64);
        }
        if let Some(mgas) = snap.throughput.mgas_per_s {
            if self.mgas_history.len() == HISTORY_LEN {
                self.mgas_history.pop_front();
            }
            // Scale by 10 so sub-1 Mgas/s rates still show shape in integer sparklines.
            self.mgas_history
                .push_back((mgas.max(0.0) * 10.0).round() as u64);
        }
        self.latest = Some(snap);
    }
}

struct TerminalGuard;

impl TerminalGuard {
    fn enter() -> Result<Terminal<CrosstermBackend<Stdout>>, CliErr> {
        enable_raw_mode().map_err(|e| CliErr::runtime(format!("enabling raw mode: {e}")))?;
        let mut stdout = io::stdout();
        if let Err(e) = execute!(stdout, EnterAlternateScreen) {
            let _ = disable_raw_mode();
            return Err(CliErr::runtime(format!("entering alternate screen: {e}")));
        }
        let backend = CrosstermBackend::new(stdout);
        Terminal::new(backend).map_err(|e| {
            let _ = disable_raw_mode();
            let _ = execute!(io::stdout(), LeaveAlternateScreen);
            CliErr::runtime(format!("initializing terminal: {e}"))
        })
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
    }
}

pub(crate) async fn run_tui(
    metrics: String,
    rpc: Option<String>,
    interval: Duration,
    timeout: Duration,
) -> Result<ExitCode, CliErr> {
    let no_color = std::env::var_os("NO_COLOR").is_some();

    // Ensure panics restore the terminal before printing the backtrace.
    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
        prev_hook(info);
    }));

    let mut terminal = TerminalGuard::enter()?;
    let _guard = TerminalGuard;

    let (tx, mut rx) = mpsc::channel::<StatusSnapshot>(4);
    let refresh_now = Arc::new(Notify::new());
    let poller_notify = Arc::clone(&refresh_now);
    let paused_flag = Arc::new(AtomicBool::new(false));
    let poller_paused = Arc::clone(&paused_flag);

    let poller = tokio::spawn(async move {
        let mut prev: Option<PrevSample> = None;
        loop {
            if !poller_paused.load(Ordering::Relaxed) {
                let now = Instant::now();
                let snap = collect_status_snapshot(
                    &metrics,
                    rpc.as_deref(),
                    timeout,
                    prev.as_ref().map(|p| (p, now)),
                )
                .await;
                prev = Some(PrevSample {
                    at: now,
                    snapshot: snap.clone(),
                });
                if tx.send(snap).await.is_err() {
                    break;
                }
            }
            tokio::select! {
                _ = tokio::time::sleep(interval) => {}
                _ = poller_notify.notified() => {}
            }
        }
    });

    let mut state = AppState::new(interval, no_color);
    let mut exit_res = Ok(ExitCode::SUCCESS);

    #[cfg(unix)]
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    #[cfg(unix)]
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()).ok();

    loop {
        while let Ok(snap) = rx.try_recv() {
            if !state.paused {
                state.push_sample(snap);
            }
        }

        if let Err(e) = terminal.draw(|f| draw_dashboard(f, &state)) {
            exit_res = Err(CliErr::runtime(format!("drawing terminal: {e}")));
            break;
        }

        // Poll crossterm events with a short 50ms timeout so keys feel instant
        // without busy-spinning CPU, while still honoring SIGTERM and SIGINT.
        let poll_fut = tokio::task::spawn_blocking(|| event::poll(Duration::from_millis(50)));
        #[cfg(unix)]
        let ready = tokio::select! {
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => break,
            _ = async {
                if let Some(ref mut s) = sigint {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => break,
            res = poll_fut => res.map_err(|e| CliErr::runtime(e.to_string()))?,
        };
        #[cfg(not(unix))]
        let ready = poll_fut.await.map_err(|e| CliErr::runtime(e.to_string()))?;
        match ready {
            Ok(true) => match event::read() {
                Ok(Event::Key(key)) => {
                    if key.modifiers.contains(KeyModifiers::CONTROL)
                        && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('d'))
                    {
                        break;
                    }
                    match key.code {
                        KeyCode::Char('q') | KeyCode::Esc => {
                            if state.show_help {
                                state.show_help = false;
                            } else {
                                break;
                            }
                        }
                        KeyCode::Char('p') => {
                            state.paused = !state.paused;
                            paused_flag.store(state.paused, Ordering::Relaxed);
                            if !state.paused {
                                refresh_now.notify_one();
                            }
                        }
                        KeyCode::Char('r') => {
                            state.paused = false;
                            paused_flag.store(false, Ordering::Relaxed);
                            refresh_now.notify_one();
                        }
                        KeyCode::Char('?') => state.show_help = !state.show_help,
                        KeyCode::Tab => state.tab = state.tab.next(),
                        KeyCode::BackTab => state.tab = state.tab.prev(),
                        KeyCode::Char('1') => state.tab = Tab::Overview,
                        KeyCode::Char('2') => state.tab = Tab::ConsensusPeers,
                        KeyCode::Char('3') => state.tab = Tab::Execution,
                        KeyCode::Char('4') => state.tab = Tab::StorageRpc,
                        _ => {}
                    }
                }
                Ok(Event::Resize(_, _)) => {}
                Ok(_) => {}
                Err(e) => {
                    exit_res = Err(CliErr::runtime(format!("reading terminal event: {e}")));
                    break;
                }
            },
            Ok(false) => {}
            Err(e) => {
                exit_res = Err(CliErr::runtime(format!("polling terminal: {e}")));
                break;
            }
        }
    }

    poller.abort();
    let _ = terminal.show_cursor();
    exit_res
}

struct Palette {
    accent: Style,
    ok: Style,
    warn: Style,
    err: Style,
    dim: Style,
    bold: Style,
    border_set: symbols::border::Set<'static>,
}

impl Palette {
    fn new(no_color: bool) -> Self {
        if no_color {
            Self {
                accent: Style::default().add_modifier(Modifier::BOLD),
                ok: Style::default(),
                warn: Style::default().add_modifier(Modifier::BOLD),
                err: Style::default().add_modifier(Modifier::REVERSED),
                dim: Style::default(),
                bold: Style::default().add_modifier(Modifier::BOLD),
                border_set: symbols::border::PLAIN,
            }
        } else {
            Self {
                accent: Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
                ok: Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD),
                warn: Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
                err: Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                dim: Style::default().fg(Color::DarkGray),
                bold: Style::default().add_modifier(Modifier::BOLD),
                border_set: symbols::border::ROUNDED,
            }
        }
    }

    fn block<'a>(&self, title: &'a str) -> Block<'a> {
        Block::default()
            .title(Span::styled(format!(" {title} "), self.accent))
            .borders(Borders::ALL)
            .border_set(self.border_set)
    }
}

pub(crate) fn draw_dashboard(f: &mut Frame, state: &AppState) {
    let pal = Palette::new(state.no_color);
    let area = f.area();

    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(8),
            Constraint::Length(1),
        ])
        .split(area);

    draw_header(f, outer[0], state, &pal);

    match &state.latest {
        None => {
            let msg =
                Paragraph::new("Connecting to node metrics endpoint...").block(pal.block("Status"));
            f.render_widget(msg, outer[1]);
        }
        Some(snap) => match state.tab {
            Tab::Overview => draw_overview(f, outer[1], snap, state, &pal),
            Tab::ConsensusPeers => draw_consensus_peers(f, outer[1], snap, &pal),
            Tab::Execution => draw_execution(f, outer[1], snap, &pal),
            Tab::StorageRpc => draw_storage_rpc(f, outer[1], snap, &pal),
        },
    }

    let footer = Paragraph::new(Line::from(vec![
        Span::styled(" q ", pal.bold),
        Span::raw("quit  "),
        Span::styled("p ", pal.bold),
        Span::raw("pause  "),
        Span::styled("r ", pal.bold),
        Span::raw("refresh  "),
        Span::styled("1-4/Tab ", pal.bold),
        Span::raw("views  "),
        Span::styled("? ", pal.bold),
        Span::raw("help  "),
        Span::styled(
            format!("interval={}ms", state.interval.as_millis()),
            pal.dim,
        ),
    ]));
    f.render_widget(footer, outer[2]);

    if state.show_help {
        draw_help_overlay(f, area, &pal);
    }
}

fn draw_header(f: &mut Frame, area: Rect, state: &AppState, pal: &Palette) {
    let (badge, target, meta) = match &state.latest {
        None => (
            Span::styled(" CONNECTING ", pal.warn),
            String::new(),
            String::new(),
        ),
        Some(s) => {
            let badge = if !s.healthy {
                Span::styled(" DISCONNECTED ", pal.err)
            } else if !s.actors_down.is_empty() {
                Span::styled(" DEGRADED ", pal.err)
            } else if s.ready {
                Span::styled(" READY ", pal.ok)
            } else {
                Span::styled(" LIVE ", pal.warn)
            };
            let ver = s
                .version
                .as_deref()
                .map(|v| format!(" v{v}"))
                .unwrap_or_default();
            (badge, s.metrics.clone(), format!("{}{ver}", s.role))
        }
    };

    let tabs = ["1:Overview", "2:Peers", "3:Exec", "4:Storage"];
    let mut spans = vec![
        Span::styled("AXION ", pal.accent),
        badge,
        Span::raw(format!(" {meta}  {target}  ")),
    ];
    if state.paused {
        spans.push(Span::styled("[PAUSED] ", pal.warn));
    }
    if state.latest.as_ref().is_some_and(|s| s.restarted) {
        spans.push(Span::styled("[RESTARTED] ", pal.warn));
    }
    for (idx, label) in tabs.iter().enumerate() {
        if idx == state.tab.index() {
            spans.push(Span::styled(format!("[{label}] "), pal.accent));
        } else {
            spans.push(Span::styled(format!("{label} "), pal.dim));
        }
    }

    let p = Paragraph::new(Line::from(spans)).block(pal.block("Status"));
    f.render_widget(p, area);
}

fn draw_overview(
    f: &mut Frame,
    area: Rect,
    snap: &StatusSnapshot,
    state: &AppState,
    pal: &Palette,
) {
    let narrow = area.width < 100;
    let show_sparks = !state.tx_history.is_empty()
        && if narrow {
            area.height >= 32
        } else {
            area.height >= 24
        };

    let rows = if !snap.healthy {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(3), Constraint::Min(6)])
            .split(area)
    } else if show_sparks {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Percentage(40),
                Constraint::Length(6),
                Constraint::Min(6),
            ])
            .split(area)
    } else {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(52), Constraint::Percentage(48)])
            .split(area)
    };

    if !snap.healthy {
        let err_msg = snap
            .error
            .as_deref()
            .unwrap_or("node metrics endpoint unreachable");
        let banner = Paragraph::new(Span::styled(
            format!(
                "DISCONNECTED: {err_msg} (retrying every {}ms...)",
                state.interval.as_millis()
            ),
            pal.err,
        ))
        .block(pal.block("Connection"));
        f.render_widget(banner, rows[0]);
        draw_height_panel(f, rows[1], snap, pal);
        return;
    }

    // Top row: Height & Finality | Throughput
    let top = split_two(rows[0], narrow);
    draw_height_panel(f, top[0], snap, pal);
    draw_throughput_panel(f, top[1], snap, pal);

    let bottom_area = if show_sparks {
        let spark_cols = split_two(rows[1], narrow);
        let tx_data: Vec<u64> = state.tx_history.iter().copied().collect();
        let tx_spark = Sparkline::default()
            .block(pal.block("tx/s (last 60 samples)"))
            .data(&tx_data)
            .style(pal.ok);
        f.render_widget(tx_spark, spark_cols[0]);

        let mgas_data: Vec<u64> = state.mgas_history.iter().copied().collect();
        let mgas_spark = Sparkline::default()
            .block(pal.block("0.1 Mgas/s (last 60 samples)"))
            .data(&mgas_data)
            .style(pal.accent);
        f.render_widget(mgas_spark, spark_cols[1]);
        rows[2]
    } else {
        rows[1]
    };

    // Bottom row: Mempool/Consensus (or RPC) | Peers & Resources
    let bot = split_two(bottom_area, narrow);
    draw_consensus_summary(f, bot[0], snap, pal);
    draw_peers_resources_summary(f, bot[1], snap, pal);
}

fn split_two(area: Rect, vertical: bool) -> [Rect; 2] {
    let dir = if vertical {
        Direction::Vertical
    } else {
        Direction::Horizontal
    };
    let parts = Layout::default()
        .direction(dir)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(area);
    [parts[0], parts[1]]
}

fn draw_height_panel(f: &mut Frame, area: Rect, s: &StatusSnapshot, pal: &Palette) {
    let h = &s.height;
    let mut lines = vec![
        kv("next_road", opt_u64(h.next_road), pal),
        kv("checked_road", opt_u64(h.checked_road), pal),
        kv("lag_roads", opt_u64(h.lag), pal),
    ];
    if let Some(vr) = h.validator_road {
        lines.push(kv(
            "consensus",
            format!(
                "road={vr} epoch={} view={} room={}",
                opt_u64(h.epoch),
                opt_u64(h.view),
                opt_u64(h.room)
            ),
            pal,
        ));
    }
    if let (Some(p50), Some(p95)) = (h.latency_p50_ms, h.latency_p95_ms) {
        lines.push(kv(
            "road_lat",
            format!("p50={p50:.1}ms p95={p95:.1}ms"),
            pal,
        ));
    }
    if let (Some(p50), Some(p95)) = (h.r2e_p50_ms, h.r2e_p95_ms) {
        lines.push(kv(
            "recv->exec",
            format!("p50={p50:.1}ms p95={p95:.1}ms"),
            pal,
        ));
    }
    if let (Some(p50), Some(p95)) = (h.commit_p50_ms, h.commit_p95_ms) {
        lines.push(kv(
            "commit_lat",
            format!("p50={p50:.1}ms p95={p95:.1}ms"),
            pal,
        ));
    }
    if let Some(ref rpc) = s.rpc {
        if let Some(ref blk) = rpc.block_number {
            lines.push(kv(
                "rpc_head",
                format!("{blk} (chain={})", rpc.chain_id.as_deref().unwrap_or("-")),
                pal,
            ));
        }
    }
    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: true })
            .block(pal.block("Height & Finality")),
        area,
    );
}

fn draw_throughput_panel(f: &mut Frame, area: Rect, s: &StatusSnapshot, pal: &Palette) {
    let t = &s.throughput;
    let lines = vec![
        kv("tx/s", opt_f64(t.tx_per_s, 1), pal),
        kv("Mgas/s", opt_f64(t.mgas_per_s, 2), pal),
        kv("roads/s", opt_f64(t.roads_per_s, 2), pal),
        kv("tx_MB/s", opt_f64(t.tx_mb_per_s, 2), pal),
        kv(
            "totals",
            format!(
                "roads={} txs={} gas={}",
                opt_u64(t.roads_total),
                opt_u64(t.txs_total),
                opt_u64(t.gas_total)
            ),
            pal,
        ),
        kv(
            "outcomes",
            format!(
                "ok={} rev={} rej={} drop={}",
                opt_u64(t.txs_success),
                opt_u64(t.txs_reverted),
                opt_u64(t.txs_rejected),
                opt_u64(t.txs_dropped)
            ),
            pal,
        ),
    ];
    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: true })
            .block(pal.block("Throughput")),
        area,
    );
}

fn draw_consensus_summary(f: &mut Frame, area: Rect, s: &StatusSnapshot, pal: &Palette) {
    let mut lines = Vec::new();
    if let Some(ref mp) = s.mempool {
        lines.push(kv(
            "mempool",
            format!(
                "txs={} senders={} sealed={}",
                opt_u64(mp.txs),
                opt_u64(mp.senders),
                opt_u64(mp.sealed_blocks)
            ),
            pal,
        ));
        lines.push(kv(
            "admitted",
            format!(
                "total={} rate={}/s refused={}",
                opt_u64(mp.admitted_total),
                opt_f64(mp.admitted_per_s, 1),
                opt_u64(mp.refused_total)
            ),
            pal,
        ));
    }
    if let Some(ref c) = s.consensus {
        lines.push(kv(
            "votes",
            format!(
                "prop={} prep={} commit={} to={}",
                opt_u64(c.proposals),
                opt_u64(c.prepare_votes),
                opt_u64(c.commit_votes),
                opt_u64(c.timeout_votes)
            ),
            pal,
        ));
        lines.push(kv(
            "lanes",
            format!(
                "votes={} qcs={} bad_sig={} misses={}",
                opt_u64(c.lane_votes),
                opt_u64(c.lane_qcs),
                opt_u64(c.bad_signatures),
                opt_u64(c.fetch_misses)
            ),
            pal,
        ));
    } else if let Some(ref rpc) = s.rpc {
        lines.push(kv("rpc_addr", rpc.addr.clone(), pal));
        lines.push(kv(
            "conns",
            format!(
                "{}/{} in_flight={} subs={}",
                opt_u64(rpc.connections),
                opt_u64(rpc.connections_limit),
                opt_u64(rpc.in_flight),
                opt_u64(rpc.subscriptions)
            ),
            pal,
        ));
        lines.push(kv(
            "calls",
            format!(
                "total={} errors={}",
                opt_u64(rpc.calls_total),
                opt_u64(rpc.errors_total)
            ),
            pal,
        ));
    } else {
        lines.push(Line::from("No validator or RPC metrics reported."));
    }
    let title = if s.consensus.is_some() {
        "Mempool & Consensus"
    } else {
        "RPC"
    };
    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: true })
            .block(pal.block(title)),
        area,
    );
}

fn draw_peers_resources_summary(f: &mut Frame, area: Rect, s: &StatusSnapshot, pal: &Palette) {
    let mut lines = vec![kv(
        "peers",
        format!("{}/{} connected", s.peers.connected, s.peers.total),
        pal,
    )];
    if s.peers.wire_rx_bps.is_some() || s.peers.wire_tx_bps.is_some() {
        lines.push(kv(
            "wire",
            format!(
                "rx={}/s tx={}/s",
                s.peers
                    .wire_rx_bps
                    .map_or("-".into(), |v| fmt_bytes(v as u64)),
                s.peers
                    .wire_tx_bps
                    .map_or("-".into(), |v| fmt_bytes(v as u64))
            ),
            pal,
        ));
    }
    lines.push(kv(
        "memory",
        format!(
            "rss={} threads={} fds={}/{}",
            s.resources.rss_bytes.map_or("-".into(), fmt_bytes),
            opt_u64(s.resources.threads),
            opt_u64(s.resources.open_fds),
            opt_u64(s.resources.max_fds)
        ),
        pal,
    ));
    if let (Some(free), Some(size)) = (s.resources.disk_free_bytes, s.resources.disk_size_bytes) {
        let pct = if size > 0 {
            (free as f64 / size as f64) * 100.0
        } else {
            0.0
        };
        lines.push(kv(
            "disk",
            format!("free={} / {} ({pct:.1}%)", fmt_bytes(free), fmt_bytes(size)),
            pal,
        ));
    }
    if !s.actors_down.is_empty() {
        lines.push(Line::from(vec![
            Span::styled("actors_down: ", pal.err),
            Span::styled(s.actors_down.join(", "), pal.err),
        ]));
    }
    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: true })
            .block(pal.block("Peers & Resources")),
        area,
    );
}

fn draw_consensus_peers(f: &mut Frame, area: Rect, s: &StatusSnapshot, pal: &Palette) {
    let cols = split_two(area, area.width < 100);

    let peer_rows: Vec<Row> = s
        .peers
        .peers
        .iter()
        .map(|p| {
            let st = if p.connected {
                Cell::from("UP").style(pal.ok)
            } else {
                Cell::from("DOWN").style(pal.err)
            };
            Row::new(vec![
                Cell::from(p.peer.clone()),
                st,
                Cell::from(p.quiet_seconds.map_or("-".into(), |q| format!("{q:.1}s"))),
                Cell::from(opt_u64(p.messages)),
            ])
        })
        .collect();
    let peer_table = Table::new(
        peer_rows,
        [
            Constraint::Min(14),
            Constraint::Length(6),
            Constraint::Length(9),
            Constraint::Length(12),
        ],
    )
    .header(Row::new(["Peer", "State", "Quiet", "Messages"]).style(pal.bold))
    .block(pal.block("Peers"));
    f.render_widget(peer_table, cols[0]);

    let leader_rows: Vec<Row> = s
        .consensus
        .as_ref()
        .map(|c| {
            c.leaders
                .iter()
                .map(|l| {
                    Row::new(vec![
                        Cell::from(l.leader.clone()),
                        Cell::from(l.commits.to_string()),
                        Cell::from(l.timeouts.to_string()),
                    ])
                })
                .collect()
        })
        .unwrap_or_default();
    let leader_table = Table::new(
        leader_rows,
        [
            Constraint::Min(16),
            Constraint::Length(12),
            Constraint::Length(12),
        ],
    )
    .header(Row::new(["Leader", "Commits", "Timeouts"]).style(pal.bold))
    .block(pal.block("Consensus Leaders"));
    f.render_widget(leader_table, cols[1]);
}

fn draw_execution(f: &mut Frame, area: Rect, s: &StatusSnapshot, pal: &Palette) {
    let cols = split_two(area, area.width < 100);
    let mut left = vec![kv("reruns_total", opt_u64(s.blockstm.reruns_total), pal)];
    for (outcome, count) in &s.blockstm.roads_by_outcome {
        left.push(kv(&format!("road.{outcome}"), count.to_string(), pal));
    }
    for (kind, count) in &s.blockstm.conflicts_by_kind {
        left.push(kv(&format!("conflict.{kind}"), count.to_string(), pal));
    }
    f.render_widget(
        Paragraph::new(left)
            .wrap(Wrap { trim: true })
            .block(pal.block("Block-STM")),
        cols[0],
    );

    let mut right = Vec::new();
    for (step, secs) in &s.blockstm.road_loop_seconds {
        right.push(kv(step, format!("{secs:.3}s"), pal));
    }
    if right.is_empty() {
        right.push(Line::from("No road-loop timing samples yet."));
    }
    f.render_widget(
        Paragraph::new(right)
            .wrap(Wrap { trim: true })
            .block(pal.block("Road Loop Cumulative Time")),
        cols[1],
    );
}

fn draw_storage_rpc(f: &mut Frame, area: Rect, s: &StatusSnapshot, pal: &Palette) {
    let cols = split_two(area, area.width < 100);
    let mut left = Vec::new();
    for (store, bytes) in &s.resources.disk_bytes_by_store {
        left.push(kv(&format!("store.{store}"), fmt_bytes(*bytes), pal));
    }
    if let (Some(free), Some(size)) = (s.resources.disk_free_bytes, s.resources.disk_size_bytes) {
        left.push(kv(
            "disk_free",
            format!("{} / {}", fmt_bytes(free), fmt_bytes(size)),
            pal,
        ));
    }
    left.push(kv(
        "record_queue",
        format!(
            "queued={} failed={}",
            opt_u64(s.resources.record_queue),
            opt_u64(s.resources.record_failed)
        ),
        pal,
    ));
    f.render_widget(
        Paragraph::new(left)
            .wrap(Wrap { trim: true })
            .block(pal.block("Storage")),
        cols[0],
    );

    let mut right = Vec::new();
    if let Some(ref rpc) = s.rpc {
        right.push(kv("addr", rpc.addr.clone(), pal));
        right.push(kv(
            "chain_id",
            rpc.chain_id.clone().unwrap_or_else(|| "-".into()),
            pal,
        ));
        right.push(kv(
            "head",
            rpc.block_number.clone().unwrap_or_else(|| "-".into()),
            pal,
        ));
        right.push(kv(
            "conns",
            format!(
                "{}/{} in_flight={} subs={}",
                opt_u64(rpc.connections),
                opt_u64(rpc.connections_limit),
                opt_u64(rpc.in_flight),
                opt_u64(rpc.subscriptions)
            ),
            pal,
        ));
        right.push(kv(
            "calls",
            format!(
                "total={} errors={}",
                opt_u64(rpc.calls_total),
                opt_u64(rpc.errors_total)
            ),
            pal,
        ));
    }
    for (pool, pct) in &s.resources.cpu_pct_by_pool {
        right.push(kv(&format!("cpu.{pool}"), format!("{pct:.1}%"), pal));
    }
    f.render_widget(
        Paragraph::new(right)
            .wrap(Wrap { trim: true })
            .block(pal.block("RPC & CPU Pools")),
        cols[1],
    );
}

fn draw_help_overlay(f: &mut Frame, area: Rect, pal: &Palette) {
    let w = area.width.min(52);
    let h = area.height.min(11);
    let popup = Rect {
        x: area.x + area.width.saturating_sub(w) / 2,
        y: area.y + area.height.saturating_sub(h) / 2,
        width: w,
        height: h,
    };
    f.render_widget(Clear, popup);
    let lines = vec![
        Line::from("  q / Esc / Ctrl-C   Quit"),
        Line::from("  p                  Pause / resume polling"),
        Line::from("  r                  Force immediate refresh"),
        Line::from("  1 / 2 / 3 / 4      Switch view tab"),
        Line::from("  Tab / Shift-Tab    Cycle view tabs"),
        Line::from("  ?                  Toggle this help"),
    ];
    f.render_widget(Paragraph::new(lines).block(pal.block("Keys")), popup);
}

fn kv<'a>(k: &str, v: String, pal: &Palette) -> Line<'a> {
    Line::from(vec![
        Span::styled(format!("{k:<13} "), pal.dim),
        Span::raw(v),
    ])
}

fn opt_u64(v: Option<u64>) -> String {
    v.map_or_else(|| "-".into(), |n| n.to_string())
}

fn opt_f64(v: Option<f64>, prec: usize) -> String {
    v.map_or_else(|| "-".into(), |n| format!("{n:.prec$}"))
}

/// Renders a single frame into a plain text buffer (used by tests and captures).
#[cfg(test)]
pub(crate) fn render_to_string(state: &AppState, width: u16, height: u16) -> String {
    let backend = ratatui::backend::TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("test backend");
    terminal
        .draw(|f| draw_dashboard(f, state))
        .expect("draw dashboard");
    let buf = terminal.backend().buffer().clone();
    let mut out = String::new();
    for y in 0..height {
        for x in 0..width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::PrometheusMetrics;
    use crate::status::build_snapshot;

    #[test]
    fn renders_overview_and_all_tabs_at_standard_and_narrow_sizes() {
        let m = PrometheusMetrics::parse(
            "axion_next_road 120\n\
             axion_checked_road 118\n\
             axion_roads_total 120\n\
             axion_txs_total 54000\n\
             axion_gas_total 1200000000\n\
             axion_validator_road 120\n\
             axion_validator_epoch 3\n\
             axion_validator_view 4\n\
             axion_validator_mempool_txs 42\n\
             axion_validator_peer_connected{peer=\"v1\"} 1\n\
             axion_process_resident_bytes 536870912\n\
             axion_disk_free_bytes 10737418240\n\
             axion_disk_size_bytes 21474836480\n",
        );
        let mut snap = build_snapshot(1000, "127.0.0.1:9090", true, true, None, &m, None);
        snap.throughput.tx_per_s = Some(1250.0);
        snap.throughput.mgas_per_s = Some(48.5);
        let mut state = AppState::new(Duration::from_secs(1), true);
        state.push_sample(snap);

        for tab in [
            Tab::Overview,
            Tab::ConsensusPeers,
            Tab::Execution,
            Tab::StorageRpc,
        ] {
            state.tab = tab;
            let frame = render_to_string(&state, 120, 32);
            assert!(frame.contains("AXION"));
            let narrow = render_to_string(&state, 80, 24);
            assert!(narrow.contains("AXION"));
            if tab == Tab::Overview {
                assert!(
                    narrow.contains("lag_roads"),
                    "80x24 overview hid lag:\n{narrow}"
                );
                assert!(narrow.contains("rss="), "80x24 overview hid rss:\n{narrow}");
                assert!(
                    narrow.contains("disk"),
                    "80x24 overview hid disk:\n{narrow}"
                );
            }
        }
    }
}
