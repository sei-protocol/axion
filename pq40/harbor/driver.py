#!/usr/bin/env python3
"""Knee search for the N=40 Harbor benchmark. Runs cells on the load pod one at a time."""
import json, os, re, subprocess, sys, time, threading, hashlib, gzip

P = 'devin-pq40'
LOAD = f'{P}-load-0'
RAW = os.path.expanduser('~/repos/seth-pq40/pq40/raw')
LOG = open(os.path.expanduser('~/pq40-runs/driver.log'), 'a', buffering=1)
MAKERS = ['--maker-rate', '500', '--batch-ms', '100']
MIXES = {
    'b98': ('mldsa65', 'mldsa65', ['--maker-share', '98'] + MAKERS),
    'b80': ('mldsa65', 'mldsa65', ['--maker-share', '80'] + MAKERS),
    'unb': ('mldsa65', 'mldsa65', []),
    'cls': ('classical', 'classical', []),
    # Classical from 4 loaders at once: one loader tops out near 92k tx/s.
    'cls4': ('classical', 'classical', []),
}
SPLITS = {'cls4': 4}
ACCOUNTS = {'cls4': 8000}
LADDERS = {'cls4': [80000, 100000, 125000, 150000, 175000, 200000, 250000, 300000]}
LADDER = [16000, 32000, 48000, 64000, 80000, 100000, 125000, 150000, 175000, 200000, 250000, 300000]
LOW = [2000, 4000, 8000, 12000]
CAP = {'unb': 150000}
GAP = 1.12
STEP = re.compile(r'^(\w+) (\d+)/s: (\{.*\})$')


def log(*a):
    print(time.strftime('%H:%M:%S'), *a, file=LOG)


def sh(cmd, inp=None, timeout=600, check=False):
    for attempt in range(5):
        try:
            r = subprocess.run(cmd, input=inp, capture_output=True, timeout=timeout, shell=isinstance(cmd, str))
            if r.returncode == 0 or not check:
                return r
            log('cmd failed', cmd if isinstance(cmd, str) else ' '.join(cmd)[:200], r.stderr[-300:])
        except subprocess.TimeoutExpired:
            log('timeout', str(cmd)[:200])
        time.sleep(5 * (attempt + 1))
    raise RuntimeError(f'failed: {cmd}')


def kx(pod, script, timeout=600, check=True):
    return sh(['kubectl', 'exec', pod, '--', 'sh', '-c', script], timeout=timeout, check=check)


def fetch(pod, path, dst):
    """Copies a file out of a pod, checking its sha256."""
    want = kx(pod, f'sha256sum {path}').stdout.split()[0].decode()
    for _ in range(5):
        data = kx(pod, f'cat {path}', timeout=900).stdout
        if hashlib.sha256(data).hexdigest() == want:
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            open(dst, 'wb').write(data)
            return True
        log('fetch mismatch', path)
    return False


def passes(s):
    p99 = s.get('finality_p99_ms')
    return (s['included_per_sec'] >= 0.99 * s['offered_per_sec'] and p99 is not None and p99 < 2000
            and s.get('app_hash_agreement') is True and s.get('follower_keeps_up') is True
            and s.get('parts_pass', True))


def combine(parts):
    """One step from SPLIT loaders run at once. Network-wide metrics come from loader 0."""
    s = dict(parts[0])
    tot = lambda k: sum(p.get(k) or 0 for p in parts)
    inc = tot('included')
    s.update(offered_per_sec=tot('offered_per_sec'), included_per_sec=tot('included_per_sec'), included=inc,
             sent=tot('sent'), signatures=tot('signatures'), refused_by_rpc=tot('refused_by_rpc'),
             refusals=[r for p in parts for r in (p.get('refusals') or [])],
             finality_p50_ms=max(p['finality_p50_ms'] for p in parts),
             finality_p99_ms=max(p['finality_p99_ms'] for p in parts),
             app_hash_agreement=all(p.get('app_hash_agreement') is True for p in parts),
             follower_keeps_up=all(p.get('follower_keeps_up') is True for p in parts),
             parts_pass=all(passes(p) for p in parts), loaders=len(parts),
             parts=[{k: p.get(k) for k in ('offered_per_sec', 'included_per_sec', 'finality_p50_ms', 'finality_p99_ms', 'refused_by_rpc')} for p in parts])
    if inc:
        s['written_bytes_per_tx'] = (s.get('written_bytes') or 0) / inc
        s['validator_cores_per_10k_tps'] = s['validator_cores'] / s['included_per_sec'] * 1e4
        for v in (s.get('sent_by_stream_kind') or {}).values():
            v['bytes_per_tx'] = v['bytes'] / inc
    return s


def profile(pod, dst, secs=60):
    r = kx(pod, f'curl -s -m {secs + 30} "127.0.0.1:26002/debug/pprof/profile?seconds={secs}"', timeout=secs + 60, check=False)
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    with gzip.open(dst, 'wb') as f:
        f.write(r.stdout)
    log('profile', dst, len(r.stdout), 'bytes')


def run_cell(cfg, workload, name, rates, stop_on_fail, profile_rates=()):
    auth, cons, extra = MIXES[cfg]
    extra = list(extra) + (['--stop-on-fail', '1'] if stop_on_fail else [])
    rates_s = ','.join(map(str, rates))
    log('cell', name, rates_s, 'stop' if stop_on_fail else '')
    kx(LOAD, 'rm -rf /data/presigned/*; mkdir -p /data/cells')
    split = SPLITS.get(cfg)
    script = 'split.sh' if split else 'cell.sh'
    kx(LOAD, f'cd /data; SPLIT={split or 1} ACCOUNTS={ACCOUNTS.get(cfg, 4000)} STEP_SECS=120 nohup bash /data/bin/{script} {name} 40 {auth} {cons} {workload} '
             f'{rates_s} SETH_TRANSPORT=tls -- {" ".join(extra)} > /data/cells/{name}.out 2>&1 &')
    log_name = f'{name}-0' if split else name
    proc = 'split.sh' if split else 'cell.sh'
    t0 = time.time()
    seen_sending = 0
    profiled = set()
    threads = []
    while True:
        time.sleep(10)
        out = kx(LOAD, f'cat /data/results/{log_name}.log 2>/dev/null; echo ===; pgrep -f "[{proc[0]}]{proc[1:]} {name} " >/dev/null && echo RUNNING', check=False).stdout.decode()
        body, _, tail = out.rpartition('===')
        sendings = re.findall(r'^sending (\d+)/s for', body, re.M)
        if len(sendings) > seen_sending:
            for idx in range(seen_sending, len(sendings)):
                rate = int(sendings[idx])
                if rate in profile_rates and rate not in profiled:
                    profiled.add(rate)
                    d = f'{RAW}/{cfg}-{workload}/prof/{name}-s{idx}-{rate}'
                    def go(d=d):
                        time.sleep(25)
                        ts = [threading.Thread(target=profile, args=(f'{P}-v-0', d + '-v0.folded.gz')),
                              threading.Thread(target=profile, args=(f'{P}-f-0', d + '-f0.folded.gz'))]
                        [t.start() for t in ts]; [t.join() for t in ts]
                    th = threading.Thread(target=go); th.start(); threads.append(th)
            seen_sending = len(sendings)
        if 'RUNNING' not in tail:
            break
        if time.time() - t0 > 4 * 3600:
            log('cell too long, killing', name)
            kx(LOAD, f'pkill -f "[s]eth-pqload run"', check=False)
    [t.join() for t in threads]
    time.sleep(10)
    d = f'{RAW}/{cfg}-{workload}'
    kx(LOAD, f'cp /data/cells/{name}.out /data/results/{name}.out', check=False)
    fetch(LOAD, f'/data/results/{name}.out', f'{d}/{name}.out')
    def read(n):
        fetch(LOAD, f'/data/results/{n}.log', f'{d}/{n}.log')
        if kx(LOAD, f'test -f /data/results/{n}.json', check=False).returncode == 0:
            fetch(LOAD, f'/data/results/{n}.json', f'{d}/{n}.json')
        out = []
        for line in open(f'{d}/{n}.log'):
            m = STEP.match(line.strip())
            if m:
                out.append((m.group(1), json.loads(m.group(3))))
        return out
    if split:
        parts = [read(f'{name}-{k}') for k in range(split)]
        steps = [combine([p[i][1] for p in parts]) for i in range(min(len(p) for p in parts))]
        with open(f'{d}/{name}.log', 'w') as f:
            for s in steps:
                f.write(f'{workload} {s["offered_per_sec"]}/s: {json.dumps(s)}\n')
    else:
        steps = [s for _, s in read(name)]
    health(cfg, workload, name, steps)
    for s in steps:
        log(f'  {name} {s["offered_per_sec"]}: inc {s["included_per_sec"]:.0f} p99 {s.get("finality_p99_ms")} '
            f'ah {s.get("app_hash_agreement")} fol {s.get("follower_keeps_up")} cores {s.get("validator_cores", 0):.0f} '
            f'{"PASS" if passes(s) else "FAIL"}')
    commit(f'Record the {name} cell')
    return steps


def health(cfg, workload, name, steps):
    """Per pod: error/warn counts and app-hash or road complaints in the cell's node log."""
    cid = kx(LOAD, "sed -n 's/^ID=//p' /data/ctl/cell.env", check=False).stdout.decode().strip()
    # The cell's id is the one before stop: find it in the node log dir.
    pods = [f'{P}-v-{i}' for i in range(40)] + [f'{P}-f-0']
    res = {}
    lock = threading.Lock()
    def one(pod):
        r = kx(pod, f'f=$(ls -t /data/logs/{name}-*.log 2>/dev/null | head -1); echo $f; '
                    f'grep -c " ERROR " $f; grep -c " WARN " $f; '
                    f'grep -E "committee signed app hash|signed both app hash|no validator serves|skipped from road|panicked" $f | head -5; df -h /data | tail -1', check=False)
        with lock:
            res[pod] = r.stdout.decode(errors='replace')
    ts = [threading.Thread(target=one, args=(p,)) for p in pods]
    [t.start() for t in ts]; [t.join() for t in ts]
    d = f'{RAW}/{cfg}-{workload}'
    json.dump(res, open(f'{d}/{name}.health.json', 'w'), indent=1)
    bad = {p: v for p, v in res.items() if re.search(r'committee signed app hash|signed both|no validator serves|skipped from road|panicked', v)}
    if bad or any(s.get('app_hash_agreement') is False for s in steps):
        log('HEALTH PROBLEM', name, list(bad)[:5])
        for p in (list(bad) or pods):
            fetch(p, f'$(ls -t /data/logs/{name}-*.log | head -1)', f'{d}/logs/{name}-{p}.log')


def commit(msg):
    root = os.path.expanduser('~/repos/seth-pq40')
    sh(['git', '-C', root, 'add', 'pq40/raw'])
    r = sh(['git', '-C', root, 'commit', '-q', '-m', msg])
    if r.returncode == 0:
        sh(['git', '-C', root, 'push', '-q'], timeout=300)


def rnd(x):
    return int(round(x / 1000) * 1000) if x >= 10000 else int(round(x / 250) * 250)


def search(cfg, workload):
    key = f'{cfg}-{workload}'
    state_path = f'{RAW}/{key}/state.json'
    os.makedirs(f'{RAW}/{key}', exist_ok=True)
    st = json.load(open(state_path)) if os.path.exists(state_path) else {'runs': {}, 'cells': 0, 'done': False}
    if st['done']:
        return st
    def save():
        json.dump(st, open(state_path, 'w'), indent=1)
    def record(steps):
        for s in steps:
            st['runs'].setdefault(str(s['offered_per_sec']), []).append(passes(s))
        save()
    def cell(rates, stop, prof=()):
        st['cells'] += 1
        name = f'{key}-c{st["cells"]}'
        steps = run_cell(cfg, workload, name, rates, stop, prof)
        record(steps)
        # A cell that ends before a failing step crashed in the next one.
        if len(steps) < len(rates) and (not steps or passes(steps[-1])):
            rate = rates[len(steps)]
            st['runs'].setdefault(str(rate), []).append(False)
            st.setdefault('crashed', []).append([name, rate]); save()
            log('CRASHED STEP', name, rate)
    cap = CAP.get(cfg, 10**9)
    if not st['runs']:
        cell([r for r in LADDERS.get(cfg, LADDER) if r <= cap], True)
        runs = {int(k): v for k, v in st['runs'].items()}
        if runs and not all(runs[min(runs)]):
            cell(LOW, True)
        elif runs and all(all(v) for v in runs.values()) and max(runs) < cap:
            last = max(runs)
            cell([rnd(last * 1.25 ** i) for i in (1, 2, 3)], True)
    for _ in range(6):
        runs = {int(k): v for k, v in st['runs'].items()}
        if not runs:
            raise RuntimeError(f'{key}: no step finished')
        bad = sorted(r for r, v in runs.items() if not all(v))
        if not bad:
            hi = max(runs)
            if len(runs[hi]) >= 3:
                st.update(done=True, knee=hi, note='no failing rate found up to the cap'); save(); return st
            cell([hi] * (3 - len(runs[hi])), True, (hi,))
            continue
        fmin = bad[0]
        good = sorted(r for r, v in runs.items() if all(v) and r < fmin)
        lo = good[-1] if good else None
        if lo is None:
            cell([rnd(fmin / 2)] * 3, True, (rnd(fmin / 2),))
            continue
        plan = [lo] * max(0, 3 - len(runs[lo]))
        if fmin / lo > GAP:
            mid = rnd((lo + fmin) / 2)
            plan += [mid] * 3
        if not plan:
            st.update(done=True, knee=lo, first_fail=fmin); save()
            log('KNEE', key, lo, 'first fail', fmin)
            return st
        cell(plan, True, tuple(sorted(set(plan))))
    st['note'] = 'search did not converge in 6 rounds'; save()
    return st


if __name__ == '__main__':
    order = sys.argv[1:] or [f'{c}-{w}' for c in ('b98', 'b80', 'unb', 'cls') for w in ('noop', 'transfer', 'erc20', 'clob')]
    for item in order:
        cfg, workload = item.split('-')
        try:
            st = search(cfg, workload)
            log('DONE', item, json.dumps({k: v for k, v in st.items() if k != 'runs'}))
        except Exception as e:
            log('ERROR', item, repr(e))
    log('ALL DONE')
