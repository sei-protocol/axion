use std::io::Read;
use std::time::Duration;

use seth_p2p::autobahn::AppQc;
use seth_p2p::giga::{client_config, stream_app_qcs};
use seth_p2p::handshake::handshake;
use seth_p2p::mux::Mux;
use seth_p2p::tcp;

#[tokio::main(flavor = "multi_thread")]
async fn main() -> std::io::Result<()> {
    let a: Vec<String> = std::env::args().collect();
    let (addr, from, n) = (
        &a[1],
        a[2].parse::<u64>().unwrap(),
        a[3].parse::<usize>().unwrap(),
    );
    let mut seed = [0u8; 32];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut seed)?;
    let (conn, remote) = handshake(tcp::dial(addr.as_str()).await?, &seed, None).await?;
    let key: String = remote.node_key.iter().map(|b| format!("{b:02x}")).collect();
    println!("{addr} node_key {key}");
    let mux = Mux::new(client_config());
    let run = mux.clone();
    tokio::spawn(async move {
        let _ = run.run(conn.reader, conn.writer).await;
    });
    let s = stream_app_qcs(&mux, from).await?;
    for _ in 0..n {
        match tokio::time::timeout(Duration::from_secs(5), s.recv_msg::<AppQc>()).await {
            Ok(Ok(qc)) => println!(
                "appqc road {:?} sigs {}",
                qc.vote.as_ref().and_then(|v| v.road_index),
                qc.sigs.len()
            ),
            Ok(Err(e)) => {
                println!("error {e}");
                break;
            }
            Err(_) => {
                println!("timeout");
                break;
            }
        }
    }
    Ok(())
}
