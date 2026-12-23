#![no_main]

use libfuzzer_sys::fuzz_target;
use axion_p2p::giga::server_config;
use axion_p2p::mux::Mux;
use axion_p2p::secret::SecretConnection;
use tokio::io::duplex;
use tokio::task::yield_now;

fuzz_target!(|frames: &[u8]| {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    rt.block_on(async {
        let (ours, theirs) = duplex(1 << 16);
        let (ours, theirs) =
            tokio::join!(SecretConnection::new(ours), SecretConnection::new(theirs));
        let (ours, mut theirs) = (ours.unwrap(), theirs.unwrap());
        let mux = Mux::new(server_config());
        let send = async {
            let _ = theirs.writer.write(frames).await;
            let _ = theirs.writer.flush().await;
            for _ in 0..64 {
                yield_now().await;
            }
        };
        tokio::select! {
            biased;
            _ = mux.run(ours.reader, ours.writer) => {}
            _ = send => {}
        }
    });
});
