//! TCP sockets for peer connections. Every request on a mux is a few small
//! frames, so Nagle's algorithm is off: with it on, a frame written while an
//! earlier one is unacknowledged waits for the peer's delayed ACK.

use std::io::Result;
use std::net::SocketAddr;
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
use std::sync::Once;
use std::time::Duration;

use socket2::{SockRef, TcpKeepalive};
use tokio::net::{TcpListener, TcpStream, ToSocketAddrs};

fn configure(io: &TcpStream) -> Result<()> {
    io.set_nodelay(true)?;
    let socket = SockRef::from(io);
    socket.set_tcp_keepalive(&TcpKeepalive::new().with_time(Duration::from_secs(60)))?;
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    if let Err(err) = socket.set_tcp_congestion(b"bbr") {
        static WARNED: Once = Once::new();
        WARNED.call_once(|| {
            tracing::warn!(%err, "TCP BBR unavailable, falling back to kernel default");
        });
    }
    Ok(())
}

/// Connects to a peer at `address`.
pub async fn dial(address: impl ToSocketAddrs) -> Result<TcpStream> {
    let io = TcpStream::connect(address).await?;
    configure(&io)?;
    Ok(io)
}

/// Accepts the next peer to connect to `listener`.
pub async fn accept(listener: &TcpListener) -> Result<(TcpStream, SocketAddr)> {
    let (io, from) = listener.accept().await?;
    configure(&io)?;
    Ok((io, from))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn both_ends_send_without_delay() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (dialled, accepted) = tokio::join!(dial(addr), accept(&listener));
        assert!(dialled.unwrap().nodelay().unwrap());
        assert!(accepted.unwrap().0.nodelay().unwrap());
    }

    #[tokio::test]
    async fn both_ends_enable_keepalive() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (dialled, accepted) = tokio::join!(dial(addr), accept(&listener));
        for io in [dialled.unwrap(), accepted.unwrap().0] {
            let socket = SockRef::from(&io);
            assert!(socket.keepalive().unwrap());
            #[cfg(target_os = "linux")]
            assert_eq!(
                socket.tcp_keepalive_time().unwrap(),
                Duration::from_secs(60)
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn both_ends_use_bbr_when_available() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (dialled, accepted) = tokio::join!(dial(addr), accept(&listener));
        let available =
            std::fs::read_to_string("/proc/sys/net/ipv4/tcp_available_congestion_control")
                .unwrap_or_default();
        if available.split_whitespace().any(|alg| alg == "bbr") {
            for io in [dialled.unwrap(), accepted.unwrap().0] {
                let raw = SockRef::from(&io).tcp_congestion().unwrap();
                let name = raw.split(|&b| b == 0).next().unwrap_or(&[]);
                assert_eq!(name, b"bbr");
            }
        }
    }
}
