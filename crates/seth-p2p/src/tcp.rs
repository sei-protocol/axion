//! TCP sockets for peer connections. Every request on a mux is a few small
//! frames, so Nagle's algorithm is off: with it on, a frame written while an
//! earlier one is unacknowledged waits for the peer's delayed ACK.

use std::io::Result;
use std::net::SocketAddr;
use std::time::Duration;

use socket2::{SockRef, TcpKeepalive};
use tokio::net::{TcpListener, TcpStream, ToSocketAddrs};

fn configure(io: &TcpStream) -> Result<()> {
    io.set_nodelay(true)?;
    SockRef::from(io).set_tcp_keepalive(&TcpKeepalive::new().with_time(Duration::from_secs(60)))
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
}
