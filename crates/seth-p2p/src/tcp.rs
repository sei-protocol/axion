//! TCP sockets for peer connections. Every request on a mux is a few small
//! frames, so Nagle's algorithm is off: with it on, a frame written while an
//! earlier one is unacknowledged waits for the peer's delayed ACK.

use std::io::Result;
use std::net::SocketAddr;
use tokio::net::{TcpListener, TcpStream, ToSocketAddrs};

/// Connects to a peer at `address`.
pub async fn dial(address: impl ToSocketAddrs) -> Result<TcpStream> {
    let io = TcpStream::connect(address).await?;
    io.set_nodelay(true)?;
    Ok(io)
}

/// Accepts the next peer to connect to `listener`.
pub async fn accept(listener: &TcpListener) -> Result<(TcpStream, SocketAddr)> {
    let (io, from) = listener.accept().await?;
    io.set_nodelay(true)?;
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
}
