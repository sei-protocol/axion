//! Connections counted by the host they come from.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};

/// The connections open from each host, at most `most` from one.
pub struct Hosts {
    most: usize,
    open: Mutex<HashMap<IpAddr, usize>>,
}

/// One connection's place among those open from its host.
pub struct Place {
    host: IpAddr,
    of: Arc<Hosts>,
}

impl Hosts {
    pub fn new(most: usize) -> Arc<Self> {
        Arc::new(Self {
            most,
            open: Mutex::default(),
        })
    }

    /// A place for a connection from `from`, unless its host already holds
    /// the most.
    pub fn admit(self: &Arc<Self>, from: SocketAddr) -> Option<Place> {
        let host = host(from.ip());
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        let count = open.entry(host).or_default();
        if *count == self.most {
            return None;
        }
        *count += 1;
        Some(Place {
            host,
            of: self.clone(),
        })
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.open
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty()
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut open = self.of.open.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = open.get_mut(&self.host) {
            *count -= 1;
            if *count == 0 {
                open.remove(&self.host);
            }
        }
    }
}

/// The host behind `ip`; an IPv6 address stands for its /64.
fn host(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(ip) => Ipv6Addr::from_bits(ip.to_bits() & !u128::from(u64::MAX)).into(),
        ip => ip,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_group_ipv6_by_64() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(host(ip("1.2.3.4")), ip("1.2.3.4"));
        assert_eq!(host(ip("::ffff:1.2.3.4")), ip("1.2.3.4"));
        assert_eq!(host(ip("2001:db8:0:1:aa::1")), ip("2001:db8:0:1::"));
    }
}
