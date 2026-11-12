//! The executed roads as the RPC serves them: each road's header fields, the
//! transactions that executed and their receipts, indexed by block hash and
//! by transaction hash.

use seth_executor::{Log, Receipt};

use crate::store::Result;

/// An executed road. Rejected transactions are left out: they changed no
/// state and have no receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Road {
    pub number: u64,
    pub hash: [u8; 32],
    pub parent_hash: [u8; 32],
    pub timestamp: u64,
    pub gas_limit: u64,
    pub gas_used: u64,
    pub state_root: [u8; 32],
    pub txs: Vec<Vec<u8>>,
    pub receipts: Vec<Receipt>,
}

impl Road {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for n in [self.number, self.timestamp, self.gas_limit, self.gas_used] {
            out.extend_from_slice(&n.to_be_bytes());
        }
        out.extend_from_slice(&self.hash);
        out.extend_from_slice(&self.parent_hash);
        out.extend_from_slice(&self.state_root);
        put_len(&mut out, self.txs.len());
        for (tx, r) in self.txs.iter().zip(&self.receipts) {
            put_bytes(&mut out, tx);
            out.push(r.tx_type);
            out.push(r.status.into());
            out.extend_from_slice(&r.gas_used.to_be_bytes());
            out.extend_from_slice(&r.cumulative_gas_used.to_be_bytes());
            out.extend_from_slice(&r.effective_gas_price.to_be_bytes());
            out.extend_from_slice(&r.bloom);
            out.extend_from_slice(&r.tx_hash);
            out.extend_from_slice(&r.tx_index.to_be_bytes());
            out.extend_from_slice(&r.sender);
            match &r.contract_address {
                Some(address) => {
                    out.push(1);
                    out.extend_from_slice(address);
                }
                None => out.push(0),
            }
            put_len(&mut out, r.logs.len());
            for log in &r.logs {
                out.extend_from_slice(&log.address);
                put_len(&mut out, log.topics.len());
                for topic in &log.topics {
                    out.extend_from_slice(topic);
                }
                put_bytes(&mut out, &log.data);
            }
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader(bytes);
        let mut road = Road {
            number: r.u64()?,
            timestamp: r.u64()?,
            gas_limit: r.u64()?,
            gas_used: r.u64()?,
            hash: r.array()?,
            parent_hash: r.array()?,
            state_root: r.array()?,
            txs: Vec::new(),
            receipts: Vec::new(),
        };
        for _ in 0..r.len()? {
            road.txs.push(r.bytes()?.to_vec());
            let tx_type = r.u8()?;
            let status = match r.u8()? {
                0 => false,
                1 => true,
                _ => return Err("bad receipt status".into()),
            };
            let gas_used = r.u64()?;
            let cumulative_gas_used = r.u64()?;
            let effective_gas_price = u128::from_be_bytes(r.array()?);
            let bloom = r.array()?;
            let tx_hash = r.array()?;
            let tx_index = r.u64()?;
            let sender = r.array()?;
            let contract_address = match r.u8()? {
                0 => None,
                1 => Some(r.array()?),
                _ => return Err("bad contract address flag".into()),
            };
            let mut logs = Vec::new();
            for _ in 0..r.len()? {
                let address = r.array()?;
                let topics = (0..r.len()?).map(|_| r.array()).collect::<Result<_>>()?;
                let data = r.bytes()?.to_vec();
                logs.push(Log {
                    address,
                    topics,
                    data,
                });
            }
            road.receipts.push(Receipt {
                tx_type,
                status,
                gas_used,
                cumulative_gas_used,
                effective_gas_price,
                logs,
                bloom,
                tx_hash,
                tx_index,
                sender,
                contract_address,
            });
        }
        if !r.0.is_empty() {
            return Err("trailing bytes after a road".into());
        }
        Ok(road)
    }
}

fn put_len(out: &mut Vec<u8>, len: usize) {
    out.extend_from_slice(&(len as u32).to_be_bytes());
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    put_len(out, bytes.len());
    out.extend_from_slice(bytes);
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.0.len() < n {
            return Err("road record truncated".into());
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into().unwrap())
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    fn len(&mut self) -> Result<usize> {
        Ok(u32::from_be_bytes(self.array()?) as usize)
    }

    fn bytes(&mut self) -> Result<&'a [u8]> {
        let len = self.len()?;
        self.take(len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Store;

    fn road(number: u64) -> Road {
        let receipt = |index: u8, logs: Vec<Log>| Receipt {
            tx_type: 2,
            status: index == 0,
            gas_used: 21_000,
            cumulative_gas_used: 21_000 * (u64::from(index) + 1),
            effective_gas_price: u128::MAX - 1,
            logs,
            bloom: [index; 256],
            tx_hash: [number as u8 ^ index; 32],
            tx_index: index.into(),
            sender: [index; 20],
            contract_address: (index == 1).then_some([9; 20]),
        };
        let log = Log {
            address: [3; 20],
            topics: vec![[4; 32], [5; 32]],
            data: vec![6; 70],
        };
        Road {
            number,
            hash: [number as u8; 32],
            parent_hash: [number as u8 - 1; 32],
            timestamp: 1_700_000_000 + number,
            gas_limit: 30_000_000,
            gas_used: 42_000,
            state_root: [8; 32],
            txs: vec![vec![1, 2, 3], vec![]],
            receipts: vec![receipt(0, vec![log]), receipt(1, vec![])],
        }
    }

    #[test]
    fn roads_decode_to_what_was_encoded() {
        let road = road(7);
        let encoded = road.encode();
        assert_eq!(Road::decode(&encoded).unwrap(), road);
        for len in 0..encoded.len() {
            assert!(Road::decode(&encoded[..len]).is_err(), "prefix {len}");
        }
        assert!(Road::decode(&[encoded, vec![0]].concat()).is_err());
    }

    #[test]
    fn finds_recorded_roads_by_number_block_hash_and_transaction() {
        let dir = std::env::temp_dir().join(format!("seth-follow-history-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = Store::open(&dir).unwrap();
        assert_eq!(store.road(5).unwrap(), None);
        assert_eq!(store.tx(&[0; 32]).unwrap(), None);
        let (five, six) = (road(5), road(6));
        store.record(&five).unwrap();
        store.record(&six).unwrap();
        assert_eq!(store.road(6).unwrap(), Some(six.clone()));
        assert_eq!(store.road_by_hash(&five.hash).unwrap(), Some(five.clone()));
        assert_eq!(store.road_by_hash(&[0; 32]).unwrap(), None);
        let tx = six.receipts[1].tx_hash;
        assert_eq!(store.tx(&tx).unwrap(), Some((six, 1)));
        assert_eq!(store.road(7).unwrap(), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
