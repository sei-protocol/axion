//! The executed roads as the RPC serves them: each road's header fields, the
//! transactions that executed and their receipts, indexed by block hash and
//! by transaction hash.

use alloy_primitives::U256;
use axion_engine::{Log, Receipt};
use axion_giga::block::unix_nanos;

use crate::storage::Result;

/// An executed road. Rejected transactions are left out, except a stale one
/// that has no earlier receipt: only it has a receipt.
pub use axion_rpc::Block as Road;

const WIDE_FEES: u8 = 0x80;
const WITH_RECIPIENT: u8 = 0x40;
const FEE_FLAGS: u8 = WIDE_FEES | WITH_RECIPIENT;

pub fn encode(road: &Road) -> Vec<u8> {
    let mut out = Vec::new();
    for n in [road.number, road.timestamp, road.gas_limit, road.gas_used] {
        out.extend_from_slice(&n.to_be_bytes());
    }
    out.extend_from_slice(&road.hash);
    out.extend_from_slice(&road.parent_hash);
    out.extend_from_slice(&road.state_root);
    out.extend_from_slice(&road.mix_hash);
    let wide = road.base_fees.iter().any(|fee| fee.bit_len() > 128)
        || road
            .receipts
            .iter()
            .any(|r| r.effective_gas_price.bit_len() > 128);
    debug_assert!(road.base_fees.len() < usize::from(WITH_RECIPIENT));
    out.push(road.base_fees.len() as u8 | WITH_RECIPIENT | if wide { WIDE_FEES } else { 0 });
    for fee in &road.base_fees {
        put_fee(&mut out, *fee, wide);
    }
    put_len(&mut out, road.txs.len());
    for (tx, r) in road.txs.iter().zip(&road.receipts) {
        put_bytes(&mut out, tx);
        out.push(r.tx_type);
        out.push(r.status.into());
        out.extend_from_slice(&r.gas_used.to_be_bytes());
        out.extend_from_slice(&r.cumulative_gas_used.to_be_bytes());
        put_fee(&mut out, r.effective_gas_price, wide);
        out.extend_from_slice(&r.bloom);
        out.extend_from_slice(&r.tx_hash);
        out.extend_from_slice(&r.tx_index.to_be_bytes());
        out.extend_from_slice(&r.sender);
        match &r.to {
            Some(address) => {
                out.push(1);
                out.extend_from_slice(address);
            }
            None => out.push(0),
        }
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
    let nanos = (road.time_nanos % 1_000_000_000) as u32;
    out.extend_from_slice(&nanos.to_be_bytes());
    out
}

/// The block hash of an encoded road.
pub fn hash_of(bytes: &[u8]) -> Result<[u8; 32]> {
    let hash = bytes.get(32..64).ok_or("road too short")?;
    Ok(hash.try_into()?)
}

/// The fewest bytes a transaction with its receipt, and a log, encode to.
const RECEIPT: usize = 4 + 1 + 1 + 8 + 8 + 16 + 256 + 32 + 8 + 20 + 1 + 4;
const LOG: usize = 20 + 4 + 4;

pub fn decode(bytes: &[u8]) -> Result<Road> {
    let mut r = Reader(bytes);
    let mut road = Road {
        number: r.u64()?,
        timestamp: r.u64()?,
        time_nanos: 0,
        gas_limit: r.u64()?,
        gas_used: r.u64()?,
        hash: r.array()?,
        parent_hash: r.array()?,
        state_root: r.array()?,
        mix_hash: r.array()?,
        base_fees: Vec::new(),
        txs: Vec::new(),
        receipts: Vec::new(),
    };
    let fees = r.u8()?;
    let wide = fees & WIDE_FEES != 0;
    let with_recipient = fees & WITH_RECIPIENT != 0;
    for _ in 0..fees & !FEE_FLAGS {
        road.base_fees.push(r.fee(wide)?);
    }
    let receipts =
        r.count(RECEIPT + if wide { 16 } else { 0 } + if with_recipient { 1 } else { 0 })?;
    road.txs.reserve_exact(receipts);
    road.receipts.reserve_exact(receipts);
    for _ in 0..receipts {
        road.txs.push(r.bytes()?.to_vec());
        let tx_type = r.u8()?;
        let status = match r.u8()? {
            0 => false,
            1 => true,
            _ => return Err("bad receipt status".into()),
        };
        let gas_used = r.u64()?;
        let cumulative_gas_used = r.u64()?;
        let effective_gas_price = r.fee(wide)?;
        let bloom = r.array()?;
        let tx_hash = r.array()?;
        let tx_index = r.u64()?;
        let sender = r.array()?;
        let to = if with_recipient {
            match r.u8()? {
                0 => None,
                1 => Some(r.array()?),
                _ => return Err("bad recipient address flag".into()),
            }
        } else {
            None
        };
        let contract_address = match r.u8()? {
            0 => None,
            1 => Some(r.array()?),
            _ => return Err("bad contract address flag".into()),
        };
        let count = r.count(LOG)?;
        let mut logs = Vec::with_capacity(count);
        for _ in 0..count {
            let address = r.array()?;
            let count = r.count(32)?;
            let mut topics = Vec::with_capacity(count);
            for _ in 0..count {
                topics.push(r.array()?);
            }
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
            to,
            contract_address,
        });
    }
    // A road recorded before its sub-second time was kept reads as whole
    // seconds.
    let nanos = match r.0.len() {
        0 => 0,
        4 => u32::from_be_bytes(r.array()?),
        _ => return Err("trailing bytes after a road".into()),
    };
    if nanos >= 1_000_000_000 {
        return Err("road nanoseconds out of range".into());
    }
    road.time_nanos = unix_nanos(road.timestamp, nanos);
    Ok(road)
}

fn put_fee(out: &mut Vec<u8>, fee: U256, wide: bool) {
    let bytes = fee.to_be_bytes::<32>();
    out.extend_from_slice(if wide { &bytes } else { &bytes[16..] });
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

    fn fee(&mut self, wide: bool) -> Result<U256> {
        if wide {
            Ok(U256::from_be_bytes(self.array::<32>()?))
        } else {
            Ok(U256::from(u128::from_be_bytes(self.array()?)))
        }
    }

    fn len(&mut self) -> Result<usize> {
        Ok(u32::from_be_bytes(self.array()?) as usize)
    }

    /// A count of records of at least `least` bytes each, which the bytes
    /// left must hold, so that room for that many can be made at once.
    fn count(&mut self, least: usize) -> Result<usize> {
        let count = self.len()?;
        if self.0.len() / least < count {
            return Err("road record truncated".into());
        }
        Ok(count)
    }

    fn bytes(&mut self) -> Result<&'a [u8]> {
        let len = self.len()?;
        self.take(len)
    }
}

#[cfg(any(test, feature = "test-support"))]
pub mod tests {
    use super::*;
    #[cfg(test)]
    use crate::storage::History;
    #[cfg(test)]
    use crate::store::RedbStore;

    /// `roads` as the recorder hands them to a history.
    pub fn shared(roads: &[Road]) -> Vec<std::sync::Arc<Road>> {
        roads.iter().cloned().map(std::sync::Arc::new).collect()
    }

    pub fn road(number: u64) -> Road {
        let receipt = |index: u8, logs: Vec<Log>| Receipt {
            tx_type: 2,
            status: index == 0,
            gas_used: 21_000,
            cumulative_gas_used: 21_000 * (u64::from(index) + 1),
            effective_gas_price: U256::from(u128::MAX - 1),
            logs,
            bloom: [index; 256],
            tx_hash: [number as u8 ^ index; 32],
            tx_index: index.into(),
            sender: [index; 20],
            to: (index == 0).then_some([8; 20]),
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
            time_nanos: unix_nanos(1_700_000_000 + number, 999_999_999),
            mix_hash: [9; 32],
            gas_limit: 30_000_000,
            gas_used: 42_000,
            state_root: [8; 32],
            base_fees: vec![U256::from(1_000_000_000), U256::from(u128::MAX)],
            txs: vec![vec![1, 2, 3], vec![]],
            receipts: vec![receipt(0, vec![log]), receipt(1, vec![])],
        }
    }

    #[test]
    fn roads_decode_to_what_was_encoded() {
        let road = road(7);
        let encoded = encode(&road);
        assert_eq!(decode(&encoded).unwrap(), road);
        // A road recorded without its nanoseconds.
        let whole = encoded.len() - 4;
        let old = decode(&encoded[..whole]).unwrap();
        assert_eq!(old.time_nanos, unix_nanos(road.timestamp, 0));
        for len in (0..encoded.len()).filter(|&len| len != whole) {
            assert!(decode(&encoded[..len]).is_err(), "prefix {len}");
        }
        assert!(decode(&[encoded.clone(), vec![0]].concat()).is_err());
        // A count of receipts the bytes cannot hold.
        let mut many = encoded.clone();
        let at = 4 * 8 + 4 * 32 + 1 + 2 * 16;
        assert_eq!(many[at..at + 4], 2u32.to_be_bytes());
        many[at..at + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(decode(&many).is_err());
        let mut over = encoded;
        let at = over.len() - 4;
        over[at..].copy_from_slice(&1_000_000_000u32.to_be_bytes());
        assert!(decode(&over).is_err());
    }

    #[test]
    fn roads_preserve_wide_fees() {
        let mut road = road(7);
        road.base_fees[1] = U256::MAX;
        road.receipts[0].effective_gas_price = U256::ONE << 128usize;
        assert_eq!(decode(&encode(&road)).unwrap(), road);
    }

    #[test]
    fn decodes_roads_that_end_on_the_smallest_receipt_and_log() {
        let mut bare = road(7);
        bare.time_nanos = unix_nanos(bare.timestamp, 0);
        bare.txs = vec![vec![]];
        bare.receipts.truncate(1);
        bare.receipts[0].to = None;
        bare.receipts[0].logs.clear();
        let mut log = bare.clone();
        log.receipts[0].logs.push(Log {
            address: [3; 20],
            topics: vec![],
            data: vec![],
        });
        let mut none = bare.clone();
        none.txs.clear();
        none.receipts.clear();
        // Without its nanoseconds a road ends on its last receipt.
        let ends = |road: &Road| encode(road).len() - 4;
        assert_eq!(ends(&bare) - ends(&none), RECEIPT + 1);
        assert_eq!(ends(&log) - ends(&bare), LOG);
        for road in [bare, log] {
            let encoded = encode(&road);
            assert_eq!(decode(&encoded[..ends(&road)]).unwrap(), road);
        }
    }

    #[test]
    fn decodes_roads_recorded_without_recipient() {
        let mut expected = road(7);
        expected.txs = vec![vec![]];
        expected.receipts.truncate(1);
        expected.receipts[0].to = None;
        expected.receipts[0].contract_address = Some([0x22; 20]);
        expected.receipts[0].logs.clear();
        let mut legacy = encode(&expected);
        // Clear WITH_RECIPIENT in the fee-count byte and remove the single 0x00 `to` flag byte.
        let fees_at = 4 * 8 + 4 * 32;
        legacy[fees_at] &= !WITH_RECIPIENT;
        let to_flag_at = fees_at
            + 1
            + expected.base_fees.len() * 16
            + 4
            + 4
            + 1
            + 1
            + 8
            + 8
            + 16
            + 256
            + 32
            + 8
            + 20;
        assert_eq!(legacy[to_flag_at], 0);
        legacy.remove(to_flag_at);
        assert_eq!(decode(&legacy).unwrap(), expected);
    }

    #[test]
    fn finds_recorded_roads_by_number_block_hash_and_transaction() {
        let dir = std::env::temp_dir().join(format!("axion-follow-history-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = RedbStore::open(&dir, crate::storage::Retention::ALL).unwrap();
        assert_eq!(store.road(5).unwrap(), None);
        assert_eq!(store.tx(&[0; 32], u64::MAX).unwrap(), None);
        let (five, six) = (road(5), road(6));
        store
            .record(&shared(std::slice::from_ref(&five)), 0)
            .unwrap();
        store
            .record(&shared(std::slice::from_ref(&six)), 0)
            .unwrap();
        assert_eq!(store.road(6).unwrap(), Some(six.clone()));
        assert_eq!(store.road_by_hash(&five.hash).unwrap(), Some(five.clone()));
        assert_eq!(store.road_by_hash(&[0; 32]).unwrap(), None);
        let tx = six.receipts[1].tx_hash;
        // Not found until indexed, apart from recording.
        assert_eq!(store.tx(&tx, u64::MAX).unwrap(), None);
        store.index(&shared(&[five, six])).unwrap();
        assert_eq!(store.tx(&tx, u64::MAX).unwrap(), Some((6, 1)));
        assert_eq!(store.road(7).unwrap(), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
