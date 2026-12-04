//! A committee member's part in the MAC fast path: what it queues for its
//! own lane and what it reports of another member's.

use alloy_primitives::{Address, U256};
use seth_pq::mac::{
    self, batch_root, committee_id, encapsulate, Column, KemKey, MacSetupTx, MacTx, Profile,
    Report, Validator,
};
use seth_pq::sip5::Fees;
use seth_validator::mac::{Certifier, Refused};

const N: usize = 6;
/// The member under test.
const ME: usize = 1;
const BITS: u16 = 96;
const EPOCH: u64 = 2;

fn seed(index: usize) -> [u8; 32] {
    [index as u8 + 1; 32]
}

struct Member {
    certifier: Certifier,
    keys: Vec<[u8; 32]>,
    profile: Profile,
}

/// The member, holding the tag key `account` set up with it, and the tag
/// keys the account holds for the whole committee.
fn member(account: Address) -> (Member, Vec<[u8; 32]>) {
    let validators: Vec<Validator> = (0..N)
        .map(|index| Validator {
            key: ed25519_dalek::SigningKey::from_bytes(&seed(index))
                .verifying_key()
                .to_bytes(),
            kem: KemKey::from_validator_seed(&seed(index)).public(),
        })
        .collect();
    let profile = Profile {
        committee_id: committee_id(&validators),
        n: N as u16,
        accept: 3,
        tag_bits: BITS,
    };
    let made = validators
        .iter()
        .map(|v| encapsulate(&v.kem, &account.into_word().0).unwrap());
    let (ciphertexts, tag_keys): (Vec<_>, Vec<_>) = made.unzip();
    mac::hold_keys(KemKey::from_validator_seed(&seed(ME)), ME, 0);
    mac::learn(
        &MacSetupTx {
            address: account,
            committee_id: profile.committee_id.into(),
            ciphertexts: ciphertexts.into_iter().map(Into::into).collect(),
            ..Default::default()
        },
        0,
    );
    let keys: Vec<[u8; 32]> = validators.iter().map(|v| v.key).collect();
    let certifier = Certifier::new(seed(ME), keys[ME], profile, keys.clone()).unwrap();
    let member = Member {
        certifier,
        keys,
        profile,
    };
    (member, tag_keys)
}

fn tx(sender: Address, nonce: u64, tag_keys: &[[u8; 32]]) -> MacTx {
    let tx = MacTx {
        fees: Fees {
            chain_id: 1,
            nonce,
            max_priority_fee_per_gas: 1,
            max_fee_per_gas: 10,
            gas_limit: 21_000,
        },
        to: Address::repeat_byte(7).into(),
        value: U256::from(5),
        sender,
        epoch: EPOCH,
        valid_until: 100,
        ..Default::default()
    };
    tx.tagged(tag_keys, BITS)
}

/// The member's column of `txs`, as their proposer sends it.
fn column(txs: &[MacTx]) -> Column {
    let entry = |tx: &MacTx| {
        (
            tx.sender,
            tx.inner(),
            mac::unpack(&tx.tags, ME, BITS).unwrap(),
        )
    };
    Column {
        epoch: EPOCH,
        entries: txs.iter().map(entry).collect(),
    }
}

/// What the member reports of `column` to `proposer`, which is the
/// designated one of every sender if `designated`.
fn check(member: &Member, column: &Column, proposer: usize, designated: bool) -> Report {
    let from = member.keys[proposer];
    let lane = |_: &Address| if designated { from } else { [0; 32] };
    let raw = column.encode(&member.profile);
    let report = member.certifier.check(&from, &raw, lane).unwrap();
    let report = Report::decode(&report).unwrap();
    assert_eq!(usize::from(report.validator), ME);
    report
}

#[test]
fn a_member_queues_only_what_its_own_tag_and_the_nonce_allow() {
    let account = Address::repeat_byte(0x11);
    let (member, tag_keys) = member(account);
    let mut wrong = tag_keys.clone();
    wrong[ME] = [0; 32];
    let refused = member.certifier.submit(tx(account, 4, &wrong), 4);
    assert_eq!(refused, Err(Refused::Tag));
    // An account that set nothing up has no key here.
    let stranger = tx(Address::repeat_byte(0x12), 0, &tag_keys);
    assert_eq!(member.certifier.submit(stranger, 0), Err(Refused::Tag));
    let gap = member.certifier.submit(tx(account, 5, &tag_keys), 4);
    assert_eq!(gap, Err(Refused::Nonce { want: 4 }));
    assert_eq!(
        member.certifier.submit(tx(account, 4, &tag_keys), 4),
        Ok(())
    );
    // What is queued counts until it executes: no replay, and the next
    // nonce follows.
    let replay = member.certifier.submit(tx(account, 4, &tag_keys), 4);
    assert_eq!(replay, Err(Refused::Nonce { want: 5 }));
    assert_eq!(member.certifier.pending_nonce(&account), Some(5));
    assert_eq!(
        member.certifier.submit(tx(account, 5, &tag_keys), 4),
        Ok(())
    );
}

#[test]
fn a_member_accepts_a_right_tag_from_the_senders_proposer_only() {
    let account = Address::repeat_byte(0x21);
    let (member, tag_keys) = member(account);
    let txs = [tx(account, 0, &tag_keys), tx(account, 1, &tag_keys)];
    let report = check(&member, &column(&txs), 0, true);
    assert!(report.rejected.is_empty());
    let root = batch_root(txs.iter().map(MacTx::transcript));
    assert!(report.verify(
        &member.keys[ME],
        &member.profile,
        EPOCH,
        &member.keys[0],
        &root
    ));
    // The report is for that proposer's lane alone.
    assert!(!report.verify(
        &member.keys[ME],
        &member.profile,
        EPOCH,
        &member.keys[2],
        &root
    ));
    // Another member proposing the same transactions gets nothing accepted,
    // so a transaction is not certified on two lanes.
    assert_eq!(check(&member, &column(&txs), 2, false).rejected, [0, 1]);
    // Nor does anyone outside the committee get an answer.
    let raw = column(&txs).encode(&member.profile);
    assert!(member
        .certifier
        .check(&[9; 32], &raw, |_| [9; 32])
        .is_none());
}

#[test]
fn a_rejected_transcript_stays_rejected() {
    let account = Address::repeat_byte(0x31);
    let (member, tag_keys) = member(account);
    let right = tx(account, 0, &tag_keys);
    let mut guess = column(std::slice::from_ref(&right));
    guess.entries[0].2[0] ^= 1;
    assert_eq!(check(&member, &guess, 0, true).rejected, [0]);
    // A proposer guessing the tag gets one try: the right tag no longer
    // passes for this transcript, and the sender signs another.
    assert_eq!(check(&member, &column(&[right]), 0, true).rejected, [0]);
    let other = tx(account, 1, &tag_keys);
    assert!(check(&member, &column(&[other]), 0, true)
        .rejected
        .is_empty());
}

#[test]
fn a_report_does_not_carry_over_to_another_sender() {
    let victim = Address::repeat_byte(0x41);
    let (member, tag_keys) = member(victim);
    // A proposer holding its own account's keys has the member check the
    // victim's transaction body under that account.
    let attacker = Address::repeat_byte(0x42);
    let (_, attacker_keys) = self::member(attacker);
    let theft = tx(victim, 0, &[]);
    let transcript = mac::transcript(&attacker, &theft.inner());
    let asked = Column {
        epoch: EPOCH,
        entries: vec![(
            attacker,
            theft.inner(),
            mac::tag(&attacker_keys[ME], &transcript, BITS),
        )],
    };
    let report = check(&member, &asked, 0, true);
    assert!(report.rejected.is_empty());
    // The report is of the attacker's transcript, not of the transaction a
    // bundle would execute for the victim.
    let root = batch_root([theft.transcript()]);
    assert!(!report.verify(
        &member.keys[ME],
        &member.profile,
        EPOCH,
        &member.keys[0],
        &root
    ));
    drop(tag_keys);
}
