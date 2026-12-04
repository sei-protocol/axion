//! SIP-5 post-quantum account authorization and the MAC fast path on top of it.
//!
//! [`sip5`] is the ML-DSA-44 profile of SIP-5: its transactions, messages,
//! bindings and authorization modes. [`mac`] is the opt-in account mode in
//! which a transaction carries one short tag per validator instead of a
//! signature. [`registry`] is where both keep their state.

pub mod mac;
pub mod registry;
mod rlp;
pub mod session;
pub mod sip5;

/// What a network fixes about post-quantum authorization. The default
/// disables it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Spec {
    /// `H_reg`: the first height at which SIP-5 transactions are valid.
    pub h_reg: u64,
    /// `H_Q` until the governor sets another: the first height at which
    /// classical-only authorization is refused.
    pub h_q: u64,
    /// `G_cutoff_notice`: the least notice, in blocks, of a new or earlier `H_Q`.
    pub cutoff_notice: u64,
    /// The height from which ML-DSA-44 is disabled, [`sip5::NO_CUTOFF`] for never.
    pub ml_dsa_44_disabled_at: u64,
    /// `MaxPQCreateProbes`.
    pub max_create_probes: u64,
    /// `MaxPQAuthBytesPerBlock`.
    pub max_auth_bytes_per_block: u64,
    /// The account whose transactions to the registry set `H_Q`. It stands in
    /// for Sei governance.
    pub governor: [u8; 20],
    pub mac: mac::Profile,
    /// The blocks in a MAC epoch, which bounds what an account's MAC
    /// transactions spend; zero for one endless epoch.
    pub mac_epoch_blocks: u64,
    pub session: session::Params,
    /// The epochs one key exchange serves an account's ratcheting tag keys,
    /// zero for tag keys that last as long as the committee.
    pub mac_ratchet_epochs: u64,
}

impl Default for Spec {
    fn default() -> Self {
        Self {
            h_reg: u64::MAX,
            h_q: sip5::NO_CUTOFF,
            cutoff_notice: 1,
            ml_dsa_44_disabled_at: sip5::NO_CUTOFF,
            max_create_probes: 8,
            max_auth_bytes_per_block: u64::MAX,
            governor: [0; 20],
            mac: mac::Profile::default(),
            mac_epoch_blocks: 0,
            session: session::Params::default(),
            mac_ratchet_epochs: 0,
        }
    }
}

impl Spec {
    /// Whether SIP-5 transactions are valid at `height`.
    pub fn registering(&self, height: u64) -> bool {
        height >= self.h_reg
    }

    /// The MAC epoch `height` is in.
    pub fn mac_epoch(&self, height: u64) -> u64 {
        height.checked_div(self.mac_epoch_blocks).unwrap_or(0)
    }
}
