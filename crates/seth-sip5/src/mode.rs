//! The SIP-5 authorization mode table and what each mode permits.

use crate::state::{Binding, Params};
use crate::{DUAL, SOLO};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Legacy,
    LegacyOrDual,
    LegacyOrPq,
    DualOnly,
    PqOnly,
    Invalid,
    AlgorithmDisabled,
}

impl Mode {
    /// The mode's SIP-5 name, as `sei_getPQAuthorizationMode` returns it.
    pub fn name(self) -> &'static str {
        match self {
            Self::Legacy => "LEGACY",
            Self::LegacyOrDual => "LEGACY_OR_DUAL",
            Self::LegacyOrPq => "LEGACY_OR_PQ",
            Self::DualOnly => "DUAL_ONLY",
            Self::PqOnly => "PQ_ONLY",
            Self::Invalid => "INVALID",
            Self::AlgorithmDisabled => "ALGORITHM_DISABLED",
        }
    }

    /// The mode of an account with `binding` at height `h`. The rows are in
    /// SIP-5's priority order.
    pub fn at(params: &Params, binding: Option<&Binding>, h: u64) -> Self {
        let cutoff = h >= params.h_q;
        match binding {
            Some(b) if params.disabled(b.alg, h) => Self::AlgorithmDisabled,
            None if cutoff => Self::Invalid,
            None => Self::Legacy,
            Some(_) if cutoff => Self::PqOnly,
            Some(b) => match (h < b.activate_height, b.transition_mode) {
                (true, DUAL) => Self::LegacyOrDual,
                (true, _) => Self::LegacyOrPq,
                (false, DUAL) => Self::DualOnly,
                (false, _) => Self::PqOnly,
            },
        }
    }

    /// Whether a transaction with only a classical signature may originate
    /// from an account in this mode.
    pub fn permits_legacy(self) -> bool {
        matches!(self, Self::Legacy | Self::LegacyOrDual | Self::LegacyOrPq)
    }

    /// Whether a `PQAuthTx` carrying this combination of signatures is
    /// permitted. Every signature present must still verify.
    pub fn permits_pq_auth(self, classical: bool) -> bool {
        match self {
            Self::LegacyOrDual | Self::DualOnly => classical,
            Self::LegacyOrPq => true,
            Self::PqOnly => !classical,
            Self::Legacy | Self::Invalid | Self::AlgorithmDisabled => false,
        }
    }

    /// Whether this combination of signatures authorizes a payer or a
    /// binding target in this mode. Every signature present must still
    /// verify. PIN: `PQ_ONLY` refuses a classical signature, so no path
    /// recovers one after the cutoff.
    pub fn permits_authorization(self, classical: bool, pq: bool) -> bool {
        match self {
            Self::Legacy => classical && !pq,
            Self::LegacyOrDual => classical,
            Self::LegacyOrPq => classical || pq,
            Self::DualOnly => classical && pq,
            Self::PqOnly => pq && !classical,
            Self::Invalid | Self::AlgorithmDisabled => false,
        }
    }
}

/// Whether `transition_mode` is one SIP-5 defines.
pub fn is_transition_mode(mode: u8) -> bool {
    matches!(mode, SOLO | DUAL)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ML_DSA_44, NO_CUTOFF};

    fn binding(activate_height: u64, transition_mode: u8) -> Binding {
        Binding {
            alg: ML_DSA_44,
            transition_mode,
            migration_nonce: 0,
            activate_height,
            key_hash: [0; 32],
        }
    }

    #[test]
    fn follows_the_table_in_priority_order() {
        let mut p = Params::genesis(0, 100);
        assert_eq!(Mode::at(&p, None, 99), Mode::Legacy);
        assert_eq!(Mode::at(&p, None, 100), Mode::Invalid);
        for (b, h, want) in [
            (binding(50, DUAL), 49, Mode::LegacyOrDual),
            (binding(50, SOLO), 49, Mode::LegacyOrPq),
            (binding(50, DUAL), 50, Mode::DualOnly),
            (binding(50, SOLO), 50, Mode::PqOnly),
            (binding(50, DUAL), 100, Mode::PqOnly),
            (binding(100, SOLO), 100, Mode::PqOnly),
        ] {
            assert_eq!(Mode::at(&p, Some(&b), h), want, "{b:?} at {h}");
        }
        p.deprecations.insert(ML_DSA_44, 60);
        assert_eq!(Mode::at(&p, Some(&binding(50, SOLO)), 59), Mode::PqOnly);
        for h in [60, 100] {
            let mode = Mode::at(&p, Some(&binding(50, SOLO)), h);
            assert_eq!(mode, Mode::AlgorithmDisabled);
        }
        p.h_q = NO_CUTOFF;
        assert_eq!(Mode::at(&p, None, u64::MAX - 1), Mode::Legacy);
    }

    #[test]
    fn permits_what_the_tables_permit() {
        use Mode::*;
        let legacy = [Legacy, LegacyOrDual, LegacyOrPq];
        for m in [Legacy, LegacyOrDual, LegacyOrPq, DualOnly, PqOnly, Invalid, AlgorithmDisabled] {
            assert_eq!(m.permits_legacy(), legacy.contains(&m));
            let pq_auth = match m {
                LegacyOrDual | DualOnly => [false, true],
                LegacyOrPq => [true, true],
                PqOnly => [true, false],
                _ => [false, false],
            };
            assert_eq!([m.permits_pq_auth(false), m.permits_pq_auth(true)], pq_auth);
            // classical only, pq only, both
            let auth = match m {
                Legacy => [true, false, false],
                LegacyOrDual => [true, false, true],
                LegacyOrPq => [true, true, true],
                DualOnly => [false, false, true],
                PqOnly => [false, true, false],
                _ => [false, false, false],
            };
            let got = [(true, false), (false, true), (true, true)]
                .map(|(c, q)| m.permits_authorization(c, q));
            assert_eq!(got, auth, "{m:?}");
            assert!(!m.permits_authorization(false, false));
        }
    }
}
