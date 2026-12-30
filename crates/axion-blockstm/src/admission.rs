//! Pre-execution performance hints. No approximation in this module can
//! validate an EVM result. Only the publisher can do that.
use super::*;
use crate::estimate::{analyze, Estimate};
use alloy_primitives::U256;

const SAMPLES: usize = 12;
const REFRESH: u64 = 8;

#[derive(Default, Debug, Clone, Copy)]
pub(crate) struct Forecast {
    pub cost: Estimate,
    pub action: Option<usize>,
    // 0 policy only, 1 plain or clean, 2 static model, 3 diagnostic,
    // 4 cached decision, 5 diffuse arguments, 6 diagnostic abstained.
    pub source: usize,
    pub focus: Option<u64>,
}

fn direct(action: usize, source: usize) -> Forecast {
    Forecast {
        action: Some(action),
        source,
        ..Forecast::default()
    }
}

fn static_choice(cost: Estimate, hot: usize, workers: usize) -> usize {
    if hot <= 2 {
        return STM;
    }
    let share = hot as f64 / SAMPLES as f64;
    let lane = 1. / workers.max(1) as f64;
    let total = cost.total as f64;
    let critical = cost.critical as f64;
    let observer = cost.affected.saturating_sub(cost.critical) as f64;
    // The full trial executes on a worker. Feedback advances on the ordered
    // path. Observer work has a second parallel phase. Bound the estimate
    // conservatively when output and state share a substantial cone.
    let serial_fraction = if critical > observer / 4. {
        critical + observer
    } else {
        critical
    };
    let late = if critical > observer / 4. {
        0.
    } else {
        observer
    };
    let repair = lane * (total + share * late) + share * serial_fraction + 1_500.;
    let chain = total * share.max(lane);
    if repair < 0.90 * chain {
        SLICE
    } else if hot >= 10 && serial_fraction > 0.65 * total {
        SERIAL
    } else {
        STM
    }
}

fn project(
    txs: &[DecodedTx],
    state: &dyn PreState,
    f: Features,
    workers: usize,
) -> Option<Forecast> {
    let target = f.target?;
    let code = state.code_by_hash(f.code?).ok()?;
    let bytes = code.original_byte_slice();
    let mut keys = [U256::ZERO; SAMPLES];
    let mut cost = Estimate::default();
    let mut max_count = 0;
    for i in 0..SAMPLES {
        // One point per stratum, with an offset to avoid sampling the
        // same lane of a periodically interleaved road.
        let a = i * txs.len() / SAMPLES;
        let b = (i + 1) * txs.len() / SAMPLES;
        let tx = &txs[a + (hash((f.x, i)) as usize % (b - a))];
        if tx.to() != Some(target) || tx.authorization_list().is_some() || tx.is_registry() {
            return None;
        }
        let e = analyze(bytes, tx.input())?;
        if e.uncertain || e.total < 8000 {
            return None;
        }
        keys[i] = e.key?;
        max_count = max_count.max(keys[..=i].iter().filter(|&&key| key == keys[i]).count());
        cost.total += e.total;
        cost.affected += e.affected;
        cost.critical += e.critical;
    }
    cost.total /= SAMPLES as u64;
    cost.affected /= SAMPLES as u64;
    cost.critical /= SAMPLES as u64;
    let action = static_choice(cost, max_count, workers);
    Some(Forecast {
        cost,
        action: Some(action),
        source: 2,
        focus: None,
    })
}

impl Policy {
    pub(crate) fn forecast(
        &self,
        d: Decision,
        txs: &[DecodedTx],
        state: &dyn PreState,
        workers: usize,
    ) -> Forecast {
        if !matches!(self.mode, 13 | 15 | 16) || txs.len() < SAMPLES {
            return Forecast::default();
        }
        let Some(leaf) = self.leaves.get(&(d.context, d.hint)) else {
            return Forecast::default();
        };
        if leaf.f.code.is_none() {
            return if leaf.arms[STM].conflicts == 0. {
                direct(STM, 1)
            } else {
                Forecast::default()
            };
        }
        if let Some((action, expiry)) = leaf.diagnostic {
            if leaf.visits < expiry {
                return direct(action, 4);
            }
        }
        if let Some(candidate) = project(txs, state, leaf.f, workers) {
            return candidate;
        }
        // Code with data-dependent control or unresolved keys: ask for a
        // small diagnostic only on the first observation or expiry. Leave
        // a genuinely heterogeneous road to the information-directed policy.
        if matches!(self.mode, 13 | 16) && leaf.f.selector.is_some() && txs.len() >= 96 {
            if self.mode == 16 && leaf.f.focus.is_none() {
                return direct(STM, 5);
            }
            return Forecast {
                source: 6,
                focus: leaf.f.focus,
                ..Forecast::default()
            };
        }
        if leaf.arms[STM].n > 0 && leaf.arms[STM].conflicts == 0. {
            return direct(STM, 1);
        }
        Forecast::default()
    }

    pub(crate) fn feedback(
        &mut self,
        d: Decision,
        source: usize,
        conflicts: usize,
        retries: usize,
        n: usize,
    ) {
        if !matches!(self.mode, 13 | 15 | 16) {
            return;
        }
        let Some(leaf) = self.leaves.get_mut(&(d.context, d.hint)) else {
            return;
        };
        if d.action == SLICE && retries > n / 3 {
            leaf.diagnostic = Some((SERIAL, leaf.visits + 4));
        } else if (d.action == STM && conflicts > n / 8) || (d.action == SLICE && conflicts == 0) {
            leaf.diagnostic = None;
        } else if source == 3 {
            leaf.diagnostic = Some((d.action, leaf.visits + REFRESH - 1));
        } else if source == 6 {
            // The diagnostic abstained. Back off for a few visits.
            leaf.diagnostic = Some((d.action, leaf.visits + 3));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn feedback_cost_changes_decision_at_fixed_total_and_taint() {
        let mut cost = Estimate {
            total: 500_000,
            affected: 490_000,
            critical: 300,
            ..Default::default()
        };
        assert_eq!(static_choice(cost, 12, 8), SLICE);
        assert_eq!(static_choice(cost, 1, 8), STM);
        cost.critical = 480_000;
        assert_eq!(static_choice(cost, 12, 8), SERIAL);
        assert_eq!(static_choice(cost, 4, 8), STM);
    }
}
