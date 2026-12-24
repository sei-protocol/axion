//! V2's scheduled releases, prorated between epoch closing timestamps.

use alloy_primitives::U256;
use axion_engine::NativeState;

use super::storage::{DistributionStore, MintState, ReleasePeriod};
use crate::staking::dec::Wide;

pub const MAX_RELEASE_PERIODS: usize = 64;
const INVALID_SCHEDULE: &str = "invalid token release schedule";

/// Empty schedules are omitted at genesis. A stored schedule is nonempty so
/// its array length also marks it as written.
pub fn check_schedule(schedule: &[ReleasePeriod]) -> Result<(), String> {
    if schedule.is_empty() {
        return Err(format!("{INVALID_SCHEDULE}: no periods"));
    }
    if schedule.len() > MAX_RELEASE_PERIODS {
        return Err(format!(
            "{INVALID_SCHEDULE}: {} periods, at most {MAX_RELEASE_PERIODS}",
            schedule.len()
        ));
    }
    for (i, p) in schedule.iter().enumerate() {
        if p.end_time <= p.start_time {
            return Err(format!(
                "{INVALID_SCHEDULE}: period {i} ends at or before it starts"
            ));
        }
        if i > 0 && p.start_time < schedule[i - 1].end_time {
            return Err(format!(
                "{INVALID_SCHEDULE}: period {i} starts before period {} ends",
                i - 1
            ));
        }
    }
    Ok(())
}

pub fn write_release_schedule(
    state: &mut dyn NativeState,
    schedule: &[ReleasePeriod],
    now: u64,
) -> Result<(), String> {
    let mut store = DistributionStore::new(state);
    if store.has_schedule() {
        return Err("the token release schedule is already written".into());
    }
    check_schedule(schedule)?;
    store.set_release_schedule(schedule);
    store.set_mint_state(MintState {
        last_mint_time: now,
        ..Default::default()
    });
    Ok(())
}

impl DistributionStore<'_> {
    pub(super) fn mint(&mut self, time: u64) -> Result<Wide, String> {
        let periods = self.release_schedule()?;
        let mut cursor = self.mint_state();
        let minted = advance(&periods, &mut cursor, time);
        self.set_mint_state(cursor);
        Ok(minted)
    }
}

// Retain division remainders in remaining. A period ends by releasing the
// entire balance, even when this block crosses several period boundaries.
fn advance(periods: &[ReleasePeriod], cursor: &mut MintState, time: u64) -> Wide {
    let mut minted = Wide::ZERO;
    let mut iter = periods.iter();
    loop {
        if cursor.period_end == 0 {
            let Some(next) = iter.find(|p| p.end_time > cursor.last_mint_time) else {
                break;
            };
            cursor.period_end = next.end_time;
            cursor.remaining = next.amount;
            cursor.last_mint_time = cursor.last_mint_time.max(next.start_time);
        }
        if time <= cursor.last_mint_time {
            break;
        }
        if time >= cursor.period_end {
            minted += Wide::from(cursor.remaining);
            *cursor = MintState {
                last_mint_time: cursor.period_end,
                ..Default::default()
            };
            continue;
        }
        // This product can exceed a word even when the final share fits.
        let elapsed = time - cursor.last_mint_time;
        let duration = cursor.period_end - cursor.last_mint_time;
        let share = Wide::from(cursor.remaining) * Wide::from(elapsed) / Wide::from(duration);
        minted += share;
        cursor.remaining -= share.to::<U256>();
        cursor.last_mint_time = time;
        break;
    }
    minted
}

#[cfg(test)]
mod tests {
    use super::*;

    fn period(start_time: u64, end_time: u64, amount: u64) -> ReleasePeriod {
        ReleasePeriod {
            start_time,
            end_time,
            amount: U256::from(amount),
        }
    }

    #[test]
    fn schedule_is_ordered_nonempty_and_bounded() {
        assert!(check_schedule(&[]).is_err());
        assert!(check_schedule(&[period(2, 2, 1)]).is_err());
        assert!(check_schedule(&[period(0, 5, 1), period(4, 9, 1)]).is_err());
        let mut periods: Vec<_> = (0..64).map(|i| period(i, i + 1, 0)).collect();
        check_schedule(&periods).unwrap();
        periods.push(period(64, 65, 0));
        assert!(check_schedule(&periods).is_err());
    }

    #[test]
    fn carries_dust_and_handles_repeated_or_earlier_times() {
        let mut m = MintState::default();
        let schedule = [period(0, 3, 10)];
        for (at, want) in [(1, 3), (2, 3), (2, 0), (1, 0), (3, 4), (4, 0)] {
            assert_eq!(advance(&schedule, &mut m, at), Wide::from(want as u64));
        }
    }

    #[test]
    fn genesis_skips_ended_periods_and_keeps_the_full_amount_of_the_active_one() {
        let schedule = [
            period(0, 10, 300),
            period(10, 20, 100),
            period(30, 40, 100),
            period(40, 50, 100),
        ];
        let mut m = MintState {
            last_mint_time: 16,
            ..Default::default()
        };
        for (at, want) in [(18, 50), (25, 50), (29, 0), (45, 150), (50, 50)] {
            assert_eq!(advance(&schedule, &mut m, at), Wide::from(want as u64));
        }
        assert_eq!(
            m,
            MintState {
                last_mint_time: 50,
                ..Default::default()
            }
        );
    }

    #[test]
    fn wide_multiply_and_multiple_whole_releases() {
        let schedule = [
            ReleasePeriod {
                start_time: 0,
                end_time: 10,
                amount: U256::MAX,
            },
            ReleasePeriod {
                start_time: 10,
                end_time: 20,
                amount: U256::MAX,
            },
        ];
        let mut m = MintState::default();
        let max = Wide::from(U256::MAX);
        let first = advance(&schedule, &mut m, 9);
        assert_eq!(first, max * Wide::from(9) / Wide::from(10));
        assert_eq!(first + advance(&schedule, &mut m, 20), max + max);
    }
}
