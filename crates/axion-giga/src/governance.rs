//! Upgrade handlers and `upgrade-info.json` persistence for governed Giga
//! networks.

use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;

use alloy_primitives::U256;
use axion_engine::NativeState;
use axion_gov::params::{self, Change};
use axion_gov::{upgrade, Upgrades};
use serde::Serialize;

/// The Giga upgrade names this binary ships, none of which changes EVM-only
/// state, one per line as in sei-chain's `app/upgradenames/giga_tags`.
pub const RELEASE_NAMES: &str = include_str!("giga_upgrade_names");

/// The upgrade a `giga_test_upgrade` build of sei-chain applies.
pub const TEST_UPGRADE: &str = "vX.Y-test";
/// The minor upgrade a `giga_test_upgrade` build ships a handler for.
pub const TEST_MINOR_UPGRADE: &str = "vX.Y-minor-test";
const TEST_UPGRADE_MAX_DEPOSIT_PERIOD: u64 = 72 * 3_600 * 1_000_000_000;

/// The file a halt for an upgrade writes into the data directory, as
/// sei-chain writes it for cosmovisor and sei-k8s-controller.
pub const UPGRADE_INFO_FILE: &str = "upgrade-info.json";

pub(crate) fn upgrades(
    release_names: &str,
    skip_heights: Vec<u64>,
    test_upgrades: bool,
) -> Upgrades {
    let mut handlers: std::collections::BTreeMap<Box<str>, Option<upgrade::Handler>> =
        release_names
            .lines()
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(|name| (name.into(), None))
            .collect();
    if test_upgrades {
        handlers.insert(TEST_UPGRADE.into(), Some(apply_test_upgrade));
        handlers.insert(TEST_MINOR_UPGRADE.into(), None);
    }
    Upgrades {
        handlers,
        skip_heights,
    }
}

/// Sets gov's max deposit period to 72h, as sei-chain's test upgrade does.
fn apply_test_upgrade(_block: u64, state: &mut dyn NativeState) -> Result<(), String> {
    params::apply(
        state,
        &[Change {
            subspace: b"gov".to_vec(),
            key: b"depositparams.max_deposit_period".to_vec(),
            value: U256::from(TEST_UPGRADE_MAX_DEPOSIT_PERIOD)
                .to_be_bytes::<32>()
                .to_vec(),
        }],
    )
}

#[derive(Serialize)]
struct UpgradeInfo<'a> {
    name: &'a str,
    /// The block halted at.
    height: u64,
    #[serde(skip_serializing_if = "str::is_empty")]
    info: &'a str,
}

/// Writes [`UPGRADE_INFO_FILE`] into `dir` for a halt at `block` for `plan`,
/// replacing it whole.
pub fn write_upgrade_info(dir: &Path, plan: &upgrade::Plan, block: u64) -> io::Result<()> {
    let info = String::from_utf8_lossy(&plan.info);
    let bytes = serde_json::to_vec(&UpgradeInfo {
        name: &plan.name,
        height: block,
        info: &info,
    })?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o750)
        .create(dir)?;
    let path = dir.join(UPGRADE_INFO_FILE);
    let partial = path.with_extension("json.partial");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&partial)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    fs::rename(&partial, &path)?;
    fs::File::open(dir)?.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_upgrade_info_as_sei_chain() {
        let dir = std::env::temp_dir().join(format!("axion-upgrade-info-{}", std::process::id()));
        let plan = |info: &str| upgrade::Plan {
            name: "v9.9".into(),
            height: 5,
            info: info.into(),
        };
        let path = dir.join(UPGRADE_INFO_FILE);
        for (info, want) in [
            (
                r#"{"binaries":{}}"#,
                r#"{"name":"v9.9","height":6,"info":"{\"binaries\":{}}"}"#,
            ),
            ("", r#"{"name":"v9.9","height":6}"#),
        ] {
            write_upgrade_info(&dir, &plan(info), 6).unwrap();
            assert_eq!(fs::read_to_string(&path).unwrap(), want);
        }
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir) & !0o750, 0, "the umask may only narrow 0750");
        assert_eq!(mode(&path), 0o600);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_dir_all(dir).unwrap();
    }
}
