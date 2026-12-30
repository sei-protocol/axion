# Post-quantum operations

How to build, run and upgrade a post-quantum (PQ) Axion network. The [README](../README.md#post-quantum) explains what each layer does.

Some post-quantum libraries used by `--features pq` are unaudited: `fips204` (ML-DSA account signatures) and `slh-dsa` / `axion-slh` (SLH-DSA).

## Build

The default build is classical. It omits post-quantum (PQ) RPC methods and refuses PQ key schemes, PQ genesis fields, `[pq]` in `axion.toml`, and PQ environment settings with `this build has no pq support; rebuild with --features pq` (exit code 3). For a PQ network, build every validator and follower with `cargo build --release -p axion-follow --bin axion --features pq` (`axion --version` reports `pq`).

The feature adds support, not activation. The registry controls account authorization, `h_batch` controls batching, and `pq_consensus` selects committee signatures and hybrid peer key agreement. Relay transactions remain unauthorized. The `axion-pqload` and `axion-pqscale` tools also require `--features pq`.

## Schemes

| ID | Scheme | Accounts | Committee (`pq_consensus`) |
| --- | --- | --- | --- |
| `0x08` | ML-DSA-65 (default) | Enabled at genesis | `mldsa65` |
| `0x01` | ML-DSA-44 | If genesis or governance enables it | `mldsa44` |
| `0x09` | ML-DSA-87 | If genesis or governance enables it | `mldsa87` |
| `0x0b` | SLH-DSA-SHAKE-192f | Enabled at genesis (hash-based backup) | `shake192f` |

Deprecating an account scheme locks the accounts that use it.

## Upgrade a committee

Use a fresh data directory and distribute the same `genesis.json` to all validators and followers. Old SHA2 roots and certificates are incompatible. Each validator needs a separate offline SLH-DSA-SHAKE-192f root (`axion key gen --scheme shake192f --out root.pem`), with its 48-byte public key set in `genesis.json`. Keep the root private key offline.

### Choose the validator's signing keys

By default, Axion derives each hot key from the Ed25519 validator seed. To use an independent key for a scheme, generate it on the validator with `axion key gen --scheme mldsa65 --out /keys/hot-65.pem` and set the local path in `axion.toml`.

```toml
[validator.hot_keys]
mldsa65 = "/keys/hot-65.pem"
```

This example keeps the seed-derived SHAKE backup. You can also configure `mldsa44`, `mldsa87` or `shake192f` when required by the committee. For an independent SHAKE backup, generate a separate signing key. Never copy an offline root to a validator. Startup rejects a configured SHAKE key whose public key matches any PQ root in genesis. Keep private PEM files out of the public certificate directory.

At startup the validator checks every scheduled key and the SHAKE backup against the selected certificates. A missing or invalid file, an unused scheme, or a mismatch stops startup. Only omitted schemes use the validator seed. The validator identity stays the same.

### Certify the public keys

1. Obtain the validator identity with `axion key pubkey validator.pem`. For the example above, use `axion key pubkey /keys/hot-65.pem` to get the hot public key. For a seed-derived key, use `axion key hot-pubkey validator.pem` (defaults to `--scheme mldsa65`; pass `--scheme mldsa44` etc. for other schemes) instead. Take only the public values to the offline root.
2. Certify that hot public key with the offline root key (`axion key cert --root-key root.pem --validator-key <validator-64-hex> --hot-scheme mldsa65 --hot-pubkey <hot-pub-hex> --serial N`, or `--hot-key <hot.pem>` when certifying a PEM directly).
3. Repeat for every scheduled scheme and the `shake192f` backup, even when no switch is planned.
4. Before starting the network, distribute the same public certificates to every validator and follower. Install them in `axion.toml` or the certificate directory described below. Keep each private hot key on its signing validator.

Each `axion key cert` invocation prints a complete TOML snippet. In `axion.toml`, write the `[pq.hot_certs]` header only once and group each validator's certificate hex strings in a single array. For an ML-DSA-65 validator with a SHAKE backup, replace the placeholders with the hex values from both snippets.

```toml
[pq.hot_certs]
"<validator-64-hex>" = [
    "<mldsa65-cert-hex>",
    "<shake192f-cert-hex>",
]
```

**Live key replacement within a scheme is unsupported.** This includes switching from a seed-derived key to an independent key for the same scheme. Each verifier selects the highest valid serial per validator and scheme once at startup. During a rolling restart, nodes with different certificates reject signatures from the other key. A higher serial sets no activation epoch, and Axion does not retain the old public key for historical verification.

### Certificate lookup at startup

For larger committees, use `[pq].hot_certs_dir` and name each validator's bundle `<validator-64-hex>.hex` (Ed25519 public key without `0x`). Use one hex certificate per line. To extract a line for the bundle, run the certification command with `--json` and pipe its output to `jq -r .cert`.

The node uses the first component of each filename or the key in `[pq.hot_certs]` to choose which validator to try first. It always verifies the certificate against the genesis root. Existing filenames still work. Unlabelled or misplaced certificates require additional checks and can still supersede older certificates.

## Schedule a scheme switch

Set `pq_consensus` to `mldsa44` (`0x01`), `mldsa65` (`0x08`), `mldsa87` (`0x09`) or `shake192f` (`0x0b`). For example, with `mldsa65` and `pq_consensus_schedule: [[5, "shake192f"]]`, votes, road proposals and certificates from epochs 0–4 keep using ML-DSA-65. Epoch 5 and later use SHAKE. Handshakes and signed lane blocks have no epoch and use the last scheduled scheme from startup. Schedules that use SHAKE support at most 40 validators.

List changes in increasing epoch order and never repeat a scheme. The schedule is fixed at startup and pinned to the data directory, not selected by governance or by a timeout. To generate a local test network with that switch, add `--consensus mldsa65 --fallback-epoch 5` to `axion-pqload net`.

## Move a validator

Stop the old instance before moving its keys and current data directory. Keep both `validator/addr-version.a` and `validator/addr-version.b` if present. They record the last address version reserved across restarts. Do not roll back consensus state.

If the address records are missing, check the system clock before restarting. Axion uses Unix milliseconds as a floor. If a peer still has a higher version for the old endpoint, Axion republishes above that version when it receives the signed announcement. Keep a configured peer reachable for that exchange.

## Peer transport

`AXION_TRANSPORT=tls` (or `[p2p].transport = "tls"` in `axion.toml`) carries peer connections over mutually authenticated TLS 1.3 across three sockets (control, bulk, and sync), instead of the SecretConnection that sei-chain uses. It works in both classical and `--features pq` builds, uses post-quantum algorithms only (ML-KEM-1024, AES-256-GCM-SHA384, and RFC 7250 raw public keys derived from the node seed), and supports optional `tls_rpk` hex pins per peer in `[[p2p.peers]]` of `axion.toml`. `AXION_TLS_SIG_ALG` selects `ml-dsa-65` or `ml-dsa-87` (default `ml-dsa-87`). Every node in the network must enable `AXION_TRANSPORT=tls` and set the same `AXION_TLS_SIG_ALG` (restarting together when upgrading); it is experimental and off by default.

Without TLS, a PQ committee adds ML-KEM-768 to the key agreement of sei-tendermint's SecretConnection.

**Why three sockets.** On one TCP connection, a lost segment of a lane block holds back every vote queued behind it. Separate control, bulk and sync connections keep votes moving while blocks and catch-up traffic flow.
