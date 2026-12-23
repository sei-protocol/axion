# Post-quantum operations

How to build, run and upgrade a post-quantum (PQ) Axion network. The [README](../README.md#post-quantum) explains what each layer does.

Some post-quantum libraries used by `--features pq` are unaudited: `fips204` (ML-DSA account signatures) and `slh-dsa` / `axion-slh` (SLH-DSA).

## Build

The default build is classical. It omits post-quantum (PQ) RPC methods and refuses a network with `pq_consensus`, `h_batch` or an initialized SIP-5 registry. For a PQ network, build every validator and follower with `cargo build --release -p axion-follow --features pq`.

The feature adds support, not activation. The registry controls account authorization, `h_batch` controls batching, and `pq_consensus` selects committee signatures and hybrid peer key agreement. Relay transactions remain unauthorized. The `axion-pqload` and `axion-pqscale` tools also require `--features pq`.

## Schemes

| ID | Scheme | Accounts | Committee (`pq_consensus`) |
| --- | --- | --- | --- |
| `0x01` | ML-DSA-44 | Yes | `mldsa44` |
| `0x08` | ML-DSA-65 | Yes | `mldsa65` |
| `0x09` | ML-DSA-87 | If governance enables it | `mldsa87` |
| `0x0b` | SLH-DSA-SHAKE-192f | Registered as a hash-based backup | `shake192f` |

Deprecating an account scheme locks the accounts that use it.

## Upgrade a committee

Use a fresh data directory and distribute the same configuration to all validators and followers. Old SHA2 roots and certificates are incompatible. Each validator needs a separate offline SLH-DSA-SHAKE-192f root. Set `pq_root_key` to its 48-byte public key in hex. Use `axion_p2p::hot::Cert::certify` offline and put the hex-encoded `Cert::encode` results in `pq_hot_cert` as an array. Certify every scheduled key and the SHAKE backup even when no switch is planned. Axion selects the highest valid serial per scheme. The node derives its hot keys from the validator seed, not from the offline root.

## Schedule a scheme switch

Set `pq_consensus` to `mldsa44` (`0x01`), `mldsa65` (`0x08`), `mldsa87` (`0x09`) or `shake192f` (`0x0b`). For example, with `mldsa65` and `pq_consensus_schedule: [[5, "shake192f"]]`, votes, road proposals and certificates from epochs 0–4 keep using ML-DSA-65. Epoch 5 and later use SHAKE. Handshakes and signed lane blocks have no epoch and use the last scheduled scheme from startup. Schedules that use SHAKE support at most 40 validators.

List changes in increasing epoch order and never repeat a scheme. The schedule is fixed at startup and pinned to the data directory, not selected by governance or by a timeout. To generate a local test network with that switch, add `--consensus mldsa65 --fallback-epoch 5` to `axion-pqload net`.

## Peer transport

`AXION_TRANSPORT=tls` carries peer connections over mutually authenticated TLS 1.3 across three sockets (control, bulk, and sync), instead of the SecretConnection that sei-chain uses. It works in both classical and `--features pq` builds, uses post-quantum algorithms only (ML-KEM-1024, AES-256-GCM-SHA384, and RFC 7250 raw public keys derived from the node seed), and supports optional `tls_rpk` hex pins per validator in `autobahn.json`. `AXION_TLS_SIG_ALG` selects `ml-dsa-65` or `ml-dsa-87` (default `ml-dsa-87`). Every node in the network must enable `AXION_TRANSPORT=tls` and set the same `AXION_TLS_SIG_ALG` (restarting together when upgrading); it is experimental and off by default.

Without TLS, a PQ committee adds ML-KEM-768 to the key agreement of sei-tendermint's SecretConnection.

**Why three sockets.** On one TCP connection, a lost segment of a lane block holds back every vote queued behind it. Separate control, bulk and sync connections keep votes moving while blocks and catch-up traffic flow.
