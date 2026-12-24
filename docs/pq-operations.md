# Post-quantum operations

How to build, run and upgrade a post-quantum (PQ) Axion network. The [README](../README.md#post-quantum) explains what each layer does.

Some post-quantum libraries used by `--features pq` are unaudited: `fips204` (ML-DSA account signatures) and `slh-dsa` / `axion-slh` (SLH-DSA).

## Build

The default build is classical. It omits post-quantum (PQ) RPC methods and refuses PQ key schemes, PQ genesis fields, `[pq]` in `axion.toml`, and PQ environment settings with `this build has no pq support; rebuild with --features pq` (exit code 3). For a PQ network, build every validator and follower with `cargo build --release -p axion-follow --bin axion --features pq` (`axion --version` reports `pq`).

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

Use a fresh data directory and distribute the same `genesis.json` to all validators and followers. Old SHA2 roots and certificates are incompatible. Each validator needs a separate offline SLH-DSA-SHAKE-192f root (`axion key gen --scheme shake192f --out root.pem`), with its 48-byte public key set in `genesis.json`. The node derives its PQ hot keys from its validator seed, not from the offline root, and verifies at startup that the certified hot keys match its derived keys.

### Certify the validator's hot keys

On the validator host, run the following from the node home. Use the same validator PEM and native genesis that the node will load.

```sh
axion key cert-request --validator-key keys/validator.pem --genesis genesis.json --out request.json
```

The public request includes the validator identity, the expected root public key and the derived public key for each scheduled scheme, including the mandatory SHAKE backup exactly once. Its numeric `chain_id` is the genesis `evm_chain_id`. Keep the validator PEM on this host.

Transfer only `request.json` to the offline root host. The request is unsigned. Compare its contents or a digest with the validator host over an independent trusted channel. Confirm the identity, root, chain and scheme list against trusted records before signing. The offline command checks the root and request format but cannot authenticate the request or reconstruct the schedule. The chain ID is for review only and is outside the certificate signature.

```sh
axion key cert --root-key root.pem --request request.json --serial 2 --out validator-certs.hex
```

Keep `root.pem` offline. Choose a serial higher than any previously issued for this validator and these schemes. Each output path must be new. A higher serial reissues certificates for the same seed-derived keys. It does **not** rotate the signing keys or recover from a compromised validator seed.

Distribute the public `validator-certs.hex` to every validator and follower. Put one uniquely named file per validator in the directory configured by `[pq].hot_certs_dir`. Each line is one hex certificate. Alternatively, put those lines in a single array under the validator's 64-digit hex identity in `[pq.hot_certs]` (omit `0x`). Every node needs the complete committee's certificates. Axion selects the highest valid serial per validator and scheme at startup.

Before restarting, run this on each validator with the intended configuration and certificate set.

```sh
axion --home . config validate --check-signer
```

This checks committee coverage and compares the local signer's derived keys with the selected certificates for all required schemes. It leaves the database and running process untouched. Restart the nodes to load the new certificates.

The single-key `axion key cert` forms using `--hot-scheme` and `--hot-pubkey`, or `--hot-key`, remain available. Certifying a separately generated hot PEM does not configure the validator to sign with it.

## Schedule a scheme switch

Set the first entry of `pq.consensus_schedule` at epoch 0 to `mldsa44` (`0x01`), `mldsa65` (`0x08`), `mldsa87` (`0x09`) or `shake192f` (`0x0b`). For example, with `"consensus_schedule": [[0, "mldsa65"], [5, "shake192f"]]` in the native `pq` object, votes, road proposals and certificates from epochs 0–4 keep using ML-DSA-65. Epoch 5 and later use SHAKE. Handshakes use the last scheduled scheme from startup. Schedules that use SHAKE support at most 40 validators.

List changes in increasing epoch order and never repeat a scheme. The schedule is fixed at startup and pinned to the data directory, not selected by governance or by a timeout. To generate a local test network with that switch, add `--consensus mldsa65 --fallback-epoch 5` to `axion-pqload net`.

## Peer transport

`AXION_TRANSPORT=tls` (or `[p2p].transport = "tls"` in `axion.toml`) carries peer connections over mutually authenticated TLS 1.3 across three sockets (control, bulk, and sync), instead of the SecretConnection that sei-chain uses. It works in both classical and `--features pq` builds, uses post-quantum algorithms only (ML-KEM-1024, AES-256-GCM-SHA384, and RFC 7250 raw public keys derived from the node seed), and supports optional `tls_rpk` hex pins per peer in `[[p2p.peers]]` of `axion.toml`. `AXION_TLS_SIG_ALG` selects `ml-dsa-65` or `ml-dsa-87` (default `ml-dsa-87`). Every node in the network must enable `AXION_TRANSPORT=tls` and set the same `AXION_TLS_SIG_ALG` (restarting together when upgrading); it is experimental and off by default.

Without TLS, a PQ committee adds ML-KEM-768 to the key agreement of sei-tendermint's SecretConnection.

**Why three sockets.** On one TCP connection, a lost segment of a lane block holds back every vote queued behind it. Separate control, bulk and sync connections keep votes moving while blocks and catch-up traffic flow.
