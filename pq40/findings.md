## Stall root cause (measured, unb-erc20-c3 28k repeat 2, 05:16:35-05:17:33 UTC)
- Snapshot 051701: every validator room=0, app_road(first road without AppQC)=1687, consensus road 1694; 23/40 validators' executors at next_road=1687, 18 at 1695. Quorum 27 -> no AppQC for 1687 -> propose backpressure (room) false everywhere -> views 0..20 time out with proposal=false.
- The 23 stuck executors all followed peer v-1 (fixed peer order v-0,v-1,..; at cell start v-0 refused connections, so they moved to v-1). v-1 held road 1687+ back: unserved_roads=8, 127 MB, "not served: a lane block in it is missing road=1687" logged at 05:17:56 (serve_known waits until >MAX_UNSERVED=1024 roads or > served bytes cap).
- Executors time out after STALL=60 s ("no road for a minute", 05:17:33) and rotate to v-2 -> roads resume; road 1697 then had 222,738 txs, 202,616 rejected (Rejection::Other).
- b80-transfer 100k stall (road 5155): same signature: 30x "no road for a minute" from v-0, 11x from v-1 in preserved logs.
- Inference: liveness depends on the single validator an executor follows; one validator missing a lane block stalls >1/3 of executors for 60 s and thus the whole committee. Seth is not a listed Immunefi asset -> NOT WITHIN.
- Evidence: pq40/raw/unb-erc20/logs/
- unb-clob-c3 28k repeat 2 (06:02 UTC, included 9,329/s): same signature. Snapshot 060203: 23 executors at next_road 1626, 18 at 1634; 39 validators room=0, app_road 1626; v-1 unserved_roads=8; 23 validators logged "no road for a minute" from v-1. Evidence: pq40/raw/unb-clob/logs/.
- Inference: v-1 is the second peer in every list, so after v-0 refuses at start ~23 executors read from it; its serve egress to 23 readers may be what delays its own lane-block fetch. Not proven.

## AppHash halt at road 1 between cells (measured, x-cls-noop-acc8k, 08:22:59 UTC): harness, not Seth
- All 41 nodes logged "road 1: committee signed app hash d5a9e70b..., Seth computed b82e08a9..." and exited; the cell recorded "the network did not start". No measured step used this network.
- Cause: split.sh exited on an awk error after publishing x-cls-noop-split2 (16,001 genesis accounts) without publishing ID=stop, so that network was still at road 41 when cell.sh published x-cls-noop-acc8k (8,001 accounts). `seth-pqload net` derives every validator key from (kind, index), so both networks had the same committee. Nodes that restarted first were sent the old network's AppQC for road 1 (a different genesis) and halted on the mismatch, as they should; logs show road 41 views one second after the new start.
- Fix: cell.sh and split.sh publish ID=stop and wait 5 s before publishing a cell, and again on any exit (trap). Every matrix cell ended with the explicit stop, so none was exposed.
- Evidence: pq40/raw/extras/divergence/ (both cells' logs from all 41 nodes). NOT WITHIN the Immunefi policy (Seth is not a listed asset, and the halt is the intended check).

## Classical 100k: the single loader is part of the limit (measured, follow-up cells 08:38-08:48 UTC)
- One loader, 4,000 accounts (matrix cls-noop): 91,822 of 100,000 tx/s, p99 19.8 s.
- One loader, 8,000 accounts (x-cls-noop-acc8k): 97,775 of 100,000 tx/s, p99 5.2 s, no refusals. Fails.
- Two loaders, 4,000 accounts each, 50k each (x-cls-noop-split2, 2 repeats): 99,679 and 99,492 of 100,000 tx/s, p99 1.08 and 1.06 s, 300-302 roads/min, AppHash agrees, follower keeps up. Passes.
- So the classical knees from one loader (80-90k) are lower bounds set partly by the load generator (inferred: per-process send/recover-ahead work and per-account rate, not split apart here). The classical search is rerun as cls4: four loaders with 8,000 accounts each, same steps and pass criteria.
- The ML-DSA-65 knees are not loader-bound: every b98/b80 first fail has RPC refusals from Seth ("1000 transactions not yet executed") or a follower/stall failure, and the unbatched knees (22-26k) sit far below the rates one loader sustains (175k in b98 noop).

## Follow-up reruns (measured)
- Unbatched noop 24k, 3 more repeats (x-unb-noop-24k): 23,939 / 23,928 / 23,873 tx/s, p99 666 / 654 / 739 ms, all pass. With the matrix's 2 passes and 1 p99 fail (2.14 s), 24k passes 5 of 6, so the strict knee stays 22k.
- b80 transfer 100k (x-b80-transfer-100k): 98,595 tx/s (98.6%), p99 1.12 s, 302 roads/min. Fails on included only; the 60 s stall of the matrix run did not repeat.

## bm4-noop-c1 100k: the fixed-peer road-fetch stall again (measured)

Step 100k of the first bmodel noop cell included 29,570 tx/s; roads 3982 to 4168 in 120 s (93/min); 4.7M RPC refusals ("1000 transactions not yet executed", then "bad nonce") behind the stall. The metrics of all 41 nodes at 11:50:22 (`pq40/raw/bm4-noop/stall/115022-road4162.prom.gz`): every validator at consensus road 4168 and app road 4163; v-1 held back 6 roads (112 MB, `seth_validator_unserved_roads`), as did v-2 (14), v-9 (14) and v-27 (15). The executors that read from v-1 (25 of 40, from each node's "no road for a minute" line) waited at next road 4163, so only the 14 reading from v-0 and one reading from v-2 could vote an AppQC past 4162, under the quorum of 27; consensus timed out views at road 4169 with no proposal. At 11:50:51 the executors moved to the next validator and roads resumed.

bm4-noop-c2, second 80k repeat (included 51,444 tx/s, p99 1.20 s): the same stall. Metrics at 11:59:38 (`pq40/raw/bm4-noop/stall/115938-road1466.prom.gz`): consensus road 1466 and app road 1460 on all 40 validators; v-0 held back 7 roads; 20 executors waited at next road 1460 and 21 had moved on to 1467, under the quorum of 27.

bm4-transfer: the 90k step (c2, included 30,032 tx/s, roads 200 in 120 s, 4.16M refused) and the third 85k repeat (c3, included 39,030 tx/s, roads 269, 2.84M refused) are the same stall. Metrics (`pq40/raw/bm4-transfer/stall/`): at 12:49:49 consensus road 2077, app road 2072, v-0 held back 6 roads and 21 executors waited at next road 2072; at 13:01:31 consensus road 2177, app road 2170, v-0 held back 8 roads and 34 executors waited at next road 2170. Several other validators also held back roads in each snapshot (v-25/26/37; v-2/16/17/29/31/32), which shows the missing lane blocks are not peculiar to v-0 or v-1; only the readers' fixed peer order makes v-0 and v-1 matter.

bm4-clob-c2 56k (included 41,843 tx/s, roads 450 in 120 s, 240,920 refused with "1000 transactions not yet executed" and "bad nonce"): a liveness stall at the end of the step. Measured from the kept logs: v-0 and the follower checked app hashes to road 2076/2080 by 14:05:48; from 14:05:56 every view at road 2114 and 2115 timed out with `proposal=false` (propose backpressure); the step ended at 14:06:27, 39 s into the stall, before any executor reached the 60 s "no road for a minute" switch. The stall watcher's metrics dump at 14:06:27 came back empty because the cell was already stopping the network, so which validator held back which road is **not measured** for this step. *Inferred:* the same fixed-peer road-fetch stall, since every other bmodel stall with metrics was that one.

## WAN profile A (20 ms one-way between 4 regions of 10, 2 ms jitter, no loss, no cap)

Calibration (measured, `raw/wan-a/calib/`): with the NetworkChaos applied, v-0, v-10, v-20 and v-30 each pushed 1,547 MB/s in total to all 39 peers for 20 s (floor 125 MB/s). TCP connect RTT 39.7-40.9 ms across regions and 1.6-1.7 ms within one; the slowest cross-region peer got 17 MB/s.

Highest rate passing 3/3 under profile A (measured; LAN rate in brackets): unbatched noop 22k (22k), transfer, ERC20 and CLOB 26k (26k); b80 noop and transfer 80k (80k), ERC20 71k (80k), CLOB 44k (44k); bm4 noop 68k (68k), transfer 80k (80k), ERC20 71k (80k), CLOB 43k (48k); cls4 noop 112k (112k), transfer 100k (125k).

Failed repeats (measured), none of them a road-fetch stall (no executor went a minute without a road and no validator logged a missing lane block in any step window; `*.stall.json`):
- b80 ERC20 80k, 1 of 4 repeats: one sender reached the 1,000-pending cap ("1000 transactions not yet executed", then "bad nonce"), 863,900 refused, 72,381 tx/s included.
- bm4 ERC20 80k (1 of 2) and bm4 CLOB 48k (1 of 3): all transactions landed with no refusals and p99 under 1.7 s; the step totals were 99.02% and 99.03% of offered, but one loader's share was 0.8-2 tx/s under its own 99% bar (the per-loader rule the LAN cells used).
- cls4 transfer 125k and 112k: the follower fell 10-15 roads behind and p50 rose to 2.5-3.0 s, with no refusals.

Harness fault, not WAN (measured): a kubectl credential error (HTTP 502) made the driver read `wan-a-b80-erc20-c1` as finished and start c2 on top of it; c2's start stopped c1's network. c1 repeat 2, c2 (71k) and the off-search c3 (63k) are kept and marked invalid in `raw/wan-a/b80-erc20/state.json`; only c1 repeat 1 counts. The driver now retries such errors, needs a complete answer to call a cell finished, and refuses to start a cell while one is running.

Road cadence (measured): at the passing rates roads ran at 240-300 per minute against 295-302 on the LAN. 8 of the 14 configurations ran under 295/min (unbatched transfer, ERC20 and CLOB 240-269; b80 transfer and ERC20 268-280; bm4 transfer and ERC20 244-268), while noop, CLOB at b80/bm4 and both classical cells held 292-302. View timeouts across the 40 validators were 24-74 per cell, with no difference between the slow and the 300/min cells, so no roads were lost. Inferred: the slower cadence is propose backpressure waiting on AppQCs, which now need a 40 ms round trip across regions; the LAN rule of 295 roads/min is not applied to WAN steps.

Inferred: 20 ms one-way latency costs nothing for unbatched ML-DSA-65 and for noop and transfer in the batched mixes. ERC20 (both batched mixes), bm4 CLOB and classical transfer lose one 1.12 step (10-20%), where longer road latency keeps more transactions pending per sender and the execution lag behind consensus grows.

## Burst search on the drained rule (bd4 = bm4 mix with the 1:2.5,8:0.25,3:2.5 cycle; LAN, no NetworkChaos)

Pass rule: at least 99% of the transactions sent included within 10 s of the window end (`drained_inclusion`), p99 under 2 s, AppHash agreement, follower keeping up. The strict in-window figure is kept alongside.

Highest cycle average passing 3/3 (measured): noop 61k (0.90 of the 68k steady knee), transfer 56k (0.70 of 80k), ERC20 56k (0.70 of 80k), CLOB 27k (0.56 of 48k). In all 27 steps drained inclusion was 100.0%, the last transaction landed 0.6-2.7 s after the window, refusals were 0, AppHash agreed and the follower kept up. Every failure was on p99 alone: noop 68k 2.33 s; transfer 80k 3.26 s, 71k 2.29 s, 63k 2.03 s in 1 of 3; ERC20 80k 3.80 s, 71k 3.03 s, 63k 2.47 s; CLOB 48k 4.26 s, 43k 3.68 s, 38k 3.13 s, 34k 2.21 s, 30k 2.03 s in 1 of 2. In-window inclusion was 95.8-98.5% for the same steps.

Where the burst backlog sits (measured, `raw/bd4-{erc20,clob}/prof/*.probe.txt`: v-0, v-20 and follower metrics every 0.5 s for 40 s from 25 s into the first step of every cell):
- RPC pool / member mempool: at most 2k transactions per validator; it empties within about 1 s of each burst.
- Lane: at most 9 sealed lane blocks awaiting finalisation; unserved roads at most 1.
- Consensus: finalised roads keep coming at about 5 per second through the burst.
- Execution: finalised transactions awaiting execution reach 4.5k-9.1k per validator at the failing rates (1.2k-3.2k at the passing ones), and finalised roads without an AppQC reach 13-17 (7 at the passing rates). The follower's next road runs 8-11 ahead of its last checked one and it executes about 3 roads/s during a burst, then catches up at about 20 roads/s.

pprof during the ERC20 80k burst (measured, `raw/bd4-erc20/prof/`): the exec pool takes 58% of v-0 samples and 61% of the follower's, tokio 18% / 12%, admission 7% / 9%; ML-DSA-65 verify 14%.

Inferred: a 2.5x peak is admitted, sequenced and finalised on time, and the queue forms in execution: roads finalised in a burst wait to be executed, and that wait is the p99 tail. Bursts are limited by execution throughput, not by signature verification or admission, so the sustainable cycle average falls furthest for CLOB, the most execution-heavy workload.

Classical control (cd4 = cls4 mix with the same cycle and rule, measured, `raw/cd4-{noop,transfer}/`): noop and transfer both pass 3/3 at 63k (0.56 of the 112k and 0.50 of the 125k steady knees). Above that every step failed on p99 alone: noop 112k 5.16 s, 100k 4.44 s, 89k 3.54 s, 79k 2.78 s, 71k 2.33 s; transfer 125k 6.55 s down to 71k 2.41 s. Drained inclusion was 100.0% in all 16 steps, the last transaction landed 0.2-0.5 s after the window, refusals were 0, AppHash agreed and follower lag was at most 1 road. Every loader sent its full schedule (sent = offered x 120 s).

Inferred: the burst ceiling is not PQ-specific. Classical noop (63k) and ML-DSA-65 bm4 noop (61k) sustain about the same cycle average, with 2.5x peaks near 155k, although their steady knees differ by 1.6x.

## WAN profile B: emulation check

Measured (`raw/wan-b/calib/`): with the 12 directional netem objects and the separate `bandwidth` object (1 Gbit/s egress per validator) applied together, all 13 reported AllInjected but only part of them took effect. In the 40x40 TCP connect RTT matrix 1,136 of 1,560 pairs were more than 15 ms from the configured round trip; v-0 was held to 128.5 MB/s but had none of its own delays, while v-10, v-20 and v-30 kept delays to some peers and pushed 452-802 MB/s. With the netem objects alone all 1,560 pairs matched; adding the bandwidth object again broke 1,076 pairs, and removing it restored all of them. Inferred: this Chaos Mesh install cannot hold a `bandwidth` and a `netem` rule on the same pod, so a single per-validator egress cap cannot be combined with the delay matrix this way.

netem's own `rate` works with the matrix (measured): with `rate: 1gbit` on each directional object, all 1,560 pairs matched and each validator pushed 104-122 MB/s to each remote region and about 1,200 MB/s inside its own, 1,547 MB/s in total. That caps each region-to-region link, not a validator's total egress.

Split cap (measured, `raw/wan-b/calib/try6-split-cap.json`, `rtt-try6-*`): with the bandwidth object dropped and the 1 Gbit/s divided into netem rates (256 Mbit/s to each other region, 230 Mbit/s inside a validator's own region; follower and loader delayed but uncapped), all 1,560 validator pairs matched the configured round trip, and the follower and loader saw 83-145 ms to the remote regions. Its throughput calibration was stopped before it finished.

Profile B was not run. Masih stopped the benchmarks after the emulation check, so no profile-B cell ran and the network was torn down. The reason it had not started: this Chaos Mesh install does not stack a `bandwidth` rule with `netem` delay rules on the same pod (above), so the specified 1 Gbit/s per-validator egress cap could not be applied as written, and the replacement cap was still being checked.
