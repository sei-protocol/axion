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
