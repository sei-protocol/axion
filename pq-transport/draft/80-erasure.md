## 8. Erasure-coded lane blocks, and network-wide verify-once

Neither was built. Both are modelled from the measured streams, and both
are recommended against.

### Erasure coding

Erasure coding helps a single proposer that must push one large block to
everyone: it sends each peer a share of size B/k and the peers relay the
shares, so its egress falls from (N-1)·B to about (N/k)·B. Autobahn is not
that shape. Every validator proposes its own lane, so the load is already
even: at a network flow of F bytes a second each validator sends its
F/N share to N-1 peers, about F out, and receives the other lanes, about
F in **[modelled; measured lane proposal bytes are N-1 copies per
transaction at N=6 and N=25]**. No validator is the hot spot that coding
relieves.

With k = f+1 shares needed of N, every validator still has to receive
every block in full, and the relaying multiplies the bytes on the wire by
about N/k, 2.8 at N=25 and 2.9 at N=40 **[modelled]**, in exchange for
tolerating a proposer that sends its block to only some peers. Autobahn
already handles that case another way: a block needs f+1 votes to be
ordered and a validator that lacks it fetches it with `GET_BLOCK`.

So erasure coding would raise each validator's ingress from F to about 3F
and add encoding CPU. At the SLH-DSA sizes, where F is the binding limit,
that is the wrong direction. **Drop.**

### Network-wide verify-once

Today every validator verifies every account signature once (6.0
verifications per signature at N=6 **[measured, pq-scale]**), so the
network spends N verifications on each. The variant: only the validators
that vote for a lane block verify its signatures, and the rest accept a
LaneQC of f+1 votes as proof that at least one honest validator did.

The saving is at most the verification share of validator CPU. For
unbatched SLH-DSA-SHAKE-192f that is 4.0 ms a signature **[measured,
session VM]**, 8 cores per validator at 2,000 tx/s, and non-voters would
shed it. For batched traffic verification is already a few microseconds a
transaction and the saving is nil.

The trust change: today a validator executes only transactions whose
authorization it checked itself, so with more than f faulty validators the
chain can fork or halt but an honest validator never applies a forged
transfer. Under verify-once f+1 colluding voters can have every other
validator execute a transaction nobody signed. The assumption moves from
"safety needs at most f faults" to "no theft needs at most f faults", and
an honest validator loses the ability to detect it. A follower already
runs under this assumption; a validator should not. **Drop**, and spend the
effort on batching, which removes the same cost without the change.
Immunefi: NOT WITHIN the [policy](https://github.com/sei-protocol/immunefi/tree/main/program);
this is a design that is not built, and Autobahn is excluded by "All other
Giga functionality is out of scope".
