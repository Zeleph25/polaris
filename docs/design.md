# Design

What polaris is built from, and the decisions that are not forced by the
paper. The paper is *Parallel Broadcast from Single-Source Broadcast, for
Free?*; algorithm and claim numbers below refer to it. An earlier version is
Civit, Emdin and Guerraoui, *Constant-Round Interactive Consistency in
Dishonest Majority, or with Quadratic Communication in Honest Majority*
([ePrint 2026/1146](https://eprint.iacr.org/2026/1146)).

## The problem

Interactive Consistency: every node has an input, and every honest node must
output the same vector, with the honest inputs at their positions. The
setting is synchronous with authenticated channels, a PKI, and up to
`t <= (1 - epsilon) n` static corruptions, so there is no honest majority
and no quorum argument. The paper's compiler (Algorithm 1) runs in views:
in view `v` a PRF-elected leader runs LearnOrExpose (Algorithm 2) to
collect a *verifiable vector*, in which every missing entry comes with a
*polarizer* (an accusation set whose pruned graph disconnects any honest
verifier from the missing party), and broadcasts that vector once. Views
are pipelined every `c` rounds; the first view whose broadcast decides a
valid vector wins.

The parameters are `(n, t)`, from which everything else derives
(`polaris-core/src/params.rs`): the minimum number of honest nodes `n - t`,
the diameter bound `d = ceil(2n / (n - t))` (Claim 2), and the length of
a LearnOrExpose instance `R = d + 1` rounds.

## Round machines

Every protocol is a `RoundMachine` (`polaris-core/src/machine.rs`): `start`
returns the messages for the first round, `end_round(round, inbox)` takes
everything that arrived in a round and returns what to send at the start
of the next one, `output` and `halt` close an instance. A machine never
touches sockets, clocks or randomness; it receives its keys when it is
built and a `Ctx` (identity, parameters, run id, metrics sink) on every
call. Messages are typed per protocol and serialized with `postcard`. The
inbox is borrowed, sender and message, so that the driver can hand one
message to every recipient; a machine clones what it keeps or forwards
(decision 19).

Two drivers run the same machines:

- The simulator (`polaris-sim`) runs honest machines and scripted
  adversaries in lock step under exact synchrony. An adversary implements
  `Adversary::act(ctx, round, inbox, honest_sends)`: it sees what the honest
  nodes send in a round before choosing its own messages (a rushing
  adversary) and can deliver to any subset. Inboxes are sorted by sender id,
  so a run is deterministic, and a transcript records every delivery with an
  order-independent per-round fingerprint per recipient.
- The network runner (the root crate) opens one authenticated TCP connection
  per direction and peer (a nonce signed once at connection time, nothing
  signed per message afterwards, matching the model's authenticated
  channels), runs a wall-clock round schedule from a shared start time, and
  labels every frame with the round it was sent in; a frame carries every
  message of that round for that peer, so a round costs `n` system calls
  per node whatever the protocol sends, and the receiver splits it back
  into messages. A frame that arrives
  after the end of its round is counted as late and delivered in the round
  it arrived in: a synchrony violation the protocol may or may not survive,
  and the count is what says whether a run was synchronous. It writes
  per-round metrics, a transcript in the simulator's format, and the
  output.

The `local` command runs `n` nodes in one process over real TCP and diffs
every inbox against the simulator; this is the check that the two drivers
agree. It is done in the test suite with the signed echo and with the
compiler over both broadcasts at `n = 8`, and by hand with the compiler at
`n = 64` over Dolev-Strong (two-second rounds on two cores: zero late
messages, identical inboxes, all nodes deciding at round 38 for `t = 32`)
and at `n = 32` over WXSD (decision at round 16 for `t = 16`). The node binary runs the same two
protocols from a config file, one process per node.

## Cryptography

- Ed25519 (`ed25519-dalek`) for everything that is verified individually
  and in batches: disclosures, the channel handshake, later votes and
  commits. Batch verification reports the failing indices so one bad
  signature does not reject a batch.
- BLS12-381 (`blst`, `min_sig`: 48-byte signatures, 96-byte public keys)
  for accusations only, because those are what gets aggregated. All
  accusations against one target sign the same body, so they aggregate into
  one `MultiSig` (an `n`-bit signer set and one signature), which is what
  makes a LearnOrExpose proof `O(n^2 + n kappa)` bits (Lemma 6.1). Every
  public key comes with a proof of possession that is checked when the key
  file is loaded, so a rogue-key attack is excluded before any aggregate
  verification.
- Accusation verification is batched per target: one aggregate pairing for
  all accusations against a target, with a one-by-one fallback only when the
  aggregate fails. A node can receive `O(n^2)` accusations per instance and
  a Byzantine node can flood forged ones; the fallback bounds the damage to
  the targets the forgeries touch.
- Leader election is HMAC-SHA-256 keyed by the common random string of the
  key file, over the view number, reduced modulo `n`.
- Domain separation: every signature covers `tag || run_id || len(body) ||
  body`, one tag per message type. Accusations are scoped to the run and not
  to the view (see decisions below).
- Keys are generated deterministically from a seed by `keygen`, into one
  bulletin-board key file and one secret file per node.

## The accusation graph

`TrustGraph::make` (`polaris-proto/src/trust_graph.rs`) is Algorithm 3:
start from the complete graph, delete `{a, b}` for every accusation
`a -> b`, then delete every edge whose endpoints have fewer than `n - t`
common neighbors, until no such edge is left. The deletion order does not
matter: the result is the largest subgraph of the accusation-free graph in
which every edge satisfies the rule, so it is a function of the accusation
set, and it is monotone. Property tests over random accusation sets (honest
nodes never accusing each other) check that the honest clique survives,
that every component has diameter at most `d`, and that pruning is
monotone and idempotent.

LearnOrExpose (`polaris-proto/src/learn_or_expose.rs`) runs exactly `R`
rounds: forward new valid accusations and the disclosures of unresolved
parties, rebuild the graph, expose every unresolved party the node is
disconnected from, and accuse the frontier (its neighbors within distance
`r - 1` of an unresolved party). At the end it outputs the vector with the
aggregated proof. `VerifyVec_out` rebuilds the graph from the proof and
checks that the verifier is disconnected from every missing party; the
answer is local to the verifier, but all honest verifiers agree because
they always sit in one component.

## The WXSD broadcast

`Wxsd` (`polaris-proto/src/bb/wxsd.rs`) is the Wan-Xiao-Shi-Devadas
broadcast (TCC 2020), the paper's choice for `BB_v`, with expected
constant epochs. Each instance keeps one trust graph: the accusation set and
`MakeGraph` of LearnOrExpose, plus the nodes removed outright on
equivocation evidence (two signed messages of one type and epoch from one
node with different bodies, forwarded as proof). TrustCast is the paper's:
a sender's signed message is forwarded by everyone, and at the end of round
`r = 1..=d` a node missing a valid message from a sender still in its graph
distrusts every neighbor at distance less than `r` from that sender. A
phase is `d` such rounds plus one settling round, an epoch is three phases:
Propose (the leader, the sender in epoch 1 and a PRF choice after, sends a
value with the freshest commit evidence it holds, or bottom with none),
Vote (for the proposed digest if the leader is still in the voter's graph,
else an abstention) and Commit (a node whose whole graph voted for one
digest outputs that value and sends those votes as evidence, else an empty
commit). A node terminates once everyone in its graph has sent a commit
with valid evidence for one digest; honest nodes terminate within one round
of each other, so `termination_skew` is 1 and the compiler keeps the view
running one round after deciding.

### Aggregated vote evidence

The paper's commit evidence is the signed votes themselves, `n` Ed25519
signatures of about 100 bytes each, forwarded by every node to everyone in
the Commit phase: `n^3` signatures per node per epoch, which made the
Commit phase the heaviest round of the system (7 MB per node at `n = 32`).
With `aggregate_votes`, a vote carries a BLS signature on the same body in
addition to its Ed25519 one, and the evidence is one BLS multi-signature
with the signer set, about a hundred bytes whatever `n`, verified in one
pairing. The Ed25519 signature stays because it is cheap to check on
receipt and is what equivocation evidence is built from; the BLS parts are
verified per round with one pairing per distinct vote body and a one-by-one
fallback, so that a garbage part never reaches an honest node's aggregate
(which would make its evidence invalid and get it distrusted). Both modes
are kept so that the improvement is measured, not assumed.

## The compiler

`Compiler` (`polaris-proto/src/compiler.rs`) is Algorithm 1 as a round
machine that runs other round machines. Round 0 discloses the signed input
to all. From round 1 a view starts every `c` rounds: the leader
`PRF(v) mod n` runs LearnOrExpose with everyone for `R` rounds and submits
its vector, encoded, to a broadcast of which it is the sender. The broadcast
is any `Broadcast` implementation, built per view by a factory the compiler
is given, so the same compiler runs over Dolev-Strong today and WXSD later.
A delivered vector is accepted if `VerifyVec_out` holds at the node's own
position; the ordered scan decides on the first view (in view order) that
delivered an accepted vector, and the output is that vector's values with
bottom for the exposed parties. After deciding, the node keeps running the
views in progress for the broadcast's termination skew (`Delta_sim`, zero
for Dolev-Strong) and then halts.

With `share_accusations`, the compiler keeps the accusations of every
finished LearnOrExpose and WXSD instance and seeds the next instances with
them: a Byzantine node cut off once stays cut off, and a view's WXSD starts
from the graph its LearnOrExpose ended with instead of the complete graph.
Accusations are scoped to the run, so they stay valid. The proofs of both
protocols rest on every honest node's accusation set covering every
other's of one round earlier; an instance's own forwarding keeps that
within the instance, but an instance's last round forwards nothing, so the
compiler gossips each accusation once at the run level when it learns it
from a finished instance (`IcMsg::Accuse`, verified and forwarded once by
every node) and hands it to every instance already running, which keeps
the sets of every running instance within one round of each other across
instance boundaries. A first version re-sent the whole set at every
instance start instead, which cost about `n^2` times the set per view and
was measured before being replaced. The paper starts every instance from
the complete graph; both modes are kept so that the effect is measured. It
is a gain over Dolev-Strong and a loss over WXSD, where a Byzantine leader
accused in LearnOrExpose is distrusted from the start of its own broadcast,
which then runs until an honest epoch leader instead of delivering the
leader's vector (see the README).

With `share_disclosures`, disclosures travel at the run level instead of
inside each LearnOrExpose instance; decision 12 below explains why and why
it is safe.

Sub-machines get their own context: they record signature work into it and
also call `decided`, which must not count as the compiler's decision, so
the compiler absorbs their counters into its own metrics every round.

## The baseline

`Parallel` (`polaris-proto/src/parallel.rs`) runs `n` instances of a
broadcast side by side, node `i` the sender of instance `i` with its input,
all started at round 0, and outputs the vector of what they delivered once
every instance has. It takes the same broadcast factory as the compiler,
so `n` parallel Dolev-Strong and `n` parallel WXSD are the two baselines
the paper compares against, on the same drivers and metrics as the
compiler.

## Decisions

Each of these is a choice the paper leaves open or that differs from its
printed text. They are settled; changing one means revisiting the tests
that record it.

1. **The pruning rule counts closed neighborhoods.** The rule is applied as
   `|N[a] inter N[b]| < n - t`, where `N[.]` includes the node itself.
   Algorithm 3 is printed with open neighborhoods. With exactly `n - t`
   honest nodes and the adversary accusing all of them, two honest nodes
   share only `n - t - 2` other neighbors, so the open rule prunes the
   honest clique itself and an honest node can be exposed; the test
   `open_rule_breaks_the_honest_clique` records this, and
   `printed_rule_exposes_an_honest_node` (tests/attacks.rs) shows every
   honest verifier but the exposed node accepting such a vector. With closed
   neighborhoods the honest clique (size at least `n - t`) always survives.
   The proof of Claim 2 uses only `N[v_i] inter N[v_{i+1}]` being contained
   in `D_i union D_{i+1}`, so the diameter bound `ceil(2n / (n - t))` is
   unchanged.
2. **Every node runs all `R` rounds of LearnOrExpose and keeps forwarding.**
   Algorithm 2 lets a non-leader return early. Running to the end keeps
   termination simultaneous, which the broadcast's submission precondition
   needs, and keeps the "one round of lag" invariant of the proof.
3. **Every honest node computes the LearnOrExpose output,** not only the
   leader, so that transferability can be tested (any honest node's proof
   verifies at any other). The compiler will submit only the leader's.
4. **Accusations are scoped to the run, not to the view.** Under static
   corruption an honest accusation stays valid for the whole run, which is
   what lets `share_accusations` carry them across views and into the WXSD
   trust graph.
5. **A node's own accusations enter its accusation set when it signs them,**
   not a round later when they echo back. Same graph, one round earlier,
   and nothing is re-forwarded.
6. **Views are spaced `c = R` rounds apart by default**, so that at most one
   LearnOrExpose instance is running at a time; `CompilerConfig` makes `c`
   a parameter so that denser pipelining can be measured, and `c = 0` makes
   the views sequential: the next starts only once the previous broadcast
   has delivered without a decision at every honest node. Over
   Dolev-Strong that is the round after delivery; WXSD's honest nodes may
   terminate a round apart, all on the commits of the same epoch and at the
   latest in the epoch after it, so the next view starts when that epoch
   ends (`Broadcast::settled_round`). Starting right after the local
   delivery let honest nodes drift apart and disagree. Pipelining is the
   paper's design and
   buys a view of latency per Byzantine leader; the measured price is every
   view started in vain, about 2.5 times the bytes at 10 KB inputs when the
   first leader is honest (see the README).
7. **Every view's LearnOrExpose starts from all the disclosures the node
   holds**, including those learned in earlier views, rather than from the
   round 0 candidates only. The input vector stays `VerifyVec_in`-valid, so
   nothing in the proofs changes; a party whose disclosure was slow is
   simply resolved from the start of later views.
8. **Dolev-Strong carries the value in every message** and signs
   `instance || H(value)`. A digest-only chain would be smaller, but a
   Byzantine sender can show the value to a single honest node, who then has
   to carry it to the others; signing the digest keeps the signature cost
   independent of the value's length, which matters once the value is a
   whole vector. A node keeps at most two values, enough to decide bottom
   and to make every other honest node see two as well.
9. **WXSD details.** Values instead of bits: votes and evidence carry the
   digest of `instance || value`, only proposals carry the value, and a
   node only ever accepts evidence for a value it holds (evidence valid at
   `u` contains `u`'s own vote for it). A leader without evidence proposes
   the bottom value where the paper proposes a random bit, so a Byzantine
   sender ends in bottom and the compiler skips the view. Each phase has a
   settling round after its `d` check rounds, so that forwards and
   distrusts of round `d` reach everyone before the next phase's messages
   are formed; this is what keeps "the leader is still in the graph" and
   "evidence valid at the committer" consistent between honest nodes. The
   freshness a proposal's evidence is checked against is the evidence a
   node had seen one round before the end of the previous Commit phase, so
   that an honest leader's knowledge always covers it: a node that accepts
   evidence in round `r` has forwarded it, and the leader holds it by
   `r + 1`. The diameter bound is `d = ceil(2n / (n - t))` from
   LearnOrExpose, slightly above the paper's `ceil(n/h) + floor(n/h) - 1`,
   which only adds check rounds. An instance also has an epoch budget,
   `max_epochs` (64), which the paper's protocol does not: a node that
   ends epoch 64 without terminating decides bottom and logs an error. An
   epoch leader is honest with probability at least `1/4` at `t <= 3n/4`,
   so the budget runs out with probability about `(3/4)^64`, or `10^-8`,
   per instance. The budget check comes after the termination check of
   the same round, so a node could decide bottom in the round a peer
   terminates on a value, which is as unlikely. The error line in a run's
   log is the sign that its result is not the paper's.
10. **The naive broadcast stays in the tree.** It is a two-round broadcast
    with validity but without agreement (a Byzantine sender and one
    Byzantine forwarder split the honest nodes; see
    `naive_broadcast_breaks_agreement`). It is the simplest machine behind
    the `Broadcast` interface, so the compiler and the drivers could be
    tested before Dolev-Strong and WXSD existed, and it gives the tests a
    broadcast that is known to fail.
11. **Messages of a round are delivered in sender-id order** by both
    drivers, and a node's own `Dest::All` messages are in its own inbox.
    Protocol logic must not depend on arrival order, which the
    order-independent transcript fingerprints enforce.

12. **Each disclosure crosses the network once per run, not once per view**
    (`share_disclosures`, off by default so the printed protocol stays
    measurable).

    *The cost it removes.* In the paper, every LearnOrExpose instance opens
    by sending every disclosure the node holds to everyone (lines 3 to 5).
    The disclosures are signed in round 0 and never change, so with `R`
    views in flight, the same `n` inputs cross the network up to `R` times,
    `n^2 L` bytes per node and view for inputs of `L` bytes. That is most of
    what pipelined views cost over sequential ones (see the input size
    table in the README).

    *The change.* The compiler holds every disclosure the node knows
    (`known`) and the set of senders whose disclosure the node has already
    sent to everyone (`sent`; its own from round 0). A disclosure received
    in any message is verified once at the run level, added to `known`,
    handed to every running LearnOrExpose instance in the same round
    (`absorb_disclosures`, before the instances run their round), and
    forwarded to everyone if it is not in `sent`. An instance's opening
    messages and forwards go through the compiler, which drops the
    disclosures already in `sent`. Instances no longer receive disclosures
    themselves.

    *Why the proofs still hold.* LearnOrExpose needs one thing from its
    disclosure messages: if an honest node holds a disclosure, every honest
    node holds it within one round, in the same instance. Without the
    change, an honest node `p` sends it in the instance's opening round,
    and every honest `q` has it at the end of that round. With the change,
    `p` skips it only if it already sent it to everyone in an earlier
    round. That message reached every honest `q` one round later, and `q`
    put it into `known` and into every instance running then. An instance
    started after that starts from `known`, so `q` holds it from the
    instance's first round, which is no later than before. One case needs
    care: `q` must hand a received disclosure to all its instances before
    any of them runs the round. Otherwise an instance that ran first would
    see the party unresolved for one more round and could accuse an honest
    neighbor. So the compiler takes the disclosures out of every inbox
    first. Nothing else changes: the instances' inputs stay
    `VerifyVec_in`-valid, and accusations, proofs, broadcasts and the
    ordered scan are untouched.

    *What it measures.* The same seed decides the same vector in the same
    view and round with and without it (`shared_disclosures_decide_the_same`,
    and every randomized sweep runs both). At n = 16, t = 8, without
    Byzantine nodes and with 10 KB inputs, a node sends 7.9 MB instead of
    13.4 MB over Dolev-Strong and 11.2 MB instead of 19.3 MB over WXSD with
    aggregated evidence, about 41 % less. Sequential views still send less
    (5.4 and 5.7 MB). What remains is the leader's vector in every view
    whose broadcast starts before the decision, and only a different
    broadcast payload, such as digests of known entries, would remove it.
    Under the omission adversary at n = 32, t = 16, with short inputs, the
    saving is 9 to 21 % for the same decision round.

13. **The network runner holds a round's traffic once.** This is where the
    memory of n parallel WXSD went, and how much of it is the protocol's.

    *What happened.* On the 16-core Hetzner server (one process per node,
    every node honest, aggregated evidence), n parallel WXSD at n = 64 did
    not complete: the out-of-memory killer took 23 of the 64 processes. The
    other 41 decided the same vector in round 10, as they must with fewer
    than t crashes, but 2.2 million messages arrived late, so the run is no
    measure of time. Their peak memory was 277 MB at the median and
    1,705 MB at most, against 44 MB at n = 32.

    *What the protocol keeps.* Each instance holds, for the current and the
    previous epoch, the first proposal, the n votes and the n commits it has
    seen, the digests of what it has verified or forwarded, and its trust
    graph; older epochs are dropped (`Wxsd::end_round`). With aggregated
    evidence a commit carries one multi-signature, so a node keeps O(n^2)
    small records over its n instances, under 1 MB at n = 32 in the heap
    profile below. With the paper's evidence a commit carries n votes, and
    that becomes O(n^3).

    *What the protocol sends.* TrustCast has every node forward every signed
    message to everyone. In the round after the votes and in the round
    after the commits, each node therefore receives n copies of every
    instance's n messages: n^3 messages, 262,144 at n = 64, 40 MB on the
    wire per node and round. That is the communication of n broadcasts that
    each forward everything, and it is inherent to the baseline.

    *What the runner kept.* A heap profile of one node at n = 32 (valgrind's
    massif, 20 s rounds so that the profiled node keeps up) peaks at
    31.9 MB in the commit round: the decoded inbox (9.4 MB), a second copy
    of it in the per-instance inboxes of `Parallel` (10.7 MB), the encoded
    payloads still held next to them (5.1 MB), and the transcript (5.8 MB,
    44 bytes per received message). The sending side did not reach that
    peak, but it cloned every payload once per peer and encoded every
    peer's frame separately, three times the round's outgoing traffic,
    which then waited in one unbounded queue per peer: a node that fell
    behind kept a full copy of each round for each peer. The protocol needs
    none of these copies.

    *The changes.* (a) Honest machines send every message to all, so every
    peer's frame is the same: it is encoded once and shared by the
    per-peer writers, and a frame is built separately only for a peer that
    gets messages of its own (`Transport::send_round`). (b) A message is
    decoded as soon as it arrives, so its encoded form is freed at once,
    and the inbox is put in sender order in place, by a stable counting
    placement: a stable sort of the decoded messages allocates a buffer of
    up to half the inbox. (c) `Parallel` hands each instance its messages
    of the round's inbox instead of copying the inbox into n inboxes. (d)
    The transcript file is written line by line rather than
    built as one string first. Nothing changes on the wire; the machines
    see the same inboxes in the same order, and the tests that compare
    every network inbox with the simulator's still pass.

    *What it measures.* At n = 32 the heap peak goes from 31.9 to 17.8 MB.
    At n = 48 on a 2-core, 7 GB machine (30 s rounds, so that two cores
    keep up), the previous runner needed 142 MB per process at the median
    and the out-of-memory killer took 5 of the 48 processes; now each needs
    91 MB, and all 48 decide the same vector in round 10 with no late
    message. Rounds, bytes and outputs are unchanged.

    At n = 64, on a server with 16 dedicated cores (Hetzner CCX43), n
    parallel WXSD now completes in every run, all 64 processes deciding the
    same vector, with 162 to 163 MB per process on average and no late
    message at its minimum round of 3000 ms (decision 15). On a 48-core
    server (four Xeon E7-4830 v3) it needs 149 to 152 MB at 1500 ms.

    *What stays.* The decoded inbox of a forwarding round, n^3 messages of
    288 bytes each (75 MB at n = 64), and the transcript. The inbox is the
    price of giving a machine its whole round at once. A machine that took
    messages one at a time could drop forwarded duplicates as they arrive
    and keep n^2 of them, but every protocol here, and the simulator, is
    written against whole-round inboxes, and the baseline should run on
    the same driver as the compiler. (The simulator's inboxes are the
    subject of decision 19.)

14. **Worker threads per node.** `worker_threads` in a node's config
    (`--worker-threads` for `genconfig` and `local`; `worker_threads` in an
    experiment file, where `"auto"` means the host's cores divided by the
    nodes on that host, at least 1) sets the worker threads of the node's
    tokio runtime. Without it the runtime starts one per core, as before.

    *Why it is a choice.* A node's round machine runs on one task; the
    other tasks read and write its sockets. Nodes on the same host each
    start one worker per core: on the 16-core Hetzner server, 64 nodes
    started 1,024. Workers beyond the cores cannot make a round faster.
    Idle ones spin while they look for work before they park, and the
    allocator gives threads their own arenas, so they cost CPU time and
    memory that the protocol does not use. On that server, CPU time per
    process was 1.6 to 2.4 times that of the 2-core runs for the same
    rounds, bytes and signatures, while signature verification itself
    took less time in all but the smallest Dolev-Strong runs.

    *What it measures.* On the 2-core machine, at n = 32 with 2.5 s rounds,
    two runs each with one, two (the default there) and sixteen workers per
    node: memory per process follows the thread count, 28, 31 and 33 to
    34 MB for n parallel WXSD; its CPU time stays within 7 % (436 to
    467 ms) and its time past the round schedule within 1.7 to 1.9 s.
    Polaris over WXSD decides about 220 ms past its round with one worker
    against 176 to 191 ms with more, since one thread then reads the
    sockets and runs the machine in turn.

    On a 16-core server (Hetzner CPX62, shared vCPUs), `eval/threads.toml`
    compares the default, 16 workers per node, with `"auto"`, which gives 1
    to each of the 32 nodes: three runs each at n = 32 with 500 ms rounds.
    Polaris over WXSD spends 194 ms of CPU per process with one worker
    against 220 ms with 16, decides 53 to 65 ms past its round against 60
    to 64 ms, and uses 15 MB either way. n parallel WXSD spends 854 against
    880 ms of CPU and needs 25 against 28 MB at the median. That baseline
    does not keep up with 500 ms rounds on this server with either setting
    (over 120,000 late messages per run, decisions 420 to 470 ms past the
    round): its signature checks alone took 1.4 to 1.8 times as long as on
    the CPX62 of the README's runs, which shows how much shared cores vary
    from one server to the next.

    *The choice.* Network runs with several nodes on a host use `"auto"`
    (`eval/hosts.toml`): each node gets its share of the cores, about what
    it would have on a machine of its own, and its memory and CPU time no
    longer grow with the host's core count. On the 16-core server it is as
    fast as the default or faster, with less CPU time and memory. The value
    is part of every result: each node writes the worker count its runtime
    had into its output file, `run.json` records what the harness asked for,
    and `summary.csv` has a column for it.

15. **Round length: 500 ms where it is sustained, the measured minimum
    where it is not.**

    *Why.* A network run measures the protocol only if it is synchronous. A
    late message means that a round was shorter than a node needed to
    receive and process it, and the protocol then runs outside its model.
    One round length for every construction does not work: 500 ms is too
    short for n parallel WXSD at n = 64 on one server, whose heaviest rounds
    bring every node n^3 forwarded messages, and a length long enough for it
    would hide how cheap the compiler's rounds are. So every construction
    runs at 500 ms where it keeps up with it, and at its measured minimum
    where it does not, and every row of the network table gives its round
    length.

    *Sustained* means zero late messages in every repetition, every process
    exiting normally and all of them deciding the same output. Nothing else,
    such as time past the round or CPU time, enters.

    *The search* (`eval/round_search.py`) tries 250, 500, 1000, 2000 and
    4000 ms from the shortest up and stops at the first sustained length. It
    then tries one length halfway between that one and the last length that
    failed, and the minimum is the shorter of the sustained ones. With a
    failed length below it, the minimum is thus at most 1.5 times the
    shortest length that would be sustained; when 250 ms is sustained
    already, it says only that the construction needs no more. A length
    fails at its first repetition with a late message, so a failure costs
    one run. Doubling covers a factor of 16 in five steps, and the halving
    step keeps the answer close without a longer ladder. The search runs at
    n = 64 with t = n/2 and t = 3n/4, for both constructions over both
    broadcasts, and its minimums form a table of their own.

    *The matrix* then runs every row at 500 ms or at its minimum, whichever
    is longer (`run.py --round-ms-from`). The rows at a minimum are fresh
    runs rather than the repetitions that happened to pass the search, which
    keeps the search from choosing its own best runs.

    *What it assumes.* That a sustained length stays sustained when it is
    made longer, which holds as long as the work of a round does not grow
    with its length. A minimum also belongs to its machine: on shared cores
    it moves with the neighbors (decision 14).

    *What it found.* On the CCX43 (16 dedicated vCPUs, one worker per node),
    with three runs at every sustained length: at n = 64, polaris over
    Dolev-Strong and over WXSD and n parallel Dolev-Strong sustain 250 ms
    for both values of t. That is the shortest length tried, so 250 ms
    bounds their minimum from above. n parallel WXSD has late messages at
    250, 500, 1000 and 2000 ms and none at 4000 and 3000 ms, for both values
    of t: its minimum is 3000 ms, and the shortest sustained length lies
    above 2000 ms. It is the only row of the matrix that does not run at 500
    ms.

    On a 48-core server (four Intel Xeon E7-4830 v3, 96 hardware threads,
    one worker per node at n = 64), the first three again sustain 250 ms,
    and n parallel WXSD has late messages at 250, 500 and 1000 ms and none
    at 2000 and 1500 ms: its minimum is 1500 ms. Its cores are slower (a
    node uses 1.7 to 2.2 times the CPU time of the CCX43), but there are six
    times as many hardware threads, and the baseline whose rounds are
    bounded by processing needs half the round length. The minimum of n
    parallel WXSD is a property of the machine, not of the protocol.

16. **The cost of every view is recorded.** Under attack the compiler's
    bytes go mostly to views that fail: at n = 8, t = 6 with 1 KiB inputs
    under the WXSD adversary, 98% of an honest node's bytes are outside the
    deciding view. To measure that rather than infer it, a machine may tag
    its messages (`RoundMachine::tag`); the compiler tags LearnOrExpose and
    broadcast messages with their view and leaves the round 0 disclosures
    and run-level gossip untagged. Both drivers count tagged sends per tag
    where they already encode the message, so nothing is encoded twice and
    the network numbers do not move. The compiler records when each view
    starts and how it ends: `decided`, `accepted` (a later view that was
    not needed), `bottom` or `invalid` (failed), or `unfinished` (cut off
    by the halt). The summary line of a node's metrics lists them as
    `tags`. Signature checks are not split by view: the sub-machines share
    one context. `tests/sim_matches_network.rs` checks that the simulator
    and the TCP runner report the same per-view costs.

17. **No view starts after the decision.** Algorithm 1 starts every view
    whose time comes before the node halts, including a view falling in
    the `Delta_sim` rounds between the decision and the halt (lines 20 to
    22); the compiler starts none once it has decided.

    *Why it is safe.* A view started in that window can never deliver at
    any honest node. The node that decided at round `r` halts at
    `r + Delta_sim`; every other honest node decides by `r + Delta_sim`,
    since the deciding broadcast terminates within `Delta_sim` rounds at
    all of them, and halts by `r + 2 Delta_sim`; the view's LearnOrExpose
    alone takes `R = d + 1 >= 3` rounds. With `Delta_sim <= 1`, nothing
    the view sends reaches a broadcast, so decisions, outputs and halting
    rounds are the same as under the paper's rule.

    *What it saves.* The view's opening round of LearnOrExpose, every
    disclosure the node holds to everyone, `n^2 L` bytes per node (4 MB at
    `n = 64` with 1 KiB inputs), in the runs where a view start falls in
    the window. Over Dolev-Strong (`Delta_sim = 0`) there is no window;
    with sequential views no view starts after a decision anyway; with
    shared disclosures the opening sends nothing new. Over WXSD with
    `c = R`, an epoch is `3R` rounds, every view starts at a round that is
    1 modulo `R`, and a broadcast that terminates `j` rounds into its
    Commit phase does so at a round that is `1 + j` modulo `R`, so the
    round after the decision is a view start only when `j = R - 1`: the
    deciding broadcast terminated in the last round of its epoch (or of
    the following Propose phase, on commits that arrived late). That never
    happens in an all-honest run, which terminates in the first Commit
    round, and rarely under attack. Other spacings, such as the `c = R / 2`
    of the tests, hit the window more often.

18. **The simulator checks each distinct signature once per round.** On the
    network every node verifies what it receives; in the simulator all `n`
    nodes live in one process and verify the same signatures on the same
    bytes, the Byzantine nodes included, since the protocol adversaries run
    the honest machine inside. Profiled at `n = 16, t = 12` under the WXSD
    adversary, n parallel WXSD spent 94% of its time verifying, 85% of that
    on the Byzantine side.

    *The change.* `polaris_crypto::memo` is a table of verification results
    keyed by a digest of everything a check depends on: the public keys, the
    domain tag, the run id, the body and the signature, so a hit is the
    result the check would compute. `ed25519::verify` and `verify_batch`,
    `bls::Public::verify`, `MultiSig::verify` and `MultiSig::aggregate` look
    it up when it is on. `polaris sim` turns it on (`--no-memo` does not).
    The table lives for the run: most of the redundancy is the `n`
    recipients of one message checking it in the same round, but a message
    forwarded reaches other nodes a round later, and commit evidence comes
    back in the next epoch's proposal, which a table emptied every round
    checked again; the driver empties it only past `MEMO_LIMIT` results
    (4M, a few hundred megabytes). A batch verification excludes the items
    whose result is known and records the rest; nothing is ever inferred
    from one check about another (an aggregate that passes says nothing
    about its parts alone).

    *What it keeps.* Rounds, messages, bytes, outputs, tags and the counts
    of checks: a hit is counted as a check by the caller, as before. What
    changes is the time a simulator run reports for verification
    (`sig_verify_ns`), which now measures lookups; it was never a
    measurement there. The network runner does not use the table.
    `eval/compare_sims.py` runs a reference binary and the new one over
    every protocol, broadcast and adversary at `n = 6` and `8` and diffs
    every file they write apart from that time; `tests/sim_matches_network.rs`
    still compares the simulator with the TCP runner.

    *What it measures.* The profiled run goes from 133 s to 34 s on a 2-core
    machine with a table emptied every round, and to 14 s with the table
    kept; at `n = 32, t = 24`, keeping it takes the run from 160 s to 96 s.
    What is left is one pairing per BLS group that differs from node to
    node: `check_bls_votes` aggregates the votes a node has not verified
    yet, and that set depends on which late votes reached the node, so
    those aggregates miss; the fallback checks of single parts, the
    accusation aggregates and the commit evidence hit.

19. **The simulator keeps each message once.** This is where the memory of
    n parallel WXSD under attack went.

    *What happened.* The driver delivered a message by cloning it into
    every recipient's inbox, `n` copies of a message sent to all. In the
    round after a TrustCast round in which nodes distrust voters (those
    whose vote they miss, held back or with a bad BLS part, about two
    thirds of the Byzantine ones), every node forwards the `n t'`
    accusations it received per instance, `t'` the voters distrusted, and
    the inboxes of the next round hold `n^4 t'` entries. An entry is the
    `WxsdMsg` enum, 288 bytes whatever the variant, against about 100 on
    the wire for an accusation. At `n = 32, t = 24` that round held 19.3M
    entries, 5.6 GB; the formula gives 151 of the 199 MB measured at
    `n = 16, t = 12`, and 101, 130 and 155 GB at `n = 64` for `t = 32, 40`
    and `48`, against the 115, 145 and 170 GB observed on the 48-core
    server.

    *The change.* `end_round` and `Adversary::act` take the inbox as
    `&[(NodeId, &Msg)]`. The simulator keeps the round's messages as the
    senders' outboxes, each with its encoded length, and builds every
    node's inbox as a view of them just before the node runs: references
    to the messages addressed to it, by sender in id order and in the
    order each sender produced them, the order the old inboxes had. The
    bytes received are the sum of the recorded lengths, so nothing is
    encoded twice. The machines read the inbox and clone what they keep
    or forward, which they already did; `Parallel` hands each instance
    the references to its messages. The network runner builds the same
    view of the messages it decoded.

    *What it keeps.* Every result: `eval/compare_sims.py` finds no
    difference against the reference binary, and the simulator still
    matches the TCP runner.

    *What it measures.* On a 2-core machine, the profiled run at `n = 16`,
    `t = 12` peaks at 34 MB instead of 199 MB, and `n = 32, t = 24`, which
    the old driver could not finish within 7 GB, runs in 244 s with a
    peak of 413 MB. What is left is one copy of each message sent in a
    round, `n^3 t'` entries, 2.4 GB at `n = 64, t = 48`, plus one view of
    16 bytes per entry for each node being run.

20. **A round's nodes can run on several threads.** Within a round the
    nodes are independent: an honest node reads its view of the round's
    messages and writes its own outbox and metrics, and an adversary does
    the same with the honest outboxes in view. `Simulator::with_threads(k)`
    (`polaris sim --threads k`, `threads` in an experiment file) deals the
    nodes round robin to `k` scoped threads, honest nodes first, then the
    adversaries, and merges the outboxes by node id, so a run gives the
    same results for every `k`; one thread is the default. The memo is
    shared between the threads behind sharded locks. `tests/sim_threads.rs`
    runs the same seeds with one, three and `n` threads and with the memo
    on and off and compares every metric, tag and output. The speedup
    depends on the balance of the nodes' work and on the cores free for
    the run; the campaign's largest runs, which fit only two at a time
    before decision 19, are the ones to measure it on.

21. **The simulator scales past n = 64.** The scaling campaign runs the
    compiler at `n = 128, 256` and `512`, where the simulator of decision
    19 did not fit: profiled at `n = 64, t = 48`, a compiler run under the
    WXSD adversary took 92 s and 1.0 GB, under the mixed adversary 16 s
    and 1.2 GB for 30 rounds, and both grew about as `n^3`.

    *What happened.* Memory went four ways. A node's view of a round held
    every copy of a message addressed to it, about `n` per message, and
    the round's outboxes held every copy as a full message, the mixed
    adversary's selective nodes having cloned each broadcast once per
    recipient. Every instance of every node kept the signatures of its
    accusation set, `n^2` of them, and the digests of every message it had
    checked or forwarded. Every node kept its own copy of every value, in
    proposals, disclosures and accepted vectors, and every epoch's slots
    for `n` votes and commits whether they arrived or not. Time went to
    the same copies, to one BLS pairing per node for every vote part the
    chaos adversary corrupts, to the trust graph rebuilt every round, to a
    breadth-first search per missing sender per TrustCast check, to the
    proposal's value hashed again every round, to signing the same
    accusation in every instance, and to re-verifying evidence already
    rejected.

    *The change.* A view holds each distinct message once, the first copy
    in delivery order, while the received counters see every copy; no
    machine or adversary reads who forwarded a message, every one drops a
    message it already holds, and the first copy keeps its place, so the
    machines do the same with or without the copies (`--every-copy`
    delivers them all). The driver keeps a round's distinct messages in a
    pool keyed by digest, a sender's outbox as eight bytes per copy, and
    the first copy sent to all of each message once for every recipient,
    so a view costs the distinct messages rather than the copies. A
    message to some of the nodes carries the set (`Dest::Set`). An
    accusation set is `n` bits per target; the keyring holds each verified
    accusation signature once, a BLS signature being unique per key and
    message, and verifies a known pair by comparison. Values are shared
    (`Arc<[u8]>`, the wire format unchanged) and an accepted vector takes
    the node's copies; an epoch's slots are boxed; the digests of checked
    messages and of rejected evidence go with their epoch. The graph is
    rebuilt when accusations or removals change it, a TrustCast check
    searches from all missing senders at once with set operations, the
    proposal's digest is computed once, a node signs each accusation once
    per run, and vote parts the process has checked stay out of a batch,
    so one bad part costs one pairing per process.

    *What it keeps.* Every result but the counts of signature checks:
    `eval/compare_sims.py` finds no difference against the reference
    binary in anything else it writes, `tests/sim_threads.rs` compares a
    run with every copy delivered, and the simulator still matches the
    TCP runner. A simulator run's count of checks now depends on what the
    process had already checked, as its time for them did since decision
    18, so `compare_sims.py` ignores both; the network runner counts as
    before.

    *What it measures.* On a 2-core machine, `n = 64, t = 48` under the
    WXSD adversary (291 rounds) goes from 92 s and 1.0 GB to 53 s and
    161 MB, under the mixed adversary (30 rounds) from 16 s and 1.2 GB to
    1.3 s and 27 MB; `n = 128, t = 96` takes 70 s and 295 MB (165 rounds)
    under the WXSD adversary and 6.4 s and 138 MB under the mixed one.
    What is left is the protocol's own work per node and round, which is
    what the campaign measures.

22. **The simulator keeps no list of a round's copies.** Sequential runs
    under the WXSD adversary at `t = 3n/4` peaked at 17, 57 and 286 MB for
    `n = 64, 128, 256`: a factor 3.4, then 5.0, for a simulator whose
    state was meant to grow as `n^2`.

    *What happened.* A heap profile of the three runs has two allocations
    that grow eightfold per doubling, 66% of the peak at `n = 256`
    together. One is the outboxes of decision 21, eight bytes per copy.
    The other is the list of honest sends an adversary is shown, sixteen
    bytes per honest copy. In the round where every node forwards the
    accusations of a view, about `n^2` of them under this adversary, both
    hold `n^3` entries. Every Byzantine node also read the whole list of
    honest sends every round, `t (n - t) n^2` reads in that round.

    *The change.* Nobody reads the copies one by one. A view needs each
    distinct message at the place of its first copy, and the counters
    need how many copies and bytes were sent. So a copy sent to all is
    counted for its sender as the outbox is interned, and its place in
    the delivery order, sender then position, is compared with the
    earliest one its message has in the pool; the pool's entry is read
    once per copy and written a few times a round, since the places a
    thread hands it only grow. A sender's list holds only the messages it
    sent to some of the nodes. The delivery order of a round is the
    pool's distinct messages sorted by first copy. An adversary is shown
    each distinct honest message once, at its first honest copy, as a
    view shows it; the two adversaries that read the honest sends keep
    the first signed message of an instance or its longest chain, which
    later copies cannot change. With `--every-copy` the outboxes are kept
    whole and the adversaries see every honest copy, as before.

    *What it keeps.* Every result: `eval/compare_sims.py` finds no
    difference against the binary before the change, with one thread or
    three and with every copy delivered.

    *What it measures.* On a 2-core machine under the WXSD adversary, a
    sequential run at `n = 256, t = 192` (145 rounds) goes from 286 MB
    and 61 s to 128 MB and 58 s, one at `n = 512, t = 384` (424 rounds)
    from 1.8 GB and 740 s to 668 MB and 655 s, and a pipelined run at
    `n = 256, t = 192` (82 rounds) from 694 MB and 238 s to 522 MB and
    212 s. What a round costs now is its distinct messages and one
    outbox per thread, both `n^2`; a pipelined run also keeps the state
    of every view in flight at every node, which is most of what is left
    there.

23. **What a node sends is counted by kind of message.** The input-size
    campaign gives the copies of an input a node sends, 15 to 66 `n^2`
    for the pipelined compiler under the WXSD adversary against about
    2 `n^2` for `n` parallel WXSD, but not the messages they travel in. A
    machine may name the kinds of message it sends
    (`RoundMachine::kind`): the compiler has `disclose` for the round 0
    disclosures and the shared ones, `accuse` for the shared accusations,
    `loe-disclose` and `loe-accuse` for LearnOrExpose, and the
    broadcast's own names, for WXSD `bb-propose`, `bb-vote`, `bb-commit`,
    `bb-accuse` and `bb-equivocation`; the baseline has the broadcast's.
    Both drivers count the sends of each kind where they count the tagged
    ones (decision 16), and the summary line of a node's metrics lists
    them as `kinds`. Every message of the compiler and of the baseline
    has a kind, so the kinds add up to the node's totals, which
    `claims.py` checks on every run that records them. A run sends the
    same messages at every input size, so two sizes on the same seeds
    split each kind into its bytes that do not depend on the inputs and
    the copies of an input it carries (`eval/kinds.toml`, printed by
    `eval/tables.py`).
24. **The baseline can share one election.** Each WXSD instance draws the
    leaders of its epochs after the first from a PRF on the instance and
    the epoch, so the `n` instances of the baseline have independent
    leaders, and the baseline ends only when the slowest of `n` instances
    has met an honest leader: the expected decision round grows with `n`,
    as the paper's analysis of `n` parallel WXSD assumes. WXSD's static
    election keys the PRF on the epoch alone. With `shared_election`
    (`--shared-election`, `parallel` over WXSD only; the command line
    refuses it elsewhere) the instances do the same, so every epoch after
    the first has one leader for all of them; epoch 1 keeps each
    instance's sender. Theorem 5.15 of the WXSD paper, that an epoch with
    an honest leader ends the instance by one round after the epoch,
    applies to each instance, so the first such epoch ends all of them:
    with `T` the epoch length and `p = (n - t) / n`, a decision by round
    `T (1 + G) + 1` with `G` geometric of mean `1 / p`, which does not
    depend on `n`. Under the WXSD adversary, whose leaders fail their
    epochs, the runs decide at the start of that epoch's Commit phase or
    one round later, round `T (G + 2/3)`, of mean `T (1/p + 2/3)`. The
    switch is off by default, so every earlier result stands; `claims.py`
    checks the bound on every run that uses it (`eval/election.toml`).

## Testing

- Unit and property tests per crate (`cargo test --workspace`).
- A fixed adversary suite for LearnOrExpose
  (`crates/polaris-proto/tests/learn_or_expose.rs`): silent nodes, a
  disclosure withheld from all but one node, a late disclosure to a single
  node, Byzantine nodes accusing every honest node every round, floods of
  forged accusations, a node that never forwards, and a Byzantine leader
  trying five kinds of forged vectors. Under all of them every honest node
  outputs at round `R`, no honest input is missing or altered, every honest
  output is accepted by every honest verifier, forgeries are rejected
  everywhere, and no honest node ever accuses an honest node.
- A randomized sweep (`crates/polaris-proto/tests/robustness.rs`) that
  draws the Byzantine set and each Byzantine node's behavior from a seed,
  so every failure is reproducible from `(n, t, seed)`. The full sweep, from
  `(8, 4)` to `(64, 48)` with 25 seeds each, passes; the largest proof seen
  was under 4 KB at `n = 64`.
- Dolev-Strong (`crates/polaris-proto/tests/dolev_strong.rs`): the scripted
  attack that breaks the naive broadcast, chains of `t` Byzantine signatures
  shown to one node, short and forged chains, and a randomized rushing
  adversary that extends every chain it sees, fabricates chains on fresh
  values and forges links, over `(n, t)` up to `(10, 7)` with 40 seeds each.
  Agreement holds every time and validity whenever the sender is honest.
- WXSD (`crates/polaris-proto/tests/wxsd.rs`), every test in both evidence
  modes: with a shared election two instances have their own senders as
  leaders of epoch 1 and the same leaders after; the honest sender decides
  in the first epoch at the predicted round; a silent sender gives bottom
  at the first honest leader with simultaneous termination; an
  equivocating sender is removed everywhere; a proposal withheld from one
  node reaches it by forwarding; fabricated evidence (Byzantine votes only)
  and forged commits are rejected and their authors distrusted; random
  silent or selective Byzantine sets up to `(10, 8)`: agreement, validity,
  termination within one round, commit no later than the first honest
  leader.
- The compiler (`crates/polaris-proto/tests/compiler.rs`): all honest
  decide in view 1 at the expected round and halt at once; silent Byzantine
  leaders are skipped and exposed, with sequential views one full view
  later each; a Byzantine leader submitting a vector
  that drops an honest entry, or two valid vectors to two halves, is
  skipped; the view budget stops the run; and random Byzantine sets that are
  silent or deliver to random subsets, with `c = R`, `c = R / 2` and
  sequential views, with and without shared accusations, over
  `(n, t)` up to `(10, 8)`: agreement, every honest input kept, a decision
  no later than the first view with an honest leader, and simultaneous
  termination. The same over WXSD, with decision rounds one apart at most.
- The baselines (`crates/polaris-proto/tests/parallel.rs`): all honest at
  the predicted rounds over both broadcasts, with and without a shared
  election over WXSD, and the random omission adversaries: agreement on
  the whole vector, every honest input in place, termination within one
  round.
- The protocol-specific adversaries (`tests/adversaries.rs`): the
  Dolev-Strong adversary against the compiler and the baseline over
  Dolev-Strong, the WXSD adversary against both over WXSD, with and
  without aggregated evidence, against sequential views with shared
  accusations and against the baseline with a shared election: agreement
  on the whole vector and every honest input in place. With a shared
  election, under the WXSD adversary and the mixed one, the baseline
  decides by one round after the end of the first epoch past the first
  whose leader is honest, and under the WXSD adversary not before that
  epoch's Commit phase (decision 24).
- Criterion benchmarks for the signatures, the multi-signatures, key file
  loading, `MakeGraph` and accusation verification.
- The evaluation harness (`eval/`): the experiment matrix run with one
  process per node, on this host or spread over ssh hosts, for the honest
  runs and in the simulator with Byzantine
  nodes for the runs under attack (generic silent and selective nodes, and
  the Dolev-Strong and WXSD adversaries of `src/adversaries.rs`, which
  bound themselves to one reaction per instance and round), aggregated
  into tables and plots;
  `run.json` per run records the exit codes, and the aggregator checks that
  every (honest) node of a run decided the same output.
- The paper's claims against a campaign (`eval/claims.py`; README,
  "Checking the paper's claims"): per run, consistency, validity,
  decisions within `Delta_sim`, the decided view at or before the first
  honest leader's (recomputed from the seed), honest leaders' views
  accepted, Claim 1 of the proof of Theorem 5.1, the proof's latency
  bound, and the decision round against the schedule of the views, which
  gives it exactly; per cell, the election's fairness, the bound in
  expectation, and the decision round and bytes across `n`.
  `eval/claims.toml` adds the seeds the distributions need. In debug
  builds LearnOrExpose asserts the distance-growth invariant of the proof
  of its Progress: a party still unresolved in round `r` is at distance at
  least `r`.
- The round count of LearnOrExpose is a switch (`--loe-rounds`,
  `CompilerConfig::with_loe_rounds`, `LearnOrExpose::with_rounds`): the
  paper's `R` by default, or the two shorter counts the diameter of the
  pruned graph allows (`Params::diameter_bound`, `Params::layer_bound`),
  so that `eval/rounds.toml` can run the campaign with them. The view
  spacing defaults to the chosen count.
- Attacks on the proofs (README, "Attacking the proofs"): against Lemma
  6.1, a chain of cliques that exposes its hidden node at round `R - 2`,
  a Byzantine leader's edits of a valid output, and the printed rule of
  Algorithm 3 accepting an exposed honest node; against Theorem 5.1
  through the compiler, `split-disclose`, `crafting-leader` and
  `boundary-commit` (`src/adversaries.rs`, `tests/attacks.rs`,
  `eval/attacks.toml`). The sweep also runs with non-leaders returning
  early, as Algorithm 2 is printed.

## Next

The comparison of the compiler with n parallel WXSD under attack across
t = n/2, 5n/8 and 3n/4 (`eval/crossover.toml`; README, "Compiler against
n parallel WXSD under attack"), experiments on real hosts (the launcher, a
host check and the experiment file are in place; docs/multihost.md), the
Monte Carlo baseline (candidates in docs/montecarlo.md), and a long soak
of the complete system. The comparison with
honest-majority protocols (`eval/honest_majority.py`, Apollo and Sync
HotStuff from the Apollo artefact) runs on loopback only. The improvements (accusations shared across
views and with the WXSD trust graph, aggregated vote evidence, sequential
views) are in and measured.
