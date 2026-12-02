//! The lockstep driver.
//!
//! One round: honest nodes get their inbox and produce their sends for the
//! next round; adversaries then act with those sends in view (rushing);
//! every message is delivered into the recipient's inbox for the next round,
//! in sender-id order, each sender's messages in the order it produced them.
//! Nothing is lost or delayed: synchrony holds exactly, so an honest node's
//! behavior depends only on the inputs and the adversary, and two runs with
//! the same inputs give the same transcript.
//!
//! A round's distinct messages are kept once, in a pool keyed by the digest
//! of their bytes, and a sender's outbox is a list of destinations and pool
//! indices; a recipient's inbox is a view of them, references to the
//! messages addressed to it in delivery order. In a forwarding round every
//! node sends the same messages to everyone, so a round of n parallel WXSD
//! or of the compiler under attack holds `n^3` to `n^4` copies of `n^2`
//! distinct messages; the copies cost eight bytes each here.
//!
//! By default a view holds each distinct message once, the first copy in
//! delivery order, while the received counters see every copy. In a
//! TrustCast round or an accusation wave every node forwards the same
//! message to everyone, so a node receives each distinct message about `n`
//! times; no machine or adversary reads who forwarded a message, every one
//! drops a message it already holds, and the first copy keeps its place in
//! the order, so what the machines do is the same with or without the
//! copies (`tests/sim_threads.rs` checks it). Only the count of signature
//! checks drops with them, duplicates being memo hits. Such a view costs
//! the distinct messages, not the copies: the first copy sent to all of
//! each message is the same for every recipient and found once per round,
//! and of the messages sent to some nodes only the copies that come
//! before it are looked at per recipient. `with_distinct(false)` delivers
//! every copy, as the network does, and reads them all.
//!
//! Every node checks the same signatures on the same bytes, so when the
//! process has the verification memo on ([`polaris_crypto::memo`], turned
//! on by `polaris sim`), the first node to check a signature does the work
//! for all of them; the driver empties the memo once it holds more than
//! [`MEMO_LIMIT`] results, which keeps it under a few hundred megabytes.
//!
//! Within a round the nodes are independent: every honest node reads its
//! view and writes its own outbox, and every adversary does the same with
//! the honest outboxes in view. With `with_threads(k)`, the honest nodes are
//! dealt round robin to `k` threads and run, then the adversaries; the
//! outboxes are merged by node id, so the result does not depend on `k`.

use std::collections::HashMap;
use std::hash::BuildHasherDefault;
use std::sync::Mutex;

use polaris_core::{
    Ctx, Dest, Metrics, NodeId, NodeSet, Outgoing, Params, Round, RoundMachine, wire,
};
use polaris_crypto::hash::Digest;
use polaris_crypto::memo::DigestHasher;

use crate::adversary::{Adversary, HonestSend};
use crate::transcript::{Entry, Transcript};

/// Results the verification memo may hold before the driver empties it.
pub const MEMO_LIMIT: usize = 1 << 22;

/// Everything a node received in one round, in sender-id order.
pub type Inbox<'a, M> = Vec<(NodeId, &'a <M as RoundMachine>::Msg)>;

pub enum Node<M: RoundMachine> {
    Honest(M),
    Byzantine(Box<dyn Adversary<M>>),
}

impl<M: RoundMachine> Node<M> {
    pub fn is_honest(&self) -> bool {
        matches!(self, Node::Honest(_))
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SimError {
    #[error("expected {expected} nodes, got {got}")]
    Count { expected: usize, got: usize },
    #[error("{byzantine} Byzantine nodes exceed t = {t}")]
    TooManyByzantine { byzantine: usize, t: usize },
    #[error("not every honest node decided within {0} rounds")]
    Stalled(u32),
}

const SHARD_BITS: u32 = 6;
const SHARDS: usize = 1 << SHARD_BITS;
const POS_BITS: u32 = 31 - SHARD_BITS;

/// A round's distinct messages, each once with its wire length, in shards
/// by digest so that the threads interning a group's outboxes rarely wait
/// on one another; frozen for reading once the group has run.
struct Pool<Msg> {
    shards: Vec<Mutex<Shard<Msg>>>,
}

struct Shard<Msg> {
    index: HashMap<Digest, u32, BuildHasherDefault<DigestHasher>>,
    msgs: Vec<(Msg, u64)>,
}

impl<Msg> Default for Shard<Msg> {
    fn default() -> Self {
        Self {
            index: HashMap::default(),
            msgs: Vec::new(),
        }
    }
}

struct Frozen<Msg> {
    shards: Vec<Shard<Msg>>,
}

/// A message's place in a round's two pools: the pool, the shard and the
/// position in it.
fn index(pool: u32, shard: usize, pos: usize) -> u32 {
    assert!(pos < 1 << POS_BITS, "too many distinct messages in a round");
    (pool << 31) | ((shard as u32) << POS_BITS) | pos as u32
}

/// By a byte the hasher does not use, so that a shard's keys spread over
/// its table.
fn shard_of(digest: &Digest) -> usize {
    usize::from(digest[31]) % SHARDS
}

impl<Msg> Pool<Msg> {
    fn new() -> Self {
        Self {
            shards: (0..SHARDS).map(|_| Mutex::new(Shard::default())).collect(),
        }
    }

    /// The index of the message with this digest, stored now if new.
    fn intern(&self, pool: u32, digest: Digest, msg: impl FnOnce() -> (Msg, u64)) -> u32 {
        let shard = shard_of(&digest);
        let mut guard = self.shards[shard].lock().expect("pool lock");
        if let Some(&i) = guard.index.get(&digest) {
            return i;
        }
        let i = index(pool, shard, guard.msgs.len());
        guard.msgs.push(msg());
        guard.index.insert(digest, i);
        i
    }

    fn freeze(self) -> Frozen<Msg> {
        Frozen {
            shards: self
                .shards
                .into_iter()
                .map(|m| m.into_inner().expect("pool lock"))
                .collect(),
        }
    }
}

impl<Msg> Frozen<Msg> {
    fn empty() -> Self {
        Self { shards: Vec::new() }
    }

    fn lookup(&self, digest: &Digest) -> Option<u32> {
        self.shards
            .get(shard_of(digest))?
            .index
            .get(digest)
            .copied()
    }

    /// A message of this pool by its index.
    fn get_own(&self, i: u32) -> &(Msg, u64) {
        let shard = ((i >> POS_BITS) & (SHARDS as u32 - 1)) as usize;
        let pos = (i & ((1 << POS_BITS) - 1)) as usize;
        &self.shards[shard].msgs[pos]
    }
}

/// The two pools of a round: the honest nodes' messages, then the
/// adversaries', which reuse the honest pool's indices for messages it
/// already holds.
struct Pools<Msg> {
    honest: Frozen<Msg>,
    byzantine: Frozen<Msg>,
    /// Where each pool's shards start in the dense numbering of the
    /// round's distinct messages.
    bases: [Vec<usize>; 2],
    total: usize,
}

impl<Msg> Pools<Msg> {
    fn new(honest: Frozen<Msg>, byzantine: Frozen<Msg>) -> Self {
        let mut total = 0;
        let bases = [&honest, &byzantine].map(|pool| {
            pool.shards
                .iter()
                .map(|shard| {
                    let base = total;
                    total += shard.msgs.len();
                    base
                })
                .collect()
        });
        Self {
            honest,
            byzantine,
            bases,
            total,
        }
    }

    fn empty() -> Self {
        Self::new(Frozen::empty(), Frozen::empty())
    }

    fn get(&self, i: u32) -> &(Msg, u64) {
        let pool = if i >> 31 == 0 {
            &self.honest
        } else {
            &self.byzantine
        };
        pool.get_own(i)
    }

    /// A message's number among the round's distinct messages.
    fn dense(&self, i: u32) -> usize {
        let shard = ((i >> POS_BITS) & (SHARDS as u32 - 1)) as usize;
        let pos = (i & ((1 << POS_BITS) - 1)) as usize;
        self.bases[(i >> 31) as usize][shard] + pos
    }
}

const TO_ALL: u32 = u32::MAX;
const TO_SET: u32 = 1 << 31;

/// A sender's messages of one round: a destination code and a pool index
/// each, with the destination sets the codes point at and the positions
/// of the messages not sent to all.
#[derive(Clone, Default)]
struct Sent {
    dests: Vec<u32>,
    msgs: Vec<u32>,
    sets: Vec<NodeSet>,
    narrow: Vec<u32>,
}

impl Sent {
    fn push(&mut self, to: Dest, msg: u32) {
        let code = match to {
            Dest::All => TO_ALL,
            Dest::One(j) => u32::from(j),
            Dest::Set(set) => {
                self.sets.push(*set);
                TO_SET | (self.sets.len() as u32 - 1)
            }
        };
        if code != TO_ALL {
            self.narrow.push(self.dests.len() as u32);
        }
        self.dests.push(code);
        self.msgs.push(msg);
    }

    fn includes(&self, code: u32, me: NodeId) -> bool {
        if code == TO_ALL {
            true
        } else if code & TO_SET == 0 {
            code == u32::from(me)
        } else {
            self.sets[(code & !TO_SET) as usize].contains(me)
        }
    }
}

/// A run of one sender's consecutive messages to the same destination
/// other than all: the Selective adversary's whole outbox, say.
struct Group {
    from: NodeId,
    code: u32,
    count: u64,
    bytes: u64,
    /// The copies that come before the first copy sent to all of their
    /// message, or whose message was never sent to all: position in the
    /// outbox, pool index, dense number. Only these can be a recipient's
    /// first copy.
    wins: Vec<(u32, u32, usize)>,
}

/// What was sent at the start of a round, as the recipients read it.
struct Delivery<Msg> {
    pools: Pools<Msg>,
    /// Every node's sends, by sender, as references into `pools`.
    sent: Vec<Sent>,
    /// The first copy sent to all of each distinct message so sent, in
    /// delivery order: sender, position in its outbox, pool index. The
    /// same for every recipient, so a distinct view starts from it.
    all_first: Vec<(NodeId, u32, u32)>,
    /// A distinct message's place in `all_first`, by dense number;
    /// `u32::MAX` for one never sent to all.
    first_at: Vec<u32>,
    /// Copies sent to all, and their bytes: what every recipient gets.
    all_msgs: u64,
    all_bytes: u64,
    /// The messages not sent to all, in delivery order.
    groups: Vec<Group>,
}

impl<Msg> Delivery<Msg> {
    fn new(pools: Pools<Msg>, sent: Vec<Sent>) -> Self {
        let mut first_at = vec![u32::MAX; pools.total];
        let mut copies = vec![0u64; pools.total];
        let mut all_first = Vec::new();
        for (s, out) in sent.iter().enumerate() {
            let from = NodeId::try_from(s).expect("n fits a NodeId");
            for (p, (&code, &m)) in out.dests.iter().zip(&out.msgs).enumerate() {
                if code != TO_ALL {
                    continue;
                }
                let d = pools.dense(m);
                copies[d] += 1;
                if first_at[d] == u32::MAX {
                    first_at[d] = all_first.len() as u32;
                    all_first.push((from, p as u32, m));
                }
            }
        }
        let all_msgs = copies.iter().sum();
        let all_bytes = all_first
            .iter()
            .map(|&(_, _, m)| copies[pools.dense(m)] * pools.get(m).1)
            .sum();
        let mut groups: Vec<Group> = Vec::new();
        for (s, out) in sent.iter().enumerate() {
            let from = NodeId::try_from(s).expect("n fits a NodeId");
            for &p in &out.narrow {
                let (code, m) = (out.dests[p as usize], out.msgs[p as usize]);
                if groups
                    .last()
                    .is_none_or(|g| g.from != from || g.code != code)
                {
                    groups.push(Group {
                        from,
                        code,
                        count: 0,
                        bytes: 0,
                        wins: Vec::new(),
                    });
                }
                let g = groups.last_mut().expect("pushed");
                g.count += 1;
                g.bytes += pools.get(m).1;
                let d = pools.dense(m);
                let before_all = match first_at[d] {
                    u32::MAX => true,
                    k => {
                        let (f, q, _) = all_first[k as usize];
                        (from, p) < (f, q)
                    }
                };
                if before_all {
                    g.wins.push((p, m, d));
                }
            }
        }
        Self {
            pools,
            sent,
            all_first,
            first_at,
            all_msgs,
            all_bytes,
            groups,
        }
    }

    fn empty(n: usize) -> Self {
        Self::new(Pools::empty(), vec![Sent::default(); n])
    }
}

pub struct Simulator<M: RoundMachine> {
    params: Params,
    nodes: Vec<Node<M>>,
    ctxs: Vec<Ctx>,
    /// What every node sent at the start of the round about to run.
    delivery: Delivery<M::Msg>,
    first_round: Round,
    round: Round,
    started: bool,
    transcript: Transcript,
    record_transcript: bool,
    threads: usize,
    distinct: bool,
}

impl<M: RoundMachine> Simulator<M> {
    /// `nodes[i]` is process `i`; at most `params.t` may be Byzantine.
    pub fn new(params: Params, run_id: u64, nodes: Vec<Node<M>>) -> Result<Self, SimError> {
        if nodes.len() != params.n {
            return Err(SimError::Count {
                expected: params.n,
                got: nodes.len(),
            });
        }
        let byzantine = nodes.iter().filter(|n| !n.is_honest()).count();
        if byzantine > params.t {
            return Err(SimError::TooManyByzantine {
                byzantine,
                t: params.t,
            });
        }
        let ctxs = (0..params.n)
            .map(|i| {
                Ctx::new(
                    NodeId::try_from(i).expect("n fits a NodeId"),
                    params,
                    run_id,
                )
            })
            .collect();
        Ok(Self {
            params,
            nodes,
            ctxs,
            delivery: Delivery::empty(params.n),
            first_round: 0,
            round: 0,
            started: false,
            transcript: Transcript::default(),
            record_transcript: true,
            threads: 1,
            distinct: true,
        })
    }

    /// Round number of the first round (default 0).
    pub fn with_first_round(mut self, r0: Round) -> Self {
        self.first_round = r0;
        self.round = r0;
        self
    }

    pub fn with_transcript(mut self, record: bool) -> Self {
        self.record_transcript = record;
        self
    }

    /// Threads that run the nodes of a round; one by default.
    pub fn with_threads(mut self, threads: usize) -> Self {
        self.threads = threads.max(1);
        self
    }

    /// Whether a node's inbox holds each distinct message once (the
    /// default) or every copy sent to it.
    pub fn with_distinct(mut self, distinct: bool) -> Self {
        self.distinct = distinct;
        self
    }

    /// The round about to be run (or being run).
    pub fn round(&self) -> Round {
        self.round
    }

    /// Runs one round and returns its number. The first call also starts
    /// every machine.
    pub fn step(&mut self) -> Round {
        if !self.started {
            self.started = true;
            let r0 = self.round;
            let honest = |_: usize, node: &mut Node<M>, ctx: &mut Ctx| match node {
                Node::Honest(m) => Some(m.start(ctx)),
                Node::Byzantine(_) => None,
            };
            let (sent, honest_pool) = Self::run_group(
                &mut self.nodes,
                &mut self.ctxs,
                self.threads,
                &mut self.transcript,
                self.record_transcript,
                None,
                r0,
                0,
                None,
                honest,
            );
            let byzantine = |_: usize, node: &mut Node<M>, ctx: &mut Ctx| match node {
                Node::Byzantine(a) => Some(a.start(ctx)),
                Node::Honest(_) => None,
            };
            let (byzantine_sent, byzantine_pool) = Self::run_group(
                &mut self.nodes,
                &mut self.ctxs,
                self.threads,
                &mut self.transcript,
                self.record_transcript,
                None,
                r0,
                1,
                Some(&honest_pool),
                byzantine,
            );
            self.keep(sent, byzantine_sent, honest_pool, byzantine_pool);
        }
        let r = self.round;
        if polaris_crypto::memo::is_enabled() {
            polaris_crypto::memo::trim(MEMO_LIMIT);
        }
        let n = self.params.n;
        let distinct = self.distinct;

        let prev = &self.delivery;
        let honest = |_: usize, node: &mut Node<M>, ctx: &mut Ctx| match node {
            Node::Honest(m) => {
                let (inbox, msgs, bytes) = view::<M>(prev, ctx.me, distinct);
                ctx.metrics.received(msgs, bytes);
                if m.is_halted() {
                    Some(Vec::new())
                } else {
                    Some(m.end_round(ctx, r, &inbox))
                }
            }
            Node::Byzantine(_) => None,
        };
        let (sent, honest_pool) = Self::run_group(
            &mut self.nodes,
            &mut self.ctxs,
            self.threads,
            &mut self.transcript,
            self.record_transcript,
            Some(r),
            r + 1,
            0,
            None,
            honest,
        );

        let pool = &honest_pool;
        let honest_sends: Vec<HonestSend<'_, M::Msg>> = sent
            .iter()
            .enumerate()
            .filter(|(i, _)| self.nodes[*i].is_honest())
            .flat_map(|(i, out)| {
                out.msgs.iter().map(move |&m| HonestSend {
                    from: NodeId::try_from(i).expect("n fits a NodeId"),
                    msg: &pool.get_own(m).0,
                })
            })
            .collect();
        let byzantine = |_: usize, node: &mut Node<M>, ctx: &mut Ctx| match node {
            Node::Byzantine(a) => {
                let (inbox, _, _) = view::<M>(prev, ctx.me, distinct);
                Some(a.act(ctx, r, &inbox, &honest_sends))
            }
            Node::Honest(_) => None,
        };
        let (byzantine_sent, byzantine_pool) = Self::run_group(
            &mut self.nodes,
            &mut self.ctxs,
            self.threads,
            &mut self.transcript,
            self.record_transcript,
            Some(r),
            r + 1,
            1,
            Some(&honest_pool),
            byzantine,
        );
        drop(honest_sends);

        debug_assert_eq!(n, sent.len());
        self.round = r + 1;
        self.keep(sent, byzantine_sent, honest_pool, byzantine_pool);
        r
    }

    /// Runs `run` on every node it applies to, on this thread or dealt to
    /// the worker threads, closes the node's metrics for `close` if given,
    /// and interns each outbox `run` returned as the node's sends of
    /// `round` into a pool numbered `pool`, reusing `prior`'s messages; the
    /// senders' metrics and transcript entries are recorded. Returns every
    /// node's sends (empty for the nodes `run` skipped) and the pool, frozen.
    #[allow(clippy::too_many_arguments)]
    fn run_group<F>(
        nodes: &mut [Node<M>],
        ctxs: &mut [Ctx],
        threads: usize,
        transcript: &mut Transcript,
        record: bool,
        close: Option<Round>,
        round: Round,
        pool: u32,
        prior: Option<&Frozen<M::Msg>>,
        run: F,
    ) -> (Vec<Sent>, Frozen<M::Msg>)
    where
        F: Fn(usize, &mut Node<M>, &mut Ctx) -> Option<Vec<Outgoing<M::Msg>>> + Sync,
    {
        let n = nodes.len();
        let shared = Pool::new();
        let shared_ref = &shared;
        let intern = |i: usize, node: &mut Node<M>, ctx: &mut Ctx| {
            let out = run(i, node, ctx)?;
            if let Some(r) = close {
                ctx.metrics.end_round(r);
            }
            Some((
                i,
                intern::<M>(shared_ref, pool, prior, ctx, round, n, record, out),
            ))
        };
        let results = run_nodes(nodes, ctxs, threads, intern);
        let mut sent = vec![Sent::default(); n];
        for (i, (out, entries)) in results {
            sent[i] = out;
            for e in entries {
                transcript.record(e);
            }
        }
        (sent, shared.freeze())
    }

    /// Makes the two groups' sends and pools the round about to run.
    fn keep(
        &mut self,
        honest: Vec<Sent>,
        byzantine: Vec<Sent>,
        honest_pool: Frozen<M::Msg>,
        byzantine_pool: Frozen<M::Msg>,
    ) {
        let mut sent = honest;
        for (i, out) in byzantine.into_iter().enumerate() {
            if !self.nodes[i].is_honest() {
                sent[i] = out;
            }
        }
        self.delivery = Delivery::new(Pools::new(honest_pool, byzantine_pool), sent);
    }

    /// Runs rounds until every honest node has an output, or `max_rounds`
    /// rounds (counted from the first round) have run.
    pub fn run_until_decided(&mut self, max_rounds: u32) -> Result<Round, SimError> {
        loop {
            if self.all_honest_decided() {
                return Ok(self.round);
            }
            if self.round - self.first_round >= max_rounds {
                return Err(SimError::Stalled(max_rounds));
            }
            self.step();
        }
    }

    pub fn all_honest_decided(&self) -> bool {
        self.nodes.iter().all(|n| match n {
            Node::Honest(m) => m.output().is_some(),
            Node::Byzantine(_) => true,
        })
    }

    pub fn honest(&self, id: NodeId) -> Option<&M> {
        match &self.nodes[usize::from(id)] {
            Node::Honest(m) => Some(m),
            Node::Byzantine(_) => None,
        }
    }

    pub fn outputs(&self) -> Vec<Option<&M::Output>> {
        self.nodes
            .iter()
            .map(|n| match n {
                Node::Honest(m) => m.output(),
                Node::Byzantine(_) => None,
            })
            .collect()
    }

    pub fn metrics(&self, id: NodeId) -> &Metrics {
        &self.ctxs[usize::from(id)].metrics
    }

    pub fn transcript(&self) -> &Transcript {
        &self.transcript
    }

    pub fn params(&self) -> Params {
        self.params
    }
}

/// Calls `run(i, node, ctx)` on every node and collects what it returns, in
/// node order: on the calling thread, or dealt round robin to `threads`
/// scoped threads. Every node is touched by one thread only, so the result
/// is the same either way.
fn run_nodes<M, F, T>(nodes: &mut [Node<M>], ctxs: &mut [Ctx], threads: usize, run: F) -> Vec<T>
where
    M: RoundMachine,
    F: Fn(usize, &mut Node<M>, &mut Ctx) -> Option<T> + Sync,
    T: Send,
{
    let mut work: Vec<(usize, &mut Node<M>, &mut Ctx)> = nodes
        .iter_mut()
        .zip(ctxs.iter_mut())
        .enumerate()
        .map(|(i, (node, ctx))| (i, node, ctx))
        .collect();
    if threads <= 1 {
        return work
            .iter_mut()
            .filter_map(|(i, node, ctx)| run(*i, node, ctx))
            .collect();
    }
    let mut dealt: Vec<Vec<(usize, &mut Node<M>, &mut Ctx)>> =
        (0..threads).map(|_| Vec::new()).collect();
    for (k, item) in work.into_iter().enumerate() {
        dealt[k % threads].push(item);
    }
    let run = &run;
    let mut results: Vec<(usize, T)> = std::thread::scope(|scope| {
        let handles: Vec<_> = dealt
            .into_iter()
            .map(|mut items| {
                scope.spawn(move || {
                    items
                        .iter_mut()
                        .filter_map(|(i, node, ctx)| run(*i, node, ctx).map(|t| (*i, t)))
                        .collect::<Vec<(usize, T)>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().expect("a node's round panicked"))
            .collect()
    });
    results.sort_by_key(|(i, _)| *i);
    results.into_iter().map(|(_, t)| t).collect()
}

/// Interns one node's outbox as its sends of `round`: every message goes
/// into `pool` (numbered `which`) unless `prior` holds it already, and the
/// sender's metrics and transcript entries are recorded.
#[allow(clippy::too_many_arguments)]
fn intern<M: RoundMachine>(
    pool: &Pool<M::Msg>,
    which: u32,
    prior: Option<&Frozen<M::Msg>>,
    ctx: &mut Ctx,
    round: Round,
    n: usize,
    record: bool,
    out: Vec<Outgoing<M::Msg>>,
) -> (Sent, Vec<Entry>) {
    let from = ctx.me;
    let mut sent = Sent::default();
    let mut entries = Vec::new();
    for o in out {
        let bytes = wire::encode(&o.msg).expect("protocol messages serialize");
        let copies = match &o.to {
            Dest::All => n as u64,
            Dest::One(_) => 1,
            Dest::Set(set) => set.count() as u64,
        };
        let len = bytes.len() as u64;
        ctx.metrics.sent(copies, len * copies);
        if let Some(tag) = M::tag(&o.msg) {
            ctx.metrics.sent_tagged(tag, copies, len * copies);
        }
        if record {
            match &o.to {
                Dest::All => {
                    for j in 0..n {
                        let to = NodeId::try_from(j).expect("fits");
                        entries.push(Entry::new(round, from, to, &bytes));
                    }
                }
                Dest::One(to) => entries.push(Entry::new(round, from, *to, &bytes)),
                Dest::Set(set) => {
                    for to in set.iter() {
                        entries.push(Entry::new(round, from, to, &bytes));
                    }
                }
            }
        }
        let digest: Digest = blake3::hash(&bytes).into();
        let i = match prior.and_then(|p| p.lookup(&digest)) {
            Some(i) => i,
            None => pool.intern(which, digest, || (o.msg, len)),
        };
        sent.push(o.to, i);
    }
    (sent, entries)
}

/// Node `me`'s inbox for the round whose sends are `d`: every message
/// addressed to it, by sender in id order and in the order each sender
/// produced them, each distinct message once when `distinct`; with the
/// number of copies addressed to it and the bytes they add up to on the wire.
fn view<'a, M: RoundMachine>(
    d: &'a Delivery<M::Msg>,
    me: NodeId,
    distinct: bool,
) -> (Inbox<'a, M>, u64, u64) {
    let pools = &d.pools;
    if !distinct {
        let mut inbox = Vec::new();
        let (mut msgs, mut bytes) = (0, 0);
        for (i, out) in d.sent.iter().enumerate() {
            let from = NodeId::try_from(i).expect("n fits a NodeId");
            for (&code, &m) in out.dests.iter().zip(&out.msgs) {
                if !out.includes(code, me) {
                    continue;
                }
                let (msg, len) = pools.get(m);
                msgs += 1;
                bytes += len;
                inbox.push((from, msg));
            }
        }
        return (inbox, msgs, bytes);
    }

    // The copies sent to all are the same for everyone. Of the others,
    // only a group's winning copies can be this node's first copy of a
    // message, the earliest such copy among the groups that reach it.
    let (mut msgs, mut bytes) = (d.all_msgs, d.all_bytes);
    let mut order: Vec<(NodeId, u32, u32)> = Vec::new();
    let mut seen: Vec<bool> = Vec::new();
    for g in &d.groups {
        if !d.sent[usize::from(g.from)].includes(g.code, me) {
            continue;
        }
        msgs += g.count;
        bytes += g.bytes;
        for &(p, m, dense) in &g.wins {
            if seen.is_empty() {
                seen = vec![false; pools.total];
                order = d.all_first.clone();
            }
            if std::mem::replace(&mut seen[dense], true) {
                continue;
            }
            match d.first_at[dense] {
                u32::MAX => order.push((g.from, p, m)),
                k => order[k as usize] = (g.from, p, m),
            }
        }
    }
    let order = if seen.is_empty() {
        &d.all_first
    } else {
        order.sort_unstable_by_key(|&(from, p, _)| (from, p));
        &order
    };
    let inbox = order
        .iter()
        .map(|&(from, _, m)| (from, &pools.get(m).0))
        .collect();
    (inbox, msgs, bytes)
}
