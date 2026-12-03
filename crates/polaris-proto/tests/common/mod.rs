//! The LearnOrExpose harness shared by the sweep (robustness.rs) and the
//! targeted attacks (attacks.rs): a scenario is a keyring, a Byzantine set
//! and one adversary per Byzantine node; a run checks every property of
//! Lemma 6.1 at every honest node and returns a summary line.

#![allow(dead_code)]

use std::sync::Arc;

use polaris_core::{Ctx, NodeId, NodeSet, Outgoing, Params, Round, RoundMachine, wire};
use polaris_crypto::bls;
use polaris_crypto::keyring::{self, Keyring, NodeKeys};
use polaris_proto::accusations::Accusation;
use polaris_proto::disclosure::{Disclosure, Entries};
use polaris_proto::learn_or_expose::{LearnOrExpose, LoeMsg};
use polaris_sim::{Adversary, HonestSend, Node, Silent, Simulator};
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha12Rng;

pub const RUN: u64 = 5;

/// Byzantine behaviors, all combinable with any disclosure pattern.
#[derive(Clone, Copy, Debug)]
pub enum Kind {
    /// Sends nothing.
    Silent,
    /// Accuses every honest node every round with valid signatures.
    AccuseHonest,
    /// Floods invalid accusations impersonating honest accusers.
    FakeFlood,
    /// Behaves honestly but never forwards.
    NoForward,
    /// Discloses to one honest node in the second round only.
    LateDisclose,
    /// Discloses in the second round to the first half of the honest nodes
    /// only, so that the two halves learn it one round apart.
    SplitDisclose,
    /// Accuses one honest node per round, telling one honest node only, so
    /// that accusation sets differ across honest nodes until forwarded.
    SelectiveAccuse,
    /// Sends every distinct accusation it received the round before again, to all.
    Replay,
}

pub const KINDS: [Kind; 8] = [
    Kind::Silent,
    Kind::AccuseHonest,
    Kind::FakeFlood,
    Kind::NoForward,
    Kind::LateDisclose,
    Kind::SplitDisclose,
    Kind::SelectiveAccuse,
    Kind::Replay,
];

/// A coordinated plan for every Byzantine node, in place of random kinds.
#[derive(Clone, Debug)]
pub enum Plan {
    /// The chain of cliques of attacks.rs: one hidden node that never
    /// discloses, the other Byzantine nodes in cliques whose consecutive
    /// pairs are just large enough to survive pruning, every clique accusing
    /// every clique but its neighbors in the first round.
    Chain { cliques: Vec<Vec<NodeId>> },
}

pub struct Scenario {
    pub kr: Arc<Keyring>,
    pub keys: Vec<Arc<NodeKeys>>,
    pub byzantine: NodeSet,
    pub kinds: Vec<Option<Kind>>,
    /// reached[j][i]: did Byzantine j's round-0 disclosure reach honest i.
    pub reached: Vec<Vec<bool>>,
    pub plan: Option<Plan>,
    pub early_return: bool,
    /// Rounds of the instance; `R` unless set.
    pub rounds: Option<u32>,
}

impl Scenario {
    pub fn random(n: usize, t: usize, seed: u64) -> Self {
        let params = Params::new(n, t).unwrap();
        let (kr, keys) = keyring::generate(params, RUN, seed);
        let mut rng = ChaCha12Rng::seed_from_u64(seed);
        let f = rng.random_range(1..=t.min(n - 1));
        let mut ids: Vec<NodeId> = (0..n as NodeId).collect();
        for i in (1..ids.len()).rev() {
            let j = rng.random_range(0..=i);
            ids.swap(i, j);
        }
        let byzantine = NodeSet::from_iter(n, ids[..f].iter().copied());
        let kinds = (0..n as NodeId)
            .map(|i| {
                byzantine
                    .contains(i)
                    .then(|| KINDS[rng.random_range(0..KINDS.len())])
            })
            .collect();
        let reached = (0..n)
            .map(|_| (0..n).map(|_| rng.random_range(0..3) == 0).collect())
            .collect();
        Self {
            kr: Arc::new(kr),
            keys: keys.into_iter().map(Arc::new).collect(),
            byzantine,
            kinds,
            reached,
            plan: None,
            early_return: false,
            rounds: None,
        }
    }

    /// `t` Byzantine nodes in a chain of cliques, the hidden one in the last
    /// clique: the layering that the diameter bound of Claim 2 allows.
    /// Clique sizes alternate between the two halves of `n - t`, so every
    /// consecutive pair has `n - t` nodes, what an edge between them needs
    /// once the honest nodes have cut the pair off.
    pub fn chain(n: usize, t: usize, seed: u64) -> Self {
        let params = Params::new(n, t).unwrap();
        let (kr, keys) = keyring::generate(params, RUN, seed);
        let mut rng = ChaCha12Rng::seed_from_u64(seed);
        let mut ids: Vec<NodeId> = (0..n as NodeId).collect();
        for i in (1..ids.len()).rev() {
            let j = rng.random_range(0..=i);
            ids.swap(i, j);
        }
        let byz: Vec<NodeId> = ids[..t].to_vec();
        let byzantine = NodeSet::from_iter(n, byz.iter().copied());
        let hidden = byz[0];
        let mut cliques: Vec<Vec<NodeId>> = Vec::new();
        let sizes = [(n - t).div_ceil(2), (n - t) / 2];
        let mut rest = byz[1..].to_vec();
        rest.push(hidden);
        let mut at = 0;
        while at < rest.len() {
            let size = sizes[cliques.len() % 2].max(1);
            let end = (at + size).min(rest.len());
            cliques.push(rest[at..end].to_vec());
            at = end;
        }
        // A last clique too small to pair with the one before it joins it.
        if cliques.len() > 1 {
            let k = cliques.len();
            if cliques[k - 1].len() + cliques[k - 2].len() < n - t {
                let last = cliques.pop().unwrap();
                cliques.last_mut().unwrap().extend(last);
            }
        }
        let reached = (0..n)
            .map(|j| (0..n).map(|_| j != usize::from(hidden)).collect())
            .collect();
        Self {
            kr: Arc::new(kr),
            keys: keys.into_iter().map(Arc::new).collect(),
            byzantine,
            kinds: vec![None; n],
            reached,
            plan: Some(Plan::Chain { cliques }),
            early_return: false,
            rounds: None,
        }
    }

    pub fn with_early_return(mut self, on: bool) -> Self {
        self.early_return = on;
        self
    }

    pub fn honest(&self) -> Vec<NodeId> {
        (0..self.kr.n() as NodeId)
            .filter(|i| !self.byzantine.contains(*i))
            .collect()
    }

    pub fn value(j: NodeId) -> Vec<u8> {
        format!("input-{j}").into_bytes()
    }

    pub fn disclosure(&self, j: NodeId) -> Disclosure {
        Disclosure::sign(&self.keys[usize::from(j)], RUN, Self::value(j))
    }

    pub fn entries(&self, me: NodeId) -> Entries {
        (0..self.kr.n() as NodeId)
            .map(|j| {
                let have = !self.byzantine.contains(j)
                    || (self.reached[usize::from(j)][usize::from(me)]
                        && !matches!(
                            self.kinds[usize::from(j)],
                            Some(Kind::LateDisclose | Kind::SplitDisclose)
                        ));
                have.then(|| self.disclosure(j))
            })
            .collect()
    }

    /// Runs the instance for `rounds` rounds instead of `R`.
    pub fn with_rounds(mut self, rounds: u32) -> Self {
        self.rounds = Some(rounds);
        self
    }

    pub fn rounds(&self) -> u32 {
        self.rounds.unwrap_or(self.kr.params.loe_rounds())
    }

    pub fn loe(&self, me: NodeId, leader: NodeId) -> LearnOrExpose {
        LearnOrExpose::new(
            self.kr.clone(),
            self.keys[usize::from(me)].clone(),
            leader,
            self.entries(me),
        )
        .with_rounds(self.rounds())
        .with_early_return(self.early_return)
    }

    pub fn adversary(&self, me: NodeId, leader: NodeId) -> Box<dyn Adversary<LearnOrExpose>> {
        let honest = self.honest();
        if let Some(Plan::Chain { cliques }) = &self.plan {
            let mine = cliques
                .iter()
                .position(|c| c.contains(&me))
                .expect("every Byzantine node is in a clique");
            let accuse: Vec<NodeId> = cliques
                .iter()
                .enumerate()
                .filter(|(k, _)| k.abs_diff(mine) >= 2)
                .flat_map(|(_, c)| c.iter().copied())
                .collect();
            let discloses = self.reached[usize::from(me)].iter().any(|&r| r);
            return Box::new(ChainMember {
                keys: self.keys[usize::from(me)].clone(),
                disclosure: discloses.then(|| self.disclosure(me)),
                accuse,
            });
        }
        match self.kinds[usize::from(me)].expect("Byzantine") {
            Kind::Silent => Box::new(Silent),
            Kind::AccuseHonest => Box::new(AccuseHonest {
                keys: self.keys[usize::from(me)].clone(),
                honest,
            }),
            Kind::FakeFlood => Box::new(FakeFlood { honest }),
            Kind::NoForward => Box::new(NoForward {
                inner: self.loe(me, leader),
                me,
            }),
            Kind::LateDisclose => Box::new(LateDisclose {
                disclosure: self.disclosure(me),
                to: vec![honest[0]],
            }),
            Kind::SplitDisclose => Box::new(LateDisclose {
                disclosure: self.disclosure(me),
                to: honest[..honest.len().div_ceil(2)].to_vec(),
            }),
            Kind::SelectiveAccuse => Box::new(SelectiveAccuse {
                keys: self.keys[usize::from(me)].clone(),
                honest,
            }),
            Kind::Replay => Box::new(Replay::default()),
        }
    }

    /// Runs one instance and checks every invariant; returns a summary line.
    pub fn run(&self, seed: u64) -> Summary {
        let n = self.kr.n();
        let leader = (0..n as NodeId)
            .find(|i| !self.byzantine.contains(*i))
            .expect("one honest node");
        let nodes = (0..n as NodeId)
            .map(|i| {
                if self.byzantine.contains(i) {
                    Node::Byzantine(self.adversary(i, leader))
                } else {
                    Node::Honest(self.loe(i, leader))
                }
            })
            .collect();
        let mut sim = Simulator::new(self.kr.params, RUN, nodes)
            .unwrap()
            .with_transcript(false);
        let r = self.rounds();
        let decided = sim
            .run_until_decided(r + 2)
            .expect("every honest node outputs");
        assert_eq!(decided, r, "seed {seed}: the leader outputs at round R");

        let mut summary = Summary {
            n,
            t: self.kr.params.t,
            f: self.byzantine.count(),
            seed,
            rounds: r,
            ..Default::default()
        };
        for i in (0..n as NodeId).filter(|i| !self.byzantine.contains(*i)) {
            let m = sim.honest(i).unwrap();
            let out = m
                .output()
                .unwrap_or_else(|| panic!("seed {seed}: honest {i} has no output"));
            for j in 0..n as NodeId {
                match &out.entries[usize::from(j)] {
                    Some(d) => assert_eq!(
                        (d.sender, &d.value[..]),
                        (j, &Self::value(j)[..]),
                        "seed {seed}: node {i}, entry {j}"
                    ),
                    None => assert!(
                        self.byzantine.contains(j),
                        "seed {seed}: node {i} exposed honest {j}"
                    ),
                }
            }
            for v in (0..n as NodeId).filter(|v| !self.byzantine.contains(*v)) {
                assert!(
                    out.verify(v, &self.kr),
                    "seed {seed}: output of {i} rejected by {v}"
                );
            }
            for (a, b) in m.accusations().edges() {
                assert!(
                    self.byzantine.contains(a) || self.byzantine.contains(b),
                    "seed {seed}: honest {a} accused honest {b}"
                );
            }
            let s = m.stats();
            summary.resolved_round = summary.resolved_round.max(s.resolved_round.unwrap_or(r));
            summary.accusations = summary.accusations.max(m.accusations().len());
            summary.rejected += s.accusations_rejected;
            summary.proof_bytes = summary
                .proof_bytes
                .max(wire::encode(&out.proof).unwrap().len());
            summary.exposed = summary.exposed.max(out.exposed().count());
        }
        summary.bytes_sent = sim.metrics(leader).total().bytes_sent;
        summary
    }

    /// Runs one instance and returns the simulator, for tests that read the
    /// honest machines afterwards.
    pub fn simulate(&self) -> (NodeId, Simulator<LearnOrExpose>) {
        let n = self.kr.n();
        let leader = (0..n as NodeId)
            .find(|i| !self.byzantine.contains(*i))
            .expect("one honest node");
        let nodes = (0..n as NodeId)
            .map(|i| {
                if self.byzantine.contains(i) {
                    Node::Byzantine(self.adversary(i, leader))
                } else {
                    Node::Honest(self.loe(i, leader))
                }
            })
            .collect();
        let mut sim = Simulator::new(self.kr.params, RUN, nodes)
            .unwrap()
            .with_transcript(false);
        sim.run_until_decided(self.rounds() + 2)
            .expect("every honest node outputs");
        (leader, sim)
    }
}

#[derive(Default, Debug)]
pub struct Summary {
    pub n: usize,
    pub t: usize,
    pub f: usize,
    pub seed: u64,
    pub rounds: u32,
    /// Latest round at which some honest node still had an unresolved party.
    pub resolved_round: u32,
    pub accusations: usize,
    pub rejected: u64,
    pub proof_bytes: usize,
    pub exposed: usize,
    pub bytes_sent: u64,
}

pub struct AccuseHonest {
    pub keys: Arc<NodeKeys>,
    pub honest: Vec<NodeId>,
}
impl Adversary<LearnOrExpose> for AccuseHonest {
    fn act(
        &mut self,
        _: &mut Ctx,
        _: Round,
        _: &[(NodeId, &LoeMsg)],
        _: &[HonestSend<'_, LoeMsg>],
    ) -> Vec<Outgoing<LoeMsg>> {
        self.honest
            .iter()
            .map(|&h| Outgoing::all(LoeMsg::Accuse(Accusation::sign(&self.keys, RUN, h))))
            .collect()
    }
}

pub struct FakeFlood {
    pub honest: Vec<NodeId>,
}
impl Adversary<LearnOrExpose> for FakeFlood {
    fn act(
        &mut self,
        _: &mut Ctx,
        round: Round,
        _: &[(NodeId, &LoeMsg)],
        _: &[HonestSend<'_, LoeMsg>],
    ) -> Vec<Outgoing<LoeMsg>> {
        let mut out = Vec::new();
        for (k, &a) in self.honest.iter().enumerate() {
            let b = self.honest[(k + 1) % self.honest.len()];
            if a != b {
                let garbage = bls::Sig([(round as u8).wrapping_add(k as u8); bls::SIG_LEN]);
                out.push(Outgoing::all(LoeMsg::Accuse(Accusation {
                    accuser: a,
                    target: b,
                    sig: garbage,
                })));
            }
        }
        out
    }
}

pub struct NoForward {
    pub inner: LearnOrExpose,
    pub me: NodeId,
}
impl NoForward {
    fn own_only(&self, out: Vec<Outgoing<LoeMsg>>) -> Vec<Outgoing<LoeMsg>> {
        out.into_iter()
            .filter(|o| match &o.msg {
                LoeMsg::Disclose(d) => d.sender == self.me,
                LoeMsg::Accuse(a) => a.accuser == self.me,
            })
            .collect()
    }
}
impl Adversary<LearnOrExpose> for NoForward {
    fn start(&mut self, ctx: &mut Ctx) -> Vec<Outgoing<LoeMsg>> {
        let out = self.inner.start(ctx);
        self.own_only(out)
    }
    fn act(
        &mut self,
        ctx: &mut Ctx,
        round: Round,
        inbox: &[(NodeId, &LoeMsg)],
        _: &[HonestSend<'_, LoeMsg>],
    ) -> Vec<Outgoing<LoeMsg>> {
        let out = self.inner.end_round(ctx, round, inbox);
        self.own_only(out)
    }
}

/// Discloses in the second round, to `to` only.
pub struct LateDisclose {
    pub disclosure: Disclosure,
    pub to: Vec<NodeId>,
}
impl Adversary<LearnOrExpose> for LateDisclose {
    fn act(
        &mut self,
        _: &mut Ctx,
        round: Round,
        _: &[(NodeId, &LoeMsg)],
        _: &[HonestSend<'_, LoeMsg>],
    ) -> Vec<Outgoing<LoeMsg>> {
        if round == 1 {
            self.to
                .iter()
                .map(|&h| Outgoing::to(h, LoeMsg::Disclose(self.disclosure.clone())))
                .collect()
        } else {
            vec![]
        }
    }
}

pub struct SelectiveAccuse {
    pub keys: Arc<NodeKeys>,
    pub honest: Vec<NodeId>,
}
impl Adversary<LearnOrExpose> for SelectiveAccuse {
    fn act(
        &mut self,
        _: &mut Ctx,
        round: Round,
        _: &[(NodeId, &LoeMsg)],
        _: &[HonestSend<'_, LoeMsg>],
    ) -> Vec<Outgoing<LoeMsg>> {
        let k = round as usize;
        let target = self.honest[k % self.honest.len()];
        let to = self.honest[(k + 1) % self.honest.len()];
        vec![Outgoing::to(
            to,
            LoeMsg::Accuse(Accusation::sign(&self.keys, RUN, target)),
        )]
    }
}

/// Sends every distinct accusation it received the round before again, to all.
#[derive(Default)]
pub struct Replay {
    seen: Vec<Accusation>,
}
impl Adversary<LearnOrExpose> for Replay {
    fn act(
        &mut self,
        _: &mut Ctx,
        _: Round,
        inbox: &[(NodeId, &LoeMsg)],
        _: &[HonestSend<'_, LoeMsg>],
    ) -> Vec<Outgoing<LoeMsg>> {
        let out = std::mem::take(&mut self.seen)
            .into_iter()
            .map(|a| Outgoing::all(LoeMsg::Accuse(a)))
            .collect();
        let mut keys = std::collections::BTreeSet::new();
        self.seen = inbox
            .iter()
            .filter_map(|(_, m)| match m {
                LoeMsg::Accuse(a) if keys.insert((a.accuser, a.target)) => Some(*a),
                _ => None,
            })
            .collect();
        out
    }
}

/// A node of the chain of cliques: at the start it discloses, unless it is
/// the hidden one, and accuses the far cliques, so that the honest graphs
/// have the chain from their first round on; then nothing.
pub struct ChainMember {
    pub keys: Arc<NodeKeys>,
    pub disclosure: Option<Disclosure>,
    pub accuse: Vec<NodeId>,
}
impl Adversary<LearnOrExpose> for ChainMember {
    fn start(&mut self, _: &mut Ctx) -> Vec<Outgoing<LoeMsg>> {
        self.disclosure
            .iter()
            .map(|d| Outgoing::all(LoeMsg::Disclose(d.clone())))
            .chain(
                self.accuse
                    .iter()
                    .map(|&x| Outgoing::all(LoeMsg::Accuse(Accusation::sign(&self.keys, RUN, x)))),
            )
            .collect()
    }
    fn act(
        &mut self,
        _: &mut Ctx,
        _: Round,
        _: &[(NodeId, &LoeMsg)],
        _: &[HonestSend<'_, LoeMsg>],
    ) -> Vec<Outgoing<LoeMsg>> {
        vec![]
    }
}

pub fn sweep(cases: &[(usize, usize)], seeds: u64, early_return: bool, rounds: fn(&Params) -> u32) {
    println!(
        "{:>4} {:>4} {:>3} {:>5} {:>2} {:>5} {:>5} {:>7} {:>6} {:>4} {:>9}",
        "n", "t", "f", "seed", "R", "res", "accs", "rejected", "proofB", "exp", "bytesSent"
    );
    for &(n, t) in cases {
        for seed in 0..seeds {
            let scenario = Scenario::random(n, t, seed).with_early_return(early_return);
            let r = rounds(&scenario.kr.params);
            let s = scenario.with_rounds(r).run(seed);
            println!(
                "{:>4} {:>4} {:>3} {:>5} {:>2} {:>5} {:>5} {:>7} {:>6} {:>4} {:>9}",
                s.n,
                s.t,
                s.f,
                s.seed,
                s.rounds,
                s.resolved_round,
                s.accusations,
                s.rejected,
                s.proof_bytes,
                s.exposed,
                s.bytes_sent
            );
        }
    }
}
