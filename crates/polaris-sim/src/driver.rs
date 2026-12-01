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
//! A round's messages are kept once, as the senders' outboxes, and a
//! recipient's inbox is a view of them: references to the messages addressed
//! to it, in delivery order. A message sent to all is therefore stored once,
//! not once per recipient, which is what bounds the memory of n parallel
//! WXSD, whose forwarding rounds deliver `n^3` messages to every node.
//!
//! Every node checks the same signatures on the same bytes, so when the
//! process has the verification memo on ([`polaris_crypto::memo`], turned
//! on by `polaris sim`), the driver clears it at the start of every round
//! and the first node to check a signature does the work for all of them.

use polaris_core::{Ctx, Dest, Metrics, NodeId, Outgoing, Params, Round, RoundMachine, wire};

use crate::adversary::{Adversary, HonestSend};
use crate::transcript::{Entry, Transcript};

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

/// One sender's messages of a round, each with its encoded length.
type Sent<M> = Vec<(Outgoing<M>, u64)>;

pub struct Simulator<M: RoundMachine> {
    params: Params,
    nodes: Vec<Node<M>>,
    ctxs: Vec<Ctx>,
    /// What every node sent at the start of the round about to run, by
    /// sender: the one copy of each message that every recipient reads.
    sent: Vec<Sent<M::Msg>>,
    first_round: Round,
    round: Round,
    started: bool,
    transcript: Transcript,
    record_transcript: bool,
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
            sent: (0..params.n).map(|_| Vec::new()).collect(),
            first_round: 0,
            round: 0,
            started: false,
            transcript: Transcript::default(),
            record_transcript: true,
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

    /// The round about to be run (or being run).
    pub fn round(&self) -> Round {
        self.round
    }

    /// Runs one round and returns its number. The first call also starts
    /// every machine.
    pub fn step(&mut self) -> Round {
        if !self.started {
            self.started = true;
            let mut outboxes: Vec<Vec<Outgoing<M::Msg>>> = Vec::with_capacity(self.params.n);
            for (i, node) in self.nodes.iter_mut().enumerate() {
                let ctx = &mut self.ctxs[i];
                outboxes.push(match node {
                    Node::Honest(m) => m.start(ctx),
                    Node::Byzantine(a) => a.start(ctx),
                });
            }
            self.deliver(self.round, outboxes);
        }
        let r = self.round;
        if polaris_crypto::memo::is_enabled() {
            polaris_crypto::memo::clear();
        }
        let n = self.params.n;
        let sent = &self.sent;
        let mut outboxes: Vec<Vec<Outgoing<M::Msg>>> = (0..n).map(|_| Vec::new()).collect();

        for (i, node) in self.nodes.iter_mut().enumerate() {
            if let Node::Honest(m) = node {
                let ctx = &mut self.ctxs[i];
                let (inbox, bytes) = view::<M>(sent, ctx.me);
                ctx.metrics.received(inbox.len() as u64, bytes);
                if !m.is_halted() {
                    outboxes[i] = m.end_round(ctx, r, &inbox);
                }
            }
        }

        let honest_sends: Vec<HonestSend<'_, M::Msg>> = outboxes
            .iter()
            .enumerate()
            .filter(|(i, _)| self.nodes[*i].is_honest())
            .flat_map(|(i, out)| {
                out.iter().map(move |msg| HonestSend {
                    from: NodeId::try_from(i).expect("n fits a NodeId"),
                    msg,
                })
            })
            .collect();
        let mut byzantine_outboxes: Vec<(usize, Vec<Outgoing<M::Msg>>)> = Vec::new();
        for (i, node) in self.nodes.iter_mut().enumerate() {
            if let Node::Byzantine(a) = node {
                let ctx = &mut self.ctxs[i];
                let (inbox, _) = view::<M>(sent, ctx.me);
                byzantine_outboxes.push((i, a.act(ctx, r, &inbox, &honest_sends)));
            }
        }
        drop(honest_sends);
        for (i, out) in byzantine_outboxes {
            outboxes[i] = out;
        }

        for ctx in &mut self.ctxs {
            ctx.metrics.end_round(r);
        }
        self.round = r + 1;
        self.deliver(self.round, outboxes);
        r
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

    /// Keeps every outbox as the messages of `round`, recording the
    /// transcript and the senders' metrics; the recipients read them from
    /// there.
    fn deliver(&mut self, round: Round, outboxes: Vec<Vec<Outgoing<M::Msg>>>) {
        let n = self.params.n;
        let mut sent: Vec<Sent<M::Msg>> = Vec::with_capacity(n);
        for (i, out) in outboxes.into_iter().enumerate() {
            let from = NodeId::try_from(i).expect("n fits a NodeId");
            let mut kept = Vec::with_capacity(out.len());
            for o in out {
                let bytes = wire::encode(&o.msg).expect("protocol messages serialize");
                let copies = match o.to {
                    Dest::All => n as u64,
                    Dest::One(_) => 1,
                };
                let len = bytes.len() as u64;
                self.ctxs[i].metrics.sent(copies, len * copies);
                if let Some(tag) = M::tag(&o.msg) {
                    self.ctxs[i].metrics.sent_tagged(tag, copies, len * copies);
                }
                if self.record_transcript {
                    match o.to {
                        Dest::All => {
                            for j in 0..n {
                                let to = NodeId::try_from(j).expect("fits");
                                self.transcript.record(Entry::new(round, from, to, &bytes));
                            }
                        }
                        Dest::One(to) => {
                            self.transcript.record(Entry::new(round, from, to, &bytes))
                        }
                    }
                }
                kept.push((o, len));
            }
            sent.push(kept);
        }
        self.sent = sent;
    }
}

/// Node `me`'s inbox for the round whose messages are `sent`: every message
/// addressed to it, by sender in id order and in the order each sender
/// produced them, with the bytes they add up to on the wire.
fn view<M: RoundMachine>(sent: &[Sent<M::Msg>], me: NodeId) -> (Inbox<'_, M>, u64) {
    let mut inbox = Vec::new();
    let mut bytes = 0;
    for (i, out) in sent.iter().enumerate() {
        let from = NodeId::try_from(i).expect("n fits a NodeId");
        for (o, len) in out {
            let mine = match o.to {
                Dest::All => true,
                Dest::One(j) => j == me,
            };
            if mine {
                inbox.push((from, &o.msg));
                bytes += len;
            }
        }
    }
    (inbox, bytes)
}
