//! Identifiers and message addressing.

use serde::{Deserialize, Serialize};

use crate::NodeSet;

/// Index of a process, `0..n`. The paper's `p_i` is `NodeId` `i - 1`.
pub type NodeId = u16;

/// A synchronous round, counted from 0 (the compiler's disclosure round).
pub type Round = u32;

/// A view of the IC compiler, counted from 1 as in the paper.
pub type View = u32;

/// Where an outgoing message goes.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Dest {
    /// Every process, the sender included: a machine then handles its own
    /// accusations and disclosures through the same path as everyone else's.
    All,
    /// One process.
    One(NodeId),
    /// Some processes: one message rather than one copy per member, for an
    /// adversary that withholds a broadcast from part of the network.
    Set(Box<NodeSet>),
}

impl Dest {
    /// Whether process `j` is a recipient.
    pub fn includes(&self, j: NodeId) -> bool {
        match self {
            Dest::All => true,
            Dest::One(i) => *i == j,
            Dest::Set(set) => set.contains(j),
        }
    }
}

/// A message a machine wants sent at the start of the next round.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outgoing<M> {
    pub to: Dest,
    pub msg: M,
}

impl<M> Outgoing<M> {
    pub fn all(msg: M) -> Self {
        Self { to: Dest::All, msg }
    }

    pub fn to(node: NodeId, msg: M) -> Self {
        Self {
            to: Dest::One(node),
            msg,
        }
    }

    pub fn to_set(set: NodeSet, msg: M) -> Self {
        Self {
            to: Dest::Set(Box::new(set)),
            msg,
        }
    }
}
