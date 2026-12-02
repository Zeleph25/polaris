//! An n-node cluster in one process over real TCP, and its check against
//! the simulator. Every node is honest: the network run measures, the
//! simulator attacks.

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context as _;
use polaris_core::{NodeId, Params, Round, RoundMachine};
use polaris_crypto::keyring::{self, Keyring, NodeKeys};
use polaris_proto::bb::dolev_strong::DolevStrong;
use polaris_proto::bb::wxsd::{Wxsd, WxsdConfig};
use polaris_proto::compiler::{Compiler, CompilerConfig};
use polaris_proto::echo::Echo;
use polaris_proto::parallel::Parallel;
use polaris_sim::{Adversary, Node, Simulator, Transcript};
use rand_chacha::ChaCha12Rng;

use crate::adversaries::{BoundaryCommit, CraftingLeader, DsChaos, SplitDisclose, WxsdChaos};
use crate::sim::AdversaryKind;
use serde::Serialize;

use crate::net::Transport;
use crate::runner::{Outcome, Schedule, run_node};

#[derive(Clone, Debug)]
pub struct LocalSpec {
    pub n: usize,
    pub t: usize,
    pub round: Duration,
    pub max_rounds: u32,
    pub seed: u64,
    pub run_id: u64,
}

pub struct LocalResult<O> {
    pub keyring: Arc<Keyring>,
    pub keys: Vec<NodeKeys>,
    pub outcomes: Vec<Outcome<O>>,
    /// Every node's received-message transcript, merged.
    pub merged: Transcript,
}

/// Builds node `keys.id`'s machine; called once for the network run and
/// once more for the simulator run it is compared with.
pub trait Machines: Send + Sync {
    type M: RoundMachine + Send + 'static;
    fn make(&self, keyring: &Arc<Keyring>, keys: &NodeKeys) -> Self::M;

    /// The Dolev-Strong adversary for this protocol, if it runs
    /// Dolev-Strong: `byzantine` holds every Byzantine node's keys.
    fn ds_adversary(
        &self,
        _keyring: &Arc<Keyring>,
        _keys: &NodeKeys,
        _byzantine: &[Arc<NodeKeys>],
        _rng: ChaCha12Rng,
    ) -> Option<Box<dyn Adversary<Self::M>>> {
        None
    }

    /// The WXSD adversary for this protocol, if it runs WXSD.
    fn wxsd_adversary(
        &self,
        _keyring: &Arc<Keyring>,
        _keys: &NodeKeys,
        _rng: ChaCha12Rng,
    ) -> Option<Box<dyn Adversary<Self::M>>> {
        None
    }

    /// One of the attacks on the compiler over WXSD (`SplitDisclose`,
    /// `CraftingLeader`, `BoundaryCommit`), if this is that protocol.
    fn ic_attack(
        &self,
        _kind: AdversaryKind,
        _keyring: &Arc<Keyring>,
        _keys: &NodeKeys,
        _byzantine: &[Arc<NodeKeys>],
    ) -> Option<Box<dyn Adversary<Self::M>>> {
        None
    }
}

pub fn echo_value(id: NodeId) -> Vec<u8> {
    format!("value-of-{id}").into_bytes()
}

/// Node `id`'s input: `input-of-<id>` when `bytes` is 0, otherwise exactly
/// `bytes` bytes starting with that label and padded with a deterministic
/// pseudo-random filler that depends on the id.
pub fn ic_input(id: NodeId, bytes: usize) -> Vec<u8> {
    let mut v = format!("input-of-{id}:").into_bytes();
    if bytes == 0 {
        v.pop();
        return v;
    }
    v.truncate(bytes);
    let mut x = 0x9e37_79b9_7f4a_7c15u64 ^ u64::from(id).wrapping_mul(0x2545_f491_4f6c_dd1d);
    while v.len() < bytes {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        v.push((x >> 56) as u8);
    }
    v
}

/// The signed echo, the drivers' validation protocol.
pub struct EchoMachines;

impl Machines for EchoMachines {
    type M = Echo;
    fn make(&self, keyring: &Arc<Keyring>, keys: &NodeKeys) -> Echo {
        Echo::new(
            keyring.clone(),
            Arc::new(keys.ed25519.clone()),
            echo_value(keys.id),
        )
    }
}

/// The IC compiler over Dolev-Strong, every node's input `ic_input(id, input_bytes)`.
pub struct IcMachines {
    pub config: CompilerConfig,
    pub input_bytes: usize,
}

impl Machines for IcMachines {
    type M = Compiler<DolevStrong>;
    fn make(&self, keyring: &Arc<Keyring>, keys: &NodeKeys) -> Self::M {
        Compiler::with_dolev_strong(
            keyring.clone(),
            Arc::new(keys.clone()),
            self.config,
            ic_input(keys.id, self.input_bytes),
        )
    }
    fn ds_adversary(
        &self,
        keyring: &Arc<Keyring>,
        keys: &NodeKeys,
        byzantine: &[Arc<NodeKeys>],
        rng: ChaCha12Rng,
    ) -> Option<Box<dyn Adversary<Self::M>>> {
        Some(Box::new(DsChaos::new(
            self.make(keyring, keys),
            Arc::new(keys.clone()),
            byzantine.to_vec(),
            keyring.run_id,
            keyring.n(),
            rng,
        )))
    }
}

/// The IC compiler over WXSD.
pub struct IcWxsdMachines {
    pub config: CompilerConfig,
    pub wxsd: WxsdConfig,
    pub input_bytes: usize,
}

impl Machines for IcWxsdMachines {
    type M = Compiler<Wxsd>;
    fn make(&self, keyring: &Arc<Keyring>, keys: &NodeKeys) -> Self::M {
        Compiler::with_wxsd(
            keyring.clone(),
            Arc::new(keys.clone()),
            self.config,
            self.wxsd,
            ic_input(keys.id, self.input_bytes),
        )
    }
    fn wxsd_adversary(
        &self,
        keyring: &Arc<Keyring>,
        keys: &NodeKeys,
        rng: ChaCha12Rng,
    ) -> Option<Box<dyn Adversary<Self::M>>> {
        Some(Box::new(WxsdChaos::new(
            self.make(keyring, keys),
            Arc::new(keys.clone()),
            keyring.run_id,
            keyring.n(),
            rng,
        )))
    }

    fn ic_attack(
        &self,
        kind: AdversaryKind,
        keyring: &Arc<Keyring>,
        keys: &NodeKeys,
        byzantine: &[Arc<NodeKeys>],
    ) -> Option<Box<dyn Adversary<Self::M>>> {
        let inner = self.make(keyring, keys);
        let keys = Arc::new(keys.clone());
        let n = keyring.n();
        Some(match kind {
            AdversaryKind::SplitDisclose => {
                Box::new(SplitDisclose::new(inner, keys, keyring.run_id, n))
            }
            AdversaryKind::CraftingLeader => Box::new(CraftingLeader::new(
                inner,
                keys,
                byzantine.to_vec(),
                keyring.run_id,
                n,
            )),
            AdversaryKind::BoundaryCommit => Box::new(BoundaryCommit::new(
                inner,
                keys,
                n,
                keyring.params.diameter_bound(),
            )),
            _ => return None,
        })
    }
}

pub struct ParallelDsMachines {
    pub input_bytes: usize,
}

impl Machines for ParallelDsMachines {
    type M = Parallel<DolevStrong>;
    fn make(&self, keyring: &Arc<Keyring>, keys: &NodeKeys) -> Self::M {
        Parallel::with_dolev_strong(
            keyring.clone(),
            Arc::new(keys.clone()),
            ic_input(keys.id, self.input_bytes),
        )
    }
    fn ds_adversary(
        &self,
        keyring: &Arc<Keyring>,
        keys: &NodeKeys,
        byzantine: &[Arc<NodeKeys>],
        rng: ChaCha12Rng,
    ) -> Option<Box<dyn Adversary<Self::M>>> {
        Some(Box::new(DsChaos::new(
            self.make(keyring, keys),
            Arc::new(keys.clone()),
            byzantine.to_vec(),
            keyring.run_id,
            keyring.n(),
            rng,
        )))
    }
}

pub struct ParallelWxsdMachines {
    pub wxsd: WxsdConfig,
    pub input_bytes: usize,
}

impl Machines for ParallelWxsdMachines {
    type M = Parallel<Wxsd>;
    fn make(&self, keyring: &Arc<Keyring>, keys: &NodeKeys) -> Self::M {
        Parallel::with_wxsd(
            keyring.clone(),
            Arc::new(keys.clone()),
            self.wxsd,
            ic_input(keys.id, self.input_bytes),
        )
    }
    fn wxsd_adversary(
        &self,
        keyring: &Arc<Keyring>,
        keys: &NodeKeys,
        rng: ChaCha12Rng,
    ) -> Option<Box<dyn Adversary<Self::M>>> {
        Some(Box::new(WxsdChaos::new(
            self.make(keyring, keys),
            Arc::new(keys.clone()),
            keyring.run_id,
            keyring.n(),
            rng,
        )))
    }
}

pub async fn run_local<F>(
    spec: &LocalSpec,
    machines: &F,
) -> anyhow::Result<LocalResult<<F::M as RoundMachine>::Output>>
where
    F: Machines,
    <F::M as RoundMachine>::Output: Clone + Serialize + Send + 'static,
{
    let params = Params::new(spec.n, spec.t)?;
    let (kr, keys) = keyring::generate(params, spec.run_id, spec.seed);
    let kr = Arc::new(kr);

    let mut listeners = Vec::with_capacity(spec.n);
    let mut addrs = Vec::with_capacity(spec.n);
    for _ in 0..spec.n {
        let l = Transport::bind("127.0.0.1:0").await?;
        addrs.push(l.local_addr()?);
        listeners.push(l);
    }
    let mut connects = Vec::with_capacity(spec.n);
    for (i, listener) in listeners.into_iter().enumerate() {
        let node_keys = Arc::new(keys[i].clone());
        let kr = kr.clone();
        let addrs = addrs.clone();
        connects.push(tokio::spawn(Transport::connect(
            node_keys,
            kr,
            listener,
            addrs,
            64 << 20,
            Duration::from_secs(10),
        )));
    }
    let mut transports = Vec::with_capacity(spec.n);
    for (i, c) in connects.into_iter().enumerate() {
        transports.push(
            c.await?
                .with_context(|| format!("node {i} failed to connect"))?,
        );
    }

    let schedule = Schedule {
        params,
        run_id: spec.run_id,
        round: spec.round,
        max_rounds: spec.max_rounds,
        linger_rounds: 1,
    };
    let start = Instant::now() + Duration::from_millis(200);
    let mut runs = Vec::with_capacity(spec.n);
    for (i, transport) in transports.into_iter().enumerate() {
        let machine = machines.make(&kr, &keys[i]);
        let schedule = schedule.clone();
        let me = NodeId::try_from(i).expect("n fits a NodeId");
        runs.push(tokio::spawn(async move {
            run_node(me, &schedule, transport, start, machine).await
        }));
    }
    let mut outcomes = Vec::with_capacity(spec.n);
    for r in runs {
        outcomes.push(r.await?);
    }
    let mut merged = Transcript::default();
    for o in &outcomes {
        for e in o.transcript.entries() {
            merged.record(e.clone());
        }
    }
    Ok(LocalResult {
        keyring: kr,
        keys,
        outcomes,
        merged,
    })
}

/// Runs the same machines in the simulator for as many rounds as the
/// network run and returns the `(round, node)` inboxes whose fingerprints
/// differ from the network run's (empty = match).
pub fn compare_with_simulator<F: Machines, O>(
    result: &LocalResult<O>,
    machines: &F,
    max_rounds: u32,
) -> anyhow::Result<Vec<(Round, NodeId)>> {
    let kr = &result.keyring;
    let nodes = result
        .keys
        .iter()
        .map(|k| Node::Honest(machines.make(kr, k)))
        .collect();
    let mut sim = Simulator::new(kr.params, kr.run_id, nodes)?;
    sim.run_until_decided(max_rounds)?;
    let rounds_run = result
        .outcomes
        .iter()
        .map(|o| o.rounds_run)
        .max()
        .unwrap_or(0);
    while sim.round() < rounds_run {
        sim.step();
    }
    let expected = sim.transcript().inbox_fingerprints();
    let got = result.merged.inbox_fingerprints();
    let mut keys: Vec<_> = expected.keys().chain(got.keys()).copied().collect();
    keys.sort();
    keys.dedup();
    Ok(keys
        .into_iter()
        .filter(|k| expected.get(k) != got.get(k))
        .collect())
}
