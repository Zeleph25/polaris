//! The attacks on the compiler over WXSD (src/adversaries.rs), each aimed
//! at one step of the proof of Theorem 5.1, with what that step predicts:
//!
//! - `split_disclose`: a Byzantine node signs two inputs and discloses one
//!   to each half. Honest Input Agreement only covers honest coordinates,
//!   so the honest nodes must still decide one vector with every honest
//!   input in it.
//! - `crafting_leader`: a Byzantine leader proposes an edited vector. Every
//!   honest node must reject the one exposing an honest node (Output
//!   Soundness), accept the one exposing a Byzantine node that disclosed,
//!   and all must agree (Transferability, Claim 1 of the proof), so the
//!   outcome of every view a Byzantine node led is set by its parity.
//! - `boundary_commit`: commits with valid evidence reach half of the nodes
//!   in the last rounds of the commit phase. Honest decisions must stay
//!   within Delta_sim = 1 of each other, and every honest node must decide.

use polaris::local::{IcWxsdMachines, ic_input};
use polaris::sim::{AdversaryKind, SimResult, SimSpec, run_sim};
use polaris_core::{NodeId, Params};
use polaris_crypto::keyring;
use polaris_proto::bb::wxsd::WxsdConfig;
use polaris_proto::compiler::{CompilerConfig, IcOutput};

const RUN_ID: u64 = 7;

fn machines(n: usize, t: usize, aggregated: bool) -> IcWxsdMachines {
    let wxsd = if aggregated {
        WxsdConfig::default().aggregated()
    } else {
        WxsdConfig::default()
    };
    IcWxsdMachines {
        config: CompilerConfig::for_params(Params::new(n, t).unwrap()),
        wxsd,
        input_bytes: 0,
    }
}

/// Runs one simulation and checks consistency, validity and the skew of
/// the honest decisions.
fn run(
    machines: &IcWxsdMachines,
    adversary: AdversaryKind,
    n: usize,
    t: usize,
    seed: u64,
) -> SimResult<IcOutput> {
    let ctx = format!("{adversary:?} n={n} t={t} seed={seed}");
    let run = run_sim(
        &SimSpec {
            n,
            t,
            byzantine: t,
            adversary,
            max_rounds: 20_000,
            seed,
            run_id: RUN_ID,
            threads: 1,
            memo: true,
            distinct: true,
        },
        machines,
    )
    .unwrap_or_else(|e| panic!("{ctx}: {e}"));
    let outputs: Vec<&IcOutput> = run
        .outcomes
        .iter()
        .map(|o| {
            o.output
                .as_ref()
                .unwrap_or_else(|| panic!("{ctx}: undecided"))
        })
        .collect();
    assert!(
        outputs
            .windows(2)
            .all(|w| w[0].values == w[1].values && w[0].view == w[1].view),
        "{ctx}: disagreement"
    );
    for i in (0..n as NodeId).filter(|i| !run.byzantine.contains(i)) {
        assert_eq!(
            outputs[0].values[usize::from(i)].as_deref(),
            Some(ic_input(i, 0).as_slice()),
            "{ctx}: honest entry {i}"
        );
    }
    let rounds: Vec<u32> = run
        .outcomes
        .iter()
        .map(|o| o.decision_round.expect("decided"))
        .collect();
    assert!(
        rounds.iter().max().unwrap() - rounds.iter().min().unwrap() <= 1,
        "{ctx}: decisions {rounds:?} more than Delta_sim apart"
    );
    run
}

#[test]
fn split_disclose() {
    for (n, t) in [(8, 6), (16, 12)] {
        for seed in 0..4 {
            run(
                &machines(n, t, true),
                AdversaryKind::SplitDisclose,
                n,
                t,
                seed,
            );
        }
    }
}

#[test]
fn crafting_leader() {
    let mut rejected = 0;
    let mut accepted = 0;
    for (n, t) in [(8, 6), (16, 12)] {
        for seed in 0..4 {
            let m = machines(n, t, seed % 2 == 0);
            let result = run(&m, AdversaryKind::CraftingLeader, n, t, seed);
            // The simulator's keyring, hence the leader of every view.
            let (kr, _) = keyring::generate(Params::new(n, t).unwrap(), RUN_ID, seed);
            for o in &result.outcomes {
                for (view, tag) in o.metrics.tags() {
                    let leader = kr.prf().leader(*view, n);
                    let Some(outcome) = &tag.outcome else {
                        continue;
                    };
                    if !result.byzantine.contains(&leader) || outcome == "unfinished" {
                        continue;
                    }
                    if view % 2 == 1 {
                        assert_eq!(
                            outcome, "invalid",
                            "seed {seed}, node {}: view {view} exposed an honest node",
                            o.me
                        );
                        rejected += 1;
                    } else {
                        assert!(
                            outcome == "accepted" || outcome == "decided",
                            "seed {seed}, node {}: view {view} exposed a Byzantine node, outcome {outcome}",
                            o.me
                        );
                        accepted += 1;
                    }
                }
            }
        }
    }
    assert!(
        rejected > 0 && accepted > 0,
        "both edits were tried: {rejected} rejected, {accepted} accepted"
    );
    println!(
        "crafted views: {rejected} exposing an honest node rejected, {accepted} exposing a Byzantine node accepted, over honest nodes"
    );
}

#[test]
fn boundary_commit() {
    for (n, t) in [(8, 6), (16, 12)] {
        for seed in 0..4 {
            run(
                &machines(n, t, seed % 2 == 0),
                AdversaryKind::BoundaryCommit,
                n,
                t,
                seed,
            );
        }
    }
}
