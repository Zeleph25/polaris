//! Adversaries aimed at the steps the proofs of Lemma 6.1 lean on, one per
//! test, with the outcome each step predicts:
//!
//! - `chain_of_cliques`: the layering the diameter bound of Claim 2 allows,
//!   against Progress. The hidden node must be exposed by round `R`; the
//!   round it takes says how tight `R` is, and the instance is run again
//!   with the rounds of `--loe-rounds layers`, which must still expose it.
//! - `crafted_vectors`: a Byzantine leader's edits of a valid output,
//!   against Output Soundness and Transferability. Every honest verifier
//!   must reject an exposed or altered honest entry, may accept an exposed
//!   or re-signed Byzantine one, and all must agree.
//! - `printed_rule_exposes_an_honest_node`: the same exposed honest entry
//!   under Algorithm 3 as printed, with open neighborhoods, which every
//!   honest verifier accepts: the counterexample behind deviation 1.
//!
//! Run with `--nocapture` for the tables.

mod common;

use common::{Plan, RUN, Scenario};
use polaris_core::{NodeId, RoundMachine};
use polaris_proto::accusations::Accusation;
use polaris_proto::disclosure::{Disclosure, VerifiableVector};
use polaris_proto::trust_graph::TrustGraph;

#[test]
fn chain_of_cliques() {
    println!(
        "{:>4} {:>4} {:>2} {:>6} {:>7} {:>8} {:>7}",
        "n", "t", "R", "layers", "cliques", "resolved", "R-res"
    );
    for &(n, t) in &[
        (8, 4),
        (8, 6),
        (10, 9),
        (15, 11),
        (16, 8),
        (16, 12),
        (20, 18),
        (32, 24),
        (36, 21),
        (64, 48),
    ] {
        for seed in 0..3 {
            let scenario = Scenario::chain(n, t, seed);
            let Some(Plan::Chain { cliques }) = &scenario.plan else {
                unreachable!()
            };
            let k = cliques.len();
            let params = scenario.kr.params;
            let s = scenario.run(seed);
            assert_eq!(s.exposed, 1, "the hidden node, and only it, is exposed");
            assert!(s.resolved_round <= s.rounds);
            assert_eq!(
                s.resolved_round,
                k as u32 + 1,
                "n = {n}, t = {t}: one clique cut per round after the first"
            );
            // The layer count is the smallest round count the diameter
            // allows; the chain never needs its last round unless n - t = 1,
            // where the chain is a path and uses every one of its n rounds.
            let slack = u32::from(n - t > 1);
            assert!(
                s.resolved_round + slack <= params.layer_bound(),
                "n = {n}, t = {t}: resolved at {} with the layer bound {}",
                s.resolved_round,
                params.layer_bound()
            );
            if seed == 0 {
                let rounds = params.layer_bound();
                let short = Scenario::chain(n, t, seed).with_rounds(rounds).run(seed);
                assert_eq!(short.exposed, 1, "n = {n}, t = {t}, {rounds} rounds");
                assert_eq!(
                    short.resolved_round,
                    k as u32 + 1,
                    "n = {n}, t = {t}, {rounds} rounds"
                );
                println!(
                    "{:>4} {:>4} {:>2} {:>6} {:>7} {:>8} {:>7}",
                    n,
                    t,
                    s.rounds,
                    params.layer_bound(),
                    k,
                    s.resolved_round,
                    s.rounds - s.resolved_round
                );
            }
        }
    }
}

/// What a Byzantine leader could hand to the broadcast, from a valid
/// output of the chain scenario at n = 16, t = 12 (12 Byzantine keys).
struct Crafted {
    name: &'static str,
    vector: VerifiableVector,
    /// What Output Soundness allows: accepted or not.
    accepted: bool,
}

fn crafted(seed: u64) -> (Scenario, Vec<Crafted>) {
    let scenario = Scenario::chain(16, 12, seed);
    let (leader, sim) = scenario.simulate();
    let base = sim.honest(leader).unwrap().output().unwrap().clone();
    let acc = sim.honest(leader).unwrap().accusations().clone();
    let honest = scenario.honest();
    let h = honest[1];
    let byzantine: Vec<NodeId> = scenario.byzantine.iter().collect();
    let x = *byzantine
        .iter()
        .find(|&&b| base.entries[usize::from(b)].is_some())
        .expect("a Byzantine node that disclosed");
    let key = |j: NodeId| scenario.keys[usize::from(j)].clone();

    // Every Byzantine node accusing every honest node: the most the adversary
    // can add to the graph, which cuts the Byzantine side off from the honest one.
    let mut cut = acc.clone();
    for &b in &byzantine {
        for &v in &honest {
            cut.insert(&Accusation::sign(&key(b), RUN, v));
        }
    }

    let mut variants = Vec::new();
    let mut v = base.clone();
    v.entries[usize::from(h)] = None;
    v.proof = cut.aggregate();
    variants.push(Crafted {
        name: "expose an honest node, all Byzantine accusing",
        vector: v,
        accepted: false,
    });
    let mut v = base.clone();
    v.entries[usize::from(h)] = None;
    variants.push(Crafted {
        name: "expose an honest node, proof unchanged",
        vector: v,
        accepted: false,
    });
    let mut v = base.clone();
    let entry = v.entries[usize::from(h)].as_mut().unwrap();
    let mut altered = entry.value.to_vec();
    altered.push(b'!');
    entry.value = altered.into();
    variants.push(Crafted {
        name: "alter an honest value",
        vector: v,
        accepted: false,
    });
    let mut v = base.clone();
    v.entries[usize::from(x)] = None;
    v.proof = cut.aggregate();
    variants.push(Crafted {
        name: "expose a Byzantine node that disclosed",
        vector: v,
        accepted: true,
    });
    let mut v = base.clone();
    v.entries[usize::from(x)] = Some(Disclosure::sign(&key(x), RUN, b"other".to_vec()));
    variants.push(Crafted {
        name: "re-sign a Byzantine value",
        vector: v,
        accepted: true,
    });
    let mut v = base.clone();
    v.entries[usize::from(x)] = Some(Disclosure::sign(&key(h), RUN, b"other".to_vec()));
    variants.push(Crafted {
        name: "a Byzantine entry signed by an honest key",
        vector: v,
        accepted: false,
    });
    (scenario, variants)
}

#[test]
fn crafted_vectors() {
    for seed in 0..3 {
        let (scenario, variants) = crafted(seed);
        let honest = scenario.honest();
        for c in &variants {
            let verdicts: Vec<bool> = honest
                .iter()
                .map(|&v| c.vector.verify(v, &scenario.kr))
                .collect();
            if seed == 0 {
                println!(
                    "{:<48} accepted by {}/{} honest verifiers",
                    c.name,
                    verdicts.iter().filter(|&&ok| ok).count(),
                    verdicts.len()
                );
            }
            assert!(
                verdicts.iter().all(|&ok| ok == verdicts[0]),
                "seed {seed}, {}: verifiers disagree",
                c.name
            );
            assert_eq!(verdicts[0], c.accepted, "seed {seed}, {}", c.name);
        }
    }
}

#[test]
fn printed_rule_exposes_an_honest_node() {
    let (scenario, variants) = crafted(0);
    let c = &variants[0];
    let params = scenario.kr.params;
    let open = params.min_honest() + 2;
    let honest = scenario.honest();
    let exposed = c.vector.exposed();
    let accepts = |threshold: usize| -> Vec<bool> {
        honest
            .iter()
            .map(|&v| {
                let graph =
                    TrustGraph::make_with_threshold(params, threshold, c.vector.proof.edges());
                let reach = graph.component(v);
                exposed.iter().all(|j| !reach.contains(j))
            })
            .collect()
    };
    let closed = accepts(params.min_honest());
    let printed = accepts(open);
    println!(
        "an exposed honest node, {} Byzantine accusing every honest node: closed rule accepts at {}/{} honest verifiers, printed rule at {}/{} (the exposed node itself is the one that rejects)",
        scenario.byzantine.count(),
        closed.iter().filter(|&&ok| ok).count(),
        honest.len(),
        printed.iter().filter(|&&ok| ok).count(),
        honest.len()
    );
    assert!(
        closed.iter().all(|&ok| !ok),
        "the closed rule keeps the honest clique"
    );
    for (&v, &ok) in honest.iter().zip(&printed) {
        assert_eq!(
            ok,
            !exposed.contains(v),
            "the printed rule prunes the honest clique: every honest verifier but the exposed node accepts"
        );
    }
}
