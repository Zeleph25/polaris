//! The simulator's results do not depend on how many threads run a round
//! or on whether signatures are checked once per round or at every node:
//! the same seed gives the same metrics, per-view tags and outputs. One
//! test, run in sequence, because the memo is a setting of the process.

use polaris::local::{IcMachines, IcWxsdMachines, Machines, ParallelWxsdMachines};
use polaris::sim::{AdversaryKind, SimSpec, run_sim};
use polaris_core::{Params, RoundMachine};
use polaris_proto::bb::wxsd::WxsdConfig;
use polaris_proto::compiler::CompilerConfig;

/// Everything a run writes about a node, apart from the time spent
/// verifying signatures, which the memo changes.
fn records<O: serde::Serialize>(outcomes: &[polaris::runner::Outcome<O>]) -> Vec<String> {
    let mut lines = Vec::new();
    for o in outcomes {
        for rec in o.metrics.records(o.me) {
            let mut value = serde_json::to_value(&rec).expect("serializes");
            value
                .as_object_mut()
                .expect("an object")
                .remove("sig_verify_ns");
            lines.push(value.to_string());
        }
        lines.push(serde_json::to_string(&o.output).expect("serializes"));
        lines.push(format!("{:?} {:?}", o.decision_round, o.rounds_run));
    }
    lines
}

fn run<F>(
    machines: &F,
    n: usize,
    t: usize,
    adversary: AdversaryKind,
    threads: usize,
    memo: bool,
) -> Vec<String>
where
    F: Machines,
    <F::M as RoundMachine>::Output: Clone + serde::Serialize,
{
    let result = run_sim(
        &SimSpec {
            n,
            t,
            byzantine: t,
            adversary,
            max_rounds: 5000,
            seed: 11,
            run_id: 1,
            threads,
            memo,
        },
        machines,
    )
    .unwrap_or_else(|e| panic!("{adversary:?} n={n} t={t}: {e}"));
    let mut lines = records(&result.outcomes);
    lines.push(format!("{:?}", result.byzantine));
    lines
}

fn check<F>(machines: &F, n: usize, t: usize, adversary: AdversaryKind)
where
    F: Machines,
    <F::M as RoundMachine>::Output: Clone + serde::Serialize,
{
    let reference = run(machines, n, t, adversary, 1, false);
    for (threads, memo) in [(1, true), (3, true), (3, false), (n, true)] {
        let other = run(machines, n, t, adversary, threads, memo);
        assert_eq!(
            reference, other,
            "{adversary:?} n={n} t={t}: threads {threads}, memo {memo} changed the results"
        );
    }
}

#[test]
fn threads_and_memo_leave_the_results_alone() {
    let (n, t) = (8, 6);
    let params = Params::new(n, t).unwrap();
    check(
        &ParallelWxsdMachines {
            wxsd: WxsdConfig::default().aggregated(),
            input_bytes: 1024,
        },
        n,
        t,
        AdversaryKind::WxsdChaos,
    );
    check(
        &IcWxsdMachines {
            config: CompilerConfig::for_params(params)
                .sequential()
                .sharing_disclosures(),
            wxsd: WxsdConfig::default().aggregated(),
            input_bytes: 1024,
        },
        n,
        t,
        AdversaryKind::WxsdChaos,
    );
    check(
        &IcWxsdMachines {
            config: CompilerConfig::for_params(params),
            wxsd: WxsdConfig::default(),
            input_bytes: 0,
        },
        n,
        t,
        AdversaryKind::Mixed,
    );
    check(
        &IcMachines {
            config: CompilerConfig::for_params(params).sharing_accusations(),
            input_bytes: 1024,
        },
        n,
        t,
        AdversaryKind::DsChaos,
    );
}
