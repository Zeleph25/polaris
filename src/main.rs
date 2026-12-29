//! `polaris` command line: key generation, cluster configs, one node, and a
//! local in-process cluster checked against the simulator.

use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use clap::{Parser, Subcommand};
use polaris::config::{BroadcastKind, LoeRounds, NodeConfig, Protocol, unix_ms_from_now};
use polaris::local::{
    EchoMachines, IcMachines, IcWxsdMachines, LocalSpec, Machines, ParallelDsMachines,
    ParallelWxsdMachines, compare_with_simulator, run_local,
};
use polaris::net::Transport;
use polaris::runner::{Outcome, Schedule, run_node};
use polaris::sim::{AdversaryKind, SimSpec, run_sim};
use polaris_core::{Params, RoundMachine};
use polaris_crypto::keyring::{self, Keyring, NodeKeys};
use polaris_proto::bb::wxsd::WxsdConfig;
use polaris_proto::compiler::CompilerConfig;
use serde::Serialize;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(
    name = "polaris",
    version,
    about = "Interactive Consistency under a dishonest majority"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Write a keyring and one secret file per node into a directory.
    Keygen {
        #[arg(long)]
        n: usize,
        #[arg(long)]
        t: usize,
        #[arg(long, default_value_t = 1)]
        run_id: u64,
        #[arg(long, default_value_t = 1)]
        seed: u64,
        #[arg(long)]
        out: PathBuf,
    },
    /// Write keys and node configs for an n-node cluster on one host
    /// (`polaris node --config <out>/node-<i>.toml` in n terminals), or on
    /// several hosts with `--hosts`.
    Genconfig {
        #[arg(long)]
        n: usize,
        #[arg(long)]
        t: usize,
        #[arg(long, default_value_t = 1)]
        run_id: u64,
        #[arg(long, default_value_t = 1)]
        seed: u64,
        #[arg(long)]
        out: PathBuf,
        /// The one host every node runs on.
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        /// Several hosts, comma-separated: node i runs on the i-th of them
        /// round robin, listening on all interfaces.
        #[arg(long, value_delimiter = ',')]
        hosts: Vec<String>,
        #[arg(long, default_value_t = 7000)]
        base_port: u16,
        #[arg(long, default_value_t = 200)]
        round_ms: u64,
        /// Round 0 starts this many seconds from now; start every node before then.
        #[arg(long, default_value_t = 15)]
        start_in_s: u64,
        #[arg(long, default_value_t = 100)]
        max_rounds: u32,
        #[arg(long, value_enum, default_value_t = Protocol::Echo)]
        protocol: Protocol,
        /// The broadcast of each view (`ic` only).
        #[arg(long, value_enum, default_value_t = BroadcastKind::DolevStrong)]
        broadcast: BroadcastKind,
        /// Rounds of each LearnOrExpose instance (`ic` only).
        #[arg(long, value_enum, default_value_t = LoeRounds::Paper)]
        loe_rounds: LoeRounds,
        /// Rounds between view starts (`ic` only); the default is R.
        #[arg(long)]
        view_spacing: Option<u32>,
        /// Input size in bytes; 0 means the short label `input-of-<i>`.
        #[arg(long, default_value_t = 0)]
        input_bytes: usize,
        /// WXSD: aggregated vote evidence (BLS multi-signatures).
        #[arg(long)]
        aggregate_votes: bool,
        /// WXSD in `parallel`: the instances share the leaders of their
        /// epochs after the first instead of drawing them per instance.
        #[arg(long)]
        shared_election: bool,
        /// `ic`: carry accusations from finished instances into the next ones.
        #[arg(long)]
        share_accusations: bool,
        /// `ic`: send each disclosure once per run instead of once per view.
        #[arg(long)]
        share_disclosures: bool,
        /// Worker threads of each node's runtime; one per core by default.
        /// With k nodes on a host, about cores / k keeps them from
        /// contending for the cores.
        #[arg(long)]
        worker_threads: Option<NonZeroUsize>,
    },
    /// Run one node from a config file.
    Node {
        #[arg(long)]
        config: PathBuf,
    },
    /// Run a protocol in the simulator with Byzantine nodes and write the
    /// honest nodes' metrics and outputs like a network run.
    Sim {
        #[arg(long)]
        n: usize,
        #[arg(long)]
        t: usize,
        /// Byzantine nodes played (at most t); the default is t.
        #[arg(long)]
        byzantine: Option<usize>,
        #[arg(long, value_enum, default_value_t = AdversaryKind::Mixed)]
        adversary: AdversaryKind,
        #[arg(long, value_enum, default_value_t = Protocol::Ic)]
        protocol: Protocol,
        #[arg(long, value_enum, default_value_t = BroadcastKind::DolevStrong)]
        broadcast: BroadcastKind,
        #[arg(long, value_enum, default_value_t = LoeRounds::Paper)]
        loe_rounds: LoeRounds,
        #[arg(long)]
        view_spacing: Option<u32>,
        #[arg(long, default_value_t = 1)]
        seed: u64,
        #[arg(long, default_value_t = 20000)]
        max_rounds: u32,
        #[arg(long, default_value_t = 0)]
        input_bytes: usize,
        #[arg(long)]
        aggregate_votes: bool,
        #[arg(long)]
        shared_election: bool,
        #[arg(long)]
        share_accusations: bool,
        #[arg(long)]
        share_disclosures: bool,
        /// Threads that run the nodes of a round; the results do not depend
        /// on it.
        #[arg(long, default_value_t = 1)]
        threads: usize,
        /// Check every signature at every node instead of each distinct one
        /// once per round; slower, same results.
        #[arg(long)]
        no_memo: bool,
        /// Deliver every copy of a message to a node instead of each
        /// distinct message once, as the network does; slower, same results.
        #[arg(long)]
        every_copy: bool,
        #[arg(long)]
        out: PathBuf,
    },
    /// Run an n-node cluster in this process over TCP and check its
    /// per-round inboxes against the simulator.
    Local {
        #[arg(long, default_value_t = 8)]
        n: usize,
        #[arg(long, default_value_t = 0)]
        t: usize,
        #[arg(long, default_value_t = 200)]
        round_ms: u64,
        #[arg(long, default_value_t = 1)]
        seed: u64,
        #[arg(long, value_enum, default_value_t = Protocol::Echo)]
        protocol: Protocol,
        #[arg(long, value_enum, default_value_t = BroadcastKind::DolevStrong)]
        broadcast: BroadcastKind,
        #[arg(long, value_enum, default_value_t = LoeRounds::Paper)]
        loe_rounds: LoeRounds,
        #[arg(long)]
        view_spacing: Option<u32>,
        #[arg(long, default_value_t = 200)]
        max_rounds: u32,
        #[arg(long, default_value_t = 0)]
        input_bytes: usize,
        #[arg(long)]
        aggregate_votes: bool,
        #[arg(long)]
        shared_election: bool,
        #[arg(long)]
        share_accusations: bool,
        #[arg(long)]
        share_disclosures: bool,
        /// Worker threads of the runtime all nodes share; one per core by default.
        #[arg(long)]
        worker_threads: Option<NonZeroUsize>,
        /// Write per-node metrics, transcripts and outputs here.
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

fn write_keys(
    params: Params,
    run_id: u64,
    seed: u64,
    out: &PathBuf,
) -> anyhow::Result<(Keyring, Vec<NodeKeys>)> {
    std::fs::create_dir_all(out)?;
    let (kr, keys) = keyring::generate(params, run_id, seed);
    kr.save(&out.join("keyring.toml"))?;
    for k in &keys {
        k.save(&out.join(format!("node-{}.secret.toml", k.id)))?;
    }
    Ok((kr, keys))
}

/// Picks the machines of a protocol and broadcast and runs `$body` with
/// them bound to `$m`; the one place that knows every combination.
macro_rules! with_machines {
    ($protocol:expr, $broadcast:expr, $config:expr, $wxsd:expr, $input_bytes:expr, |$m:ident| $body:block) => {
        match ($protocol, $broadcast) {
            (Protocol::Echo, _) => {
                let $m = EchoMachines;
                $body
            }
            (Protocol::Ic, BroadcastKind::DolevStrong) => {
                let $m = IcMachines {
                    config: $config,
                    input_bytes: $input_bytes,
                };
                $body
            }
            (Protocol::Ic, BroadcastKind::Wxsd) => {
                let $m = IcWxsdMachines {
                    config: $config,
                    wxsd: $wxsd,
                    input_bytes: $input_bytes,
                };
                $body
            }
            (Protocol::Parallel, BroadcastKind::DolevStrong) => {
                let $m = ParallelDsMachines {
                    input_bytes: $input_bytes,
                };
                $body
            }
            (Protocol::Parallel, BroadcastKind::Wxsd) => {
                let $m = ParallelWxsdMachines {
                    wxsd: $wxsd,
                    input_bytes: $input_bytes,
                };
                $body
            }
        }
    };
}

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cmd = Cli::parse().cmd;
    let workers = match &cmd {
        Cmd::Node { config } => NodeConfig::load(config)?.worker_threads,
        Cmd::Local { worker_threads, .. } => *worker_threads,
        _ => None,
    };
    let mut runtime = tokio::runtime::Builder::new_multi_thread();
    runtime.enable_all();
    if let Some(w) = workers {
        runtime.worker_threads(w.get());
    }
    runtime.build()?.block_on(run(cmd))
}

async fn run(cmd: Cmd) -> anyhow::Result<()> {
    match cmd {
        Cmd::Keygen {
            n,
            t,
            run_id,
            seed,
            out,
        } => {
            write_keys(Params::new(n, t)?, run_id, seed, &out)?;
            println!("wrote {}/keyring.toml and {n} secret files", out.display());
        }
        Cmd::Genconfig {
            n,
            t,
            run_id,
            seed,
            out,
            host,
            hosts,
            base_port,
            round_ms,
            start_in_s,
            max_rounds,
            protocol,
            broadcast,
            loe_rounds,
            view_spacing,
            input_bytes,
            aggregate_votes,
            shared_election,
            share_accusations,
            share_disclosures,
            worker_threads,
        } => {
            check_shared_election(protocol, broadcast, shared_election)?;
            let params = Params::new(n, t)?;
            write_keys(params, run_id, seed, &out)?;
            let last_port = base_port
                .checked_add(u16::try_from(n.saturating_sub(1))?)
                .context("port range exceeds 65535")?;
            let hosts = if hosts.is_empty() { vec![host] } else { hosts };
            let spread = hosts.len() > 1;
            let peers: Vec<String> = (base_port..=last_port)
                .enumerate()
                .map(|(i, port)| format!("{}:{port}", hosts[i % hosts.len()]))
                .collect();
            let start_at_unix_ms = unix_ms_from_now(Duration::from_secs(start_in_s));
            for i in 0..n {
                let cfg = NodeConfig {
                    id: u16::try_from(i)?,
                    keyring: "keyring.toml".into(),
                    secret: format!("node-{i}.secret.toml").into(),
                    peers: peers.clone(),
                    listen: spread.then(|| format!("0.0.0.0:{}", base_port + i as u16)),
                    round_ms,
                    start_at_unix_ms,
                    max_rounds,
                    linger_rounds: 1,
                    connect_timeout_s: start_in_s + 5,
                    max_frame_bytes: 64 << 20,
                    out_dir: "runs".into(),
                    protocol,
                    broadcast,
                    aggregate_votes,
                    shared_election,
                    share_accusations,
                    share_disclosures,
                    input_bytes,
                    loe_rounds,
                    view_spacing,
                    max_views: None,
                    worker_threads,
                };
                std::fs::write(out.join(format!("node-{i}.toml")), cfg.to_toml()?)?;
            }
            println!(
                "wrote {n} configs into {}; round 0 starts in {start_in_s} s",
                out.display()
            );
        }
        Cmd::Node { config } => {
            let cfg = NodeConfig::load(&config)?;
            let kr = Arc::new(Keyring::load(&cfg.keyring)?);
            let keys = NodeKeys::load(&cfg.secret)?;
            keys.check_against(&kr, cfg.id)?;
            let keys = Arc::new(keys);
            let addrs = cfg
                .peers
                .iter()
                .map(|p| resolve(p))
                .collect::<anyhow::Result<Vec<std::net::SocketAddr>>>()?;
            let listener = Transport::bind(cfg.listen()).await?;
            tracing::info!(node = cfg.id, n = kr.n(), "connecting to peers");
            let transport = Transport::connect(
                keys.clone(),
                kr.clone(),
                listener,
                addrs,
                cfg.max_frame_bytes,
                cfg.connect_timeout(),
            )
            .await?;
            if cfg.start_at_unix_ms != 0 && cfg.start_at_unix_ms <= unix_ms_from_now(Duration::ZERO)
            {
                tracing::warn!(
                    "the start time in the config has already passed: this node begins round 0 at once and \
                     will not be in step with nodes started at another moment; rerun genconfig"
                );
            }
            let start = cfg.start_instant();
            let schedule = Schedule {
                params: kr.params,
                run_id: kr.run_id,
                round: cfg.round(),
                max_rounds: cfg.max_rounds,
                linger_rounds: cfg.linger_rounds,
            };
            tracing::info!(node = cfg.id, "connected; waiting for round 0");
            let config = ic_config(
                kr.params,
                cfg.loe_rounds,
                cfg.view_spacing,
                cfg.max_views,
                cfg.share_accusations,
                cfg.share_disclosures,
            );
            check_shared_election(cfg.protocol, cfg.broadcast, cfg.shared_election)?;
            let wxsd = wxsd_config(cfg.aggregate_votes, cfg.shared_election);
            with_machines!(
                cfg.protocol,
                cfg.broadcast,
                config,
                wxsd,
                cfg.input_bytes,
                |m| {
                    let machine = m.make(&kr, &keys);
                    let outcome = run_node(cfg.id, &schedule, transport, start, machine).await;
                    report(&cfg, &outcome)?;
                }
            );
        }
        Cmd::Sim {
            n,
            t,
            byzantine,
            adversary,
            protocol,
            broadcast,
            loe_rounds,
            view_spacing,
            seed,
            max_rounds,
            input_bytes,
            aggregate_votes,
            shared_election,
            share_accusations,
            share_disclosures,
            threads,
            no_memo,
            every_copy,
            out,
        } => {
            let spec = SimSpec {
                n,
                t,
                byzantine: byzantine.unwrap_or(t),
                adversary,
                max_rounds,
                seed,
                run_id: 1,
                threads,
                memo: !no_memo,
                distinct: !every_copy,
            };
            let config = ic_config(
                Params::new(n, t)?,
                loe_rounds,
                view_spacing,
                None,
                share_accusations,
                share_disclosures,
            );
            check_shared_election(protocol, broadcast, shared_election)?;
            let wxsd = wxsd_config(aggregate_votes, shared_election);
            with_machines!(protocol, broadcast, config, wxsd, input_bytes, |m| {
                sim(&spec, &m, &out)?;
            });
        }
        Cmd::Local {
            n,
            t,
            round_ms,
            seed,
            protocol,
            broadcast,
            loe_rounds,
            view_spacing,
            max_rounds,
            input_bytes,
            aggregate_votes,
            shared_election,
            share_accusations,
            share_disclosures,
            worker_threads: _,
            out,
        } => {
            let spec = LocalSpec {
                n,
                t,
                round: Duration::from_millis(round_ms),
                max_rounds,
                seed,
                run_id: 1,
            };
            let config = ic_config(
                Params::new(n, t)?,
                loe_rounds,
                view_spacing,
                None,
                share_accusations,
                share_disclosures,
            );
            check_shared_election(protocol, broadcast, shared_election)?;
            let wxsd = wxsd_config(aggregate_votes, shared_election);
            with_machines!(protocol, broadcast, config, wxsd, input_bytes, |m| {
                local(&spec, &m, out.as_deref()).await?;
            });
        }
    }
    Ok(())
}

/// `host:port` to a socket address, resolving a host name (IPv4 first).
fn resolve(peer: &str) -> anyhow::Result<std::net::SocketAddr> {
    use std::net::ToSocketAddrs as _;
    let mut found = peer
        .to_socket_addrs()
        .with_context(|| format!("peer address {peer}"))?
        .collect::<Vec<_>>();
    found.sort_by_key(|a| !a.is_ipv4());
    found
        .into_iter()
        .next()
        .with_context(|| format!("peer address {peer} resolves to nothing"))
}

fn wxsd_config(aggregate_votes: bool, shared_election: bool) -> WxsdConfig {
    WxsdConfig {
        aggregate_votes,
        shared_election,
        ..WxsdConfig::default()
    }
}

/// The shared election is a variant of the baseline over WXSD only.
fn check_shared_election(
    protocol: Protocol,
    broadcast: BroadcastKind,
    shared: bool,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        !shared
            || matches!(
                (protocol, broadcast),
                (Protocol::Parallel, BroadcastKind::Wxsd)
            ),
        "the shared election applies to the parallel baseline over WXSD only"
    );
    Ok(())
}

fn ic_config(
    params: Params,
    loe_rounds: LoeRounds,
    view_spacing: Option<u32>,
    max_views: Option<u32>,
    share_accusations: bool,
    share_disclosures: bool,
) -> CompilerConfig {
    let mut config = CompilerConfig::for_params(params).with_loe_rounds(loe_rounds.rounds(params));
    if share_accusations {
        config = config.sharing_accusations();
    }
    if share_disclosures {
        config = config.sharing_disclosures();
    }
    if let Some(c) = view_spacing {
        config = config.with_view_spacing(c);
    }
    if let Some(v) = max_views {
        config = config.with_max_views(v);
    }
    config
}

fn report<O: Serialize>(cfg: &NodeConfig, outcome: &Outcome<O>) -> anyhow::Result<()> {
    outcome.write_to(&cfg.out_dir)?;
    let m = outcome.metrics.total();
    println!(
        "node {}: decided at round {:?}, {} rounds, sent {} msgs / {} B, received {} msgs, {} late; files in {}",
        cfg.id,
        outcome.decision_round,
        outcome.rounds_run,
        m.msgs_sent,
        m.bytes_sent,
        m.msgs_recv,
        m.late_msgs,
        cfg.out_dir.display()
    );
    Ok(())
}

fn sim<F>(spec: &SimSpec, machines: &F, out: &Path) -> anyhow::Result<()>
where
    F: Machines,
    <F::M as RoundMachine>::Output: Clone + Serialize + PartialEq,
{
    let result = run_sim(spec, machines)?;
    result.write_to(out)?;
    let first = result.outcomes[0].output.as_ref();
    let agree = result.outcomes.iter().all(|o| o.output.as_ref() == first);
    let decided: Vec<_> = result.outcomes.iter().map(|o| o.decision_round).collect();
    let m = result.outcomes[0].metrics.total();
    println!(
        "n = {}, t = {}, {} Byzantine ({:?}): honest decision rounds {decided:?}, outputs {}; node {} sent {} msgs / {} B; files in {}",
        spec.n,
        spec.t,
        result.byzantine.len(),
        spec.adversary,
        if agree { "identical" } else { "DIFFER" },
        result.outcomes[0].me,
        m.msgs_sent,
        m.bytes_sent,
        out.display()
    );
    if agree {
        Ok(())
    } else {
        std::process::exit(1);
    }
}

/// Runs the cluster, writes the files, prints the summary, and exits with
/// an error if any inbox differs from the simulator's.
async fn local<F>(spec: &LocalSpec, machines: &F, out: Option<&Path>) -> anyhow::Result<()>
where
    F: Machines,
    <F::M as RoundMachine>::Output: Clone + Serialize + Send + PartialEq,
{
    let result = run_local(spec, machines).await?;
    if let Some(dir) = out {
        for o in &result.outcomes {
            o.write_to(dir)?;
        }
    }
    let decided: Vec<_> = result.outcomes.iter().map(|o| o.decision_round).collect();
    let late: u64 = result
        .outcomes
        .iter()
        .map(|o| o.metrics.total().late_msgs)
        .sum();
    let first = result.outcomes[0].output.as_ref();
    let agree = result.outcomes.iter().all(|o| o.output.as_ref() == first);
    let mismatches = compare_with_simulator(&result, machines, spec.max_rounds)?;
    println!(
        "n = {}, round = {} ms: decision rounds {decided:?}, late messages {late}, outputs {}",
        spec.n,
        spec.round.as_millis(),
        if agree { "identical" } else { "DIFFER" }
    );
    if mismatches.is_empty() {
        println!("per-round inboxes match the simulator exactly");
        Ok(())
    } else {
        println!(
            "{} inboxes differ from the simulator: {mismatches:?}",
            mismatches.len()
        );
        std::process::exit(1);
    }
}
