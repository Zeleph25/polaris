//! LearnOrExpose over a matrix of parameters, adversaries and seeds.
//!
//! Each run picks the Byzantine set and each Byzantine node's behavior from
//! a seeded RNG, so the number of distinct scenarios grows with the seed
//! count and every failure is reproducible from its (n, t, seed) triple.
//! The default test keeps CI fast; the ignored one is the full sweep:
//!
//! ```text
//! cargo test -p polaris-proto --release --test robustness -- --ignored --nocapture
//! ```

mod common;

use common::sweep;
use polaris_core::Params;

#[test]
fn learn_or_expose_random_adversaries_small() {
    sweep(
        &[(4, 2), (6, 3), (8, 4), (8, 6), (10, 9)],
        8,
        false,
        Params::loe_rounds,
    );
}

/// The same scenarios with non-leaders returning as soon as nothing is
/// unresolved, as Algorithm 2 is printed (design.md, deviation 2).
#[test]
fn learn_or_expose_early_return_small() {
    sweep(
        &[(4, 2), (6, 3), (8, 4), (8, 6), (10, 9)],
        8,
        true,
        Params::loe_rounds,
    );
}

/// The same scenarios with the instance cut to the rounds the
/// layer-counting diameter bound allows (`--loe-rounds layers`).
#[test]
fn learn_or_expose_layer_rounds_small() {
    sweep(
        &[(4, 2), (6, 3), (8, 4), (8, 6), (10, 9), (15, 11), (16, 12)],
        8,
        false,
        Params::layer_bound,
    );
}

#[test]
#[ignore = "full sweep, minutes in release mode"]
fn learn_or_expose_random_adversaries_full() {
    sweep(
        &[
            (8, 4),
            (16, 8),
            (16, 12),
            (20, 18),
            (32, 16),
            (32, 24),
            (40, 36),
            (64, 32),
            (64, 48),
        ],
        25,
        false,
        Params::loe_rounds,
    );
}

#[test]
#[ignore = "full sweep, minutes in release mode"]
fn learn_or_expose_layer_rounds_full() {
    sweep(
        &[
            (8, 4),
            (15, 11),
            (16, 8),
            (16, 12),
            (20, 18),
            (32, 16),
            (32, 24),
            (36, 21),
            (40, 36),
            (64, 32),
            (64, 48),
        ],
        25,
        false,
        Params::layer_bound,
    );
}
