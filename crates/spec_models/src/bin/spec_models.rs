// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! CLI runner for cladefs's Stateright protocol models.
//!
//! Usage:
//!   spec_models [--threads N] [SPEC...|all]

use std::env;
use std::time::Instant;

use spec_models::{ALL_SPECS, check::default_threads, run_spec};

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut threads = default_threads();
    let mut specs: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--threads" => {
                i += 1;
                threads = args
                    .get(i)
                    .expect("missing --threads value")
                    .parse()
                    .expect("invalid --threads value");
            }
            "all" => specs.extend(ALL_SPECS.iter().map(|s| (*s).to_string())),
            other => specs.push(other.to_string()),
        }
        i += 1;
    }

    if specs.is_empty() {
        specs.extend(ALL_SPECS.iter().map(|s| (*s).to_string()));
    }

    let total_start = Instant::now();
    for spec in &specs {
        let t0 = Instant::now();
        run_spec(spec, threads);
        println!("PASS {spec}: {:.3}s", t0.elapsed().as_secs_f64());
    }
    println!(
        "ALL {} spec suite(s) passed in {:.3}s (threads={threads})",
        specs.len(),
        total_start.elapsed().as_secs_f64()
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_dispatches_placed_parts_spec() {
        run_spec("placed-parts", default_threads());
    }
}
