// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! `fused-guest-localize`: readies a guest program's relocatable object for fusing into an
//! unkernel kernel ([`fused_guest::localize`]), and writes the runner of its deferred constructors.
//!
//! Usage: `fused-guest-localize --keep SYMBOL... --runner SYMBOL IN.o OUT.o OUT_RUNNER.S`

use std::process::ExitCode;

fn main() -> ExitCode {
    match run(std::env::args().skip(1).collect()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("fused-guest-localize: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: Vec<String>) -> Result<(), String> {
    let mut keep = Vec::new();
    let mut runner = None;
    let mut paths = Vec::new();
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--keep" => keep.push(args.next().ok_or("--keep needs a symbol")?),
            "--runner" => runner = Some(args.next().ok_or("--runner needs a symbol")?),
            _ => paths.push(arg),
        }
    }
    let runner = runner.ok_or("missing --runner SYMBOL")?;
    let [input, output, runner_asm] = <[String; 3]>::try_from(paths).map_err(
        |_| "usage: fused-guest-localize --keep SYMBOL... --runner SYMBOL IN.o OUT.o OUT_RUNNER.S",
    )?;
    let object = std::fs::read(&input).map_err(|e| format!("reading {input}: {e}"))?;
    let keep: Vec<&str> = keep.iter().map(String::as_str).collect();
    let localized = fused_guest::localize(&object, &keep, &format!("{runner}_ctor_"))
        .map_err(|e| format!("{input}: {e}"))?;
    std::fs::write(&output, &localized.bytes).map_err(|e| format!("writing {output}: {e}"))?;
    let asm = fused_guest::constructors_runner_asm(&runner, &localized.constructors);
    std::fs::write(&runner_asm, asm).map_err(|e| format!("writing {runner_asm}: {e}"))?;
    eprintln!(
        "fused-guest-localize: {input}: {} symbols localized, {} constructors deferred to {runner}",
        localized.localized,
        localized.constructors.len()
    );
    Ok(())
}
