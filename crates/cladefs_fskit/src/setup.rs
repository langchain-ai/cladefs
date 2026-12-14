// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Keep formatting in a separate process so its host never shares the daemon's caches.

#[cfg(not(madsim))]
mod config_dir;

#[cfg(not(madsim))]
fn main() -> anyhow::Result<()> {
    use anyhow::{Context, ensure};
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [command, dir] = args.as_slice() else { anyhow::bail!("expected probe|format DIR") };
    let settings = config_dir::load(std::path::Path::new(dir))?;
    let cfg = settings.config;
    if command == "probe" {
        println!("{}", if cfg.bucket.url.is_some() { "configured" } else { "local" });
        return Ok(());
    }
    ensure!(command == "format", "unknown setup operation");
    cfg.validate_for_daemon().map_err(anyhow::Error::msg)?;
    let url = cfg.bucket.url.as_deref().context("missing bucket URL")?;
    let host = cladefs_core::Host::new();
    host.configure_with_vars(&cfg, settings.vars).map_err(anyhow::Error::msg)?;
    cladefs_core::bucket::format_bucket_on(&host, url, Default::default(), true)
        .map_err(|err| anyhow::anyhow!("{err:#}"))?;
    Ok(())
}

#[cfg(madsim)]
fn main() {
    panic!("bucket setup requires a real host");
}
