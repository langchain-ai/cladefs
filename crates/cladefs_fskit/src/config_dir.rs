// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Resolve the same home bucket for the Mac app, formatter and embedded daemon.

use anyhow::Result;
use std::path::Path;

pub struct Settings {
    pub config: cladefs_config::Config,
    pub vars: Vec<(String, String)>,
}

pub fn load(dir: &Path) -> Result<Settings> {
    let mut config = cladefs_config::Config::from_toml_file(&dir.join("cladefsd.toml"))
        .map_err(anyhow::Error::msg)?;
    let env = dir.join("secrets/cladefsd.env");
    let vars = if env.try_exists()? {
        cladefs_config::parse_env_file(&env).map_err(anyhow::Error::msg)?
    } else {
        Vec::new()
    };
    if config.bucket.url.as_deref().is_none_or(|url| url.trim().is_empty()) {
        config.bucket.url = vars
            .iter()
            .rev()
            .find(|(k, v)| k == "CLADEFSD_BUCKET" && !v.trim().is_empty())
            .map(|(_, v)| v.clone());
    }
    Ok(Settings { config, vars })
}
