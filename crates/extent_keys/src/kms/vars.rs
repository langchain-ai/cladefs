// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs's own: the variables a host's KMS is configured by ([`Vars`], board 8485, board
//! 8593): which KMS, the bucket KMS's master keys, what a KMS URL the bucket's registry records
//! may reach ([`super::trust`]), and each real KMS's credentials, read from these alone, never from
//! the process's environment behind them.

use super::master::{MASTER_KEY_FILE_VAR, MASTER_KEY_VAR};
use super::{azure, gcp, openbao, trust};
use std::sync::Arc;
use zeroize::{Zeroize as _, Zeroizing};

/// The variable naming a host's KMS by its URL ([`super::from_url`]), which takes it over a master
/// key.
pub const KMS_VAR: &str = "CLADEFS_KMS";

/// AWS credential variables replaced as a group by explicit overrides (board 8485, board 9684).
pub const AWS_CREDENTIAL_VARS: &[&str] = super::aws::CREDENTIAL_VARS;

/// GCP credential variables replaced as a group by explicit overrides (board 8485, board 9684).
pub const GCP_CREDENTIAL_VARS: &[&str] = gcp::CREDENTIAL_VARS;

/// Azure credential variables replaced as a group by explicit overrides (board 8485, board 9684).
pub const AZURE_CREDENTIAL_VARS: &[&str] = azure::CREDENTIAL_VARS;

/// Variable groups replaced as a whole when explicit overrides supply any variable in the group
/// (board 8485 AC #4): so an override's own key id never mixes with the host's ambient session
/// token, nor an override's own KMS with the host's master key.
const GROUPS: [&[&str]; 5] = [
    &[KMS_VAR, MASTER_KEY_VAR, MASTER_KEY_FILE_VAR],
    &[openbao::TOKEN_ENV, openbao::TOKEN_FILE_ENV],
    GCP_CREDENTIAL_VARS,
    AZURE_CREDENTIAL_VARS,
    AWS_CREDENTIAL_VARS,
];

/// The variables read besides: what a recorded KMS URL may reach ([`trust`]), each its own.
const OTHERS: [&str; 4] =
    [trust::HOSTS_VAR, trust::LOCAL_VAR, trust::GCP_PROJECTS_VAR, trust::AWS_ACCOUNTS_VAR];

/// Variables a host's KMS reads, by name, each value zeroed when dropped. Printed by their names
/// alone.
pub struct Vars {
    vars: Vec<(String, Zeroizing<String>)>,
    /// Whether they are backed by the process's environment (so backends such as AWS's default
    /// credential chain may read it when no override owns their group).
    process: bool,
    /// The groups that explicit overrides took of their own ([`GROUPS`], by place): what the
    /// process's environment says of them is not used.
    own: Vec<usize>,
}

impl Vars {
    /// The process's environment, of it those variables a KMS reads ([`kept`]): read once, by
    /// whoever asks, and shared (board 8593). One of them not text is refused, naming it, never
    /// taken for unset.
    pub fn from_env() -> Result<Self, String> {
        let mut vars = Vec::new();
        for (name, value) in node_local::env::vars_os() {
            // A name not text is none of these.
            let Some(name) = name.to_str().filter(|name| kept(name)) else { continue };
            let value = value.into_string().map_err(|value| {
                value.into_encoded_bytes().zeroize();
                format!("{name}: not text")
            })?;
            vars.push((name.to_owned(), Zeroizing::new(value)));
        }
        Ok(Self { vars, process: true, own: Vec::new() })
    }

    /// Combines the process's secret and cloud-credential environment variables with structured
    /// TOML overrides (`[kms]`, e.g. from `Config::kms_and_bucket_vars`), without mutating the
    /// process environment (board 15645, review 424 #2636, board 16821).
    ///
    /// Retired non-secret selector and trust-policy variables (`CLADEFS_KMS`, `CLADEFSD_KMS_LOCAL`,
    /// `CLADEFSD_KMS_HOSTS`, `CLADEFSD_KMS_GCP_PROJECTS`, `CLADEFSD_KMS_AWS_ACCOUNTS`) are NOT
    /// inherited from the ambient environment here — they come exclusively from `overrides`, so
    /// empty TOML allowlists or a TOML bucket-KMS config can never be widened or overridden by
    /// stale environment variables.
    pub fn from_overrides_and_env(
        overrides: impl IntoIterator<Item = (String, String)>,
    ) -> Result<Self, String> {
        Self::from_overrides_and_iter(overrides, node_local::env::vars_os())
    }

    pub(super) fn from_overrides_and_iter(
        overrides: impl IntoIterator<Item = (String, String)>,
        ambient: impl IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
    ) -> Result<Self, String> {
        let own_overrides: Vec<(String, Zeroizing<String>)> = overrides
            .into_iter()
            .filter_map(|(name, value)| {
                let value = Zeroizing::new(value);
                kept(&name).then_some((name, value))
            })
            .collect();
        // Any credential/KMS group set in `overrides` (e.g. a per-mount `cladefsd.env`) replaces
        // the ambient environment for that group as a whole and marks the group owned so backends
        // like `AwsKms` read these explicit credentials instead of falling back to the ambient
        // process credential chain.
        let own: Vec<usize> = (0..GROUPS.len())
            .filter(|&at| own_overrides.iter().any(|(name, _)| GROUPS[at].contains(&name.as_str())))
            .collect();
        let replaced = |name: &str| own.iter().any(|&at| GROUPS[at].contains(&name));

        let mut vars = Vec::new();
        for (name, value) in ambient {
            let Some(name) = name.to_str().filter(|name| kept_ambient_for_config(name)) else {
                continue;
            };
            if replaced(name) {
                value.into_encoded_bytes().zeroize();
                continue;
            }
            let value = value.into_string().map_err(|value| {
                value.into_encoded_bytes().zeroize();
                format!("{name}: not text")
            })?;
            vars.push((name.to_owned(), Zeroizing::new(value)));
        }
        vars.extend(own_overrides);
        Ok(Self { vars, process: true, own })
    }

    /// `vars`, none of the process's: tests'.
    pub fn new(vars: impl IntoIterator<Item = (String, String)>) -> Self {
        let vars = vars.into_iter().map(|(name, value)| (name, Zeroizing::new(value))).collect();
        Self { vars, process: false, own: Vec::new() }
    }

    /// `vars`, as if the process's environment: tests'.
    #[cfg(test)]
    pub(super) fn as_process(vars: impl IntoIterator<Item = (String, String)>) -> Self {
        Self { process: true, ..Self::new(vars) }
    }

    /// The value of `name`, if set and not empty, the last if it is there twice.
    pub fn get(&self, name: &str) -> Option<&str> {
        let found = self.vars.iter().rev().find(|(of, _)| of == name);
        found.map(|(_, value)| value.as_str()).filter(|value| !value.is_empty())
    }

    /// Whether any of `names` is set.
    pub(super) fn any(&self, names: &[&str]) -> bool {
        names.iter().any(|name| self.get(name).is_some())
    }

    /// Whether what they say of `group`, one of [`GROUPS`], is what the process's environment says
    /// of it, which readers of it read alike: theirs is the process's ([`Vars::from_env`]), with
    /// no override taking `group` of its own.
    pub(super) fn reads_process(&self, group: &[&str]) -> bool {
        self.process && !self.owns(group)
    }

    /// Whether explicit overrides took `group`, one of [`GROUPS`], of their own (set empty too).
    pub(super) fn owns(&self, group: &[&str]) -> bool {
        self.own.iter().any(|&at| GROUPS[at] == group)
    }

    /// Them, shared: what a host keeps, once (board 8593).
    pub fn shared(self) -> Arc<Self> {
        Arc::new(self)
    }
}

impl std::fmt::Debug for Vars {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.vars.iter().map(|(name, _)| name)).finish()
    }
}

/// Whether the process's variable `name` is one a KMS reads.
pub fn is_known_var(name: &str) -> bool {
    kept(name)
}

/// Whether the process's variable `name` is one a KMS reads.
fn kept(name: &str) -> bool {
    GROUPS.iter().any(|group| group.contains(&name)) || OTHERS.contains(&name)
}

/// Whether ambient environment variable `name` is allowed to be inherited when loading from TOML
/// ([`Vars::from_overrides_and_env`]): secrets and cloud credentials only, excluding retired KMS URL
/// selectors (`CLADEFS_KMS`) and trust allowlists (`CLADEFSD_KMS_*`; review 424 #2636).
fn kept_ambient_for_config(name: &str) -> bool {
    if name == KMS_VAR || OTHERS.contains(&name) {
        return false;
    }
    GROUPS.iter().any(|group| group.contains(&name))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// board 8593: the process's variables kept are those a KMS reads.
    #[test]
    fn only_the_variables_kmses_read_are_kept() {
        for name in [
            "CLADEFS_KMS",
            "CLADEFS_MASTER_KEY",
            "CLADEFS_KMS_OPENBAO_TOKEN_FILE",
            "AWS_SECRET_ACCESS_KEY",
            "GOOGLE_APPLICATION_CREDENTIALS",
            "AZURE_CLIENT_SECRET",
            "CLADEFSD_KMS_HOSTS",
            "CLADEFSD_KMS_GCP_PROJECTS",
            "CLADEFSD_KMS_AWS_ACCOUNTS",
        ] {
            assert!(kept(name), "{name}");
        }
        for name in [
            "",
            "PATH",
            "HOME",
            "AWS_REGION",
            "AZURE_STORAGE_ACCOUNT_KEY",
            "GOOGLE_BUCKET",
            "CLADEFS_KMSX",
            "CLADEFSD_BUCKET",
            "CLADEFSD_BUCKET_2_CLADEFS_KMS",
        ] {
            assert!(!kept(name), "{name}");
        }
    }

    #[test]
    fn from_overrides_and_env_ignores_retired_kms_trust_and_url_env_vars() {
        let overrides = [("CLADEFSD_KMS_HOSTS".to_owned(), "vault.trusted:8200".to_owned())];
        let ambient = [
            ("CLADEFS_KMS", "local:///evil"),
            ("CLADEFSD_KMS_LOCAL", "1"),
            ("CLADEFSD_KMS_HOSTS", "vault.evil:8200"),
            ("CLADEFSD_KMS_GCP_PROJECTS", "evil-proj"),
            ("CLADEFSD_KMS_AWS_ACCOUNTS", "999999999999"),
            ("CLADEFS_MASTER_KEY", "aa"),
            ("AWS_SECRET_ACCESS_KEY", "sec"),
        ]
        .into_iter()
        .map(|(k, v)| (std::ffi::OsString::from(k), std::ffi::OsString::from(v)));
        let vars = Vars::from_overrides_and_iter(overrides, ambient).unwrap();
        assert_eq!(vars.get("CLADEFS_KMS"), None);
        assert_eq!(vars.get("CLADEFSD_KMS_LOCAL"), None);
        assert_eq!(vars.get("CLADEFSD_KMS_HOSTS"), Some("vault.trusted:8200"));
        assert_eq!(vars.get("CLADEFSD_KMS_GCP_PROJECTS"), None);
        assert_eq!(vars.get("CLADEFSD_KMS_AWS_ACCOUNTS"), None);
        assert_eq!(vars.get("CLADEFS_MASTER_KEY"), Some("aa"));
        assert_eq!(vars.get("AWS_SECRET_ACCESS_KEY"), Some("sec"));
        assert!(vars.reads_process(AWS_CREDENTIAL_VARS));
    }

    #[test]
    fn from_overrides_and_env_marks_overridden_aws_group_owned_and_replaces_ambient() {
        let overrides = [
            ("AWS_ACCESS_KEY_ID".to_owned(), "mount-id".to_owned()),
            ("AWS_SECRET_ACCESS_KEY".to_owned(), "mount-secret".to_owned()),
        ];
        let ambient = [
            ("AWS_ACCESS_KEY_ID", "proc-id"),
            ("AWS_SECRET_ACCESS_KEY", "proc-secret"),
            ("AWS_SESSION_TOKEN", "proc-session"),
        ]
        .into_iter()
        .map(|(k, v)| (std::ffi::OsString::from(k), std::ffi::OsString::from(v)));
        let vars = Vars::from_overrides_and_iter(overrides, ambient).unwrap();
        assert!(vars.owns(AWS_CREDENTIAL_VARS));
        assert!(!vars.reads_process(AWS_CREDENTIAL_VARS));
        assert_eq!(vars.get("AWS_ACCESS_KEY_ID"), Some("mount-id"));
        assert_eq!(vars.get("AWS_SECRET_ACCESS_KEY"), Some("mount-secret"));
        // Ambient session token from the replaced AWS group must not mix with overridden keys.
        assert_eq!(vars.get("AWS_SESSION_TOKEN"), None);
    }
}
