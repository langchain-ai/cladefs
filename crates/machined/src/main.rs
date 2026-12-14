// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! machined, the multi-VM server (crates/machined/README.md): serves its API until SIGTERM or
//! SIGINT, then stops every machine and exits.
//!
//!   machined --images DIR --state DIR [--socket PATH] [--tcp ADDR --tls-cert PEM --tls-key PEM
//!            --tls-client-ca PEM]

#[cfg(all(
    not(madsim),
    any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64"))
))]
mod run {
    use std::net::SocketAddr;
    use std::path::PathBuf;

    use clap::Parser;
    use machined::{Config, Tcp};

    /// machined: many microVMs (Firecracker on Linux, libmachine on macOS) in one process, managed
    /// over gRPC.
    #[derive(Parser)]
    #[command(version)]
    struct Flags {
        /// The Unix socket to serve on: made mode 0600, machined's user's alone.
        #[arg(long)]
        socket: Option<PathBuf>,
        /// The TCP address to serve on, with mutual TLS (the --tls flags).
        #[arg(long, requires_all = ["tls_cert", "tls_key", "tls_client_ca"])]
        tcp: Option<SocketAddr>,
        /// machined's TLS certificate (PEM), for --tcp.
        #[arg(long)]
        tls_cert: Option<PathBuf>,
        /// Its private key (PEM).
        #[arg(long)]
        tls_key: Option<PathBuf>,
        /// The CA (PEM) whose certificates TCP's callers must present.
        #[arg(long)]
        tls_client_ca: Option<PathBuf>,
        /// The directory machines' kernels and initramfses are named in.
        #[arg(long)]
        images: PathBuf,
        /// machined's own directory (its vsock sockets): short.
        #[arg(long)]
        state: PathBuf,
        /// The VMM binary each machine runs in (`firecracker` on Linux, `machined-vm` beside
        /// machined on macOS unless given).
        #[arg(long, alias = "firecracker")]
        helper: Option<PathBuf>,
        /// cladefs's daemon's configuration, cladefsd's TOML (`cladefsd --config`): unless given
        /// (or `--cladefs-socket` is given), one local disk in `<state>/cladefs`, under a master
        /// key of its own there. Mutually exclusive with `--cladefs-socket`.
        #[arg(long, conflicts_with = "cladefs_socket")]
        cladefs_config: Option<PathBuf>,
        /// Connect to an already-running external `cladefsd` control gRPC Unix socket (such as
        /// `CladeFS.app`'s `~/.cladefs/cladefsd.sock`) instead of embedding `cladefsd` in
        /// machined. Mutually exclusive with `--cladefs-config`.
        #[arg(long, conflicts_with = "cladefs_config")]
        cladefs_socket: Option<PathBuf>,
        /// Base directory under /sys/fs/cgroup for per-VM cgroup v2 leaves on Linux (default:
        /// /sys/fs/cgroup/machined-vms).
        #[cfg(target_os = "linux")]
        #[arg(long)]
        cgroup_base: Option<PathBuf>,
        /// Allow starting Linux VMs without per-VM cgroup v2 placement (disables TMO+zram
        /// proactive reclaim; intended only for unprivileged dev/test environments).
        #[cfg(target_os = "linux")]
        #[arg(long)]
        allow_ungoverned_cgroup: bool,
        /// Base UID/GID for per-VM isolated Firecracker processes on Linux (default: 100000).
        #[cfg(target_os = "linux")]
        #[arg(long)]
        vm_uid_base: Option<u32>,
    }

    /// A logger writing to standard error: what machined says, at `RUST_LOG`'s level (`info`
    /// unless it says `debug`, `warn`, ...).
    struct Stderr;

    impl log::Log for Stderr {
        fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
            metadata.level() <= log::max_level()
        }

        fn log(&self, record: &log::Record<'_>) {
            if self.enabled(record.metadata()) {
                eprintln!("{} {}", record.level(), record.args());
            }
        }

        fn flush(&self) {}
    }

    pub(crate) fn main() -> std::io::Result<()> {
        let flags = Flags::parse();
        let level = std::env::var("RUST_LOG")
            // Only a valid environment override changes the default.
            .ok()
            // Only a valid environment override changes the default.
            .and_then(|level| level.parse().ok())
            .unwrap_or(log::LevelFilter::Info);
        log::set_logger(&Stderr).map_err(std::io::Error::other)?;
        log::set_max_level(level);
        let tcp = match (flags.tcp, flags.tls_cert, flags.tls_key, flags.tls_client_ca) {
            (Some(address), Some(cert), Some(key), Some(client_ca)) => {
                Some(Tcp { address, cert, key, client_ca })
            }
            _ => None,
        };
        let helper = match flags.helper {
            Some(helper) => helper,
            None => Config::default_helper()?,
        };
        let cladefs = match (flags.cladefs_socket, flags.cladefs_config) {
            (Some(socket), None) => machined::CladefsMode::External(socket),
            (None, Some(file)) => machined::CladefsMode::from(
                machined::CladefsConfig::from_file(file).map_err(std::io::Error::other)?,
            ),
            (None, None) => machined::CladefsMode::from(Config::default_cladefs(&flags.state)?),
            (Some(_), Some(_)) => unreachable!("clap conflicts_with enforces mutual exclusion"),
        };
        let config = Config {
            cladefs,
            socket: flags.socket,
            tcp,
            images: flags.images,
            helper,
            state: flags.state,
            #[cfg(target_os = "linux")]
            cgroup_base: flags.cgroup_base,
            #[cfg(target_os = "linux")]
            allow_ungoverned_cgroup: flags.allow_ungoverned_cgroup,
            #[cfg(target_os = "linux")]
            vm_uid_base: flags.vm_uid_base,
        };
        tokio::runtime::Builder::new_multi_thread().enable_all().build()?.block_on(async {
            let server = machined::start(config).await?;
            if let Some(socket) = server.socket() {
                log::info!("machined: serving on {}", socket.display());
            }
            if let Some(tcp) = server.tcp_address() {
                log::info!("machined: serving on {tcp}, with mutual TLS");
            }
            use tokio::signal::unix::{SignalKind, signal};
            let (mut term, mut int) =
                (signal(SignalKind::terminate())?, signal(SignalKind::interrupt())?);
            tokio::select! {
                _ = term.recv() => {
                    log::info!("machined: received SIGTERM; stopping every machine");
                }
                _ = int.recv() => {
                    log::info!("machined: received SIGINT; stopping every machine");
                }
                reason = server.daemon_lost() => {
                    log::info!(
                        "machined: external cladefsd stopped ({reason}); stopping every machine"
                    );
                }
            }
            server.shutdown().await
        })
    }
}

#[cfg(all(
    not(madsim),
    any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64"))
))]
fn main() -> std::io::Result<()> {
    run::main()
}

#[cfg(not(all(
    not(madsim),
    any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64"))
)))]
fn main() {
    eprintln!(
        "machined runs natively on Linux (Firecracker/KVM) and arm64 macOS (Hypervisor.framework)"
    );
    std::process::exit(1);
}
