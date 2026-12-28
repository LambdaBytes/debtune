// Definición de la línea de órdenes (02 §7), sin dependencias del resto del crate: `build.rs` la
// incluye para generar el manual y las completions, y `cli` la usa para leer los argumentos. Por
// eso no lleva comentarios internos de módulo (`//!`), que `include!` no admite.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

/// Debian system configuration from a TUI and a CLI. Without a command, opens the TUI.
#[derive(Parser)]
#[command(
    name = "debtune",
    version,
    about,
    args_conflicts_with_subcommands = true
)]
pub(super) struct Cli {
    /// Theme of the TUI for this run. Without it: NO_COLOR gives monochrome; otherwise dark with
    /// direct color (COLORTERM=truecolor), or the terminal colors.
    #[arg(long, value_enum, value_name = "THEME")]
    pub(super) theme: Option<ThemeArg>,
    #[command(subcommand)]
    pub(super) command: Option<Command>,
}

/// Temas que se eligen con `--theme` (DA-11); el monocromo sale de `NO_COLOR`.
#[derive(Clone, Copy, ValueEnum)]
pub(super) enum ThemeArg {
    Dark,
    Light,
    Terminal,
}

/// Los modos de `updates plan` y `updates apply` (glosario §5).
#[derive(Clone, Copy, ValueEnum)]
pub(super) enum UpgradeArg {
    /// apt-get upgrade: by default it removes no package and installs no new one.
    Upgrade,
    /// apt-get dist-upgrade: may remove packages and install new ones.
    FullUpgrade,
}

#[derive(Subcommand)]
pub(super) enum Command {
    /// Check that a recipe follows its schema_version: YAML subset, known fields, value types and
    /// the form of the hostname, time zone and locale names. Values are not checked against this
    /// system: plan checks that the time zone and the interfaces exist and that the locales are
    /// supported. Changes nothing.
    Validate {
        /// Recipe file.
        #[arg(short = 'f', long = "file", value_name = "FILE")]
        file: PathBuf,
    },
    /// Show what apply would change to reach a recipe: changes, drift, risk and why it would be
    /// blocked. Changes nothing. Without root the state of DebTune cannot be read, so drift is
    /// unknown and the plan is informative.
    Plan {
        /// Recipe file.
        #[arg(short = 'f', long = "file", value_name = "FILE")]
        file: PathBuf,
        /// Print the plan as JSON (api_version 1).
        #[arg(long)]
        json: bool,
        /// Resolve the drift of FIELD (system.hostname, system.timezone, system.locale.default,
        /// system.locale.generate or network.interfaces.ID.FIELD): adopt the current value if the
        /// recipe asks for it, or overwrite it. Can be repeated.
        #[arg(long = "resolve-drift", value_name = "FIELD")]
        resolve_drift: Vec<String>,
        /// Seconds (60 to 600) to confirm a network change with debtune confirm from a new SSH
        /// session, before it is rolled back.
        #[arg(
            long = "confirm-within",
            value_name = "SECONDS",
            default_value_t = 120,
            value_parser = clap::value_parser!(u32).range(60..=600)
        )]
        confirm_within: u32,
    },
    /// Change the system to reach a recipe: show the plan, ask to type apply, then apply it, verify
    /// it and roll it back if it fails. Needs root and a terminal.
    Apply {
        /// Recipe file.
        #[arg(short = 'f', long = "file", value_name = "FILE")]
        file: PathBuf,
        /// Print the result as JSON (api_version 1), alone on stdout: the plan, the
        /// questions and the progress go to stderr, which must then be the terminal.
        #[arg(long)]
        json: bool,
        /// Resolve the drift of FIELD (system.hostname, system.timezone, system.locale.default,
        /// system.locale.generate or network.interfaces.ID.FIELD): adopt the current value if the
        /// recipe asks for it, or overwrite it. Can be repeated.
        #[arg(long = "resolve-drift", value_name = "FIELD")]
        resolve_drift: Vec<String>,
        /// Seconds (60 to 600) to confirm a network change with debtune confirm from a new SSH
        /// session, before it is rolled back.
        #[arg(
            long = "confirm-within",
            value_name = "SECONDS",
            default_value_t = 120,
            value_parser = clap::value_parser!(u32).range(60..=600)
        )]
        confirm_within: u32,
    },
    /// Confirm the network change ID that awaits confirmation, from a new SSH connection (through a
    /// changed interface if the change affects remote access) or from the local console, before its
    /// deadline. Needs root. Without it, the change is rolled back at the deadline.
    Confirm {
        /// Transaction id, as debtune apply and debtune status show it.
        #[arg(value_name = "ID")]
        id: String,
        /// Print the result as JSON (api_version 1).
        #[arg(long)]
        json: bool,
    },
    /// Roll back the interrupted transaction ID that reserves the target (see debtune status).
    /// Needs root. Only that transaction can be rolled back.
    Rollback {
        /// Transaction id, as debtune status shows it.
        #[arg(value_name = "ID")]
        id: String,
        /// Print the result as JSON (api_version 1).
        #[arg(long)]
        json: bool,
    },
    /// Recover the network transaction ID when its deadline passes, or every unfinished network
    /// transaction at boot: run by the timer that apply arms and by the debtune-recover units, not
    /// by hand. Needs root.
    #[command(hide = true, group(clap::ArgGroup::new("which").required(true).args(["id", "boot", "verify"])))]
    Recover {
        /// Transaction id.
        #[arg(value_name = "ID")]
        id: Option<String>,
        /// Before the network managers start: restore the files, without reactivating.
        #[arg(long)]
        boot: bool,
        /// With the network managers running: roll back by batches and verify what runs.
        #[arg(long)]
        verify: bool,
    },
    /// Show this system: OS, hardware, resources, timezone, locales and network interfaces. Needs
    /// no root. Changes nothing.
    Inventory {
        /// Print the response as JSON (api_version 1).
        #[arg(long)]
        json: bool,
    },
    /// Show the target, what identifies the system and what this build can do with it. Changes
    /// nothing.
    Status {
        /// Print the response as JSON (api_version 1).
        #[arg(long)]
        json: bool,
    },
    /// System updates with APT.
    Updates {
        #[command(subcommand)]
        command: UpdatesCommand,
    },
    /// Actions on systemd services (.service units).
    Services {
        #[command(subcommand)]
        command: ServicesCommand,
    },
}

/// What `debtune services ACTION UNIT` does to the unit.
#[derive(Clone, Copy, ValueEnum)]
pub(super) enum ServiceArg {
    Start,
    Stop,
    Restart,
    Reload,
    Enable,
    Disable,
}

/// One unit, by name; without a unit type suffix it is a .service, as for systemctl.
#[derive(Args)]
pub(super) struct ServiceTarget {
    /// The unit, like cups or cups.service.
    pub(super) unit: String,
    /// Print the plan or the result as JSON (api_version 1), alone on stdout: an action shows
    /// its plan, its questions and its progress on stderr, which must then be the terminal.
    #[arg(long)]
    pub(super) json: bool,
}

#[derive(Subcommand)]
pub(super) enum ServicesCommand {
    /// Show, as a plan, what ACTION would do to UNIT: its state, what systemd would also stop,
    /// start or reload with it, the links enable or disable would make or remove, the risk and
    /// what blocks it, such as stopping, disabling or restarting a unit that this SSH session may
    /// depend on. Needs no root. Changes nothing.
    Plan {
        #[arg(value_enum)]
        action: ServiceArg,
        #[command(flatten)]
        target: ServiceTarget,
    },
    /// Start UNIT, as root on a terminal, once authorized by typing apply, and check that it
    /// keeps running. DebTune does not undo it.
    Start(ServiceTarget),
    /// Stop UNIT, as root on a terminal, once authorized by typing apply. For a unit this SSH
    /// session may depend on, only from the local console, typing its name too. DebTune does not
    /// undo it.
    Stop(ServiceTarget),
    /// Restart UNIT, as root on a terminal, once authorized by typing apply, and check that a new
    /// run keeps running. For a unit this SSH session may depend on, only from the local console,
    /// typing its name too. DebTune does not undo it.
    Restart(ServiceTarget),
    /// Reload UNIT's configuration with its own reload command, as root on a terminal, once
    /// authorized by typing apply. DebTune does not undo it.
    Reload(ServiceTarget),
    /// Enable UNIT at boot, as root on a terminal, once authorized by typing apply: DebTune makes
    /// the links its [Install] section names and reloads systemd. DebTune does not undo it.
    Enable(ServiceTarget),
    /// Disable UNIT at boot, as root on a terminal, once authorized by typing apply: DebTune
    /// removes the links its [Install] section names and reloads systemd. For a unit this SSH
    /// session may depend on, only from the local console, typing its name too. DebTune does not
    /// undo it.
    Disable(ServiceTarget),
}

#[derive(Subcommand)]
pub(super) enum UpdatesCommand {
    /// Show what APT would do with its package lists: the sources and the date of their lists,
    /// the upgrades of apt-get upgrade and of dist-upgrade (full-upgrade), held packages, the
    /// reboot marker and dpkg --audit. Without --refresh it needs no root and changes nothing.
    Check {
        /// Print the response as JSON (api_version 1).
        #[arg(long)]
        json: bool,
        /// Refresh the package lists first with apt-get update, as root, with the system's APT
        /// configuration and its APT::Update hooks. It does not run, and changes nothing, if
        /// another DebTune or APT process holds its lock: it never waits.
        #[arg(long)]
        refresh: bool,
    },
    /// Show, as a plan, what a mode of APT would do with the package lists it already has: each
    /// package with its architecture, its versions and the SHA-256 of its .deb in the index, the
    /// removals apart, held packages, the space, the risk and what blocks it. Its plan_id binds it
    /// to those packages and to the state of dpkg. Needs no root. Changes nothing.
    Plan {
        /// upgrade or full-upgrade.
        #[arg(long, value_enum)]
        mode: UpgradeArg,
        /// Print the response as JSON (api_version 1).
        #[arg(long)]
        json: bool,
    },
    /// Plan a mode as updates plan does and, as root on a terminal, apply it once authorized by
    /// typing apply, and remove for removals. apt-get runs in a systemd scope of its own, which
    /// keeps going and closes the transaction if this terminal goes away. A check run by dpkg
    /// refuses anything that was not authorized. The user's changes to configuration files are
    /// kept. Packages cannot be rolled back, and the system is never rebooted.
    Apply {
        /// upgrade or full-upgrade.
        #[arg(long, value_enum)]
        mode: UpgradeArg,
        /// Print the result as JSON (api_version 1), alone on stdout: the plan, the
        /// questions and the progress go to stderr, which must then be the terminal.
        #[arg(long)]
        json: bool,
    },
    /// The check that APT runs before dpkg for a transaction of updates apply; with --mark, the
    /// last one, which records that it passed.
    #[command(hide = true)]
    Gate {
        id: String,
        #[arg(long)]
        mark: bool,
    },
    /// The process that runs apt-get for a transaction of updates apply.
    #[command(hide = true)]
    Worker {
        id: String,
        #[arg(long)]
        lock_fd: i32,
        #[arg(long)]
        go_fd: i32,
    },
}
