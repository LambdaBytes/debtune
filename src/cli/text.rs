//! Salida de texto de las consultas, construida solo desde las respuestas de `app`. Lo que falta en
//! la respuesta se muestra como `unknown`; el motivo está en las líneas `Warning`.

use std::fmt::{Display, Write as _};

use crate::app::{
    ActionKind, AptSource, Expiry, IndexState, PackageAction, PackagePhase, Reboot, RefreshStatus,
    Simulation, UpdatesPlan, UpdatesResponse, UpgradeMode, UpgradeResult,
};
use crate::app::{
    ApplyResult, Capabilities, ChangeKind, Collection, FieldId, InventoryResponse, Network, Os,
    Plan, Progress, SSH_CONFIG_SCOPE as CONFIG_SCOPE, Services, Ssh, StatusResponse, Target,
    TransactionState, Value, confirm_instruction,
};
use crate::app::{LinkChange, ServicePlan, ServiceResult, UnitState};
use crate::model::PlanStatus;

const UNKNOWN: &str = "unknown";
const GIB: f64 = 1024.0 * 1024.0 * 1024.0;

pub(super) fn inventory(r: &InventoryResponse) -> String {
    let s = &r.system;
    let mut out = String::new();
    target(&mut out, &r.target);
    row(&mut out, "OS", os(s.os.as_ref()));
    row(&mut out, "Hostname", or_unknown(s.hostname.as_ref()));
    row(
        &mut out,
        "Architecture",
        or_unknown(s.architecture.as_ref()),
    );
    row(&mut out, "Kernel", or_unknown(s.kernel.as_ref()));
    row(
        &mut out,
        "Uptime",
        or_unknown(s.uptime_seconds.map(duration)),
    );
    row(
        &mut out,
        "Hardware",
        or_unknown(s.hardware.as_ref().map(|h| &h.model)),
    );
    row(
        &mut out,
        "Memory",
        or_unknown(s.memory.map(|m| usage(m.available_bytes, m.total_bytes))),
    );
    row(
        &mut out,
        "Root FS",
        or_unknown(s.rootfs.map(|f| usage(f.available_bytes, f.total_bytes))),
    );
    row(&mut out, "Timezone", or_unknown(s.timezone.as_ref()));
    let locale = s.locale.as_ref();
    row(
        &mut out,
        "Locale",
        or_unknown(locale.and_then(|l| l.default.as_ref())),
    );
    row(
        &mut out,
        "Generate",
        or_unknown(locale.and_then(|l| l.generate.as_deref()).map(list)),
    );
    interfaces(&mut out, r.network.as_ref());
    ssh(&mut out, r.ssh.as_ref());
    services(&mut out, r.services.as_ref());
    match &r.reboot {
        None => row(&mut out, "Reboot", UNKNOWN),
        Some(reboot) => row(&mut out, "Reboot", reboot_text(reboot)),
    }
    capabilities(&mut out, &r.capabilities);
    collection(&mut out, &r.collection);
    out
}

/// Los servicios que systemd tiene en memoria: cuántos y los que fallaron, no uno por línea.
fn services(out: &mut String, services: Option<&Services>) {
    let Some(s) = services else {
        row(out, "Services", UNKNOWN);
        return;
    };
    let failed: Vec<&str> = s.failed().map(|u| u.id.as_str()).collect();
    let failed = if failed.is_empty() {
        "none failed".to_owned()
    } else {
        format!("{} failed: {}", failed.len(), failed.join(", "))
    };
    row(
        out,
        "Services",
        format!("{} loaded in systemd, {failed}", s.units.len()),
    );
}

/// `updates check`: las fuentes, cada modo, los retenidos, el marcador de reinicio y `dpkg
/// --audit`. Lo que falta sale `unknown`; su motivo, en `Warning`.
pub(super) fn updates(r: &UpdatesResponse) -> String {
    let u = &r.updates;
    let mut out = String::new();
    target(&mut out, &r.target);
    let lists = match r.refresh.as_ref().map(|f| f.status) {
        None => "the package lists are not refreshed",
        Some(RefreshStatus::Done) => "just after refreshing the package lists",
        Some(RefreshStatus::Failed) => "the refresh of the package lists failed: see Warning",
    };
    row(
        &mut out,
        "Checked",
        format_args!("{} ({lists})", r.checked_at),
    );
    match &u.sources {
        None => row(&mut out, "Source", UNKNOWN),
        Some(s) if s.is_empty() => row(&mut out, "Source", "none"),
        Some(sources) => {
            for s in sources {
                row(&mut out, "Source", source(s));
            }
        }
    }
    simulation(&mut out, "Upgrade", u.upgrade.as_ref());
    simulation(&mut out, "Full upgrade", u.dist_upgrade.as_ref());
    match &u.held {
        None => row(&mut out, "Held", UNKNOWN),
        Some(h) if h.is_empty() => row(&mut out, "Held", "none"),
        Some(h) => row(&mut out, "Held", list(h)),
    }
    match &u.reboot {
        None => row(&mut out, "Reboot", UNKNOWN),
        Some(r) => row(&mut out, "Reboot", reboot_text(r)),
    }
    match &u.dpkg_audit {
        None => row(&mut out, "dpkg audit", UNKNOWN),
        Some(a) if a.trim().is_empty() => row(&mut out, "dpkg audit", "nothing reported"),
        Some(a) => {
            for (i, line) in a.lines().filter(|l| !l.trim().is_empty()).enumerate() {
                row(
                    &mut out,
                    if i == 0 { "dpkg audit" } else { "" },
                    line.trim(),
                );
            }
        }
    }
    collection(&mut out, &r.collection);
    out
}

/// `updates plan`: el plan, lo que lo bloquea, cada acción, el espacio, los retenidos, las fuentes
/// y `dpkg --audit`.
pub(super) fn updates_plan(p: &UpdatesPlan) -> String {
    let mut out = String::new();
    target(&mut out, &p.target);
    row(
        &mut out,
        "Checked",
        format_args!("{} (the package lists are not refreshed)", p.checked_at),
    );
    let mode = match p.mode {
        UpgradeMode::Upgrade => "upgrade",
        UpgradeMode::FullUpgrade => "full-upgrade",
    };
    row(&mut out, "Mode", mode);
    let status = match p.status {
        PlanStatus::NoChanges => "no changes".to_owned(),
        s => s.to_string(),
    };
    row(&mut out, "Plan", format_args!("{status} ({})", p.plan_id));
    for c in &p.blocked {
        row(&mut out, "Blocked", &c.message);
    }
    let reasons: Vec<String> = p.risk.reasons.iter().map(ToString::to_string).collect();
    row(
        &mut out,
        "Risk",
        if reasons.is_empty() {
            p.risk.level.to_string()
        } else {
            format!("{}: {}", p.risk.level, reasons.join(", "))
        },
    );
    row(&mut out, "Reversible", "no: packages cannot be rolled back");
    if p.actions.is_empty() {
        row(&mut out, "Actions", "none");
    }
    for a in &p.actions {
        let (label, line) = package_action(a);
        row(&mut out, label, line);
    }
    let download = p
        .space
        .download_bytes
        .map_or_else(|| UNKNOWN.to_owned(), |b| format!("{b} bytes"));
    let change = p
        .space
        .installed_change_kib
        .map_or_else(|| UNKNOWN.to_owned(), |k| format!("{k:+} KiB"));
    row(
        &mut out,
        "Space",
        format_args!("download {download}, installed {change}"),
    );
    match &p.held {
        None => row(&mut out, "Held", UNKNOWN),
        Some(h) => row(&mut out, "Held", list(h)),
    }
    match &p.sources {
        None => row(&mut out, "Source", UNKNOWN),
        Some(s) if s.is_empty() => row(&mut out, "Source", "none"),
        Some(sources) => {
            for s in sources {
                row(&mut out, "Source", source(s));
            }
        }
    }
    match p.dpkg_audit.as_deref().map(str::trim) {
        None => row(&mut out, "dpkg audit", UNKNOWN),
        Some("") => row(&mut out, "dpkg audit", "nothing reported"),
        Some(a) => {
            for (i, line) in a.lines().filter(|l| !l.trim().is_empty()).enumerate() {
                row(
                    &mut out,
                    if i == 0 { "dpkg audit" } else { "" },
                    line.trim(),
                );
            }
        }
    }
    collection(&mut out, &p.collection);
    out
}

/// El estado de una unidad en una línea: `active (running), enabled`.
fn unit_state(u: &UnitState) -> String {
    let sub = if u.sub_state.is_empty() {
        String::new()
    } else {
        format!(" ({})", u.sub_state)
    };
    let file = if u.unit_file_state.is_empty() {
        UNKNOWN
    } else {
        &u.unit_file_state
    };
    format!("{}{sub}, {file}", u.active_state)
}

fn link_change(l: &LinkChange) -> String {
    if l.create {
        format!("create {} -> {}", l.path, l.target)
    } else {
        format!("remove {}", l.path)
    }
}

/// El plan de una acción de `services` en texto (plan de P4, P4-4).
pub(super) fn services_plan(p: &ServicePlan) -> String {
    let mut out = String::new();
    target(&mut out, &p.target);
    match &p.requested {
        Some(asked) => row(
            &mut out,
            "Unit",
            format_args!("{} (asked as {asked})", p.unit),
        ),
        None => row(&mut out, "Unit", &p.unit),
    }
    row(&mut out, "Session", &p.session);
    let status = match p.status {
        PlanStatus::NoChanges => "no changes".to_owned(),
        s => s.to_string(),
    };
    row(&mut out, "Plan", format_args!("{status} ({})", p.plan_id));
    for c in &p.blocked {
        row(&mut out, "Blocked", &c.message);
    }
    row(&mut out, "Now", unit_state(&p.before));
    row(&mut out, "Action", p.action);
    row(&mut out, "After", &p.expected);
    for (label, units) in [
        ("Also stops", &p.also_stops),
        ("Also starts", &p.also_starts),
        ("Also reloads", &p.also_reloads),
    ] {
        if !units.is_empty() {
            row(&mut out, label, list(units));
        }
    }
    for l in &p.links {
        row(&mut out, "Links", link_change(l));
    }
    if p.reloads_systemd {
        row(
            &mut out,
            "Reload",
            "systemd reloads its configuration, which also applies what changed on disk since \
             its last reload",
        );
    }
    for w in &p.warnings {
        row(&mut out, "Warning", w);
    }
    let reasons: Vec<String> = p.risk.reasons.iter().map(ToString::to_string).collect();
    row(
        &mut out,
        "Risk",
        if reasons.is_empty() {
            p.risk.level.to_string()
        } else {
            format!("{}: {}", p.risk.level, reasons.join(", "))
        },
    );
    row(&mut out, "Rollback", "none: DebTune does not undo it");
    out
}

/// El resultado de una acción de `services` en texto.
pub(super) fn service_result(r: &ServiceResult) -> String {
    let mut out = String::new();
    row(
        &mut out,
        "Transaction",
        format_args!(
            "{} {}",
            r.transaction_id,
            r.state
                .map_or_else(|| "waiting for systemd".to_owned(), |s| s.to_string())
        ),
    );
    row(&mut out, "Unit", format_args!("{} {}", r.action, r.unit));
    row(&mut out, "Before", unit_state(&r.before));
    match &r.after {
        Some(after) => row(&mut out, "After", unit_state(after)),
        None => row(&mut out, "After", UNKNOWN),
    }
    for l in &r.links {
        row(&mut out, "Links", link_change(l));
    }
    if let Some(note) = &r.note {
        row(&mut out, "Note", note);
    }
    out
}

/// Hasta dónde llegó el trabajador de una transacción de paquetes que reserva el target, y quién la
/// cierra (plan de P4, P4-3).
fn package_phase(phase: PackagePhase) -> String {
    let at = match phase {
        PackagePhase::Waiting => "its worker had not started",
        PackagePhase::Downloading => "its worker was downloading",
        PackagePhase::Installing => "its worker was installing",
        PackagePhase::Verifying => "its worker was checking dpkg",
    };
    format!(
        "{at}; packages cannot be rolled back: once the worker and APT end, the next change made \
         with sudo debtune checks dpkg and closes it"
    )
}

/// El resultado de `updates apply` en texto: cada acción con lo que dpkg tiene ahora.
pub(super) fn upgrade_result(r: &UpgradeResult) -> String {
    let mut out = String::new();
    row(
        &mut out,
        "Transaction",
        format_args!("{} {}", r.transaction_id, r.state),
    );
    if let Some(code) = r.code {
        row(&mut out, "Code", code);
    }
    for d in &r.actions {
        let (label, line) = package_action(&d.action);
        let done = match d.done {
            Some(true) => "done",
            Some(false) => "not done",
            None => UNKNOWN,
        };
        row(&mut out, label, format_args!("{line}: {done}"));
    }
    if let Some(note) = &r.note {
        row(&mut out, "Note", note);
    }
    for c in &r.kept_conffiles {
        row(
            &mut out,
            "Conffile",
            format_args!("{c} kept; the package's version is {c}.dpkg-dist"),
        );
    }
    let reboot = match r.reboot_required {
        Some(true) => "required: DebTune never reboots",
        Some(false) => "not required",
        None => UNKNOWN,
    };
    row(&mut out, "Reboot", reboot);
    out
}

/// El principio de la SHA-256 del `.deb` de una acción; entera, en el JSON.
fn sha(a: &PackageAction) -> String {
    a.sha256
        .as_deref()
        .and_then(|s| s.get(..16))
        .map_or_else(String::new, |s| format!(" sha256:{s}…"))
}

/// Una acción: `pkg:arch old -> new · origins`, como un alta (`new`) o una baja (`old`).
fn package_action(a: &PackageAction) -> (&'static str, String) {
    let name = format!("{}:{}", a.package, a.architecture);
    let origins = if a.origins.is_empty() {
        String::new()
    } else {
        format!(" ({})", a.origins.join(", "))
    };
    let unknown = || UNKNOWN.to_owned();
    match a.action {
        ActionKind::Upgrade => (
            "Upgrade",
            format!(
                "{name} {} -> {}{origins}{}",
                a.installed.clone().unwrap_or_else(unknown),
                a.version.clone().unwrap_or_else(unknown),
                sha(a)
            ),
        ),
        ActionKind::Install => (
            "Install",
            format!(
                "{name} {}{origins}{}",
                a.version.clone().unwrap_or_else(unknown),
                sha(a)
            ),
        ),
        ActionKind::Remove => (
            "Remove",
            format!("{name} {}", a.installed.clone().unwrap_or_else(unknown)),
        ),
    }
}

/// El marcador de reinicio y sus paquetes; sin marcador, ningún paquete lo pidió.
pub(super) fn reboot_text(r: &Reboot) -> String {
    match (r.marker, &r.packages) {
        (false, _) => "no package asked for it (no marker)".to_owned(),
        (true, None) => "asked for (its package list cannot be read)".to_owned(),
        (true, Some(p)) if p.is_empty() => "asked for by a package".to_owned(),
        (true, Some(p)) => format!("asked for by {}", p.join(", ")),
    }
}

/// Una fuente: su entrada, su suite, la fecha y la caducidad de su `Release` y sus índices. La URI
/// no se muestra.
fn source(s: &AptSource) -> String {
    let mut text = s
        .entry
        .clone()
        .unwrap_or_else(|| "(entry unknown)".to_owned());
    match (&s.suite, &s.codename) {
        (Some(suite), Some(codename)) if suite != codename => {
            let _ = write!(text, " {suite} ({codename})");
        }
        (Some(name), _) | (None, Some(name)) => {
            let _ = write!(text, " {name}");
        }
        (None, None) => {}
    }
    let _ = write!(text, ": published {}", or_unknown(s.date.as_ref()));
    let until = s.valid_until.as_deref().unwrap_or(UNKNOWN);
    match s.expiry {
        Expiry::Valid => {
            let _ = write!(text, ", valid until {until}");
        }
        Expiry::Expired => {
            let _ = write!(text, ", EXPIRED {until}");
        }
        Expiry::NotPublished => text.push_str(", no expiry date"),
        Expiry::Unknown => text.push_str(", expiry unknown"),
    }
    // Recuentos: los nombres de las listas llevan componentes que escribe el administrador.
    let count = |state: IndexState| s.indexes.iter().filter(|i| i.state == state).count();
    let unknown = count(IndexState::Unknown);
    if unknown > 0 {
        let _ = write!(text, "; {unknown} package lists not checked");
    }
    let missing = count(IndexState::Missing);
    if missing > 0 {
        let _ = write!(text, "; {missing} package lists not present");
    }
    text
}

/// Lo que haría un modo: el recuento y una fila por paquete.
fn simulation(out: &mut String, label: &str, sim: Option<&Simulation>) {
    let Some(sim) = sim else {
        row(out, label, UNKNOWN);
        return;
    };
    row(
        out,
        label,
        format_args!(
            "{} upgraded, {} newly installed, {} removed",
            sim.upgrades.len(),
            sim.installs.len(),
            sim.removals.len()
        ),
    );
    for c in sim.upgrades.iter().chain(&sim.installs) {
        row(
            out,
            "",
            format_args!(
                "{} {} -> {} ({})",
                c.package,
                c.installed.as_deref().unwrap_or("new"),
                c.version,
                c.origins.join(", ")
            ),
        );
    }
    for r in &sim.removals {
        row(
            out,
            "",
            format_args!(
                "{} {} -> removed",
                r.package,
                r.installed.as_deref().unwrap_or(UNKNOWN)
            ),
        );
    }
}

/// El servidor SSH, en solo lectura (DA-01). Lo que falta sale `unknown`; su motivo, en `Warning`.
fn ssh(out: &mut String, ssh: Option<&Ssh>) {
    let Some(ssh) = ssh else {
        row(out, "SSH server", UNKNOWN);
        return;
    };
    if !ssh.installed {
        row(out, "SSH server", "openssh-server is not installed");
        return;
    }
    row(
        out,
        "SSH server",
        format_args!("openssh-server {}", or_unknown(ssh.version.as_ref())),
    );
    match &ssh.units {
        Some(units) => {
            for u in units {
                row(
                    out,
                    "SSH unit",
                    format_args!(
                        "{}: {}, {} ({})",
                        u.id, u.active_state, u.unit_file_state, u.load_state
                    ),
                );
            }
        }
        None => row(out, "SSH unit", UNKNOWN),
    }
    let Some(config) = &ssh.config else {
        row(out, "SSH config", UNKNOWN);
        return;
    };
    row(out, "SSH config", CONFIG_SCOPE);
    for (keyword, value) in config.settings() {
        row(
            out,
            "SSH config",
            format_args!("{keyword} {}", or_unknown(value)),
        );
    }
}

pub(super) fn status(r: &StatusResponse) -> String {
    let s = &r.system;
    let mut out = String::new();
    target(&mut out, &r.target);
    row(&mut out, "OS", os(s.os.as_ref()));
    row(&mut out, "Hostname", or_unknown(s.hostname.as_ref()));
    row(
        &mut out,
        "Architecture",
        or_unknown(s.architecture.as_ref()),
    );
    capabilities(&mut out, &r.capabilities);
    match &r.managed {
        None => row(&mut out, "Managed", UNKNOWN),
        Some(m) if m.is_empty() => row(&mut out, "Managed", "none"),
        Some(m) => {
            for e in m {
                row(
                    &mut out,
                    "Managed",
                    format_args!(
                        "{} = {} ({})",
                        e.field,
                        value(e.value.as_ref()),
                        e.transaction_id
                    ),
                );
            }
        }
    }
    match &r.drift {
        None => row(&mut out, "Drift", UNKNOWN),
        Some(d) if d.is_empty() => row(&mut out, "Drift", "none"),
        Some(d) => {
            for e in d {
                row(
                    &mut out,
                    "Drift",
                    format_args!(
                        "{}: desired {}, last applied {}, current {}",
                        e.field,
                        value(e.desired.as_ref()),
                        value(e.last_applied.as_ref()),
                        value(e.current.as_ref())
                    ),
                );
            }
        }
    }
    match &r.transaction {
        Some(t) => {
            row(
                &mut out,
                "Transaction",
                format_args!(
                    "{} is {} and reserves the target",
                    t.transaction_id,
                    t.state.map_or(UNKNOWN.to_owned(), |s| s.to_string())
                ),
            );
            if let Some(deadline) = &t.deadline {
                row(
                    &mut out,
                    "Confirm",
                    confirm_instruction(&t.transaction_id, deadline),
                );
            }
            if let Some(phase) = t.phase {
                row(&mut out, "Packages", package_phase(phase));
            }
            if let Some(service) = &t.service {
                row(&mut out, "Service", service.closing());
            }
        }
        None if r.managed.is_some() => row(&mut out, "Transaction", "none"),
        None => row(&mut out, "Transaction", UNKNOWN),
    }
    match &r.last_transaction {
        Some(t) => row(
            &mut out,
            "Last",
            format_args!(
                "{} {}",
                t.transaction_id,
                t.state.map_or(UNKNOWN.to_owned(), |s| s.to_string())
            ),
        ),
        None if r.managed.is_some() => row(&mut out, "Last", "none"),
        None => row(&mut out, "Last", UNKNOWN),
    }
    collection(&mut out, &r.collection);
    out
}

fn row(out: &mut String, label: &str, value: impl Display) {
    // Escribir en un String no falla.
    let _ = writeln!(out, "{label:<14}{value}");
}

fn or_unknown(value: Option<impl Display>) -> String {
    value.map_or_else(|| UNKNOWN.to_owned(), |v| v.to_string())
}

fn target(out: &mut String, t: &Target) {
    row(
        out,
        "Target",
        format_args!("{} {}", t.kind, t.root.display()),
    );
}

/// `PRETTY_NAME` si existe; si no, el `ID`.
fn os(os: Option<&Os>) -> String {
    or_unknown(os.and_then(|o| o.pretty_name.as_ref().or(o.id.as_ref())))
}

fn duration(seconds: u64) -> String {
    let (days, hours, minutes) = (
        seconds / 86_400,
        seconds % 86_400 / 3_600,
        seconds % 3_600 / 60,
    );
    match (days, hours) {
        (0, 0) => format!("{minutes}m"),
        (0, _) => format!("{hours}h {minutes}m"),
        _ => format!("{days}d {hours}h {minutes}m"),
    }
}

#[allow(clippy::cast_precision_loss)] // Una cifra con un decimal para leerla, no para calcular.
fn usage(available: u64, total: u64) -> String {
    format!(
        "{:.1} GiB available of {:.1} GiB",
        available as f64 / GIB,
        total as f64 / GIB
    )
}

fn list(items: &[String]) -> String {
    if items.is_empty() {
        "none".to_owned()
    } else {
        items.join(", ")
    }
}

/// Una línea por interfaz: nombre, estado, MAC actual, IPv4 y gestor.
fn interfaces(out: &mut String, network: Option<&Network>) {
    let Some(network) = network else {
        row(out, "Interfaces", UNKNOWN);
        return;
    };
    if network.interfaces.is_empty() {
        row(out, "Interfaces", "none");
    }
    for (n, i) in network.interfaces.iter().enumerate() {
        let line = format!(
            "{}  {}  {}  {}  owner {}",
            i.name,
            or_unknown(i.link),
            or_unknown(i.mac_current.as_ref()),
            or_unknown(i.ipv4.as_deref().map(list)),
            i.owner.summary()
        );
        row(out, if n == 0 { "Interfaces" } else { "" }, line);
    }
}

fn capabilities(out: &mut String, c: &Capabilities) {
    row(
        out,
        "Capabilities",
        format_args!(
            "hostname {}, timezone {}, locale {}",
            c.hostname, c.timezone, c.locale
        ),
    );
    if let Some(network) = &c.network {
        let each: Vec<String> = network
            .iter()
            .map(|i| format!("{} {}", i.interface, i.capability))
            .collect();
        row(out, "", format_args!("network {}", each.join(", ")));
    }
}

fn collection(out: &mut String, c: &Collection) {
    row(out, "Collection", c.status);
    for warning in &c.warnings {
        row(out, "Warning", warning);
    }
}

fn value(v: Option<&Value>) -> String {
    match v {
        Some(Value::Text(t)) => t.clone(),
        Some(Value::List(items)) if items.is_empty() => "(none)".to_owned(),
        Some(Value::List(items)) => items.join(", "),
        Some(Value::Bool(b)) => b.to_string(),
        None => UNKNOWN.to_owned(),
    }
}

/// `debtune plan` en texto: estado, cambios, causas de bloqueo, deriva, riesgo y avisos.
/// Una fila `Etiqueta  valor` suelta.
pub(super) fn row_line(label: &str, value: impl Display) -> String {
    let mut out = String::new();
    row(&mut out, label, value);
    out.trim_end().to_owned()
}

/// El avance de una transacción, si se muestra.
pub(super) fn progress(p: Progress<'_>) -> Option<String> {
    let line = match p {
        Progress::Effect {
            index,
            total,
            object,
        } => row_line("Apply", format_args!("{}/{total} {object}", index + 1)),
        Progress::Verifying => row_line("Verify", "checking what was written"),
        Progress::RollingBack => row_line("Rollback", "restoring what was there before"),
        Progress::Restore { object } => row_line("Restore", object),
        Progress::Finished(_) => return None,
    };
    Some(line)
}

/// El resultado de `apply` o `rollback` (03 D3) en texto.
pub(super) fn apply_result(r: &ApplyResult) -> String {
    let mut out = String::new();
    row(
        &mut out,
        "Transaction",
        format_args!("{} {}", r.transaction_id, r.state),
    );
    for f in &r.fields {
        let result = f.result.map_or_else(
            || "not applied".to_owned(),
            |x| format!("{x:?}").to_lowercase(),
        );
        let change = format!("{:?}", f.change).to_lowercase();
        row(
            &mut out,
            "Field",
            format_args!("{change} {}: {result}", f.field),
        );
    }
    for c in &r.conflicts {
        row(
            &mut out,
            "Conflict",
            format_args!("{}: {}", c.object, c.reason),
        );
    }
    for w in &r.warnings {
        row(&mut out, "Warning", w);
    }
    if let Some(deadline) = &r.deadline {
        row(
            &mut out,
            "Confirm",
            confirm_instruction(&r.transaction_id, deadline),
        );
    }
    match r.state {
        TransactionState::RolledBack => row(&mut out, "Rollback", "the changes were rolled back"),
        _ if r.rollback.needed => row(
            &mut out,
            "Rollback",
            "a rollback was attempted and did not finish as rolled_back",
        ),
        _ => {}
    }
    out
}

pub(super) fn plan(p: &Plan) -> String {
    let mut out = String::new();
    target(&mut out, &p.target);
    let status = match p.status {
        PlanStatus::NoChanges => "no changes".to_owned(),
        s => s.to_string(),
    };
    row(&mut out, "Plan", format_args!("{status} ({})", p.plan_id));
    for c in &p.changes {
        let line = match c.kind {
            ChangeKind::Set => format!(
                "set {}: {} -> {}",
                c.id,
                value(c.before.as_ref()),
                value(c.after.as_ref())
            ),
            ChangeKind::Adopt => format!("adopt {}: {}", c.id, value(c.after.as_ref())),
            ChangeKind::Unmanage => format!(
                "unmanage {} (last applied: {})",
                c.id,
                value(c.before.as_ref())
            ),
        };
        let files = if c.owned_files.is_empty() {
            String::new()
        } else {
            format!(" [{}]", c.owned_files.join(", "))
        };
        // En la red, también lo efectivo: lo configurado y lo que corre pueden diferir (DHCP).
        let running = match (&c.id, &c.before_effective) {
            (FieldId::Network { .. }, Some(effective)) => {
                format!(" (running: {})", value(Some(effective)))
            }
            _ => String::new(),
        };
        row(&mut out, "Change", format_args!("{line}{running}{files}"));
    }
    for a in &p.activation {
        row(
            &mut out,
            "Activation",
            format_args!("{} ({}): {}", a.interface, a.backend, a.steps.join("; ")),
        );
    }
    if let Some(r) = &p.recovery {
        row(
            &mut out,
            "Recovery",
            format_args!(
                "the network change is rolled back unless it is applied within {} s and \
                 confirmed with debtune confirm within {} s",
                r.apply_seconds, r.confirm_seconds
            ),
        );
    }
    for b in &p.blocked {
        let code = b.code.map_or_else(String::new, |c| format!("{c} "));
        let field = b
            .field
            .as_ref()
            .map_or_else(String::new, |f| format!("{f}: "));
        row(
            &mut out,
            "Blocked",
            format_args!("{code}{field}{}", b.message),
        );
    }
    match &p.drift {
        None => row(&mut out, "Drift", "unknown (the state cannot be read)"),
        Some(entries) => {
            for d in entries {
                let kernel = d
                    .current_effective
                    .as_ref()
                    .map_or_else(String::new, |k| format!(", kernel {}", value(Some(k))));
                row(
                    &mut out,
                    "Drift",
                    format_args!(
                        "{}: desired {}, last applied {}, current {}{kernel}",
                        d.field,
                        value(d.desired.as_ref()),
                        value(d.last_applied.as_ref()),
                        value(d.current.as_ref())
                    ),
                );
            }
        }
    }
    let reasons: Vec<String> = p.risk.reasons.iter().map(ToString::to_string).collect();
    row(
        &mut out,
        "Risk",
        if reasons.is_empty() {
            p.risk.level.to_string()
        } else {
            format!("{} ({})", p.risk.level, reasons.join(", "))
        },
    );
    for w in &p.warnings {
        row(&mut out, "Warning", w);
    }
    out
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::plan as plan_text;
    use super::*;
    use crate::app::{
        Evidence, Hardware, Interface, InterfaceCapability, Locale, Memory, Owner, ServiceUnit,
        Space, Ssh, SshConfig, SshUnit, StatusSystem, System,
    };
    use crate::model::{
        Capability, CollectionStatus, EvidenceKind, LinkState, NetworkBackend, OwnerConfidence,
        TargetKind,
    };

    fn signal(backend: NetworkBackend, kind: EvidenceKind, detail: &str) -> Evidence {
        Evidence {
            backend,
            kind,
            detail: detail.into(),
        }
    }

    fn live() -> Target {
        Target {
            kind: TargetKind::Live,
            root: PathBuf::from("/"),
        }
    }

    fn read_only() -> Capabilities {
        Capabilities {
            hostname: Capability::ReadOnly,
            timezone: Capability::ReadOnly,
            locale: Capability::ReadOnly,
            network: Some(vec![
                InterfaceCapability {
                    interface: "end0".into(),
                    capability: Capability::ReadOnly,
                },
                InterfaceCapability {
                    interface: "wlan0".into(),
                    capability: Capability::Ambiguous,
                },
            ]),
        }
    }

    #[test]
    fn a_complete_inventory_has_one_line_per_value() {
        let response = InventoryResponse {
            api_version: 1,
            target: live(),
            system: System {
                os: Some(Os {
                    id: Some("debian".into()),
                    version_id: Some("13".into()),
                    codename: Some("trixie".into()),
                    pretty_name: Some("Debian GNU/Linux 13 (trixie)".into()),
                }),
                hostname: Some("bd-gateway".into()),
                architecture: Some("aarch64".into()),
                kernel: Some("6.12.48+deb13-arm64".into()),
                uptime_seconds: Some(310_200),
                hardware: Some(Hardware {
                    model: "Radxa CM3 IO".into(),
                }),
                memory: Some(Memory {
                    total_bytes: 4 * 1024 * 1024 * 1024,
                    available_bytes: 3 * 1024 * 1024 * 1024,
                }),
                rootfs: Some(Space {
                    total_bytes: 29 * 1024 * 1024 * 1024,
                    available_bytes: 1024 * 1024 * 1024 / 2,
                }),
                timezone: Some("Europe/Madrid".into()),
                locale: Some(Locale {
                    default: Some("en_US.UTF-8".into()),
                    generate: Some(vec!["en_US.UTF-8".into(), "es_ES.UTF-8".into()]),
                }),
            },
            network: Some(Network {
                interfaces: vec![
                    Interface {
                        name: "end0".into(),
                        mac_current: Some("02:11:22:33:44:55".into()),
                        link: Some(LinkState::Up),
                        ipv4: Some(vec!["192.0.2.50/24".into(), "198.51.100.7/32".into()]),
                        owner: Owner {
                            backend: NetworkBackend::SystemdNetworkd,
                            confidence: Some(OwnerConfidence::Confirmed),
                            evidence: vec![
                                signal(
                                    NetworkBackend::SystemdNetworkd,
                                    EvidenceKind::Config,
                                    "/etc/systemd/network/20-end0.network",
                                ),
                                signal(
                                    NetworkBackend::SystemdNetworkd,
                                    EvidenceKind::Runtime,
                                    "networkctl: configured",
                                ),
                            ],
                        },
                    },
                    Interface {
                        name: "wlan0".into(),
                        mac_current: Some("02:11:22:33:44:66".into()),
                        link: Some(LinkState::Down),
                        ipv4: Some(vec![]),
                        owner: Owner {
                            backend: NetworkBackend::Unknown,
                            confidence: None,
                            evidence: vec![
                                signal(
                                    NetworkBackend::SystemdNetworkd,
                                    EvidenceKind::Runtime,
                                    "networkctl: configuring",
                                ),
                                signal(
                                    NetworkBackend::NetworkManager,
                                    EvidenceKind::Runtime,
                                    "nmcli: disconnected",
                                ),
                            ],
                        },
                    },
                ],
            }),
            ssh: Some(Ssh {
                installed: true,
                version: Some("1:10.0p1-7+deb13u4".into()),
                units: Some(vec![SshUnit {
                    id: "ssh.service".into(),
                    load_state: "loaded".into(),
                    active_state: "active".into(),
                    unit_file_state: "enabled".into(),
                }]),
                config: Some(SshConfig {
                    port: vec!["22".into()],
                    listen_address: vec!["[::]:22".into(), "0.0.0.0:22".into()],
                    permit_root_login: Some("without-password".into()),
                    password_authentication: Some("no".into()),
                    kbd_interactive_authentication: None,
                    pubkey_authentication: Some("yes".into()),
                    authentication_methods: Some("any".into()),
                    permit_empty_passwords: Some("no".into()),
                    authorized_keys_file: Some(".ssh/authorized_keys".into()),
                    host_key: vec!["/etc/ssh/ssh_host_ed25519_key".into()],
                }),
            }),
            services: Some(Services {
                units: ["cron.service", "nginx.service", "postgresql.service"]
                    .into_iter()
                    .map(|id| ServiceUnit {
                        id: id.into(),
                        description: None,
                        load_state: "loaded".into(),
                        active_state: if id == "cron.service" {
                            "active"
                        } else {
                            "failed"
                        }
                        .into(),
                        sub_state: "running".into(),
                        unit_file_state: Some("enabled".into()),
                    })
                    .collect(),
            }),
            reboot: Some(Reboot {
                marker: true,
                packages: Some(vec!["linux-image-arm64".into()]),
            }),
            capabilities: read_only(),
            collection: Collection {
                status: CollectionStatus::Complete,
                warnings: vec![],
            },
        };
        let expected = "\
Target        live /
OS            Debian GNU/Linux 13 (trixie)
Hostname      bd-gateway
Architecture  aarch64
Kernel        6.12.48+deb13-arm64
Uptime        3d 14h 10m
Hardware      Radxa CM3 IO
Memory        3.0 GiB available of 4.0 GiB
Root FS       0.5 GiB available of 29.0 GiB
Timezone      Europe/Madrid
Locale        en_US.UTF-8
Generate      en_US.UTF-8, es_ES.UTF-8
Interfaces    end0  up  02:11:22:33:44:55  192.0.2.50/24, 198.51.100.7/32  owner systemd-networkd (confirmed)
              wlan0  down  02:11:22:33:44:66  none  owner unknown: systemd-networkd, NetworkManager
SSH server    openssh-server 1:10.0p1-7+deb13u4
SSH unit      ssh.service: active, enabled (loaded)
SSH config    on disk (sshd -G), outside Match blocks; not checked against the running server
SSH config    Port 22
SSH config    ListenAddress [::]:22, 0.0.0.0:22
SSH config    PermitRootLogin without-password
SSH config    PasswordAuthentication no
SSH config    KbdInteractiveAuthentication unknown
SSH config    PubkeyAuthentication yes
SSH config    AuthenticationMethods any
SSH config    PermitEmptyPasswords no
SSH config    AuthorizedKeysFile .ssh/authorized_keys
SSH config    HostKey /etc/ssh/ssh_host_ed25519_key
Services      3 loaded in systemd, 2 failed: nginx.service, postgresql.service
Reboot        asked for by linux-image-arm64
Capabilities  hostname read_only, timezone read_only, locale read_only
              network end0 read_only, wlan0 ambiguous
Collection    complete
";
        assert_eq!(inventory(&response), expected);
    }

    #[test]
    fn updates_plan_shows_the_plan_its_causes_and_each_action() {
        use crate::adapters::Cause;
        use crate::app::{ActionKind, PackageAction, PackageSpace, UpdatesPlan, UpgradeMode};
        use crate::model::{Reversibility, RiskLevel, RiskReason};
        use crate::planner::Risk;
        let action = |kind, package: &str, old: Option<&str>, new: Option<&str>| PackageAction {
            action: kind,
            package: package.into(),
            architecture: "arm64".into(),
            installed: old.map(Into::into),
            version: new.map(Into::into),
            sha256: None,
            origins: if new.is_some() {
                vec!["Debian:13.3/stable".into()]
            } else {
                Vec::new()
            },
        };
        let mut actions = vec![
            action(
                ActionKind::Upgrade,
                "bash",
                Some("5.2.37-2"),
                Some("5.2.37-2+b1"),
            ),
            action(
                ActionKind::Install,
                "linux-image-6.12",
                None,
                Some("6.12.57-1"),
            ),
            action(ActionKind::Remove, "old", Some("1.0"), None),
        ];
        actions[0].sha256 =
            Some("8c0b662b8db73b29689cf870facadad8c1d2836dbd86f13153aa3dbf87b3b8dd".into());
        let plan = UpdatesPlan {
            api_version: 1,
            target: Target {
                kind: TargetKind::Live,
                root: PathBuf::from("/"),
            },
            checked_at: "2026-12-11T10:00:00Z".into(),
            mode: UpgradeMode::FullUpgrade,
            plan_id: "sha256:abc".into(),
            status: PlanStatus::Blocked,
            blocked: vec![Cause::new(
                None,
                None,
                "dpkg --audit reports unfinished work",
            )],
            actions,
            space: PackageSpace {
                download_bytes: Some(1480),
                installed_change_kib: None,
            },
            held: Some(vec!["foo".into()]),
            sources: Some(Vec::new()),
            dpkg_audit: Some(String::new()),
            risk: Risk {
                level: RiskLevel::High,
                reasons: vec![
                    RiskReason::PackagesWillBeRemoved,
                    RiskReason::AccessOrBootPackageWillChange,
                ],
            },
            reversibility: Reversibility::Irreversible,
            collection: Collection {
                status: CollectionStatus::Complete,
                warnings: Vec::new(),
            },
        };
        let expected = "\
Target        live /
Checked       2026-12-11T10:00:00Z (the package lists are not refreshed)
Mode          full-upgrade
Plan          blocked (sha256:abc)
Blocked       dpkg --audit reports unfinished work
Risk          high: packages_will_be_removed, access_or_boot_package_will_change
Reversible    no: packages cannot be rolled back
Upgrade       bash:arm64 5.2.37-2 -> 5.2.37-2+b1 (Debian:13.3/stable) sha256:8c0b662b8db73b29…
Install       linux-image-6.12:arm64 6.12.57-1 (Debian:13.3/stable)
Remove        old:arm64 1.0
Space         download 1480 bytes, installed unknown
Held          foo
Source        none
dpkg audit    nothing reported
Collection    complete
";
        assert_eq!(updates_plan(&plan), expected);
    }

    #[test]
    fn updates_check_has_a_line_per_source_mode_and_package() {
        use crate::app::{
            AptIndex, AptSource, Candidate, Expiry, IndexState, Reboot, Simulation, Updates,
            UpdatesResponse,
        };
        let upgrade = Candidate {
            package: "libssl3t64".into(),
            architecture: Some("amd64".into()),
            installed: Some("3.5.9-1~deb13u1".into()),
            version: "3.5.10-1~deb13u1".into(),
            origins: vec!["Debian-Security:13/stable-security".into()],
        };
        let response = UpdatesResponse {
            api_version: 1,
            target: Target {
                kind: TargetKind::Live,
                root: PathBuf::from("/"),
            },
            checked_at: "2026-12-09T22:41:05Z".into(),
            updates: Updates {
                sources: Some(vec![AptSource {
                    entry: Some("/etc/apt/sources.list.d/debian.sources:2".into()),
                    label: Some("Debian-Security".into()),
                    suite: Some("stable-security".into()),
                    codename: Some("trixie-security".into()),
                    version: Some("13".into()),
                    date: Some("2026-12-09T03:17:19Z".into()),
                    valid_until: Some("2026-12-16T03:17:19Z".into()),
                    expiry: Expiry::Valid,
                    // Una lista vacía no falta.
                    indexes: vec![
                        AptIndex {
                            target: "main/binary-arm64/Packages".into(),
                            state: IndexState::Missing,
                        },
                        AptIndex {
                            target: "non-free-firmware/binary-arm64/Packages".into(),
                            state: IndexState::Empty,
                        },
                    ],
                }]),
                upgrade: Some(Simulation {
                    upgrades: vec![upgrade],
                    installs: vec![],
                    removals: vec![],
                }),
                dist_upgrade: None,
                held: Some(vec![]),
                reboot: Some(Reboot {
                    marker: false,
                    packages: Some(vec![]),
                }),
                dpkg_audit: Some("The following packages are only half configured:\n foo\n".into()),
            },
            refresh: None,
            collection: Collection {
                status: CollectionStatus::Partial,
                warnings: vec!["apt-get -s dist-upgrade failed (exit status: 100): E: x".into()],
            },
        };
        let expected = "\
Target        live /
Checked       2026-12-09T22:41:05Z (the package lists are not refreshed)
Source        /etc/apt/sources.list.d/debian.sources:2 stable-security (trixie-security): published 2026-12-09T03:17:19Z, valid until 2026-12-16T03:17:19Z; 1 package lists not present
Upgrade       1 upgraded, 0 newly installed, 0 removed
              libssl3t64 3.5.9-1~deb13u1 -> 3.5.10-1~deb13u1 (Debian-Security:13/stable-security)
Full upgrade  unknown
Held          none
Reboot        no package asked for it (no marker)
dpkg audit    The following packages are only half configured:
              foo
Collection    partial
Warning       apt-get -s dist-upgrade failed (exit status: 100): E: x
";
        assert_eq!(updates(&response), expected);
    }

    #[test]
    fn missing_values_are_unknown_and_warnings_say_why() {
        let response = InventoryResponse {
            api_version: 1,
            target: live(),
            system: System {
                os: Some(Os {
                    id: Some("debian".into()),
                    ..Os::default()
                }),
                uptime_seconds: Some(59),
                ..System::default()
            },
            network: None,
            ssh: None,
            services: None,
            reboot: None,
            capabilities: read_only(),
            collection: Collection {
                status: CollectionStatus::Partial,
                warnings: vec!["first reason".into(), "second reason".into()],
            },
        };
        let text = inventory(&response);
        for line in [
            "OS            debian\n",
            "Hostname      unknown\n",
            "Uptime        0m\n",
            "Hardware      unknown\n",
            "Memory        unknown\n",
            "Locale        unknown\n",
            "Generate      unknown\n",
            "Interfaces    unknown\n",
            "SSH server    unknown\n",
            "Services      unknown\n",
            "Reboot        unknown\n",
            "Collection    partial\nWarning       first reason\nWarning       second reason\n",
        ] {
            assert!(text.contains(line), "{line:?} not in:\n{text}");
        }
    }

    #[test]
    fn status_shows_what_is_managed_the_drift_and_the_transaction() {
        let response = StatusResponse {
            api_version: 1,
            target: live(),
            system: StatusSystem {
                os: None,
                hostname: Some("bd-gateway".into()),
                architecture: Some("x86_64".into()),
            },
            capabilities: read_only(),
            collection: Collection {
                status: CollectionStatus::Partial,
                warnings: vec!["cannot read /etc/os-release: denied".into()],
            },
            managed: Some(vec![crate::app::ManagedEntry {
                field: crate::app::Field::Hostname.into(),
                value: Some(Value::Text("bd-gateway".into())),
                transaction_id: "20261105T093012Z-3f9a".into(),
            }]),
            drift: Some(vec![]),
            transaction: None,
            last_transaction: Some(crate::app::TransactionRef {
                transaction_id: "20261105T093012Z-3f9a".into(),
                state: Some(crate::app::TransactionState::Committed),
                deadline: None,
                phase: None,
                service: None,
            }),
        };
        let expected = "\
Target        live /
OS            unknown
Hostname      bd-gateway
Architecture  x86_64
Capabilities  hostname read_only, timezone read_only, locale read_only
              network end0 read_only, wlan0 ambiguous
Managed       system.hostname = bd-gateway (20261105T093012Z-3f9a)
Drift         none
Transaction   none
Last          20261105T093012Z-3f9a committed
Collection    partial
Warning       cannot read /etc/os-release: denied
";
        assert_eq!(status(&response), expected);
        let unknown = StatusResponse {
            managed: None,
            drift: None,
            last_transaction: None,
            ..response
        };
        assert!(status(&unknown).contains(
            "Managed       unknown\nDrift         unknown\nTransaction   unknown\nLast          unknown\n"
        ));
    }

    #[test]
    fn only_a_rolled_back_transaction_says_its_changes_were_rolled_back() {
        let result = |state| ApplyResult {
            api_version: 1,
            operation: "config.apply".into(),
            transaction_id: "20261105T093012Z-3f9a".into(),
            state,
            changed: 1,
            verified: false,
            rollback: crate::app::RollbackInfo {
                needed: true,
                available: false,
            },
            warnings: vec![],
            reboot_required: false,
            fields: vec![],
            conflicts: vec![],
            deadline: None,
        };
        assert!(apply_result(&result(TransactionState::RolledBack)).contains("were rolled back"));
        // En espera de confirmación: la hora límite y cómo confirmar.
        let waiting = ApplyResult {
            deadline: Some("2026-11-17T18:03:00Z".into()),
            ..result(TransactionState::AwaitingConfirmation)
        };
        let text = apply_result(&waiting);
        assert!(
            text.contains(
                "Confirm       run sudo debtune confirm 20261105T093012Z-3f9a before \
                 2026-11-17T18:03:00Z from a new SSH connection"
            ),
            "{text}"
        );
        assert!(!apply_result(&result(TransactionState::Committed)).contains("Confirm"));
        let failed = apply_result(&result(TransactionState::Failed));
        assert!(!failed.contains("were rolled back"), "{failed}");
        assert!(failed.contains("did not finish"), "{failed}");
    }

    /// Un cambio de red muestra lo que corre junto a lo configurado y lo deseado, cómo se
    /// reactiva su interfaz (plan de P3, §2.7) y los plazos de su reversión (§2.8).
    #[test]
    fn a_network_change_shows_what_runs_and_how_it_is_reactivated() {
        use crate::app::{Activation, ChangeEntry, Permissions, Recovery, Risk};
        use crate::model::{NetworkBackend, Reversibility, RiskLevel, RiskReason};
        let field = FieldId::parse("network.interfaces.wan.ipv4.method")
            .unwrap_or_else(|| panic!("ruta de red"));
        let plan = Plan {
            api_version: 1,
            plan_id: "sha256:aa".into(),
            target: live(),
            recipe_fingerprint: "sha256:bb".into(),
            observed_revision: "sha256:cc".into(),
            status: PlanStatus::Planned,
            blocked: Vec::new(),
            risk: Risk {
                level: RiskLevel::High,
                reasons: vec![RiskReason::DefaultRouteWillChange],
            },
            changes: vec![ChangeEntry {
                id: field,
                kind: ChangeKind::Set,
                before: Some(Value::Text("dhcp".into())),
                before_effective: Some(Value::Text("dhcp".into())),
                after: Some(Value::Text("static".into())),
                owned_files: vec!["/etc/systemd/network/20-ens3.network".into()],
                reversibility: Reversibility::Conditional,
            }],
            effects: Vec::new(),
            drift: Some(Vec::new()),
            space: Vec::new(),
            preconditions: Vec::new(),
            verification: Vec::new(),
            permissions: Permissions {
                requires_root: true,
                requires_explicit_confirmation: true,
            },
            activation: vec![Activation {
                interface: "ens3".into(),
                backend: NetworkBackend::SystemdNetworkd,
                steps: vec![
                    "networkctl reload".into(),
                    "networkctl reconfigure ens3".into(),
                ],
            }],
            recovery: Some(Recovery {
                apply_seconds: 60,
                confirm_seconds: 300,
            }),
            warnings: Vec::new(),
        };
        let got = plan_text(&plan);
        assert!(
            got.contains(
                "Change        set network.interfaces.wan.ipv4.method: dhcp -> static (running: \
                 dhcp) [/etc/systemd/network/20-ens3.network]\n"
            ),
            "{got}"
        );
        assert!(
            got.contains(
                "Activation    ens3 (systemd-networkd): networkctl reload; networkctl \
                 reconfigure ens3\n"
            ),
            "{got}"
        );
        assert!(
            got.contains("Risk          high (default_route_will_change)\n"),
            "{got}"
        );
        assert!(
            got.contains(
                "Recovery      the network change is rolled back unless it is applied within 60 \
                 s and confirmed with debtune confirm within 300 s\n"
            ),
            "{got}"
        );
    }

    #[test]
    fn durations_drop_leading_zero_units() {
        assert_eq!(duration(0), "0m");
        assert_eq!(duration(3_599), "59m");
        assert_eq!(duration(3_600), "1h 0m");
        assert_eq!(duration(86_400), "1d 0h 0m");
    }

    /// Sin final, la fila `Transaction` no afirma que systemd siga con un job: lo dice la nota.
    #[test]
    fn a_service_result_without_a_final_state_is_waiting_for_systemd() {
        let r = ServiceResult {
            api_version: 1,
            transaction_id: "20261218T120000Z-0001".into(),
            action: crate::app::ServiceAction::Start,
            unit: "slow.service".into(),
            state: None,
            code: None,
            before: UnitState {
                id: "slow.service".into(),
                active_state: "inactive".into(),
                sub_state: "dead".into(),
                invocation_id: String::new(),
                unit_file_state: "static".into(),
            },
            after: None,
            links: Vec::new(),
            note: Some(
                "the transaction stays open and reserves the target: systemctl did not end \
                        in time and systemd showed no job for the action"
                    .into(),
            ),
        };
        let text = service_result(&r);
        assert!(
            text.contains("20261218T120000Z-0001 waiting for systemd") && !text.contains("running"),
            "{text}"
        );
    }
}
