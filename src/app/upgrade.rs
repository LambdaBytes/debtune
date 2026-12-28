//! `updates.apply` (plan de P4, P4-3, objetivo B2): la puerta de dpkg (`updates gate`), el
//! trabajador que aplica (`updates worker`) y el cierre de una transacción de paquetes cuyo
//! trabajador murió. APT no tiene reversión: estas transacciones nunca acaban `rolled_back`.

use std::io::{BufRead as _, BufReader, Read as _};
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd, RawFd};
use std::os::unix::process::CommandExt as _;

use nix::sys::signal::SigHandler;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Instant;

use serde::Serialize;

use sha2::{Digest as _, Sha256};

use super::ErrorResponse;
use super::apply::{PLAN_TTL, Screen, error, interactive, lock_error, on_platform, privileged};
use super::updates::{UpdatesPlan, updates_plan};
use crate::adapters::FIXED_PATH;
use crate::executor::packages::{
    self, Seen, closing, gate_check, gate_debs, gate_steps, unsettled,
};
use crate::fsops::Root;
use crate::inventory::{AptLock, LiveTools, Sources, Tools, apt_lock_holder};
use crate::lock::{self, LiveLock};
use crate::model::{ErrorCode, PlanStatus, TransactionState};
use crate::procfs;
use crate::state::{
    ActionKind, Outcome, PackageAction, PackagePhase, PackageRecord, StateError, Store,
    Transaction, TransactionId, UpgradeMode, Worker,
};

const APT_GET: &str = "/usr/bin/apt-get";
const SYSTEMCTL: &str = "/usr/bin/systemctl";
const SYSTEMD_RUN: &str = "/usr/bin/systemd-run";

/// El scope de systemd del trabajador de `id`: lo contiene con todo lo que lance.
pub(super) fn scope_name(id: &TransactionId) -> String {
    format!("debtune-apt-{id}.scope")
}

/// `updates gate ID [--mark]` en el sistema vivo, con lo que APT pasa por stdin.
pub fn updates_gate(id: &str, mark: bool) -> Result<(), String> {
    let mut stdin = String::new();
    std::io::stdin()
        .read_to_string(&mut stdin)
        .map_err(|e| format!("cannot read what APT passed: {e}"))?;
    let root = Root::live().map_err(|e| format!("cannot open the root: {e}"))?;
    gate_at(&root, &LiveTools, id, &stdin, mark)
}

/// La puerta de dpkg (`DPkg::Pre-Install-Pkgs`): aprueba solo si lo que APT va a hacer es
/// exactamente lo autorizado en la transacción `id`, cada `.deb` es el de su SHA-256 y dpkg no tiene
/// trabajo sin acabar (que haría sin que la puerta lo viera); si no, APT para antes de llamar a dpkg
/// (VM `nd`). Va dos veces (`gate_config`): la primera, antes de que los hooks del sistema lean los
/// `.deb`; la última, con `mark`, después de todos, y solo ella deja la marca `gated`.
pub(super) fn gate_at(
    root: &Root,
    tools: &dyn Tools,
    id: &str,
    stdin: &str,
    mark: bool,
) -> Result<(), String> {
    let id = TransactionId::parse(id).ok_or_else(|| format!("{id:?} is not a transaction id"))?;
    let store = Store::open_existing(root)
        .map_err(|e| format!("cannot open the state: {e}"))?
        .ok_or("there is no state of DebTune")?;
    let tx = store
        .load(&id)
        .map_err(|e| format!("cannot read transaction {id}: {e}"))?;
    let record = tx
        .packages
        .as_ref()
        .ok_or_else(|| format!("transaction {id} does not change packages"))?;
    if record.phase != PackagePhase::Installing || tx.is_final() {
        return Err(format!("transaction {id} is not installing"));
    }
    match approve(root, tools, &record.actions, stdin) {
        Ok(()) if !mark => Ok(()),
        Ok(()) => store
            .mark_gated(&id)
            .map_err(|e| format!("cannot mark transaction {id} as approved: {e}")),
        Err(why) => {
            // Sin la marca, el cierre dice igual que dpkg no corrió; solo pierde el porqué.
            let _ = store.mark_vetoed(&id, &why);
            Err(why)
        }
    }
}

/// Lo que comprueba la puerta (`gate_at`).
fn approve(
    root: &Root,
    tools: &dyn Tools,
    actions: &[PackageAction],
    stdin: &str,
) -> Result<(), String> {
    let steps = gate_steps(stdin)?;
    gate_check(&steps, actions)?;
    for (deb, sha) in gate_debs(&steps, actions) {
        let want = sha.ok_or_else(|| format!("{deb} has no authorized SHA-256"))?;
        if file_sha256(root, deb)? != want {
            return Err(format!("{deb} is not the authorized file"));
        }
    }
    let known = packages::installed(&tools.installed_packages()?);
    let pending = unsettled(&known);
    if !pending.is_empty() {
        return Err(format!(
            "dpkg has unfinished work on {}: run sudo dpkg --configure -a",
            pending.join(", ")
        ));
    }
    Ok(())
}

/// La SHA-256 de un fichero regular `path` (absoluta) dentro de `root`, sin seguir un enlace.
fn file_sha256(root: &Root, path: &str) -> Result<String, String> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let full = root.path().join(path.trim_start_matches('/'));
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&full)
        .map_err(|e| format!("cannot open {path}: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot stat {path}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{path} is not a regular file"));
    }
    let mut hasher = Sha256::new();
    std::io::copy(&mut file, &mut hasher).map_err(|e| format!("cannot read {path}: {e}"))?;
    Ok(crate::fsops::hex(&hasher.finalize()))
}

/// El entorno de `apt-get` en el trabajador: vacío salvo esto, para que nada pregunte (stdin vacío
/// y `DEBIAN_FRONTEND`, VM `nd`).
const APT_ENV: [(&str, &str); 5] = [
    ("PATH", FIXED_PATH),
    ("LC_ALL", "C"),
    ("DEBIAN_FRONTEND", "noninteractive"),
    ("APT_LISTCHANGES_FRONTEND", "none"),
    ("HOME", "/root"),
];

/// La configuración de la instalación: `DPkg::Pre-Install-Pkgs` con la puerta la primera, la lista
/// del sistema tal como la da `apt-config dump` (VM `nd`) y la puerta otra vez, la última y con
/// `--mark`, todas con `Version 3`. Un hook de `Binary::apt-get` no sale en esa lista y `#clear` lo
/// quitaría: entonces, error.
pub(super) fn gate_config(gate: &str, dump: &str) -> Result<String, String> {
    let program = gate.split(' ').next().unwrap_or(gate);
    let mut out = String::from("#clear DPkg::Pre-Install-Pkgs;\nDPkg::Pre-Install-Pkgs {\n");
    out.push_str(&format!("  \"{gate}\";\n"));
    for line in dump.lines() {
        let Some((key, value)) = line.split_once(' ') else {
            continue;
        };
        // APT no distingue mayúsculas, y `dump` conserva la grafía del primero que define la lista;
        // una entrada puede llevar nombre (`::mine`).
        let key = key.to_ascii_lowercase();
        if key.starts_with("binary::apt-get::dpkg::pre-install-pkgs") {
            return Err(
                "the APT configuration has Binary::apt-get::DPkg::Pre-Install-Pkgs hooks, which \
                 DebTune cannot keep around its check"
                    .to_owned(),
            );
        }
        let hook = key
            .strip_prefix("dpkg::pre-install-pkgs::")
            .is_some_and(|name| !name.contains("::"));
        if let (true, Some(value)) = (hook, value.strip_suffix(';')) {
            out.push_str(&format!("  {value};\n"));
        }
    }
    out.push_str(&format!("  \"{gate} --mark\";\n}};\n"));
    out.push_str(&format!(
        "DPkg::Tools::Options::{program}::Version \"3\";\n"
    ));
    Ok(out)
}

/// La puerta tal como la ejecuta APT para la transacción `id`.
fn gate_command(id: &TransactionId) -> Result<String, String> {
    let exe = std::fs::read_link("/proc/self/exe")
        .map_err(|e| format!("cannot name this program: {e}"))?;
    Ok(format!("{} updates gate {id}", exe.display()))
}

/// `/run/debtune/apt-<id>.conf`: la configuración de la instalación lleva los hooks del sistema tal
/// como los da `apt-config`, que no se guardan en el estado. Volátil y de root (`LOCK_DIR`, 0700).
const CONF_PREFIX: &str = "apt-";

fn conf_name(id: &TransactionId) -> String {
    format!("{CONF_PREFIX}{id}.conf")
}

/// Quita la configuración de la instalación de `id`, si quedó (un trabajador que murió), también el
/// temporal de `write_file` si murió antes del `rename`.
pub(super) fn drop_conf(root: &Root, id: &TransactionId) {
    if let Ok(dir) = root.private_dir(std::path::Path::new(lock::LOCK_DIR)) {
        let name = conf_name(id);
        let _ = dir.remove(&name);
        let _ = dir.remove(crate::fsops::Dir::temp_name(name.as_ref(), id.as_str()));
    }
}

/// Lo que hace el trabajador con su transacción.
pub fn updates_worker(id: &str, lock_fd: RawFd, go_fd: RawFd) -> Result<TransactionState, String> {
    if lock_fd < 3 || go_fd < 3 || lock_fd == go_fd {
        return Err("the worker needs two distinct descriptors above stdio".to_owned());
    }
    for fd in [lock_fd, go_fd] {
        nix::fcntl::fcntl(fd, nix::fcntl::FcntlArg::F_GETFD)
            .map_err(|e| format!("descriptor {fd} is not open: {}", e.desc()))?;
    }
    // SAFETY: dos descriptores abiertos y distintos, que el visor le pasa solo para él.
    let (lock, go) = unsafe { (OwnedFd::from_raw_fd(lock_fd), OwnedFd::from_raw_fd(go_fd)) };
    nonblocking_stdout()?;
    // Sin terminal (`setsid`), pero un SIGHUP de otro no debe cortar a dpkg a medias. SIGPIPE ya
    // lo ignora el runtime: si el visor muere, el progreso se descarta (`say`).
    // SAFETY: `SigIgn` no instala ningún manejador.
    unsafe { nix::sys::signal::signal(nix::sys::signal::Signal::SIGHUP, SigHandler::SigIgn) }
        .map_err(|e| format!("cannot ignore SIGHUP: {}", e.desc()))?;
    // Sin paso, nada: el visor murió antes de anotarlo.
    let mut line = String::new();
    BufReader::new(std::fs::File::from(go))
        .read_line(&mut line)
        .map_err(|e| format!("cannot wait for the go: {e}"))?;
    if line.trim() != "go" {
        return Err("the viewer gave no go: nothing was done".to_owned());
    }
    // El bloqueo de DebTune es del trabajador; `apt-get` y lo que lance no lo heredan.
    nix::fcntl::fcntl(
        lock.as_raw_fd(),
        nix::fcntl::FcntlArg::F_SETFD(nix::fcntl::FdFlag::FD_CLOEXEC),
    )
    .map_err(|e| format!("cannot keep the lock: {}", e.desc()))?;
    // Se puede lanzar a mano: fuera de Debian 13 no crea el estado ni lanza APT (DA-01).
    if let Some(why) = super::query::off_platform(&Sources::live()) {
        return Err(format!("{why}: nothing was done"));
    }
    let root = Root::live().map_err(|e| format!("cannot open the root: {e}"))?;
    let store = Store::open(&root).map_err(|e| format!("cannot open the state: {e}"))?;
    let id = TransactionId::parse(id).ok_or_else(|| format!("{id:?} is not a transaction id"))?;
    let mut tx = store
        .load(&id)
        .map_err(|e| format!("cannot read transaction {id}: {e}"))?;
    if tx.is_final() || tx.packages.as_ref().map(|p| p.phase) != Some(PackagePhase::Waiting) {
        return Err(format!("transaction {id} is not waiting for its worker"));
    }
    let state = work(&root, &store, &Sources::live(), &mut tx)?;
    drop(lock);
    Ok(state)
}

/// La descarga, la instalación con la puerta y el cierre de `tx`, cada fase anotada antes.
fn work(
    root: &Root,
    store: &Store,
    sources: &Sources<'_>,
    tx: &mut Transaction,
) -> Result<TransactionState, String> {
    let save =
        |tx: &mut Transaction, phase: Option<PackagePhase>, state: Option<TransactionState>| {
            if let (Some(phase), Some(record)) = (phase, tx.packages.as_mut()) {
                record.phase = phase;
            }
            match state {
                Some(state) => store.transition(tx, state),
                None => store.save(tx),
            }
            .map_err(|e| format!("cannot save transaction {}: {e}", tx.transaction_id))
        };
    let mode = tx
        .packages
        .as_ref()
        .ok_or("the transaction does not change packages")?
        .mode;
    let mode = match mode {
        UpgradeMode::Upgrade => "upgrade",
        UpgradeMode::FullUpgrade => "dist-upgrade",
    };
    say("Downloading the packages");
    save(
        tx,
        Some(PackagePhase::Downloading),
        Some(TransactionState::Applying),
    )?;
    // Lo que impide seguir va como causa del cierre: sin ella, la nota solo diría que dpkg no corrió.
    let mut causes = Vec::new();
    match apt(
        &["--download-only", "-y", "-o", "DPkg::Lock::Timeout=0", mode],
        None,
    ) {
        Ok(code) => {
            if let Some(record) = tx.packages.as_mut() {
                record.download_exit = code;
            }
        }
        Err(e) => causes.push(e),
    }
    if tx.packages.as_ref().and_then(|p| p.download_exit) == Some(0) {
        match install(root, store, tx, mode) {
            Ok(code) => {
                if let Some(record) = tx.packages.as_mut() {
                    record.install_exit = code;
                }
            }
            Err(e) => causes.push(e),
        }
    }
    save(
        tx,
        Some(PackagePhase::Verifying),
        Some(TransactionState::Verifying),
    )?;
    // Un `apt-get` que falló sin llegar a la puerta pudo encontrar los locks de APT tomados por otro
    // después de comprobarlos el visor (con `DPkg::Lock::Timeout=0` no espera).
    let failed = tx
        .packages
        .as_ref()
        .is_some_and(|p| p.download_exit != Some(0) || p.install_exit != Some(0));
    if failed && !store.gated(&tx.transaction_id).unwrap_or(true) {
        if let Ok(Some(held)) = apt_lock_holder(sources, &APPLY_LOCKS) {
            causes.push(format!("{}: {}", ErrorCode::AptLocked, held_by(&held)));
        }
    }
    // dpkg se lee solo con sus locks: otro APT que empiece al salir el nuestro no se mezcla en lo que
    // se ve. Sin ellos, `unverified`.
    let locks = DpkgLocks::take(root);
    if let Err(e) = &locks {
        causes.push(format!("dpkg could not be read on its own: {e}"));
    }
    let held = (!causes.is_empty()).then(|| causes.join("; "));
    let state = close(store, sources.tools(), tx, held, locks.is_ok())?;
    drop(locks);
    // DA-03: el índice tras cada estado final; si no se puede, lo rehace la siguiente escritura.
    if let Err(e) = store.sync_index() {
        say(&format!(
            "cannot update managed.json ({e}): the next write rebuilds it"
        ));
    }
    Ok(state)
}

/// La instalación: la configuración con la puerta, la fase `installing` anotada (la puerta la exige)
/// y `apt-get --no-download`. Da su exit.
fn install(
    root: &Root,
    store: &Store,
    tx: &mut Transaction,
    mode: &str,
) -> Result<Option<i32>, String> {
    let conf = gate_config(&gate_command(&tx.transaction_id)?, &config_dump()?)?;
    let dir = root
        .private_dir(std::path::Path::new(lock::LOCK_DIR))
        .map_err(|e| format!("cannot open /{}: {e}", lock::LOCK_DIR))?;
    let name = conf_name(&tx.transaction_id);
    let meta = crate::fsops::Meta {
        mode: 0o600,
        uid: root.owner().as_raw(),
        gid: nix::unistd::getegid().as_raw(),
    };
    dir.write_file(&name, conf.as_bytes(), meta, tx.transaction_id.as_str())
        .map_err(|e| format!("cannot write the APT configuration: {e}"))?;
    let installed = run_install(store, tx, mode, root, &name);
    let _ = dir.remove(&name);
    installed
}

/// La fase `installing` anotada (la puerta la exige) y `apt-get --no-download` con la configuración
/// `name` de `LOCK_DIR`. Las purgas, nunca: la puerta no distingue una de una baja (B1).
fn run_install(
    store: &Store,
    tx: &mut Transaction,
    mode: &str,
    root: &Root,
    name: &str,
) -> Result<Option<i32>, String> {
    say("Installing the packages");
    if let Some(record) = tx.packages.as_mut() {
        record.phase = PackagePhase::Installing;
    }
    store
        .save(tx)
        .map_err(|e| format!("cannot save transaction {}: {e}", tx.transaction_id))?;
    let conf = root
        .path()
        .join(lock::LOCK_DIR)
        .join(name)
        .to_string_lossy()
        .into_owned();
    apt(
        &[
            "-y",
            "--no-download",
            "-o",
            "DPkg::Lock::Timeout=0",
            "-o",
            "APT::Get::Purge=false",
            "-o",
            "Dpkg::Options::=--force-confdef",
            "-o",
            "Dpkg::Options::=--force-confold",
            "-c",
            &conf,
            mode,
        ],
        Some(say),
    )
}

/// Cierra `tx` con lo que se ve ahora (`closing`), y lo anota; `cause`, si la hay, va delante de su
/// nota.
pub(super) fn close(
    store: &Store,
    tools: &dyn Tools,
    tx: &mut Transaction,
    cause: Option<String>,
    observe: bool,
) -> Result<TransactionState, String> {
    let record = tx
        .packages
        .clone()
        .ok_or("the transaction does not change packages")?;
    let gated = store
        .gated(&tx.transaction_id)
        .map_err(|e| format!("cannot read the mark of the gate: {e}"))?;
    let vetoed = store
        .vetoed(&tx.transaction_id)
        .map_err(|e| format!("cannot read the mark of the gate: {e}"))?;
    // Sin `observe` (sin los locks de dpkg), lo que se lea no prueba nada: `unverified`.
    let audit = observe.then(|| tools.dpkg_audit().ok()).flatten();
    let known = observe
        .then(|| tools.installed_packages().ok())
        .flatten()
        .map(|t| packages::installed(&t));
    let (state, note) = closing(
        &record.actions,
        &Seen {
            gated,
            vetoed: vetoed.as_deref(),
            download_exit: record.download_exit,
            install_exit: record.install_exit,
            audit: audit.as_deref(),
            known: known.as_deref(),
        },
    );
    let note = match cause {
        Some(cause) if note.is_empty() => cause,
        Some(cause) => format!("{cause}; {note}"),
        None => note,
    };
    tx.outcome = Some(Outcome {
        conflicts: Vec::new(),
        checks: Vec::new(),
        error: (!note.is_empty()).then_some(note),
    });
    store
        .transition(tx, state)
        .map_err(|e| format!("cannot save transaction {}: {e}", tx.transaction_id))?;
    // Como en las recetas, con el estado final la reserva sobra; si no se puede quitar, solo queda
    // 1 MiB en el estado.
    let _ = store.release_reserve(&tx.transaction_id);
    Ok(state)
}

/// El progreso al visor no bloquea: con el visor parado (Ctrl+Z, una sesión SSH colgada), `say`
/// pierde líneas en vez de parar al hilo del `Status-Fd`, y con él a APT y a dpkg. Solo si es la
/// tubería del visor: un terminal es de quien lo lanzó.
fn nonblocking_stdout() -> Result<(), String> {
    use nix::fcntl::{FcntlArg, OFlag, fcntl};
    let fd = std::io::stdout().as_raw_fd();
    let stat =
        nix::sys::stat::fstat(fd).map_err(|e| format!("cannot stat stdout: {}", e.desc()))?;
    if stat.st_mode & libc::S_IFMT != libc::S_IFIFO {
        return Ok(());
    }
    let flags = fcntl(fd, FcntlArg::F_GETFL)
        .map_err(|e| format!("cannot read the flags of stdout: {}", e.desc()))?;
    fcntl(
        fd,
        FcntlArg::F_SETFL(OFlag::from_bits_truncate(flags) | OFlag::O_NONBLOCK),
    )
    .map(|_| ())
    .map_err(|e| format!("cannot make stdout non-blocking: {}", e.desc()))
}

/// Una línea de progreso al visor (`nonblocking_stdout`). Si no la lee o ya no está, se pierde: el
/// trabajador sigue.
fn say(line: &str) {
    say_to(std::io::stdout().as_fd(), line);
}

fn say_to(fd: BorrowedFd<'_>, line: &str) {
    let mut bytes = Vec::with_capacity(line.len() + 1);
    bytes.extend_from_slice(line.as_bytes());
    bytes.push(b'\n');
    // Hasta PIPE_BUF, la escritura en una tubería es entera o EAGAIN: no quedan líneas a medias.
    let _ = nix::unistd::write(fd, &bytes);
}

/// `apt-config dump`, la configuración de APT del sistema.
fn config_dump() -> Result<String, String> {
    let out = Command::new("/usr/bin/apt-config")
        .arg("dump")
        .env_clear()
        .envs(APT_ENV)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run apt-config: {e}"))?;
    if !out.status.success() {
        return Err(format!("apt-config dump failed ({})", out.status));
    }
    String::from_utf8(out.stdout).map_err(|_| "apt-config dump is not UTF-8".to_owned())
}

/// `apt-get` con `args`, el entorno del trabajador y stdin vacío, sin plazo: matar a dpkg a medias
/// sería peor que esperarlo. Su salida no se guarda (lleva URI). El progreso de `APT::Status-Fd`
/// (`pmstatus:PKG:PCT:TEXTO`) se pasa a `progress` según llega. Da su exit, `None` si acabó por
/// una señal.
fn apt(args: &[&str], progress: Option<fn(&str)>) -> Result<Option<i32>, String> {
    let (status_read, status_write) = nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC)
        .map_err(|e| format!("cannot make a pipe: {}", e.desc()))?;
    // Antes que `apt-get`: sin lector no se lanza. No se espera: un relevo de un `postinst` puede
    // heredar el descriptor y tenerlo abierto después de `apt-get`.
    thread::Builder::new()
        .spawn(move || {
            for line in BufReader::new(std::fs::File::from(status_read)).lines() {
                let Ok(line) = line else { break };
                if let (Some(progress), Some(text)) = (progress, progress_line(&line)) {
                    progress(&text);
                }
            }
        })
        .map_err(|e| format!("cannot read the progress of apt-get: {e}"))?;
    let fd = status_write.as_raw_fd();
    let status_fd = format!("APT::Status-Fd={fd}");
    let mut command = Command::new(APT_GET);
    command
        .args(["-o", &status_fd])
        .args(args)
        .env_clear()
        .envs(APT_ENV)
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: entre `fork` y `exec` solo `fcntl(2)`, async-signal-safe, sobre un descriptor abierto.
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let spawned = command.spawn();
    drop(status_write);
    let status = spawned
        .map_err(|e| format!("cannot run apt-get: {e}"))?
        .wait()
        .map_err(|e| format!("cannot wait for apt-get: {e}"))?;
    Ok(status.code())
}

/// `pmstatus:PKG:PCT:TEXTO` como `PCT% TEXTO`; lo demás (`dlstatus`, `pmerror`…) no se pasa.
fn progress_line(line: &str) -> Option<String> {
    let rest = line.strip_prefix("pmstatus:")?;
    let mut parts = rest.splitn(3, ':');
    let (_, pct, text) = (parts.next()?, parts.next()?, parts.next()?);
    let pct: f32 = pct.parse().ok()?;
    Some(format!("{pct:.0}% {text}"))
}

/// Si el trabajador de una transacción ya no corre, ni nada de su scope: otro arranque, o su scope
/// vacío o ya sin unidad. `Err` si no se puede saber: entonces la transacción sigue reservada.
pub(super) fn worker_ended(worker: &Worker) -> Result<bool, String> {
    if procfs::boot_id()? != worker.boot_id {
        return Ok(true);
    }
    if procfs::stat(worker.pid).is_ok_and(|s| s.starttime == worker.starttime && s.state != 'Z') {
        return Ok(false);
    }
    scope_empty(&worker.scope)
}

/// Si el scope `unit` ya no tiene procesos: sin unidad (systemd la quita al vaciarse) o con
/// `populated 0` en su `cgroup.events`.
pub(super) fn scope_empty(unit: &str) -> Result<bool, String> {
    let out = Command::new(SYSTEMCTL)
        .args(["show", "-p", "LoadState", "-p", "ControlGroup", "--", unit])
        .env_clear()
        .env("PATH", FIXED_PATH)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run systemctl: {e}"))?;
    if !out.status.success() {
        return Err(format!("systemctl show {unit} failed ({})", out.status));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let value = |key: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
            .unwrap_or("")
            .to_owned()
    };
    if value("LoadState") == "not-found" {
        return Ok(true);
    }
    let group = value("ControlGroup");
    if group.is_empty() {
        return Err(format!("systemd gives no control group for {unit}"));
    }
    let events = match std::fs::read_to_string(format!("/sys/fs/cgroup{group}/cgroup.events")) {
        Ok(events) => events,
        // systemd lo quita al vaciarse, y un cgroup con procesos no se puede borrar.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(true),
        Err(e) => return Err(format!("cannot read the cgroup of {unit}: {e}")),
    };
    match events.lines().find_map(|l| l.strip_prefix("populated ")) {
        Some("0") => Ok(true),
        Some("1") => Ok(false),
        _ => Err(format!(
            "the cgroup of {unit} does not say whether it is populated"
        )),
    }
}

/// Los locks de dpkg tomados por DebTune (POSIX, como dpkg y APT) mientras cierra una transacción
/// cuyo trabajador murió: nadie más empieza a escribir paquetes entretanto. Se sueltan al soltarlo.
struct DpkgLocks {
    _held: Vec<std::fs::File>,
}

impl DpkgLocks {
    fn take(root: &Root) -> Result<DpkgLocks, String> {
        let mut held = Vec::new();
        for path in ["/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock"] {
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(root.path().join(path.trim_start_matches('/')))
                .map_err(|e| format!("cannot open {path}: {e}"))?;
            let lock = libc::flock {
                l_type: libc::F_WRLCK as libc::c_short,
                l_whence: libc::SEEK_SET as libc::c_short,
                l_start: 0,
                l_len: 0,
                l_pid: 0,
            };
            nix::fcntl::fcntl(file.as_raw_fd(), nix::fcntl::FcntlArg::F_SETLK(&lock))
                .map_err(|e| format!("{path} is in use ({})", e.desc()))?;
            held.push(file);
        }
        Ok(DpkgLocks { _held: held })
    }
}

/// Las transacciones de paquetes sin estado final cuyo trabajador murió, cerradas con `closing`
/// bajo los locks de dpkg (plan de P4, P4-3): la excepción de DA-06 para APT, que no se revierte.
/// Una cuyo trabajador sigue, o de la que no se sabe, da `TARGET_LOCKED` y sigue reservada. Lo
/// llama quien va a escribir, con el bloqueo de DebTune tomado; `plan` y `status` solo leen.
pub(super) fn reconcile(
    root: &Root,
    store: &Store,
    tools: &dyn Tools,
) -> Result<(), ErrorResponse> {
    let unfinished = store.unfinished().map_err(|e| {
        error(
            None,
            format!("the state in /var/lib/debtune is damaged: {e}"),
        )
    })?;
    for mut tx in unfinished.into_iter().filter(|t| t.packages.is_some()) {
        let id = tx.transaction_id.clone();
        let reserved = |why: String| {
            error(
                Some(ErrorCode::TargetLocked),
                format!("transaction {id} changes packages and reserves the target: {why}"),
            )
        };
        let ended = match tx.packages.as_ref().and_then(|p| p.worker.as_ref()) {
            Some(worker) => worker_ended(worker),
            // El visor murió antes de anotarlo: si llegó a lanzarlo, su scope lo dice.
            None => scope_empty(&scope_name(&id)),
        };
        match ended {
            Ok(true) => {}
            Ok(false) => {
                return Err(reserved(
                    "its worker or the APT it started still runs; see debtune status".into(),
                ));
            }
            Err(e) => {
                return Err(reserved(format!(
                    "cannot tell whether its worker ended: {e}"
                )));
            }
        }
        let _locks = DpkgLocks::take(root).map_err(reserved)?;
        close(store, tools, &mut tx, None, true).map_err(|e| error(None, e))?;
        drop_conf(root, &id);
    }
    Ok(())
}

/// La pregunta de las bajas, aparte de `apply` (03 APT-02): solo `remove` exacto las autoriza.
pub const REMOVE_PROMPT: &str = "Type remove to authorize removing these packages: ";

/// Lo que corre además de lo autorizado, que se dice antes de autorizar (plan de P4, P4-3).
pub const HOOKS_NOTE: &str = "the system's APT hooks run as usual, some of them before DebTune \
                              checks what dpkg will do; dpkg also runs triggers of other packages";

/// Los locks de APT y dpkg que toma `updates apply`: si otro los tiene, `APT_LOCKED` sin esperar.
const APPLY_LOCKS: [&str; 3] = [
    "/var/lib/dpkg/lock-frontend",
    "/var/lib/dpkg/lock",
    "/var/cache/apt/archives/lock",
];

/// El resultado de `updates.apply`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UpgradeResult {
    pub api_version: u32,
    pub transaction_id: String,
    pub state: TransactionState,
    /// `PARTIAL_APPLY` en `partial` (03 G): dpkg dejó parte hecha y no hay reversión.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<ErrorCode>,
    /// Cada acción autorizada y si dpkg la tiene hecha (`None` si no se pudo leer).
    pub actions: Vec<UpgradeDone>,
    /// Por qué no acabó `committed`, y qué hacer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Si hay marcador de reinicio (`/run/reboot-required`); `None` si no se pudo mirar. Nunca se
    /// reinicia.
    pub reboot_required: Option<bool>,
    /// Los conffiles que conservó el usuario: el del paquete quedó junto a cada uno, `.dpkg-dist`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kept_conffiles: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UpgradeDone {
    #[serde(flatten)]
    pub action: PackageAction,
    pub done: Option<bool>,
}

/// `updates apply` abierto: el bloqueo de DebTune tomado, el plan calculado bajo él y el
/// identificador de su transacción. Mientras exista, nadie más escribe en el target.
pub struct UpgradeSession {
    root: Root,
    store: Store,
    lock: LiveLock,
    plan: UpdatesPlan,
    id: TransactionId,
    shown: Instant,
}

/// Lo que da abrir `updates apply`: una sesión que autorizar, o el plan, si no hay nada que hacer o
/// está bloqueado.
pub enum UpgradeOpened {
    Session(Box<UpgradeSession>),
    Plan(Box<UpdatesPlan>),
}

/// `updates apply` en el sistema vivo: root y un terminal para autorizar (DA-08 v1).
pub fn updates_apply_open(
    sources: &Sources<'_>,
    mode: UpgradeMode,
    screen: Screen,
) -> Result<UpgradeOpened, ErrorResponse> {
    privileged()?;
    interactive("updates apply", screen)?;
    on_platform(sources)?;
    // El trabajador corre en un scope de systemd, que es lo que prueba que acabó (plan de P4, P4-3).
    if !std::path::Path::new("/run/systemd/system").is_dir() {
        return Err(error(
            Some(ErrorCode::Unsupported),
            "updates apply needs systemd running: nothing was changed".to_owned(),
        ));
    }
    let root = Root::live()
        .map_err(|e| error(None, format!("cannot open the root of the target: {e}")))?;
    open_at(root, sources, mode)
}

/// El preflight de escritura y el plan, sobre `root`.
pub(super) fn open_at(
    root: Root,
    sources: &Sources<'_>,
    mode: UpgradeMode,
) -> Result<UpgradeOpened, ErrorResponse> {
    let lock = lock::acquire(&root).map_err(lock_error)?;
    let store =
        Store::open(&root).map_err(|e| error(None, format!("cannot open the state: {e}")))?;
    crate::executor::clean(&root, &store)
        .map_err(|e| error(None, format!("cannot clean up the state: {e}")))?;
    reconcile(&root, &store, sources.tools())?;
    super::services::reconcile(&store, &super::services::LiveSystem::bare(&root))?;
    store.sync_index().map_err(|e| {
        error(
            None,
            format!("the state in /var/lib/debtune is damaged: {e}"),
        )
    })?;
    let unfinished = store.unfinished().map_err(|e| {
        error(
            None,
            format!("the state in /var/lib/debtune is damaged: {e}"),
        )
    })?;
    if let Some(t) = unfinished.first() {
        return Err(error(
            Some(ErrorCode::TargetLocked),
            format!(
                "transaction {} has no final state and reserves the target: see debtune status",
                t.transaction_id
            ),
        ));
    }
    apt_free(sources)?;
    let plan = updates_plan(sources, mode)?;
    if plan.status != PlanStatus::Planned {
        return Ok(UpgradeOpened::Plan(Box::new(plan)));
    }
    let id = store
        .next_id()
        .map_err(|e| error(None, format!("cannot name the transaction: {e}")))?;
    Ok(UpgradeOpened::Session(Box::new(UpgradeSession {
        root,
        store,
        lock,
        plan,
        id,
        shown: Instant::now(),
    })))
}

/// `APT_LOCKED` si otro proceso tiene un lock de APT o dpkg.
fn apt_free(sources: &Sources<'_>) -> Result<(), ErrorResponse> {
    match apt_lock_holder(sources, &APPLY_LOCKS).map_err(|e| error(None, e))? {
        None => Ok(()),
        Some(held) => Err(error(
            Some(ErrorCode::AptLocked),
            format!(
                "{}: nothing was changed; try again when it ends",
                held_by(&held)
            ),
        )),
    }
}

/// `<lock> is held by process N (name)`.
fn held_by(held: &AptLock) -> String {
    let by = match (held.pid, &held.name) {
        (Some(pid), Some(name)) => format!("process {pid} ({name})"),
        (Some(pid), None) => format!("process {pid}"),
        (None, _) => "another process".to_owned(),
    };
    format!("{} is held by {by}", held.path)
}

impl UpgradeSession {
    pub fn plan(&self) -> &UpdatesPlan {
        &self.plan
    }

    pub fn transaction_id(&self) -> &str {
        self.id.as_str()
    }

    /// Las bajas, que se confirman aparte (03 APT-02).
    pub fn removals(&self) -> Vec<&PackageAction> {
        self.plan
            .actions
            .iter()
            .filter(|a| a.action == ActionKind::Remove)
            .collect()
    }

    /// No se autorizó: nada cambió.
    pub fn decline(self) -> ErrorResponse {
        error(
            Some(ErrorCode::ApprovalRequired),
            "the plan was not authorized: nothing was changed".to_owned(),
        )
    }

    /// Aplica el plan autorizado: lo vuelve a comprobar (el plazo, los locks de APT y el plan, que
    /// tiene que ser el mismo), arma la transacción y la deja a su trabajador, que corre en su propio
    /// scope con el bloqueo de DebTune y la cierra él mismo. `progress` recibe lo que dice.
    pub fn execute(
        self,
        sources: &Sources<'_>,
        progress: &dyn Fn(&str),
    ) -> Result<UpgradeResult, ErrorResponse> {
        let stale = |why: &str| error(Some(ErrorCode::PlanStale), why.to_owned());
        if self.shown.elapsed() > PLAN_TTL {
            return Err(stale("the plan expired: plan again"));
        }
        apt_free(sources)?;
        let again = updates_plan(sources, self.plan.mode)?;
        if again.status != PlanStatus::Planned || again.plan_id != self.plan.plan_id {
            return Err(stale(
                "what APT would do changed since the plan was shown: nothing was changed; plan again",
            ));
        }
        // Lo que el trabajador no podría instalar con la puerta delante, antes de `ARM`.
        let unsupported = |e: String| error(Some(ErrorCode::Unsupported), e);
        gate_config(
            &gate_command(&self.id).map_err(unsupported)?,
            &config_dump().map_err(unsupported)?,
        )
        .map_err(unsupported)?;
        let state =
            |e: crate::state::StateError| error(None, format!("cannot save the state: {e}"));
        let mut partial = self
            .store
            .arm_with(
                self.id.clone(),
                crate::model::TargetKind::Live,
                &self.plan.plan_id,
                Vec::new(),
                Vec::new(),
            )
            .map_err(state)?;
        let record = PackageRecord {
            mode: self.plan.mode,
            actions: self.plan.actions.clone(),
            worker: None,
            phase: PackagePhase::Waiting,
            download_exit: None,
            install_exit: None,
        };
        partial
            .update(|tx| tx.packages = Some(record))
            .map_err(state)?;
        // Los `.dpkg-dist` de antes no son de esta transacción (`kept_conffiles`).
        let armed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_secs()).ok());
        let armed_tx = partial.transaction().clone();
        let mut tx = match partial.publish() {
            Ok(tx) => tx,
            // Publicada, pero sin `fsync`: no se lanza APT sobre una reserva que un corte podría
            // perder. Se cierra sin dpkg.
            Err(StateError::Unsynced(e)) => {
                let cause = format!(
                    "transaction {} was published but could not be synced ({e}): APT was not run",
                    self.id
                );
                let (mut tx, trouble) = match self.store.load(&self.id) {
                    Ok(tx) => (tx, None),
                    Err(e) => (armed_tx, Some(format!("{cause}; cannot read it: {e}"))),
                };
                let trouble = trouble.or_else(|| {
                    let locks = DpkgLocks::take(&self.root);
                    close(
                        &self.store,
                        sources.tools(),
                        &mut tx,
                        Some(cause),
                        locks.is_ok(),
                    )
                    .err()
                });
                return Ok(result(&tx, sources, armed, trouble));
            }
            Err(e) => return Err(state(e)),
        };
        // Desde aquí hay transacción y nunca un error, que el CLI daría por bloqueo previo (DA-10): lo
        // que falle la cierra sin dpkg, o sale en el resultado con su estado `unknown`.
        let launched = launch(&self.lock, &self.id).and_then(|mut child| {
            match register(&self.store, &mut tx, &child) {
                Ok(()) => Ok(child),
                Err(e) => {
                    // Sin paso, el trabajador sale sin hacer nada.
                    drop(child.go);
                    let _ = child.child.wait();
                    Err(e)
                }
            }
        });
        let child = match launched {
            Ok(child) => child,
            Err(e) => {
                let locks = DpkgLocks::take(&self.root);
                let trouble = close(
                    &self.store,
                    sources.tools(),
                    &mut tx,
                    Some(e.clone()),
                    locks.is_ok(),
                )
                .err()
                .map(|c| format!("{e}; {c}"));
                return Ok(result(&tx, sources, armed, trouble));
            }
        };
        // Desde el paso, el bloqueo es también del trabajador: un panic aquí no hace `LOCK_UN`.
        let lock = std::mem::ManuallyDrop::new(self.lock);
        let Launched {
            child: mut worker,
            go,
            stdout,
        } = child;
        {
            use std::io::Write as _;
            let _ = std::fs::File::from(go).write_all(b"go\n");
        }
        if let Some(out) = stdout {
            for line in BufReader::new(out).lines() {
                let Ok(line) = line else { break };
                progress(&line);
            }
        }
        let _ = worker.wait();
        let (mut tx, mut trouble) = match self.store.load(&self.id) {
            Ok(read) => (read, None),
            Err(e) => (
                tx,
                Some(format!("cannot read transaction {}: {e}", self.id)),
            ),
        };
        if trouble.is_none() && !tx.is_final() {
            // El trabajador murió sin cerrarla: si nada de su scope sigue, se cierra aquí, bajo los
            // locks de dpkg; si no, la cierra el siguiente cambio (`reconcile`).
            let ended = tx
                .packages
                .as_ref()
                .and_then(|p| p.worker.as_ref())
                .is_some_and(|w| worker_ended(w) == Ok(true));
            if ended {
                if let Ok(_locks) = DpkgLocks::take(&self.root) {
                    trouble = close(&self.store, sources.tools(), &mut tx, None, true).err();
                    drop_conf(&self.root, &self.id);
                }
            }
        }
        std::mem::ManuallyDrop::into_inner(lock).leave();
        Ok(result(&tx, sources, armed, trouble))
    }
}

/// Anota en `tx` el trabajador lanzado, antes de darle paso: sin eso, su cierre no podría
/// comprobar que acabó.
fn register(store: &Store, tx: &mut Transaction, child: &Launched) -> Result<(), String> {
    let pid = i32::try_from(child.child.id())
        .map_err(|_| "the worker got a pid out of range".to_owned())?;
    let starttime = procfs::stat(pid)?.starttime;
    let boot_id = procfs::boot_id()?;
    if let Some(record) = tx.packages.as_mut() {
        record.worker = Some(Worker {
            pid,
            starttime,
            boot_id,
            scope: scope_name(&tx.transaction_id),
        });
    }
    store
        .save(tx)
        .map_err(|e| format!("cannot save transaction {}: {e}", tx.transaction_id))
}

/// El trabajador lanzado y lo que el visor guarda de él: su proceso y el extremo de la tubería que
/// le da paso.
struct Launched {
    child: std::process::Child,
    go: OwnedFd,
    stdout: Option<std::process::ChildStdout>,
}

/// `systemd-run --scope` con `debtune updates worker`: un scope propio (lo que lance queda en su
/// cgroup), su propia sesión, el bloqueo de DebTune heredado en un descriptor ≥ 3 y el extremo de
/// lectura de la tubería de paso. Su stdout es el progreso.
fn launch(lock: &LiveLock, id: &TransactionId) -> Result<Launched, String> {
    let hold = lock
        .for_child()
        .and_then(super::refresh::above_stdio)
        .map_err(|e| format!("cannot pass the lock to the worker: {e}"))?;
    let (go_read, go_write) = nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC)
        .map_err(|e| format!("cannot make a pipe: {}", e.desc()))?;
    let go_read = super::refresh::above_stdio(go_read)
        .map_err(|e| format!("cannot pass the go to the worker: {e}"))?;
    let exe = std::fs::read_link("/proc/self/exe")
        .map_err(|e| format!("cannot name this program: {e}"))?;
    let (lock_fd, go_fd) = (hold.as_raw_fd(), go_read.as_raw_fd());
    let mut command = Command::new(SYSTEMD_RUN);
    command
        .args([
            "--scope",
            "--quiet",
            "--collect",
            "--unit",
            &scope_name(id),
            "--",
        ])
        .arg(&exe)
        .args(["updates", "worker", id.as_str()])
        .args([
            "--lock-fd",
            &lock_fd.to_string(),
            "--go-fd",
            &go_fd.to_string(),
        ])
        .env_clear()
        .env("PATH", FIXED_PATH)
        .env("LC_ALL", "C")
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    // SAFETY: entre `fork` y `exec` solo `setsid(2)` y `fcntl(2)`, async-signal-safe, sobre
    // descriptores abiertos en el padre.
    unsafe {
        command.pre_exec(move || {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            for fd in [lock_fd, go_fd] {
                if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let mut child = command
        .spawn()
        .map_err(|e| format!("cannot run {SYSTEMD_RUN}: {e}"))?;
    drop(hold);
    drop(go_read);
    let stdout = child.stdout.take();
    Ok(Launched {
        child,
        go: go_write,
        stdout,
    })
}

/// El resultado de una transacción de paquetes cerrada (o no, si su trabajador no la cerró).
/// `trouble` es lo que impidió leerla o guardar su cierre: entonces su estado no se sabe.
fn result(
    tx: &Transaction,
    sources: &Sources<'_>,
    armed: Option<i64>,
    trouble: Option<String>,
) -> UpgradeResult {
    let known = sources
        .tools()
        .installed_packages()
        .ok()
        .map(|t| packages::installed(&t));
    let actions = tx
        .packages
        .as_ref()
        .map(|p| p.actions.clone())
        .unwrap_or_default();
    let kept = kept_conffiles(&actions, armed);
    let state = match trouble {
        Some(_) => TransactionState::Unknown,
        None => tx.state().unwrap_or(TransactionState::Unknown),
    };
    let note = tx.outcome.as_ref().and_then(|o| o.error.clone());
    let note = match (trouble, note) {
        (Some(t), Some(n)) => Some(format!("{t}; {n}")),
        (t, n) => t.or(n),
    };
    UpgradeResult {
        api_version: crate::model::API_VERSION,
        transaction_id: tx.transaction_id.to_string(),
        state,
        code: (state == TransactionState::Partial).then_some(ErrorCode::PartialApply),
        actions: actions
            .into_iter()
            .map(|a| UpgradeDone {
                done: known.as_deref().map(|k| packages::reached(&a, k)),
                action: a,
            })
            .collect(),
        note,
        reboot_required: match std::fs::symlink_metadata("/run/reboot-required") {
            Ok(_) => Some(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(false),
            Err(_) => None,
        },
        kept_conffiles: kept,
    }
}

/// Los conffiles de los paquetes del plan con un `.dpkg-dist` al lado creado después de `armed`: el
/// usuario lo había cambiado y se conservó (`--force-confold`). Sin hora, ninguno.
fn kept_conffiles(actions: &[PackageAction], armed: Option<i64>) -> Vec<String> {
    use std::os::unix::fs::MetadataExt as _;
    let Some(armed) = armed else {
        return Vec::new();
    };
    let names: Vec<String> = actions
        .iter()
        .filter(|a| a.action != ActionKind::Remove)
        .map(|a| format!("{}:{}", a.package, a.architecture))
        .collect();
    if names.is_empty() {
        return Vec::new();
    }
    let Ok(out) = Command::new("/usr/bin/dpkg-query")
        .args(["-W", "-f", "${Conffiles}\\n"])
        .args(&names)
        .env_clear()
        .env("PATH", FIXED_PATH)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    else {
        return Vec::new();
    };
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| l.split_whitespace().next())
        .filter(|path| path.starts_with('/'))
        .filter(|path| {
            std::fs::symlink_metadata(format!("{path}.dpkg-dist")).is_ok_and(|m| m.ctime() >= armed)
        })
        .map(str::to_owned)
        .collect()
}

#[cfg(test)]
mod tests;
