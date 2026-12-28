//! `updates check --refresh` (plan de P4, P4-3, objetivo A): `apt-get update` como root, con el
//! bloqueo de DebTune y sin esperar a otro APT, y después la lectura de `updates check`. No es una
//! transacción y no queda en el estado de DebTune: cambian las listas de APT, y corren los hooks
//! `APT::Update::*` que tenga el sistema.

use std::io::{BufRead as _, BufReader, Read};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::process::CommandExt as _;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::ErrorResponse;
use super::apply::{error, lock_error, on_platform, privileged};
use super::query::{Refresh, RefreshStatus, UpdatesResponse, updates_response};
use crate::adapters::FIXED_PATH;
use crate::fsops::Root;
use crate::inventory::{AptLock, STOP_APT, Sources, UPDATE_LOCKS, apt_lock_holder};
use crate::lock;
use crate::model::ErrorCode;
use crate::planner::{self, StateView};
use crate::procfs;
use crate::state::Store;

const APT_GET: &str = "/usr/bin/apt-get";

/// `apt-get update` que falla también con un aviso y que no espera a un lock de dpkg. El de las
/// listas no espera nunca. No toma el frontend de dpkg (APT 3.0.4): ese solo se sondea antes.
const UPDATE: [&str; 4] = ["update", "--error-on=any", "-o", "DPkg::Lock::Timeout=0"];

/// El plazo de `apt-get update`: al vencer se mata su sesión entera.
const LIMIT: Duration = Duration::from_secs(600);

/// Tras acabar `apt-get`, lo que se espera a que se cierren sus salidas.
const GRACE: Duration = Duration::from_secs(2);

/// Lo que se guarda de `apt-get update`: su estado de salida y recuentos, nunca su texto, que
/// lleva las URI de las fuentes (plan de P4, P4-3).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Counted {
    /// `None` si acabó por una señal.
    pub(super) code: Option<i32>,
    pub(super) errors: usize,
    pub(super) warnings: usize,
    /// Dijo, con la forma de APT, que otro proceso tenía uno de sus locks.
    pub(super) locked: bool,
}

/// Cómo no acabó una orden de `run_in_session`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum RunError {
    /// No corrió, o se paró: no queda nada de su sesión.
    Stopped(String),
    /// Algo que empezó sigue vivo y no se pudo parar: el bloqueo de DebTune ya no lo cubre.
    Loose(String),
}

/// `updates check --refresh` en el sistema vivo. `SIGINT`, `SIGTERM` y `SIGHUP` paran
/// `apt-get update` y las órdenes de APT de la lectura (`STOP_APT`), y la orden acaba con un error.
pub fn updates_refresh(sources: &Sources<'_>) -> Result<UpdatesResponse, ErrorResponse> {
    privileged()?;
    let stop = Arc::new(AtomicBool::new(false));
    let _interrupts = Interrupts::register(&stop)?;
    updates_refresh_until(sources, &stop)
}

/// El refresco para la TUI, que tiene sus propias señales: lo para `stop`, que pone al salir.
pub fn updates_refresh_until(
    sources: &Sources<'_>,
    stop: &AtomicBool,
) -> Result<UpdatesResponse, ErrorResponse> {
    privileged()?;
    on_platform(sources)?;
    let root = Root::live()
        .map_err(|e| error(None, format!("cannot open the root of the target: {e}")))?;
    refresh_at(&root, sources, stop, &|hold| {
        run_in_session(APT_GET, &UPDATE, LIMIT, stop, Some(hold))
    })
}

/// El refresco sobre `root` con `update` como `apt-get update`: bajo el bloqueo de DebTune, con el
/// target sin reservar y sin otro APT con sus locks. `update` recibe el bloqueo (`for_child`) para
/// que su orden lo retenga mientras viva: si DebTune muere antes, nadie más escribe hasta que acabe
/// (DA-06). Si algo que empezó no se pudo parar, la orden acaba con un error. Con `stop` puesto al
/// acabar `update` no se lee, y si se pone durante la lectura, su resultado se descarta: la orden
/// fue interrumpida.
pub(super) fn refresh_at(
    root: &Root,
    sources: &Sources<'_>,
    stop: &AtomicBool,
    update: &dyn Fn(OwnedFd) -> Result<Counted, RunError>,
) -> Result<UpdatesResponse, ErrorResponse> {
    let lock = lock::acquire(root).map_err(lock_error)?;
    if let Some(store) = Store::open_existing(root)
        .map_err(|e| error(None, format!("cannot open the state: {e}")))?
    {
        super::upgrade::reconcile(root, &store, sources.tools())?;
        super::services::reconcile(&store, &super::services::LiveSystem::bare(root))?;
    }
    reserved(root)?;
    if let Some(held) = apt_lock_holder(sources, &UPDATE_LOCKS).map_err(|e| error(None, e))? {
        return Err(apt_locked(&held));
    }
    let hold = lock
        .for_child()
        .map_err(|e| error(None, format!("cannot pass the lock to apt-get: {e}")))?;
    let counted = match update(hold) {
        Err(RunError::Loose(why)) => {
            // Sin `LOCK_UN`: si `apt-get` sigue vivo, el bloqueo sigue con él.
            lock.leave();
            return Err(error(
                None,
                format!("{why}; DebTune's lock stays only with apt-get, if it still runs"),
            ));
        }
        Err(RunError::Stopped(why)) if stop.load(Ordering::SeqCst) => {
            return Err(interrupted(&why));
        }
        Ok(_) if stop.load(Ordering::SeqCst) => return Err(interrupted(INTERRUPTED)),
        Err(RunError::Stopped(why)) => Err(why),
        Ok(counted) => Ok(counted),
    };
    let refresh = match counted {
        Ok(counted) if counted.locked && counted.code != Some(0) => {
            return Err(error(
                Some(ErrorCode::AptLocked),
                "apt-get update was not run: another APT process took its lock first".to_owned(),
            ));
        }
        Ok(Counted { code: Some(0), .. }) => Refresh {
            status: RefreshStatus::Done,
            detail: None,
        },
        Ok(counted) => Refresh {
            status: RefreshStatus::Failed,
            detail: Some(failed(counted)),
        },
        Err(why) => Refresh {
            status: RefreshStatus::Failed,
            detail: Some(why),
        },
    };
    let read = updates_response(sources, Some(refresh));
    if stop.load(Ordering::SeqCst) {
        return Err(error(
            None,
            format!("{INTERRUPTED} while it read the package lists"),
        ));
    }
    read
}

/// Una transacción sin estado final reserva el target (DA-06): el refresco no corre entonces, y
/// tampoco si no se puede saber.
fn reserved(root: &Root) -> Result<(), ErrorResponse> {
    match planner::read_state(root) {
        StateView::Absent => Ok(()),
        StateView::Ready { unfinished, .. } => match unfinished.first() {
            None => Ok(()),
            Some((id, state, _, _, _)) => {
                let state = state.map_or("unknown".to_owned(), |s| s.to_string());
                Err(error(
                    Some(ErrorCode::TargetLocked),
                    format!(
                        "transaction {id} is {state} and reserves the target: see debtune status"
                    ),
                ))
            }
        },
        StateView::Unreadable(e) | StateView::Damaged(e) => Err(error(
            None,
            format!("the state in /var/lib/debtune cannot be read: {e}"),
        )),
    }
}

fn apt_locked(held: &AptLock) -> ErrorResponse {
    let by = match (held.pid, &held.name) {
        (Some(pid), Some(name)) => format!("process {pid} ({name})"),
        (Some(pid), None) => format!("process {pid}"),
        (None, _) => "another process".to_owned(),
    };
    error(
        Some(ErrorCode::AptLocked),
        format!(
            "apt-get update was not run: {} is held by {by}; try again when it ends",
            held.path
        ),
    )
}

fn interrupted(why: &str) -> ErrorResponse {
    error(
        None,
        format!("{why}; the package lists may be partly refreshed"),
    )
}

fn failed(counted: Counted) -> String {
    let how = counted
        .code
        .map_or("it was killed".to_owned(), |c| format!("exit {c}"));
    format!(
        "apt-get update failed ({how}, {} errors and {} warnings): run sudo apt-get update to see \
         why",
        counted.errors, counted.warnings
    )
}

const INTERRUPTED: &str = "DebTune was interrupted";

/// Las señales que paran el refresco: ponen `stop` y `STOP_APT`, que corta las órdenes de APT de
/// la lectura (en la CLI no hay más lecturas después). Al soltarlo, signal-hook quita su acción
/// pero deja su manejador: hasta que el proceso acaba (escribir la respuesta), se ignoran.
struct Interrupts(Vec<signal_hook::SigId>);

impl Interrupts {
    /// Si una falla, `Drop` quita las ya puestas.
    fn register(stop: &Arc<AtomicBool>) -> Result<Self, ErrorResponse> {
        use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
        let mut registered = Interrupts(Vec::new());
        for signal in [SIGINT, SIGTERM, SIGHUP] {
            let flag = Arc::clone(stop);
            let action = move || {
                flag.store(true, Ordering::SeqCst);
                STOP_APT.store(true, Ordering::SeqCst);
            };
            // SAFETY: la acción solo hace dos `store` atómicos, que son async-signal-safe.
            let id = unsafe { signal_hook::low_level::register(signal, action) }
                .map_err(|e| error(None, format!("cannot handle signal {signal}: {e}")))?;
            registered.0.push(id);
        }
        Ok(registered)
    }
}

impl Drop for Interrupts {
    fn drop(&mut self) {
        for id in self.0.drain(..) {
            signal_hook::low_level::unregister(id);
        }
    }
}

/// `program` en una sesión propia (`setsid`), con el entorno vacío salvo el `PATH` fijo y
/// `LC_ALL=C`, desde `/` y con stdin vacío. `hold` (el bloqueo de DebTune) le llega en su propio
/// descriptor, que retiene mientras viva: APT pone `CLOEXEC` a los ≥ 3 de sus hijos (métodos,
/// hooks), así que no pasa a ellos (VM `nd`, APT 3.0.4). Si vence `limit` o se pone `stop`, se
/// para; al acabar o al parar, `finish` cierra. Su final se ve sin recogerlo, así que su número, y
/// el de la sesión, no se reutilizan hasta matar lo que quede. Sus salidas se cuentan línea a línea
/// y se descartan.
pub(super) fn run_in_session(
    program: &str,
    args: &[&str],
    limit: Duration,
    stop: &AtomicBool,
    hold: Option<OwnedFd>,
) -> Result<Counted, RunError> {
    let hold = hold
        .map(above_stdio)
        .transpose()
        .map_err(|e| RunError::Stopped(format!("cannot pass the lock to {program}: {e}")))?;
    let kept = hold.as_ref().map(|fd| fd.as_raw_fd());
    let mut command = Command::new(program);
    command
        .args(args)
        .env_clear()
        .env("PATH", FIXED_PATH)
        .env("LC_ALL", "C")
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: entre `fork` y `exec` solo se llama a `setsid(2)` y `fcntl(2)`, que son
    // async-signal-safe; `kept` es un descriptor abierto en el padre, y por tanto en el hijo.
    unsafe {
        command.pre_exec(move || {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            if let Some(fd) = kept {
                if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    if stop.load(Ordering::SeqCst) {
        return Err(RunError::Stopped(format!(
            "{program} was not run: {INTERRUPTED}"
        )));
    }
    let deadline = Instant::now() + limit;
    let mut child = command
        .spawn()
        .map_err(|e| RunError::Stopped(format!("cannot run {program}: {e}")))?;
    // La copia del padre: la del hijo sigue.
    drop(hold);
    let Ok(session) = i32::try_from(child.id()) else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(RunError::Stopped(format!(
            "{program} got a pid out of range"
        )));
    };
    let readers = match (tally(child.stdout.take()), tally(child.stderr.take())) {
        (Ok(out), Ok(err)) => vec![out, err],
        (out, err) => {
            let why = [&out, &err]
                .into_iter()
                .find_map(|r| r.as_ref().err().map(ToString::to_string))
                .unwrap_or_default();
            let problem = format!("cannot read the output of {program}: {why}");
            let started = [out, err].into_iter().filter_map(Result::ok).collect();
            // Sin sus dos lectores no se puede comprobar que sus salidas se cierren: nada de lo
            // que empezó se da por parado.
            return match finish(program, &mut child, session, started, Some(problem.clone())) {
                Err(RunError::Loose(why)) => Err(RunError::Loose(why)),
                _ => Err(RunError::Loose(format!(
                    "{problem}, so its output could not be watched to its end"
                ))),
            };
        }
    };
    loop {
        let problem = match exited(session) {
            Ok(true) => break,
            Ok(false) if stop.load(Ordering::SeqCst) => {
                format!("{INTERRUPTED} while {program} ran")
            }
            Ok(false) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(10));
                continue;
            }
            Ok(false) => format!("{program} did not end in {} s", limit.as_secs_f32()),
            Err(e) => format!("cannot wait for {program}: {e}"),
        };
        return finish(program, &mut child, session, readers, Some(problem));
    }
    finish(program, &mut child, session, readers, None)
}

/// El cierre de una orden de `run_in_session`, acabada (`problem` es `None`) o que se para por
/// `problem`. Nada se da por acabado sin comprobarlo:
/// - `SIGKILL` a lo que quede en su sesión y, si se para, a ella (sin recoger, es suya);
/// - se recoge con plazo: un líder en una espera no interrumpible no retiene el resultado;
/// - sus salidas tienen que cerrarse en `GRACE`: si no, algo fuera de su sesión las conserva.
///
/// Lo que falle es `Loose`: algo sigue vivo y el bloqueo de DebTune ya no lo cubre.
fn finish(
    program: &str,
    child: &mut Child,
    session: i32,
    readers: Vec<JoinHandle<Counted>>,
    problem: Option<String>,
) -> Result<Counted, RunError> {
    let swept = procfs::kill_session(session);
    if problem.is_some() {
        let _ = child.kill();
    }
    let status = match reap_within(child, GRACE) {
        Ok(Some(status)) => status,
        Ok(None) => {
            return Err(RunError::Loose(format!(
                "{program} did not end after SIGKILL"
            )));
        }
        Err(e) => {
            return Err(RunError::Loose(format!("cannot collect {program}: {e}")));
        }
    };
    if let Err(e) = swept {
        return Err(RunError::Loose(format!(
            "what {program} left in its session could not be stopped: {e}"
        )));
    }
    let mut counted = Counted {
        code: status.code(),
        ..Counted::default()
    };
    let until = Instant::now() + GRACE;
    for reader in readers {
        while !reader.is_finished() {
            if Instant::now() >= until {
                return Err(RunError::Loose(format!(
                    "a process outside the session of {program} kept its output open"
                )));
            }
            thread::sleep(Duration::from_millis(10));
        }
        let part = reader
            .join()
            .map_err(|_| RunError::Stopped(format!("the reader of {program} panicked")))?;
        counted.errors += part.errors;
        counted.warnings += part.warnings;
        counted.locked |= part.locked;
    }
    match problem {
        None => Ok(counted),
        Some(problem) => Err(RunError::Stopped(format!("{problem}, so it was stopped"))),
    }
}

/// Recoge a `child` si acaba en `limit`; `None` si no.
fn reap_within(child: &mut Child, limit: Duration) -> std::io::Result<Option<ExitStatus>> {
    let until = Instant::now() + limit;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        if Instant::now() >= until {
            return Ok(None);
        }
        thread::sleep(Duration::from_millis(10));
    }
}

/// Otro descriptor de `fd`, con `CLOEXEC` y de número ≥ 3, para que no choque con el stdio del hijo
/// aunque DebTune empezara con alguno cerrado.
pub(super) fn above_stdio(fd: OwnedFd) -> std::io::Result<OwnedFd> {
    let raw = nix::fcntl::fcntl(fd.as_raw_fd(), nix::fcntl::FcntlArg::F_DUPFD_CLOEXEC(3))
        .map_err(std::io::Error::from)?;
    // SAFETY: `F_DUPFD_CLOEXEC` acaba de crear `raw`, que nadie más posee.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

/// Si `pid`, un hijo de este proceso, ya terminó, sin recogerlo: mientras no se recoja, su número
/// no se reutiliza, y tampoco el de su sesión.
fn exited(pid: i32) -> std::io::Result<bool> {
    let id =
        libc::id_t::try_from(pid).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: `siginfo_t` es un struct de C sin invariantes; todo ceros es un valor válido.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    // SAFETY: waitid(2) escribe en `info`, que vive durante la llamada; `WNOWAIT` deja al hijo sin
    // recoger.
    let r = unsafe {
        libc::waitid(
            libc::P_PID,
            id,
            &mut info,
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        )
    };
    if r == -1 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: tras un `waitid` correcto, `si_pid` es el del hijo que terminó, o 0 si ninguno.
    Ok(unsafe { info.si_pid() } != 0)
}

/// Un hilo que cuenta las líneas de error (`E:`) y aviso (`W:`) de `pipe` y si alguna dice que otro
/// tenía un lock. No guarda ninguna línea.
fn tally<R: Read + Send + 'static>(pipe: Option<R>) -> std::io::Result<JoinHandle<Counted>> {
    thread::Builder::new().spawn(move || {
        let mut counted = Counted::default();
        let Some(pipe) = pipe else {
            return counted;
        };
        for line in BufReader::new(pipe).split(b'\n') {
            let Ok(line) = line else {
                break;
            };
            if line.starts_with(b"E:") {
                counted.errors += 1;
                // «E: Could not get lock /var/lib/apt/lists/lock. It is held by process N (…)».
                counted.locked |= line.starts_with(b"E: Could not get lock /");
            } else if line.starts_with(b"W:") {
                counted.warnings += 1;
            }
        }
        counted
    })
}

#[cfg(test)]
mod tests;
