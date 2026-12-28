//! Exclusión mutua de las escrituras sobre el sistema vivo (glosario DA-06): `flock` exclusivo y
//! no bloqueante sobre `/run/debtune/live.lock`.
//!
//! El descriptor se abre con `O_CLOEXEC` (`std` lo pone en todo lo que abre): un proceso hijo que
//! lo heredara mantendría el bloqueo después de morir DebTune (P2-0, hecho 12 del plan de P2).
//! El bloqueo se libera al soltar `LiveLock`, o al morir el proceso. La única excepción es la
//! carga de un perfil de Netplan (`for_child`): su emisor tiene que retener el bloqueo mientras
//! viva, y muere con DebTune (plan de P3, §2.10, §3, paso 5).

use std::fmt;
use std::fs::File;
use std::path::Path;
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::fcntl::{Flock, FlockArg};

use crate::fsops::{FsError, Root};

/// Directorio del bloqueo, relativo a la raíz.
pub const LOCK_DIR: &str = "run/debtune";
/// Fichero del bloqueo dentro de `LOCK_DIR`.
pub const LOCK_FILE: &str = "live.lock";

/// El bloqueo tomado. Se libera al soltarlo.
pub struct LiveLock {
    _lock: Flock<File>,
}

impl LiveLock {
    /// Otro descriptor de la misma descripción de fichero abierta, con el bloqueo: `flock` es de la
    /// descripción, así que el hijo que lo reciba (como su stdin) lo retiene mientras viva, aunque
    /// DebTune muera antes (77.1). Soltar `LiveLock` hace `LOCK_UN`, que lo libera también para el
    /// hijo: quien lo lanza espera a que acabe antes (`run_within`).
    pub fn for_child(&self) -> std::io::Result<std::os::fd::OwnedFd> {
        Ok(self._lock.try_clone()?.into())
    }

    /// Cierra su descriptor sin `LOCK_UN`, como al morir DebTune: el bloqueo sigue con el hijo que
    /// lo recibió con `for_child` mientras viva, y si no queda ninguno, queda libre.
    pub fn leave(self) {
        let raw = std::os::fd::AsRawFd::as_raw_fd(&*self._lock);
        std::mem::forget(self);
        // Cerrarlo no puede fallar de forma que importe: el descriptor era suyo.
        let _ = nix::unistd::close(raw);
    }
}

impl fmt::Debug for LiveLock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LiveLock")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockError {
    /// Otro proceso tiene el bloqueo (`TARGET_LOCKED`).
    Held,
    /// No se pudo preparar `/run/debtune` o `live.lock`.
    Fs(FsError),
    /// `flock` falló por otro motivo.
    Sys(Errno),
}

impl fmt::Display for LockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LockError::Held => write!(f, "another DebTune process holds /{LOCK_DIR}/{LOCK_FILE}"),
            LockError::Fs(e) => write!(f, "cannot prepare the lock: {e}"),
            LockError::Sys(e) => write!(f, "flock /{LOCK_DIR}/{LOCK_FILE}: {}", e.desc()),
        }
    }
}

impl std::error::Error for LockError {}

impl From<FsError> for LockError {
    fn from(e: FsError) -> Self {
        LockError::Fs(e)
    }
}

/// Toma el bloqueo sin esperar: `Held` si otro lo tiene.
pub fn acquire(root: &Root) -> Result<LiveLock, LockError> {
    let dir = root.private_dir(Path::new(LOCK_DIR))?;
    let file = dir.open_private_file(LOCK_FILE)?;
    match Flock::lock(file, FlockArg::LockExclusiveNonblock) {
        Ok(lock) => Ok(LiveLock { _lock: lock }),
        Err((_, Errno::EWOULDBLOCK)) => Err(LockError::Held),
        Err((_, e)) => Err(LockError::Sys(e)),
    }
}

/// Los `pid` que tienen ahora el bloqueo, según `/proc/locks` (plan de P3, §2.8): lo que prueba
/// que el titular anotado de una transacción es quien lo tiene.
pub fn holders(root: &Root) -> Result<Vec<i32>, String> {
    use std::os::unix::fs::MetadataExt;
    let dir = root
        .private_dir(Path::new(LOCK_DIR))
        .map_err(|e| e.to_string())?;
    let meta = dir
        .open_private_file(LOCK_FILE)
        .map_err(|e| e.to_string())?
        .metadata()
        .map_err(|e| format!("stat /{LOCK_DIR}/{LOCK_FILE}: {e}"))?;
    crate::procfs::flock_holders(meta.dev(), meta.ino())
}

/// Cada cuánto vuelve a intentarlo `acquire_wait`.
const POLL: Duration = Duration::from_millis(100);

/// Toma el bloqueo esperando a que lo suelte quien lo tenga, hasta `limit` (`None`: sin límite);
/// `Held` si no lo suelta a tiempo. Es la espera de `debtune recover` (plan de P3, §2.8): reintenta
/// sin bloquear, para poder dejar de esperar al vencer.
pub fn acquire_wait(root: &Root, limit: Option<Duration>) -> Result<LiveLock, LockError> {
    let until = limit.map(|l| Instant::now() + l);
    loop {
        match acquire(root) {
            Err(LockError::Held) if until.is_none_or(|u| Instant::now() < u) => {
                std::thread::sleep(POLL);
            }
            other => return other,
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::process::{Command, Stdio};

    use std::time::{Duration, Instant};

    use super::{LOCK_DIR, LOCK_FILE, LockError, acquire, acquire_wait, holders};
    use crate::fsops::tests::TempRoot;

    /// `flock(1)` con el bloqueo de `t` tomado mientras duerme, como otro proceso de DebTune.
    pub(crate) fn holder(t: &TempRoot) -> std::process::Child {
        drop(acquire(&t.root()).expect("preparar el bloqueo"));
        let lock = t.path().join(LOCK_DIR).join(LOCK_FILE);
        let child = Command::new("/usr/bin/flock")
            .arg("-o")
            .arg(&lock)
            .args(["/usr/bin/sleep", "30"])
            .stdin(Stdio::null())
            .spawn()
            .expect("flock");
        // Hasta que lo tenga.
        let start = Instant::now();
        while acquire(&t.root()).is_ok() {
            assert!(start.elapsed() < Duration::from_secs(5), "flock no lo tomó");
            std::thread::sleep(Duration::from_millis(20));
        }
        child
    }

    /// El hijo que recibe `for_child` como su stdin retiene el bloqueo aunque DebTune lo suelte,
    /// hasta que acaba (plan de P3, §2.10, 77.1): `recover` no puede empezar mientras viva.
    #[test]
    fn a_child_given_the_lock_holds_it_until_it_ends() {
        let t = TempRoot::new("lock-child");
        let lock = acquire(&t.root()).expect("libre");
        let fd = lock.for_child().expect("duplicar");
        let child = std::thread::spawn(move || {
            crate::inventory::command_output_holding(
                "/usr/bin/sleep",
                &["1"],
                Duration::from_secs(10),
                fd,
            )
        });
        // Como al morir DebTune: su descriptor se cierra sin `LOCK_UN` (soltar `LiveLock` lo haría,
        // y `LOCK_UN` libera la descripción entera, también la del hijo).
        let raw = std::os::fd::AsRawFd::as_raw_fd(&*lock._lock);
        std::mem::forget(lock);
        nix::unistd::close(raw).expect("cerrar");
        // Mientras duerme, nadie más lo toma; al acabar, queda libre.
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(acquire(&t.root()).map(drop), Err(LockError::Held));
        child.join().expect("hilo").expect("sleep");
        assert!(acquire(&t.root()).is_ok());
    }

    #[test]
    fn the_holders_of_the_lock_are_read_from_proc_locks() {
        let t = TempRoot::new("lock-holders");
        let mut child = holder(&t);
        assert_eq!(holders(&t.root()), Ok(vec![child.id() as i32]));
        child.kill().expect("kill");
        child.wait().expect("wait");
        let lock = acquire(&t.root()).expect("libre");
        assert_eq!(holders(&t.root()), Ok(vec![std::process::id() as i32]));
        drop(lock);
        assert_eq!(holders(&t.root()), Ok(Vec::new()));
    }

    #[test]
    fn waiting_for_the_lock_ends_when_its_holder_dies_or_at_the_limit() {
        let t = TempRoot::new("lock-wait");
        let mut child = holder(&t);
        let start = Instant::now();
        let held = acquire_wait(&t.root(), Some(Duration::from_millis(300)));
        assert_eq!(held.map(|_| ()), Err(LockError::Held));
        assert!(start.elapsed() >= Duration::from_millis(300));
        let killer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            child.kill().expect("kill");
            child.wait().expect("wait");
        });
        acquire_wait(&t.root(), None).expect("libre al morir su titular");
        killer.join().expect("hilo");
    }

    #[test]
    fn a_second_holder_is_refused_until_the_first_releases() {
        let t = TempRoot::new("lock-exclusive");
        let root = t.root();
        let first = acquire(&root).expect("primero");
        assert_eq!(acquire(&root).map(|_| ()), Err(LockError::Held));
        drop(first);
        acquire(&root).expect("libre tras soltarlo");
    }

    #[test]
    fn a_child_process_does_not_inherit_the_lock() {
        let t = TempRoot::new("lock-cloexec");
        let root = t.root();
        let lock = acquire(&root).expect("bloqueo");
        let mut child = Command::new("sleep")
            .arg("30")
            .stdin(Stdio::null())
            .spawn()
            .expect("sleep");
        drop(lock);
        // Si el hijo hubiera heredado el descriptor, el bloqueo seguiría tomado.
        let again = acquire(&root);
        child.kill().expect("kill");
        child.wait().expect("wait");
        again.expect("el hijo no tiene el bloqueo");
    }

    #[test]
    fn the_lock_directory_must_be_private() {
        let t = TempRoot::new("lock-mode");
        t.mkdir_mode("run/debtune", 0o755);
        let err = acquire(&t.root()).expect_err("0755");
        assert!(matches!(err, LockError::Fs(_)), "{err}");
        assert!(err.to_string().contains("not 700"), "{err}");
    }
}
