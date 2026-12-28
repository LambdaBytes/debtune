//! Lo que el protocolo de red lee del núcleo sobre arranques, relojes y procesos (plan de P3,
//! §2.8): el `boot_id`, los relojes `CLOCK_MONOTONIC` y `CLOCK_BOOTTIME`, `/proc/<pid>/stat`, la
//! sesión desde la que se confirma y el `SIGKILL` al titular del bloqueo por `pidfd`.
//!
//! Es el único `unsafe` del crate fuera de los tests: las dos llamadas al sistema de `pidfd`, que
//! `nix` 0.29 no expone (decisión del usuario).

use std::net::IpAddr;
use std::os::fd::RawFd;
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::time::{ClockId, clock_gettime};
use nix::unistd::{SysconfVar, sysconf};

/// El identificador de este arranque.
const BOOT_ID: &str = "/proc/sys/kernel/random/boot_id";

/// El `boot_id` de este arranque: el plazo en `CLOCK_MONOTONIC` solo vale dentro de él.
pub fn boot_id() -> Result<String, String> {
    let text =
        std::fs::read_to_string(BOOT_ID).map_err(|e| format!("cannot read {BOOT_ID}: {e}"))?;
    let id = text.trim_end_matches('\n');
    if id.is_empty() {
        return Err(format!("{BOOT_ID} is empty"));
    }
    Ok(id.to_owned())
}

/// `CLOCK_REALTIME_COARSE` en segundos y nanosegundos: el reloj con el que el núcleo pone la
/// fecha de modificación de un fichero, así que una escritura posterior nunca tiene una fecha
/// anterior (las marcas de un YAML de Netplan, plan de P3, §2.10).
pub fn real_coarse() -> Result<(i64, u32), String> {
    let t = clock_gettime(ClockId::CLOCK_REALTIME_COARSE)
        .map_err(|e| format!("cannot read CLOCK_REALTIME_COARSE: {}", e.desc()))?;
    let nsec = u32::try_from(t.tv_nsec()).map_err(|_| "CLOCK_REALTIME_COARSE is out of range")?;
    Ok((t.tv_sec(), nsec))
}

fn millis(clock: ClockId) -> Result<u64, String> {
    let t = clock_gettime(clock).map_err(|e| format!("clock_gettime {clock}: {}", e.desc()))?;
    let secs = u64::try_from(t.tv_sec()).map_err(|_| format!("{clock} is negative"))?;
    let nanos = u64::try_from(t.tv_nsec()).map_err(|_| format!("{clock} is negative"))?;
    Ok(secs * 1000 + nanos / 1_000_000)
}

/// Milisegundos de `CLOCK_MONOTONIC`: el reloj de `systemd-run --on-active`, que no se mueve con
/// el de pared y se para durante una suspensión, como el temporizador.
pub fn monotonic_ms() -> Result<u64, String> {
    millis(ClockId::CLOCK_MONOTONIC)
}

/// Milisegundos de `CLOCK_BOOTTIME`: el reloj del `starttime` de `/proc/<pid>/stat`, con el que se
/// compara cuándo terminó `APPLY` y cuándo empezó la sesión de `confirm`.
pub fn boottime_ms() -> Result<u64, String> {
    millis(ClockId::CLOCK_BOOTTIME)
}

/// Lo que interesa de `/proc/<pid>/stat` (proc(5)).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stat {
    pub comm: String,
    /// `R`, `S`, `D`, `T` (parado), `t` (parado por un depurador), `Z` (terminado sin recoger)…
    pub state: char,
    pub ppid: i32,
    /// La terminal de control (`tty_nr`, campo 7), codificada como un `dev_t`; 0 sin terminal.
    pub tty_nr: u32,
    /// Ticks desde el arranque (`CLOCK_BOOTTIME`) en que empezó: con el `pid`, identifica al
    /// proceso aunque otro reutilice su número.
    pub starttime: u64,
}

/// `/proc/<pid>/stat`. `comm` va entre el primer `(` y el último `)`, porque puede llevar
/// espacios y paréntesis; después vienen `state` (campo 3), `ppid` (4) y `starttime` (22).
pub fn parse_stat(text: &str) -> Option<Stat> {
    let open = text.find('(')?;
    let close = text.rfind(')')?;
    let comm = text.get(open + 1..close)?.to_owned();
    let rest: Vec<&str> = text.get(close + 1..)?.split_whitespace().collect();
    // `rest[0]` es el campo 3: el campo N está en `rest[N - 3]`.
    let state = rest.first()?.chars().next()?;
    let ppid = rest.get(1)?.parse().ok()?;
    // `tty_nr` puede salir negativo en algunas arquitecturas: son sus 32 bits.
    let tty_nr = rest.get(4)?.parse::<i64>().ok()? as u32;
    let starttime = rest.get(19)?.parse().ok()?;
    Some(Stat {
        comm,
        state,
        ppid,
        tty_nr,
        starttime,
    })
}

/// `/proc/<pid>/stat` de `pid`.
pub fn stat(pid: i32) -> Result<Stat, String> {
    let path = format!("/proc/{pid}/stat");
    let text = std::fs::read_to_string(&path).map_err(|e| format!("cannot read {path}: {e}"))?;
    parse_stat(&text).ok_or_else(|| format!("{path} has an unexpected format"))
}

/// Este proceso: su `pid` y su `starttime`, lo que se guarda como titular del bloqueo.
pub fn this_process() -> Result<(i32, u64), String> {
    let pid = nix::unistd::getpid().as_raw();
    Ok((pid, stat(pid)?.starttime))
}

/// Ticks de `/proc/<pid>/stat` por segundo (`CLK_TCK`).
fn ticks_per_second() -> Result<u64, String> {
    match sysconf(SysconfVar::CLK_TCK) {
        Ok(Some(t)) if t > 0 => u64::try_from(t).map_err(|_| "CLK_TCK is negative".to_owned()),
        Ok(_) => Err("CLK_TCK is unknown".to_owned()),
        Err(e) => Err(format!("sysconf CLK_TCK: {}", e.desc())),
    }
}

/// La sesión desde la que se ejecuta un proceso (plan de P3, §1.5 y §2.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Session {
    /// Una conexión de `sshd`: cuándo empezó (ms de `CLOCK_BOOTTIME`, con la resolución de un
    /// tick) y su dirección local, que dice por qué interfaz entra.
    Ssh { started_ms: u64, local: IpAddr },
    /// Una consola local, sin `sshd` entre los antecesores.
    Console,
}

/// Lo que se encuentra subiendo por los antecesores de un proceso.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Ancestry {
    /// El proceso de la conexión de `sshd`.
    Sshd { pid: i32, starttime: u64 },
    /// Sin `sshd`: las terminales de control de la cadena.
    Local { ttys: Vec<u32> },
}

/// Sube desde `start` por los padres hasta un `sshd-session` o `sshd`; el de la conexión es el de
/// más arriba si su padre también es `sshd-session` (el de privilegios, `session.sh` de P3-0).
/// Sin él, devuelve las terminales de control de toda la cadena: `sudo` con `use_pty` da a la orden
/// un pty propio, así que la consola es la de un antecesor.
fn ancestry(start: i32, stat: &dyn Fn(i32) -> Result<Stat, String>) -> Result<Ancestry, String> {
    let sshd = |comm: &str| comm == "sshd-session" || comm == "sshd";
    let mut pid = start;
    let mut ttys = Vec::new();
    // Una cadena de procesos no es más larga que esto; un ciclo sería un `/proc` incoherente.
    for _ in 0..512 {
        if pid <= 1 {
            return Ok(Ancestry::Local { ttys });
        }
        let s = stat(pid)?;
        if sshd(&s.comm) {
            let up = stat(s.ppid)?;
            return Ok(if up.comm == "sshd-session" {
                Ancestry::Sshd {
                    pid: s.ppid,
                    starttime: up.starttime,
                }
            } else {
                Ancestry::Sshd {
                    pid,
                    starttime: s.starttime,
                }
            });
        }
        ttys.push(s.tty_nr);
        pid = s.ppid;
    }
    Err(format!("the parents of process {start} do not end"))
}

/// Si `tty_nr` es una consola local: `tty1`…`tty63` y `ttyS*` (mayor 4), `/dev/console` (5, 1) o
/// `hvc*` (229). Un pty no lo es: puede venir de cualquier sitio.
fn is_console(tty_nr: u32) -> bool {
    let dev = u64::from(tty_nr);
    let (major, minor) = (nix::sys::stat::major(dev), nix::sys::stat::minor(dev));
    (major == 4 && minor >= 1) || (major == 5 && minor == 1) || major == 229
}

/// La dirección local de la conexión TCP establecida cuyo socket tiene el inodo `inodes`, en las
/// líneas de `/proc/net/tcp` o `tcp6` (proc(5)): `local_address` es la dirección en hexadecimal,
/// palabra de 32 bits a palabra en el orden del núcleo, y `st` 01 es `ESTABLISHED`.
fn tcp_local(text: &str, inodes: &[u64]) -> Option<IpAddr> {
    text.lines().skip(1).find_map(|line| {
        let f: Vec<&str> = line.split_whitespace().collect();
        let inode: u64 = f.get(9)?.parse().ok()?;
        if f.get(3) != Some(&"01") || !inodes.contains(&inode) {
            return None;
        }
        let (hex, _port) = f.get(1)?.split_once(':')?;
        let words: Vec<u32> = (0..hex.len() / 8)
            .map(|i| u32::from_str_radix(hex.get(i * 8..i * 8 + 8)?, 16).ok())
            .collect::<Option<_>>()?;
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_ne_bytes()).collect();
        match bytes.len() {
            4 => Some(IpAddr::from(<[u8; 4]>::try_from(bytes).ok()?)),
            16 => {
                let v6 = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?);
                // Una IPv4 por un socket IPv6 (`::ffff:a.b.c.d`) es esa IPv4.
                Some(v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4))
            }
            _ => None,
        }
    })
}

/// La dirección local de la conexión de `sshd` del proceso `pid`: la de sus sockets TCP
/// establecidos.
fn sshd_local(pid: i32) -> Result<IpAddr, String> {
    let fds = format!("/proc/{pid}/fd");
    let entries = std::fs::read_dir(&fds).map_err(|e| format!("cannot list {fds}: {e}"))?;
    let inodes: Vec<u64> = entries
        .filter_map(|e| std::fs::read_link(e.ok()?.path()).ok())
        .filter_map(|target| {
            let t = target.to_str()?;
            t.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok()
        })
        .collect();
    for table in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let text =
            std::fs::read_to_string(table).map_err(|e| format!("cannot read {table}: {e}"))?;
        if let Some(local) = tcp_local(&text, &inodes) {
            return Ok(local);
        }
    }
    Err(format!(
        "the sshd process {pid} has no established TCP connection"
    ))
}

/// La sesión de este proceso; error si no se puede saber (y entonces no vale para confirmar).
pub fn session() -> Result<Session, String> {
    let me = nix::unistd::getpid().as_raw();
    match ancestry(me, &stat)? {
        Ancestry::Sshd { pid, starttime } => Ok(Session::Ssh {
            started_ms: starttime * 1000 / ticks_per_second()?,
            local: sshd_local(pid)?,
        }),
        Ancestry::Local { ttys } if ttys.iter().any(|t| is_console(*t)) => Ok(Session::Console),
        Ancestry::Local { .. } => Err(
            "it runs neither under sshd nor from a local console (a terminal multiplexer or a \
             service loses both)"
                .to_owned(),
        ),
    }
}

/// La unidad `.service` del servidor SSH de la sesión de este proceso (plan de P4, P4-4): el primer
/// cgroup que sea de un servicio entre el proceso de la conexión y su padre. En Debian 13 el
/// `sshd-session` está en el scope de la sesión del usuario y el `sshd` que escucha, su padre, en
/// `ssh.service` (spike de P4-4, punto 5). `None` si ninguno está en un servicio; error si no es
/// una sesión de `sshd`.
pub fn session_server_unit() -> Result<Option<String>, String> {
    let me = nix::unistd::getpid().as_raw();
    let Ancestry::Sshd { pid, .. } = ancestry(me, &stat)? else {
        return Err("it does not run under sshd".to_owned());
    };
    for p in [pid, stat(pid)?.ppid] {
        if p <= 1 {
            continue;
        }
        let path = format!("/proc/{p}/cgroup");
        let text =
            std::fs::read_to_string(&path).map_err(|e| format!("cannot read {path}: {e}"))?;
        if let Some(unit) = cgroup_service(&text) {
            return Ok(Some(unit));
        }
    }
    Ok(None)
}

/// La unidad `.service` del cgroup v2 de `/proc/PID/cgroup` (`0::/system.slice/ssh.service`).
pub fn cgroup_service(text: &str) -> Option<String> {
    let path = text.lines().find_map(|l| l.strip_prefix("0::"))?;
    let last = path.trim_end().rsplit('/').next()?;
    last.ends_with(".service").then(|| last.to_owned())
}

/// Los `pid` que tienen un `flock` sobre el fichero de dispositivo `dev` e inodo `ino`, según
/// `/proc/locks` (proc(5)): `N: FLOCK  ADVISORY  WRITE <pid> <mayor>:<menor>:<inodo> 0 EOF`, con
/// mayor y menor en hexadecimal. Las líneas `->` son de quien espera, no de quien lo tiene.
pub fn parse_flock_holders(text: &str, dev: u64, ino: u64) -> Vec<i32> {
    let (major, minor) = (nix::sys::stat::major(dev), nix::sys::stat::minor(dev));
    text.lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.get(1) != Some(&"FLOCK") {
                return None;
            }
            let mut id = fields.get(5)?.split(':');
            let maj = u64::from_str_radix(id.next()?, 16).ok()?;
            let min = u64::from_str_radix(id.next()?, 16).ok()?;
            let inode: u64 = id.next()?.parse().ok()?;
            let pid: i32 = fields.get(4)?.parse().ok()?;
            ((maj, min, inode) == (major, minor, ino)).then_some(pid)
        })
        .collect()
}

/// Los `pid` que tienen ahora un `flock` sobre el fichero `dev`/`ino`.
pub fn flock_holders(dev: u64, ino: u64) -> Result<Vec<i32>, String> {
    let text = std::fs::read_to_string("/proc/locks")
        .map_err(|e| format!("cannot read /proc/locks: {e}"))?;
    Ok(parse_flock_holders(&text, dev, ino))
}

/// Un `pidfd`, cerrado al soltarlo.
struct PidFd(RawFd);

impl Drop for PidFd {
    fn drop(&mut self) {
        let _ = nix::unistd::close(self.0);
    }
}

fn pidfd_open(pid: i32) -> Result<PidFd, Errno> {
    // SAFETY: pidfd_open(2) recibe dos enteros y no toca memoria del proceso; devuelve un
    // descriptor nuevo, que solo `PidFd` posee y cierra, o -1 con `errno`.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if fd < 0 {
        return Err(Errno::last());
    }
    RawFd::try_from(fd).map(PidFd).map_err(|_| Errno::EBADF)
}

fn pidfd_signal(fd: &PidFd, signal: libc::c_int) -> Result<(), Errno> {
    // SAFETY: pidfd_send_signal(2) con un descriptor abierto de `PidFd`, una señal válida y sin
    // `siginfo` (puntero nulo, que la llamada admite): no lee ni escribe memoria del proceso.
    let r = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            fd.0,
            signal,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    };
    if r < 0 { Err(Errno::last()) } else { Ok(()) }
}

/// Lo que `kill_session` espera a no ver ningún miembro vivo.
const SESSION_WAIT: Duration = Duration::from_secs(5);

/// Manda `SIGKILL` a cada proceso vivo de la sesión `sid` y repite hasta no ver ninguno (plan de
/// P4, P4-3): un miembro que hace `fork` entre la lectura de `/proc` y la señal sale en la pasada
/// siguiente, y lo que ya recibió `SIGKILL` no crea más. Cada señal va por el `pidfd` del proceso,
/// abierto antes de volver a leer su sesión: un número que reutilice otro proceso no recibe nada.
/// Los terminados sin recoger (`Z`) no cuentan. `/proc/<pid>/stat` se lee como bytes: un `comm` que
/// no sea UTF-8 no esconde al proceso.
pub fn kill_session(sid: i32) -> Result<(), String> {
    let until = Instant::now() + SESSION_WAIT;
    loop {
        let members = session_members(sid)?;
        if members.is_empty() {
            return Ok(());
        }
        if Instant::now() >= until {
            return Err(format!(
                "{} processes of session {sid} were still alive after SIGKILL",
                members.len()
            ));
        }
        for pid in members {
            let fd = match pidfd_open(pid) {
                Ok(fd) => fd,
                Err(Errno::ESRCH) => continue,
                Err(e) => return Err(format!("pidfd_open {pid}: {}", e.desc())),
            };
            if !alive_in(pid, sid) {
                continue;
            }
            match pidfd_signal(&fd, libc::SIGKILL) {
                Ok(()) | Err(Errno::ESRCH) => {}
                Err(e) => return Err(format!("SIGKILL to {pid}: {}", e.desc())),
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Los procesos vivos de la sesión `sid`, según `/proc`. Uno que acaba durante la lectura ya no
/// está.
fn session_members(sid: i32) -> Result<Vec<i32>, String> {
    let dir = std::fs::read_dir("/proc").map_err(|e| format!("cannot read /proc: {e}"))?;
    let mut pids = Vec::new();
    for entry in dir.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<i32>().ok())
        else {
            continue;
        };
        if alive_in(pid, sid) {
            pids.push(pid);
        }
    }
    Ok(pids)
}

/// Si `pid` existe, no ha terminado (`Z`, `X`) y es de la sesión `sid`.
fn alive_in(pid: i32, sid: i32) -> bool {
    std::fs::read(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|bytes| state_and_session(&bytes))
        .is_some_and(|(state, session)| session == sid && !matches!(state, b'Z' | b'X'))
}

/// El estado (campo 3) y la sesión (campo 6) de una línea de `/proc/<pid>/stat`, sin leer `comm`,
/// que va hasta el último `)` y puede no ser UTF-8.
fn state_and_session(stat: &[u8]) -> Option<(u8, i32)> {
    let close = stat.iter().rposition(|&b| b == b')')?;
    let rest = std::str::from_utf8(stat.get(close + 1..)?).ok()?;
    let mut fields = rest.split_whitespace();
    let state = fields.next()?.bytes().next()?;
    // Tras el estado: `ppid` y `pgrp`, y después `session`.
    let session = fields.nth(2)?.parse().ok()?;
    Some((state, session))
}

/// Lo que se espera a ver parado al proceso tras `SIGSTOP`.
const STOP_WAIT: Duration = Duration::from_secs(1);

fn is_stopped(state: char) -> bool {
    matches!(state, 'T' | 't')
}

/// Lo que lee `/proc/<pid>/stat` de `pid` si sigue siendo el que empezó en `starttime`; `None` si
/// ya no está (o terminó sin recoger) o es otro proceso con ese número.
fn same(pid: i32, starttime: u64) -> Result<Option<Stat>, String> {
    match stat(pid) {
        Ok(s) if s.starttime != starttime || matches!(s.state, 'Z' | 'X') => Ok(None),
        Ok(s) => Ok(Some(s)),
        Err(_) if !std::path::Path::new(&format!("/proc/{pid}")).exists() => Ok(None),
        Err(e) => Err(e),
    }
}

/// Manda `SIGKILL` al proceso `pid` solo si sigue siendo el que empezó en `starttime` y, con él
/// parado, `still` lo confirma (plan de P3, §2.8, `recover`).
///
/// - La identidad se lee con su `pidfd` ya abierto y las señales van por él: si el proceso
///   termina y otro reutiliza el `pid`, dan `ESRCH` y no llegan a nadie.
/// - Antes de `still` se para con `SIGSTOP` y se espera a verlo parado: comprobar y después
///   señalar dejaría una ventana en la que el proceso suelta el bloqueo y sigue vivo. Parado, no
///   puede cambiar nada de lo que `still` mira.
/// - Si `still` no lo confirma, sigue con `SIGCONT`, salvo que ya estuviera parado antes (lo paró
///   otro, p. ej. el operador con `SIGSTOP`).
///
/// `Ok(true)` si se le mandó `SIGKILL`; `Ok(false)` si ya no existe, es otro proceso o `still` no
/// lo confirmó.
pub fn kill_if_still(
    pid: i32,
    starttime: u64,
    still: &dyn Fn() -> Result<bool, String>,
) -> Result<bool, String> {
    let fd = match pidfd_open(pid) {
        Ok(fd) => fd,
        Err(Errno::ESRCH) => return Ok(false),
        Err(e) => return Err(format!("pidfd_open {pid}: {}", e.desc())),
    };
    let Some(first) = same(pid, starttime)? else {
        return Ok(false);
    };
    let was_stopped = is_stopped(first.state);
    // Si `still` no lo confirma o falla, se deja seguir el que se paró aquí. Un error de `SIGCONT`
    // solo puede ser que ya no existe.
    let resume = |fd: &PidFd| {
        if !was_stopped {
            let _ = pidfd_signal(fd, libc::SIGCONT);
        }
    };
    if !was_stopped {
        match pidfd_signal(&fd, libc::SIGSTOP) {
            Ok(()) => {}
            Err(Errno::ESRCH) => return Ok(false),
            Err(e) => return Err(format!("pidfd_send_signal {pid} SIGSTOP: {}", e.desc())),
        }
        let until = Instant::now() + STOP_WAIT;
        loop {
            match same(pid, starttime) {
                Ok(None) => return Ok(false),
                Ok(Some(s)) if is_stopped(s.state) => break,
                Ok(Some(_)) if Instant::now() < until => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Ok(Some(s)) => {
                    resume(&fd);
                    return Err(format!(
                        "process {pid} did not stop in {} s (state {})",
                        STOP_WAIT.as_secs(),
                        s.state
                    ));
                }
                Err(e) => {
                    resume(&fd);
                    return Err(e);
                }
            }
        }
    }
    match still() {
        Ok(true) => {}
        Ok(false) => {
            resume(&fd);
            return Ok(false);
        }
        Err(e) => {
            resume(&fd);
            return Err(e);
        }
    }
    match pidfd_signal(&fd, libc::SIGKILL) {
        Ok(()) => Ok(true),
        Err(Errno::ESRCH) => Ok(false),
        Err(e) => Err(format!("pidfd_send_signal {pid} SIGKILL: {}", e.desc())),
    }
}

#[cfg(test)]
mod tests {
    use std::process::{Command, Stdio};

    use super::{
        Ancestry, Stat, ancestry, boot_id, is_console, kill_if_still, monotonic_ms,
        parse_flock_holders, parse_stat, stat, tcp_local, this_process,
    };

    /// La unidad del servidor SSH sale del cgroup v2 (spike de P4-4, punto 5).
    #[test]
    fn the_service_of_a_cgroup_is_its_last_service_component() {
        use super::cgroup_service;
        assert_eq!(
            cgroup_service("0::/system.slice/ssh.service\n").as_deref(),
            Some("ssh.service")
        );
        assert_eq!(
            cgroup_service("0::/system.slice/system-sshd.slice/sshd@3-10.0.3.15:22.service")
                .as_deref(),
            Some("sshd@3-10.0.3.15:22.service")
        );
        assert_eq!(
            cgroup_service("0::/user.slice/user-1000.slice/session-403.scope"),
            None
        );
        assert_eq!(
            cgroup_service("1:name=systemd:/x.service\n"),
            None,
            "v1 lines"
        );
    }

    #[test]
    fn the_state_and_session_are_read_whatever_comm_holds() {
        let line = b"4242 (a \xff) b) S 1000 4243 4244 0 -1 4194560 1 0 0 0 3 1 0 0 20 0 1 0 98765";
        assert_eq!(super::state_and_session(line), Some((b'S', 4244)));
        assert_eq!(super::state_and_session(b"4242 (x) Z 1 2"), None);
    }

    #[test]
    fn stat_reads_comm_with_spaces_and_parentheses() {
        let line = "4242 (sshd-session: a (b)) S 1000 4242 4242 0 -1 4194560 1 0 0 0 3 1 0 0 20 \
                    0 1 0 98765 10000000 300 18446744073709551615";
        let s = parse_stat(line).unwrap_or_else(|| panic!("no se leyó"));
        assert_eq!(s.comm, "sshd-session: a (b)");
        assert_eq!(s.state, 'S');
        assert_eq!(s.ppid, 1000);
        assert_eq!(s.tty_nr, 0);
        assert_eq!(s.starttime, 98765);
        assert_eq!(parse_stat("4242 (x) S 1"), None);
    }

    fn proc(comm: &str, ppid: i32, tty_nr: u32, starttime: u64) -> Stat {
        Stat {
            comm: comm.to_owned(),
            state: 'S',
            ppid,
            tty_nr,
            starttime,
        }
    }

    #[test]
    fn the_connection_is_the_privileged_sshd_session_above_the_command() {
        // sshd → sshd-session (privilegios) → sshd-session (usuario) → bash → sudo → debtune.
        let table = [
            (900, proc("sshd", 1, 0, 10)),
            (1000, proc("sshd-session", 900, 0, 5000)),
            (1001, proc("sshd-session", 1000, 0, 5001)),
            (1002, proc("bash", 1001, 34816, 5002)),
            (1003, proc("sudo", 1002, 34816, 6000)),
            (1004, proc("debtune", 1003, 34817, 6001)),
        ];
        let read = |pid: i32| {
            table
                .iter()
                .find(|(p, _)| *p == pid)
                .map(|(_, s)| s.clone())
                .ok_or_else(|| format!("no {pid}"))
        };
        assert_eq!(
            ancestry(1004, &read),
            Ok(Ancestry::Sshd {
                pid: 1000,
                starttime: 5000
            })
        );
        // Desde una consola: `login` en tty1 (mayor 4, menor 1); `sudo` da un pty a la orden.
        let table = [
            (500, proc("login", 1, 1025, 100)),
            (501, proc("bash", 500, 1025, 200)),
            (502, proc("sudo", 501, 1025, 300)),
            (503, proc("debtune", 502, 34817, 301)),
        ];
        let read = |pid: i32| {
            table
                .iter()
                .find(|(p, _)| *p == pid)
                .map(|(_, s)| s.clone())
                .ok_or_else(|| format!("no {pid}"))
        };
        assert_eq!(
            ancestry(503, &read),
            Ok(Ancestry::Local {
                ttys: vec![34817, 1025, 1025, 1025]
            })
        );
        assert!(is_console(1025), "tty1");
        assert!(is_console(1088), "ttyS0, menor 64");
        assert!(is_console(1281), "/dev/console");
        assert!(is_console(229 << 8), "hvc0");
        assert!(!is_console(34817), "pts/1");
        assert!(!is_console(1024), "tty0, la consola actual de otro");
        assert!(!is_console(0), "sin terminal");
        // Lo que no se puede leer no es una sesión.
        assert!(ancestry(9, &|_| Err("gone".to_owned())).is_err());
    }

    #[test]
    fn the_local_address_is_that_of_the_established_socket() {
        let tcp = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
                   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 111 1\n\
                   1: 0A02000A:0016 0202000A:D2A4 01 00000000:00000000 02:000A7B2C 00000000     0        0 4242 4\n";
        assert_eq!(tcp_local(tcp, &[4242]), Some("10.0.2.10".parse().unwrap()));
        // La que escucha no es la conexión.
        assert_eq!(tcp_local(tcp, &[111]), None);
        let tcp6 = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
                    0: 0000000000000000FFFF00000A02000A:0016 0000000000000000FFFF00000202000A:D2A4 01 00000000:00000000 00:00000000 00000000     0        0 4343 1\n";
        assert_eq!(tcp_local(tcp6, &[4343]), Some("10.0.2.10".parse().unwrap()));
    }

    #[test]
    fn flock_holders_are_read_by_device_and_inode() {
        let dev = nix::sys::stat::makedev(0x0, 0x1a);
        let text = "1: FLOCK  ADVISORY  WRITE 4242 00:1a:777 0 EOF\n\
                    1: -> FLOCK  ADVISORY  WRITE 4343 00:1a:777 0 EOF\n\
                    2: POSIX  ADVISORY  WRITE 4444 00:1a:777 0 EOF\n\
                    3: FLOCK  ADVISORY  WRITE 4545 08:02:777 0 EOF\n\
                    4: FLOCK  ADVISORY  WRITE 4646 00:1a:778 0 EOF\n";
        assert_eq!(parse_flock_holders(text, dev, 777), [4242]);
    }

    #[test]
    fn this_process_is_read_from_proc() {
        let (pid, start) = this_process().unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(pid, std::process::id() as i32);
        assert_eq!(stat(pid).map(|s| s.starttime), Ok(start));
        assert!(!boot_id().unwrap_or_else(|e| panic!("{e}")).is_empty());
        let a = monotonic_ms().unwrap_or_else(|e| panic!("{e}"));
        let b = monotonic_ms().unwrap_or_else(|e| panic!("{e}"));
        assert!(b >= a);
    }

    fn sleeper() -> std::process::Child {
        Command::new("/usr/bin/sleep")
            .arg("30")
            .stdin(Stdio::null())
            .spawn()
            .unwrap_or_else(|e| panic!("sleep: {e}"))
    }

    fn yes() -> Result<bool, String> {
        Ok(true)
    }

    fn state(pid: i32) -> char {
        stat(pid).unwrap_or_else(|e| panic!("{e}")).state
    }

    #[test]
    fn only_the_process_with_that_starttime_is_killed() {
        let mut child = sleeper();
        let pid = child.id() as i32;
        let start = stat(pid).unwrap_or_else(|e| panic!("{e}")).starttime;
        // Otro `starttime`: es otro proceso con el mismo número; no se le manda nada.
        assert_eq!(kill_if_still(pid, start + 1, &yes), Ok(false));
        assert_eq!(child.try_wait().map(|s| s.is_none()).ok(), Some(true));
        assert_ne!(state(pid), 'T');
        assert_eq!(kill_if_still(pid, start, &yes), Ok(true));
        let status = child.wait().unwrap_or_else(|e| panic!("{e}"));
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(status.signal(), Some(libc::SIGKILL));
    }

    #[test]
    fn the_check_runs_with_the_process_stopped_and_a_failed_one_lets_it_go_on() {
        let mut child = sleeper();
        let pid = child.id() as i32;
        let start = stat(pid).unwrap_or_else(|e| panic!("{e}")).starttime;
        // Lo que decide se mira con el proceso parado: no puede soltar nada entretanto.
        let seen = std::cell::Cell::new(' ');
        let no = || {
            seen.set(state(pid));
            Ok(false)
        };
        assert_eq!(kill_if_still(pid, start, &no), Ok(false));
        assert_eq!(seen.get(), 'T');
        // Sigue, y no parado.
        assert_eq!(child.try_wait().map(|s| s.is_none()).ok(), Some(true));
        let until = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while state(pid) == 'T' {
            assert!(std::time::Instant::now() < until, "sigue parado");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        // Uno que ya estaba parado (por el operador) se deja parado.
        nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(pid),
            nix::sys::signal::Signal::SIGSTOP,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        while state(pid) != 'T' {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(kill_if_still(pid, start, &no), Ok(false));
        assert_eq!(state(pid), 'T');
        assert_eq!(kill_if_still(pid, start, &yes), Ok(true));
        let _ = child.wait();
    }

    #[test]
    fn a_reaped_process_is_not_signalled() {
        let mut child = sleeper();
        let pid = child.id() as i32;
        let start = stat(pid).unwrap_or_else(|e| panic!("{e}")).starttime;
        let fd = super::pidfd_open(pid).unwrap_or_else(|e| panic!("{e}"));
        let _ = child.kill();
        let _ = child.wait();
        // El `pidfd` sigue apuntando al proceso recogido: la señal no puede llegar a otro que
        // reciba su número.
        assert_eq!(
            super::pidfd_signal(&fd, libc::SIGKILL),
            Err(nix::errno::Errno::ESRCH)
        );
        assert_eq!(kill_if_still(pid, start, &yes), Ok(false));
    }
}
