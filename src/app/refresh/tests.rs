use std::cell::Cell;
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use super::{Counted, INTERRUPTED, RunError, refresh_at, run_in_session};
use crate::app::ErrorResponse;
use crate::app::{RefreshStatus, UpdatesResponse};
use crate::fsops::tests::TempRoot;
use crate::inventory::{LiveKernel, Sources};
use crate::lock;
use crate::model::{CollectionStatus, ErrorCode};

const SH: &str = "/bin/sh";

/// El motivo de una orden que se paró; una suelta es un fallo de la prueba.
fn stopped(e: RunError) -> String {
    match e {
        RunError::Stopped(why) => why,
        RunError::Loose(why) => panic!("quedó suelta: {why}"),
    }
}

fn never(_: &str) -> impl Fn(OwnedFd) -> Result<Counted, RunError> {
    |_| panic!("apt-get update no tenía que correr")
}

fn refresh(
    root: &TempRoot,
    update: &dyn Fn(OwnedFd) -> Result<Counted, RunError>,
) -> Result<UpdatesResponse, ErrorResponse> {
    let stop = AtomicBool::new(false);
    refresh_at(
        &root.root(),
        &Sources::new(root.path(), &LiveKernel),
        &stop,
        update,
    )
}

#[test]
fn the_command_runs_in_a_session_of_its_own() {
    // El campo 6 de /proc/PID/stat es la sesión: la de un líder de sesión es su propio pid. Lo lee
    // otro proceso (`cat`): qemu-user da un `stat` propio con la sesión a 0 (la pasada arm64).
    let t = TempRoot::new("refresh-session");
    let out = t.abs("stat");
    let script = format!("cat /proc/$$/stat > {}", out.display());
    let stop = AtomicBool::new(false);
    let counted =
        run_in_session(SH, &["-c", &script], Duration::from_secs(10), &stop, None).unwrap();
    assert_eq!(counted.code, Some(0));
    let stat = std::fs::read_to_string(&out).unwrap();
    let pid = stat.split_whitespace().next().unwrap();
    let after = &stat[stat.rfind(')').unwrap() + 1..];
    let session = after.split_whitespace().nth(3).unwrap();
    assert_eq!(session, pid, "{stat}");
}

#[test]
fn errors_warnings_and_a_lock_are_counted_and_no_line_is_kept() {
    let script = "echo 'E: Failed to fetch http://user:secret@host/ 404'; \
                  echo 'W: Some index files failed' >&2; \
                  echo 'E: Could not get lock /var/lib/apt/lists/lock. It is held by process 1'; \
                  echo 'Hit:1 http://user:secret@host/ trixie InRelease'; exit 100";
    let stop = AtomicBool::new(false);
    let counted =
        run_in_session(SH, &["-c", script], Duration::from_secs(10), &stop, None).unwrap();
    assert_eq!(
        counted,
        Counted {
            code: Some(100),
            errors: 2,
            warnings: 1,
            locked: true,
        }
    );
}

/// `true` si el proceso ya no corre: no está, o es un zombi a la espera de que lo recojan.
fn gone(pid: &str) -> bool {
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Err(_) => true,
        Ok(stat) => stat
            .rsplit(") ")
            .next()
            .is_some_and(|rest| rest.starts_with('Z')),
    }
}

#[test]
fn the_deadline_kills_the_whole_session() {
    let t = TempRoot::new("refresh-deadline");
    let pidfile = t.abs("child.pid");
    let script = format!("sleep 30 & echo $! > {}; sleep 30", pidfile.display());
    let stop = AtomicBool::new(false);
    let started = Instant::now();
    let e = stopped(
        run_in_session(
            SH,
            &["-c", &script],
            Duration::from_millis(500),
            &stop,
            None,
        )
        .unwrap_err(),
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    assert!(e.contains("did not end in"), "{e}");
    assert!(e.ends_with("so it was stopped"), "{e}");
    // El hijo que dejó en segundo plano era de la misma sesión: murió con ella.
    let child = std::fs::read_to_string(&pidfile).unwrap();
    let child = child.trim();
    let until = Instant::now() + Duration::from_secs(5);
    while !gone(child) && Instant::now() < until {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(gone(child), "el hijo {child} sigue vivo");
}

#[test]
fn what_the_command_leaves_in_its_session_dies_when_it_ends() {
    let t = TempRoot::new("refresh-leftover");
    let pidfile = t.abs("child.pid");
    let script = format!("sleep 30 & echo $! > {}; exit 0", pidfile.display());
    let stop = AtomicBool::new(false);
    let started = Instant::now();
    let counted =
        run_in_session(SH, &["-c", &script], Duration::from_secs(60), &stop, None).unwrap();
    assert_eq!(counted.code, Some(0));
    // El hijo conservaba stdout: sin el `killpg` del final, la recogida esperaría hasta GRACE y
    // fallaría.
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
    let child = std::fs::read_to_string(&pidfile).unwrap();
    let child = child.trim();
    let until = Instant::now() + Duration::from_secs(5);
    while !gone(child) && Instant::now() < until {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(gone(child), "el hijo {child} sigue vivo");
}

#[test]
fn a_stop_already_set_runs_nothing() {
    let stop = AtomicBool::new(true);
    let e = stopped(
        run_in_session(SH, &["-c", "exit 0"], Duration::from_secs(10), &stop, None).unwrap_err(),
    );
    assert!(e.ends_with(&format!("was not run: {INTERRUPTED}")), "{e}");
}

#[test]
fn the_command_keeps_the_lock_of_debtune_while_it_lives() {
    let t = TempRoot::new("refresh-hold");
    let held = lock::acquire(&t.root()).unwrap();
    let fd = held.for_child().unwrap();
    let runner = thread::spawn(move || {
        let stop = AtomicBool::new(false);
        run_in_session(
            SH,
            &["-c", "sleep 1"],
            Duration::from_secs(10),
            &stop,
            Some(fd),
        )
    });
    thread::sleep(Duration::from_millis(300));
    // DebTune muere: mientras la orden siga, nadie más toma el bloqueo (DA-06).
    held.leave();
    assert_eq!(
        lock::acquire(&t.root()).map(drop),
        Err(lock::LockError::Held)
    );
    assert_eq!(runner.join().unwrap().unwrap().code, Some(0));
    assert!(lock::acquire(&t.root()).is_ok());
}

#[test]
fn only_apt_saying_it_found_its_lock_counts_as_a_lock() {
    let script = "echo 'E: hook: Could not get lock of the cache'; echo 'E: Could not get lock'; \
                  exit 100";
    let stop = AtomicBool::new(false);
    let counted =
        run_in_session(SH, &["-c", script], Duration::from_secs(10), &stop, None).unwrap();
    assert_eq!(counted.errors, 2);
    assert!(!counted.locked);
}

#[test]
fn a_process_that_leaves_the_session_with_its_output_is_loose() {
    let t = TempRoot::new("refresh-loose");
    let pidfile = t.abs("escaped.pid");
    // `setsid` lo saca de la sesión con stdout heredado (la espera deja que salga antes de que
    // acabe `sh`): `kill_session` no lo alcanza y la recogida no acaba.
    let script = format!(
        "setsid sleep 30 & echo $! > {}; sleep 0.5; exit 0",
        pidfile.display()
    );
    let stop = AtomicBool::new(false);
    let e = run_in_session(SH, &["-c", &script], Duration::from_secs(60), &stop, None).unwrap_err();
    let escaped = std::fs::read_to_string(&pidfile).unwrap();
    let escaped = escaped.trim().to_owned();
    let _ = std::process::Command::new("kill")
        .args(["-KILL", &escaped])
        .status();
    match e {
        RunError::Loose(why) => assert!(why.contains("kept its output open"), "{why}"),
        RunError::Stopped(why) => panic!("se dio por parada: {why}"),
    }
}

#[test]
fn a_deadline_with_a_process_outside_the_session_is_loose() {
    let t = TempRoot::new("refresh-loose-deadline");
    let pidfile = t.abs("escaped.pid");
    let script = format!(
        "setsid sleep 30 & echo $! > {}; sleep 30",
        pidfile.display()
    );
    let stop = AtomicBool::new(false);
    let e = run_in_session(SH, &["-c", &script], Duration::from_secs(1), &stop, None).unwrap_err();
    let escaped = std::fs::read_to_string(&pidfile).unwrap();
    let _ = std::process::Command::new("kill")
        .args(["-KILL", escaped.trim()])
        .status();
    match e {
        RunError::Loose(why) => assert!(why.contains("kept its output open"), "{why}"),
        RunError::Stopped(why) => panic!("se dio por parada: {why}"),
    }
}

#[test]
fn stop_kills_the_session_at_once() {
    let stop = Arc::new(AtomicBool::new(false));
    let setter = Arc::clone(&stop);
    let started = Instant::now();
    let flag = thread::spawn(move || {
        thread::sleep(Duration::from_millis(200));
        setter.store(true, Ordering::SeqCst);
    });
    let e = stopped(
        run_in_session(
            SH,
            &["-c", "sleep 30"],
            Duration::from_secs(60),
            &stop,
            None,
        )
        .unwrap_err(),
    );
    flag.join().unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    assert!(e.contains(INTERRUPTED), "{e}");
}

#[test]
fn another_debtune_with_the_lock_stops_the_refresh_before_apt() {
    let t = TempRoot::new("refresh-locked");
    let _held = lock::acquire(&t.root()).unwrap();
    let e = refresh(&t, &never("lock")).unwrap_err();
    assert_eq!(e.error.code, Some(ErrorCode::TargetLocked));
}

#[test]
fn a_damaged_state_stops_the_refresh_before_apt() {
    use std::os::unix::fs::DirBuilderExt as _;
    let t = TempRoot::new("refresh-damaged");
    // Directorios 0700, como los deja DebTune: el estado está dañado por la transacción, no por
    // sus permisos.
    let dir = t.abs("var/lib/debtune/transactions/20261211T000000Z-0001");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .unwrap();
    std::fs::write(dir.join("transaction.json"), b"{").unwrap();
    let e = refresh(&t, &never("damaged")).unwrap_err();
    assert_eq!(e.error.code, None);
    assert!(
        e.error.message.contains("20261211T000000Z-0001"),
        "{}",
        e.error.message
    );
}

#[test]
fn an_apt_lock_held_by_another_process_stops_the_refresh_before_apt() {
    let t = TempRoot::new("refresh-apt-lock");
    let path = t.abs("var/lib/apt/lists/lock");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, b"").unwrap();
    // Un lock OFD sobre otra descripción del mismo fichero choca con el `F_GETLK` del sondeo,
    // aunque sea del mismo proceso; su `pid` no se sabe.
    let holder = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    let take = libc::flock {
        l_type: libc::F_WRLCK as libc::c_short,
        l_whence: libc::SEEK_SET as libc::c_short,
        l_start: 0,
        l_len: 0,
        l_pid: 0,
    };
    // SAFETY: `take` es un `flock` válido que vive durante la llamada.
    let r = unsafe { libc::fcntl(holder.as_raw_fd(), libc::F_OFD_SETLK, &take) };
    assert_eq!(r, 0, "{}", std::io::Error::last_os_error());
    let e = refresh(&t, &never("apt lock")).unwrap_err();
    assert_eq!(e.error.code, Some(ErrorCode::AptLocked));
    assert!(
        e.error
            .message
            .contains("/var/lib/apt/lists/lock is held by another process"),
        "{}",
        e.error.message
    );
}

#[test]
fn apt_taking_its_lock_too_late_is_apt_locked() {
    let t = TempRoot::new("refresh-late-lock");
    let late = |_| {
        Ok(Counted {
            code: Some(100),
            errors: 2,
            warnings: 0,
            locked: true,
        })
    };
    let e = refresh(&t, &late).unwrap_err();
    assert_eq!(e.error.code, Some(ErrorCode::AptLocked));
}

#[test]
fn a_lock_line_from_a_refresh_that_ended_well_is_not_apt_locked() {
    let t = TempRoot::new("refresh-lock-line-ok");
    let update = |_| {
        Ok(Counted {
            code: Some(0),
            errors: 1,
            warnings: 0,
            locked: true,
        })
    };
    let r = refresh(&t, &update).unwrap();
    assert_eq!(r.refresh.unwrap().status, RefreshStatus::Done);
}

#[test]
fn a_failed_refresh_still_reads_and_says_so() {
    let t = TempRoot::new("refresh-failed");
    let calls = Cell::new(0);
    let update = |_| {
        calls.set(calls.get() + 1);
        Ok(Counted {
            code: Some(100),
            errors: 3,
            warnings: 1,
            locked: false,
        })
    };
    let r = refresh(&t, &update).unwrap();
    assert_eq!(calls.get(), 1);
    let refresh = r.refresh.unwrap();
    assert_eq!(refresh.status, RefreshStatus::Failed);
    let detail = refresh.detail.unwrap();
    assert!(
        detail.contains("exit 100, 3 errors and 1 warnings"),
        "{detail}"
    );
    assert_eq!(r.collection.status, CollectionStatus::Partial);
    assert!(
        r.collection.warnings[0].starts_with("the package lists were not refreshed: "),
        "{:?}",
        r.collection.warnings
    );
}

#[test]
fn a_refresh_that_ends_well_is_done() {
    let t = TempRoot::new("refresh-done");
    let update = |_| {
        Ok(Counted {
            code: Some(0),
            ..Counted::default()
        })
    };
    let r = refresh(&t, &update).unwrap();
    let refresh = r.refresh.unwrap();
    assert_eq!(refresh.status, RefreshStatus::Done);
    assert_eq!(refresh.detail, None);
    assert!(
        !r.collection
            .warnings
            .iter()
            .any(|w| w.contains("not refreshed")),
        "{:?}",
        r.collection.warnings
    );
}

#[test]
fn a_signal_when_apt_ends_well_is_still_an_interruption() {
    let t = TempRoot::new("refresh-signal-at-end");
    let stop = AtomicBool::new(false);
    let update = |_| {
        stop.store(true, Ordering::SeqCst);
        Ok(Counted {
            code: Some(0),
            ..Counted::default()
        })
    };
    let e = refresh_at(
        &t.root(),
        &Sources::new(t.path(), &LiveKernel),
        &stop,
        &update,
    )
    .unwrap_err();
    assert_eq!(e.error.code, None);
    assert!(
        e.error.message.starts_with(INTERRUPTED),
        "{}",
        e.error.message
    );
}

#[test]
fn something_loose_ends_without_reading_and_leaves_the_lock_to_who_has_it() {
    let t = TempRoot::new("refresh-loose-end");
    let spawned = std::cell::RefCell::new(None);
    // Como `apt-get` en una espera no interrumpible: sigue vivo con el bloqueo.
    let update = |hold: OwnedFd| {
        let child = std::process::Command::new("/usr/bin/sleep")
            .arg("1")
            .stdin(std::process::Stdio::from(hold))
            .spawn()
            .unwrap();
        spawned.replace(Some(child));
        Err(RunError::Loose(
            "/usr/bin/apt-get did not end after SIGKILL".into(),
        ))
    };
    let e = refresh(&t, &update).unwrap_err();
    assert_eq!(e.error.code, None);
    assert!(
        e.error.message.contains("did not end after SIGKILL"),
        "{}",
        e.error.message
    );
    assert_eq!(
        lock::acquire(&t.root()).map(drop),
        Err(lock::LockError::Held)
    );
    spawned.take().unwrap().wait().unwrap();
    assert!(lock::acquire(&t.root()).is_ok());
}

#[test]
fn an_interrupted_refresh_ends_without_reading() {
    let t = TempRoot::new("refresh-interrupted");
    let stop = AtomicBool::new(true);
    let update = |_| {
        Err(RunError::Stopped(format!(
            "{INTERRUPTED} while /usr/bin/apt-get ran, so it was stopped"
        )))
    };
    let e = refresh_at(
        &t.root(),
        &Sources::new(t.path(), &LiveKernel),
        &stop,
        &update,
    )
    .unwrap_err();
    assert_eq!(e.error.code, None);
    assert!(
        e.error.message.ends_with("may be partly refreshed"),
        "{}",
        e.error.message
    );
}
