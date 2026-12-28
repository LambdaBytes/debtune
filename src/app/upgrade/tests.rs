//! Pruebas de la puerta y del cierre de las transacciones de paquetes (plan de P4, P4-3) sobre
//! árboles temporales, con el estado real y un dpkg falso.

use super::{drop_conf, gate_at, gate_config, progress_line, reconcile, say_to, updates_worker};
use crate::adapters::hostname::tests::no_mounts;
use crate::app::apply::rollback_at;
use crate::executor::tests::{Sys, system};
use crate::fsops::tests::TempRoot;
use crate::inventory::{BusProperty, Tools};
use crate::model::{ErrorCode, TargetKind, TransactionState};
use crate::procfs;
use crate::state::{
    ActionKind, PackageAction, PackagePhase, PackageRecord, Store, Transaction, UpgradeMode, Worker,
};

/// Lo que dirían `dpkg --audit` y `dpkg-query`; el resto no se pregunta.
struct Dpkg {
    audit: &'static str,
    installed: &'static str,
}

impl Tools for Dpkg {
    fn unit_active(&self, unit: &str) -> Result<bool, String> {
        panic!("unexpected systemctl is-active {unit}")
    }
    fn networkctl_list(&self) -> Result<String, String> {
        panic!("unexpected networkctl")
    }
    fn nmcli_devices(&self) -> Result<String, String> {
        panic!("unexpected nmcli")
    }
    fn nmcli_connections(&self) -> Result<String, String> {
        panic!("unexpected nmcli")
    }
    fn ip_addresses(&self) -> Result<String, String> {
        panic!("unexpected ip")
    }
    fn ip_routes(&self) -> Result<String, String> {
        panic!("unexpected ip")
    }
    fn bus_property(&self, _property: BusProperty) -> Result<String, String> {
        panic!("unexpected busctl")
    }
    fn recovery_problem(&self) -> Option<String> {
        None
    }
    fn dpkg_audit(&self) -> Result<String, String> {
        Ok(self.audit.to_owned())
    }
    fn installed_packages(&self) -> Result<String, String> {
        Ok(self.installed.to_owned())
    }
}

const DEB: &str = "var/cache/apt/archives/dt-a_1.1_amd64.deb";
const BEFORE: &str = "dt-a\tamd64\t1.0\tno\tno\t8\tii\n";
/// Lo que pasa APT a la puerta para subir dt-a (VM `nd`), con la configuración abreviada.
const STDIN: &str = "VERSION 3\nAPT::Architecture=amd64\n\n\
                     dt-a 1.0 amd64 none < 1.1 amd64 none /var/cache/apt/archives/dt-a_1.1_amd64.deb\n\
                     dt-a 1.0 amd64 none < 1.1 amd64 none **CONFIGURE**\n";

fn sha(bytes: &[u8]) -> String {
    crate::fsops::sha256_hex(bytes)
}

fn tree(name: &str) -> TempRoot {
    let t = system(name);
    std::fs::create_dir_all(t.abs("var/cache/apt/archives")).unwrap();
    std::fs::create_dir_all(t.abs("var/lib/dpkg")).unwrap();
    t.write("var/lib/dpkg/lock-frontend", b"", 0o640);
    t.write("var/lib/dpkg/lock", b"", 0o640);
    t
}

/// Una transacción de paquetes publicada que sube dt-a a 1.1 con el `.deb` de `sha`, en `phase`.
fn upgrade_tx(s: &Store, phase: PackagePhase, sha: &str, worker: Option<Worker>) -> Transaction {
    let record = PackageRecord {
        mode: UpgradeMode::Upgrade,
        actions: vec![PackageAction {
            action: ActionKind::Upgrade,
            package: "dt-a".to_owned(),
            architecture: "amd64".to_owned(),
            installed: Some("1.0".to_owned()),
            version: Some("1.1".to_owned()),
            sha256: Some(sha.to_owned()),
            origins: Vec::new(),
        }],
        worker,
        phase,
        download_exit: None,
        install_exit: None,
    };
    let mut partial = s.arm(TargetKind::Live, "plan", vec![], vec![]).unwrap();
    partial.update(|tx| tx.packages = Some(record)).unwrap();
    let mut tx = partial.publish().unwrap();
    s.transition(&mut tx, TransactionState::Applying).unwrap();
    tx
}

/// Un trabajador de otro arranque: acabó seguro.
fn gone() -> Worker {
    Worker {
        pid: 1,
        starttime: 0,
        boot_id: "another-boot".to_owned(),
        scope: "debtune-apt-x.scope".to_owned(),
    }
}

#[test]
fn the_gate_marks_what_it_approves_and_says_why_it_vetoes() {
    let t = tree("gate-marks");
    t.write(DEB, b"the authorized deb", 0o644);
    let s = Store::open(&t.root()).unwrap();
    let dpkg = Dpkg {
        audit: "",
        installed: BEFORE,
    };
    let tx = upgrade_tx(
        &s,
        PackagePhase::Installing,
        &sha(b"the authorized deb"),
        None,
    );
    let id = &tx.transaction_id;
    // La primera puerta aprueba sin marcar; la última (`--mark`), después de los hooks, marca.
    gate_at(&t.root(), &dpkg, id.as_str(), STDIN, false).unwrap();
    assert!(!s.gated(id).unwrap());
    gate_at(&t.root(), &dpkg, id.as_str(), STDIN, true).unwrap();
    assert!(s.gated(id).unwrap());
    assert_eq!(s.vetoed(id).unwrap(), None);

    // Otro `.deb` con el mismo nombre: veto, con su porqué y sin la marca de aprobado.
    t.write(DEB, b"another deb", 0o644);
    let tx = upgrade_tx(
        &s,
        PackagePhase::Installing,
        &sha(b"the authorized deb"),
        None,
    );
    let id = &tx.transaction_id;
    let e = gate_at(&t.root(), &dpkg, id.as_str(), STDIN, false).unwrap_err();
    assert_eq!(e, format!("/{DEB} is not the authorized file"));
    assert!(!s.gated(id).unwrap());
    assert_eq!(s.vetoed(id).unwrap(), Some(e));

    // Un paquete que dpkg dejó a medias: lo configuraría sin que la puerta lo viera.
    t.write(DEB, b"the authorized deb", 0o644);
    let tx = upgrade_tx(
        &s,
        PackagePhase::Installing,
        &sha(b"the authorized deb"),
        None,
    );
    let half = Dpkg {
        audit: "",
        installed: "dt-a\tamd64\t1.0\tno\tno\t8\tii\ndt-x\tall\t1\tno\tno\t1\tiU\n",
    };
    let e = gate_at(&t.root(), &half, tx.transaction_id.as_str(), STDIN, false).unwrap_err();
    assert_eq!(
        e,
        "dpkg has unfinished work on dt-x:all: run sudo dpkg --configure -a"
    );
    assert!(!s.gated(&tx.transaction_id).unwrap());
}

#[test]
fn the_gate_only_serves_a_transaction_that_is_installing() {
    let t = tree("gate-phase");
    t.write(DEB, b"deb", 0o644);
    let s = Store::open(&t.root()).unwrap();
    let dpkg = Dpkg {
        audit: "",
        installed: BEFORE,
    };
    let tx = upgrade_tx(&s, PackagePhase::Downloading, &sha(b"deb"), None);
    let id = &tx.transaction_id;
    let e = gate_at(&t.root(), &dpkg, id.as_str(), STDIN, false).unwrap_err();
    assert_eq!(e, format!("transaction {id} is not installing"));
    assert!(!s.gated(id).unwrap());
    assert_eq!(s.vetoed(id).unwrap(), None);
    assert!(gate_at(&t.root(), &dpkg, "nope", STDIN, true).is_err());
}

#[test]
fn a_transaction_whose_worker_ended_is_closed_by_the_next_change() {
    let t = tree("reconcile-ended");
    let s = Store::open(&t.root()).unwrap();
    let dpkg = Dpkg {
        audit: "",
        installed: BEFORE,
    };
    // Sin puerta ni cambios: dpkg no corrió.
    let tx = upgrade_tx(&s, PackagePhase::Downloading, &sha(b"deb"), Some(gone()));
    reconcile(&t.root(), &s, &dpkg).unwrap();
    let tx = s.load(&tx.transaction_id).unwrap();
    assert_eq!(tx.state(), Some(TransactionState::Failed));
    assert_eq!(
        tx.outcome.and_then(|o| o.error).as_deref(),
        Some("no package was changed: dpkg was not run")
    );
    // Con la puerta pasada y dpkg a medias: partial, aunque no se alcanzara nada.
    let tx = upgrade_tx(&s, PackagePhase::Installing, &sha(b"deb"), Some(gone()));
    s.mark_gated(&tx.transaction_id).unwrap();
    let half = Dpkg {
        audit: "dt-a is half configured",
        installed: BEFORE,
    };
    reconcile(&t.root(), &s, &half).unwrap();
    let tx = s.load(&tx.transaction_id).unwrap();
    assert_eq!(tx.state(), Some(TransactionState::Partial));
    assert!(s.unfinished().unwrap().is_empty());
}

#[test]
fn a_transaction_whose_worker_still_runs_keeps_the_target() {
    let t = tree("reconcile-alive");
    let s = Store::open(&t.root()).unwrap();
    let (pid, starttime) = procfs::this_process().unwrap();
    let alive = Worker {
        pid,
        starttime,
        boot_id: procfs::boot_id().unwrap(),
        scope: "debtune-apt-x.scope".to_owned(),
    };
    let tx = upgrade_tx(&s, PackagePhase::Installing, &sha(b"deb"), Some(alive));
    let dpkg = Dpkg {
        audit: "",
        installed: BEFORE,
    };
    let e = reconcile(&t.root(), &s, &dpkg).unwrap_err();
    assert_eq!(e.error.code, Some(ErrorCode::TargetLocked));
    assert!(
        e.error
            .message
            .contains("its worker or the APT it started still runs"),
        "{}",
        e.error.message
    );
    assert!(!s.load(&tx.transaction_id).unwrap().is_final());
}

#[test]
fn a_package_transaction_cannot_be_rolled_back() {
    let t = tree("rollback-packages");
    let sys = Sys::new(&t, "old");
    let s = Store::open(&t.root()).unwrap();
    let tx = upgrade_tx(&s, PackagePhase::Installing, &sha(b"deb"), Some(gone()));
    let e = rollback_at(t.root(), &sys, no_mounts(), tx.transaction_id.as_str()).unwrap_err();
    assert_eq!(e.error.code, Some(ErrorCode::Unsupported));
    assert!(
        e.error.message.contains("cannot be rolled back"),
        "{}",
        e.error.message
    );
    assert!(!s.load(&tx.transaction_id).unwrap().is_final());
}

#[test]
fn only_the_progress_of_dpkg_reaches_the_viewer() {
    assert_eq!(
        progress_line("pmstatus:dt-a:42.8571:Unpacking dt-a (amd64)").as_deref(),
        Some("43% Unpacking dt-a (amd64)")
    );
    assert_eq!(
        progress_line("pmstatus:dt-a:90:Configuring dt-a: done").as_deref(),
        Some("90% Configuring dt-a: done")
    );
    assert_eq!(progress_line("dlstatus:1:50:Retrieving file 1 of 2"), None);
    assert_eq!(progress_line("pmerror:dt-x:50:subprocess failed"), None);
}

#[test]
fn the_gate_goes_first_and_the_system_hooks_follow() {
    let dump = "APT::Architecture \"amd64\";\n\
                DPkg::Pre-Install-Pkgs \"\";\n\
                DPkg::Pre-Install-Pkgs:: \"/usr/bin/apt-listchanges --apt || test $? -lt 10\";\n\
                DPkg::Pre-Install-Pkgs:: \"/usr/sbin/dpkg-preconfigure --apt || true\";\n";
    assert_eq!(
        gate_config("/usr/bin/debtune updates gate 20261211T000000Z-0001", dump).unwrap(),
        "#clear DPkg::Pre-Install-Pkgs;\nDPkg::Pre-Install-Pkgs {\n  \
         \"/usr/bin/debtune updates gate 20261211T000000Z-0001\";\n  \
         \"/usr/bin/apt-listchanges --apt || test $? -lt 10\";\n  \
         \"/usr/sbin/dpkg-preconfigure --apt || true\";\n  \
         \"/usr/bin/debtune updates gate 20261211T000000Z-0001 --mark\";\n};\n\
         DPkg::Tools::Options::/usr/bin/debtune::Version \"3\";\n"
    );
    // `apt-config dump` conserva la grafía de quien definió la lista primero, y una entrada puede
    // llevar nombre: con `#clear`, la que no se volviera a poner no correría (apt-config 3.0.3).
    let dump = "Dpkg::Pre-install-pkgs \"\";\n\
                Dpkg::Pre-install-pkgs:: \"/usr/sbin/local-check\";\n\
                Dpkg::Pre-install-pkgs::listbugs \"/usr/bin/apt-listbugs apt\";\n\
                Dpkg::Pre-install-pkgs::x::y \"not a hook\";\n";
    assert_eq!(
        gate_config("/usr/bin/debtune updates gate 20261211T000000Z-0001", dump).unwrap(),
        "#clear DPkg::Pre-Install-Pkgs;\nDPkg::Pre-Install-Pkgs {\n  \
         \"/usr/bin/debtune updates gate 20261211T000000Z-0001\";\n  \
         \"/usr/sbin/local-check\";\n  \"/usr/bin/apt-listbugs apt\";\n  \
         \"/usr/bin/debtune updates gate 20261211T000000Z-0001 --mark\";\n};\n\
         DPkg::Tools::Options::/usr/bin/debtune::Version \"3\";\n"
    );
    // Uno solo de `apt-get`: `#clear` lo quitaría sin poder reponerlo en su sitio.
    let dump = "Binary::apt-get::DPkg::Pre-Install-Pkgs:: \"/usr/sbin/only-apt-get\";\n";
    assert!(gate_config("/usr/bin/debtune updates gate x", dump).is_err());
}

/// Un visor que no lee (Ctrl+Z, una sesión colgada) o que murió no para al trabajador: la línea se
/// pierde entera, sin bloquear ni morir por SIGPIPE.
#[test]
fn progress_never_blocks_the_worker() {
    use nix::fcntl::OFlag;
    use std::os::fd::AsFd as _;
    let (read, write) = nix::unistd::pipe2(OFlag::O_CLOEXEC | OFlag::O_NONBLOCK).unwrap();
    let chunk = [b'x'; 4096];
    while nix::unistd::write(write.as_fd(), &chunk).is_ok() {}
    say_to(write.as_fd(), "50% Configuring dt-a (amd64)");
    drop(read);
    say_to(write.as_fd(), "60% Configuring dt-b (all)");
}

#[test]
fn the_worker_wants_the_two_descriptors_of_the_viewer() {
    for (lock, go) in [(1, 5), (5, 2), (7, 7)] {
        assert_eq!(
            updates_worker("20261211T000000Z-0001", lock, go).unwrap_err(),
            "the worker needs two distinct descriptors above stdio"
        );
    }
    let e = updates_worker("20261211T000000Z-0001", 1000, 1001).unwrap_err();
    assert!(e.starts_with("descriptor 1000 is not open"), "{e}");
}

/// La configuración de la instalación lleva los hooks del sistema: de un trabajador muerto no queda
/// ni ella ni el temporal de antes de su `rename`.
#[test]
fn what_a_dead_worker_left_in_run_is_removed() {
    let t = tree("drop-conf");
    let s = Store::open(&t.root()).unwrap();
    let tx = upgrade_tx(&s, PackagePhase::Installing, &sha(b"deb"), Some(gone()));
    let id = &tx.transaction_id;
    // Como la deja `lock::acquire`: 0700.
    std::fs::create_dir_all(t.abs("run")).unwrap();
    std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), 0o700)
        .create(t.abs("run/debtune"))
        .unwrap();
    t.write(&format!("run/debtune/apt-{id}.conf"), b"hooks", 0o600);
    t.write(
        &format!("run/debtune/.apt-{id}.conf.debtune-{id}"),
        b"hoo",
        0o600,
    );
    t.write("run/debtune/live.lock", b"", 0o600);
    reconcile(
        &t.root(),
        &s,
        &Dpkg {
            audit: "",
            installed: BEFORE,
        },
    )
    .unwrap();
    assert_eq!(t.names("run/debtune"), ["live.lock"]);
    drop_conf(&t.root(), id);
}
