//! Pruebas del executor (plan de P2, §2.5 y §2.9) sobre árboles temporales, con el planner,
//! `fsops` y `state` reales: solo `Actions` es un doble (el nombre del núcleo, la resolución, la
//! zona efectiva y `localedef`, que en un árbol temporal no existen).

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use nix::errno::Errno;

use super::cut::{self, Cut, Point};
use super::{ArmError, Ctx, Progress, Run, arm, clean, execute, rollback};
use crate::adapters::hostname::tests::no_mounts;
use crate::adapters::locale::{self, normalized};
use crate::adapters::{Actions, Compile, Effects, Field, FieldId};
use crate::fsops::fault::{self, Op};
use crate::fsops::tests::TempRoot;
use crate::model::recipe::{self, Recipe};
use crate::model::{PlanStatus, TransactionState};
use crate::planner::{Input, Planned, plan};
use crate::state::{CheckResult, FieldResult, Store, Transaction, Value};

/// Offsets de enero y julio de las zonas de las pruebas (lo que daría `date`).
fn offsets(zone: &str) -> Option<&'static str> {
    match zone {
        "Etc/UTC" => Some("+0000UTC +0000UTC"),
        "Europe/Madrid" => Some("+0100CET +0200CEST"),
        _ => None,
    }
}

/// El doble de `Actions`: el nombre del núcleo en memoria, los nombres que resuelven, y la zona
/// efectiva leída del `/etc/localtime` del árbol (enlace o fichero regular con un TZif).
pub(crate) struct Sys {
    root: PathBuf,
    pub(crate) kernel: RefCell<String>,
    /// `set_hostname` no cambia el nombre (para que falle `hostname_effective`).
    ignore_set: bool,
    /// `zone_offsets` no se puede ejecutar.
    no_date: RefCell<bool>,
    /// Nombres que dejan de resolver, y offsets de la zona del sistema que sustituyen a los reales
    /// (un cambio que la reversión no deshace).
    unresolvable: RefCell<Vec<String>>,
    system_offsets: RefCell<Option<String>>,
    calls: RefCell<Vec<String>>,
    /// `localedef` falla, o compila otro locale que el pedido.
    no_localedef: RefCell<bool>,
    wrong_locale: RefCell<bool>,
    /// Locales que `locale -a` no lista.
    unlisted: RefCell<Vec<String>>,
    /// La red simulada (plan de P3, §2.8); `None`: la prueba no observa la red.
    pub(crate) net: RefCell<Option<network::SimNet>>,
    /// `CLOCK_MONOTONIC` en ms: `sleep` lo avanza.
    pub(crate) clock: Cell<u64>,
    pub(crate) boot: RefCell<String>,
    /// `systemd-run` falla.
    pub(crate) no_timer: Cell<bool>,
    /// `CLOCK_BOOTTIME` en ms: `sleep` lo avanza como `clock`.
    pub(crate) boot_clock: Cell<u64>,
    /// La sesión de `confirm`.
    pub(crate) session: RefCell<Result<crate::procfs::Session, String>>,
    /// El `ActiveState` de las unidades; las que no están, `inactive`.
    pub(crate) units: RefCell<BTreeMap<String, String>>,
    /// El gestor de servicios se apaga (`SystemState=stopping`).
    pub(crate) stopping: Cell<bool>,
    /// `SystemState` no se puede leer.
    pub(crate) stopping_unknown: Cell<bool>,
    /// Por qué no está armada la reversión de arranque (`rollback_armed`); `None`: lo está.
    pub(crate) recovery: RefCell<Option<String>>,
    /// Lo que tarda cada lectura de la red y cada `networkctl reconfigure`, en ms.
    pub(crate) read_ms: Cell<u64>,
    pub(crate) reconfigure_ms: Cell<u64>,
    /// Lo que tarda cada `localedef`, en ms.
    pub(crate) localedef_ms: Cell<u64>,
    /// El NetworkManager de Raspberry Pi OS y sus órdenes de Netplan (plan de P3, §2.10); `None`:
    /// la prueba no lo usa.
    pub(crate) netplan: Option<netplan::SimNetplan>,
    /// Lo que hace otro actor cuando DebTune toma la hora de una marca (justo antes de una carga).
    pub(crate) on_mark: RefCell<Option<Box<dyn Fn()>>>,
    /// Lo que hace otro actor la primera vez que DebTune lee `CLOCK_MONOTONIC`.
    pub(crate) on_mono: RefCell<Option<Box<dyn Fn()>>>,
    /// Lo que hace otro actor cada vez que DebTune lee la red (`network`), antes de la lectura.
    pub(crate) on_network: RefCell<Option<Box<dyn Fn()>>>,
    /// Lo que se observa al armar el temporizador de la reversión (`systemd-run`).
    pub(crate) on_timer: RefCell<Option<Box<dyn Fn()>>>,
}

impl Sys {
    pub(crate) fn new(t: &TempRoot, kernel: &str) -> Sys {
        Sys {
            root: t.path().to_owned(),
            kernel: RefCell::new(kernel.to_owned()),
            ignore_set: false,
            no_date: RefCell::new(false),
            unresolvable: RefCell::new(Vec::new()),
            system_offsets: RefCell::new(None),
            calls: RefCell::new(Vec::new()),
            no_localedef: RefCell::new(false),
            wrong_locale: RefCell::new(false),
            unlisted: RefCell::new(Vec::new()),
            net: RefCell::new(None),
            clock: Cell::new(1_000_000),
            boot: RefCell::new("boot-a".to_owned()),
            no_timer: Cell::new(false),
            boot_clock: Cell::new(2_000_000),
            session: RefCell::new(Ok(crate::procfs::Session::Console)),
            units: RefCell::new(BTreeMap::new()),
            stopping: Cell::new(false),
            stopping_unknown: Cell::new(false),
            recovery: RefCell::new(None),
            read_ms: Cell::new(0),
            reconfigure_ms: Cell::new(0),
            localedef_ms: Cell::new(0),
            netplan: None,
            on_mark: RefCell::new(None),
            on_mono: RefCell::new(None),
            on_network: RefCell::new(None),
            on_timer: RefCell::new(None),
        }
    }

    fn spend(&self, ms: u64) {
        self.clock.set(self.clock.get() + ms);
        self.boot_clock.set(self.boot_clock.get() + ms);
    }

    /// Lo que se ha llamado, en orden.
    pub(crate) fn calls(&self) -> Vec<String> {
        self.calls.borrow().clone()
    }

    pub(crate) fn log(&self, call: String) {
        self.calls.borrow_mut().push(call);
    }
}

impl Effects for Sys {
    fn kernel_hostname(&self) -> Result<String, String> {
        Ok(self.kernel.borrow().clone())
    }

    /// El archivo de las pruebas es texto: un locale por línea; `#` empieza un comentario (otro
    /// contenido con la misma lista).
    fn list_archive(&self, archive: &Path) -> Result<Vec<String>, String> {
        let text =
            fs::read_to_string(archive).map_err(|e| format!("{}: {e}", archive.display()))?;
        Ok(text
            .lines()
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(str::to_owned)
            .collect())
    }

    fn network(&self) -> Result<crate::inventory::NetworkState, String> {
        if let Some(other) = self.on_network.borrow().as_ref() {
            other();
        }
        self.spend(self.read_ms.get());
        let now = self.clock.get();
        match self.net.borrow_mut().as_mut() {
            Some(net) => Ok(net.state(now)),
            None => Err("this test does not observe the network".to_owned()),
        }
    }

    fn recovery_problem(&self) -> Option<String> {
        self.recovery.borrow().clone()
    }

    fn tools(&self) -> &dyn crate::inventory::Tools {
        match &self.netplan {
            Some(n) => n,
            None => &crate::inventory::NoServices,
        }
    }
}

impl Actions for Sys {
    fn effects(&self) -> &dyn Effects {
        self
    }

    fn set_hostname(&self, name: &str) -> Result<(), String> {
        self.calls.borrow_mut().push(format!("sethostname {name}"));
        if !self.ignore_set {
            *self.kernel.borrow_mut() = name.to_owned();
        }
        Ok(())
    }

    /// Resuelve lo que está en la línea `127.0.1.1` del árbol, como `files` primero.
    fn resolves(&self, name: &str) -> Result<(), String> {
        if self.unresolvable.borrow().iter().any(|n| n == name) {
            return Err(format!("{name}: EAI_NONAME"));
        }
        let hosts = fs::read_to_string(self.root.join("etc/hosts")).unwrap_or_default();
        let found = hosts.lines().any(|l| {
            let mut w = l.split_whitespace();
            w.next() == Some("127.0.1.1") && w.any(|t| t == name)
        });
        if found {
            Ok(())
        } else {
            Err(format!("{name}: EAI_AGAIN"))
        }
    }

    fn zone_offsets(&self, zone: Option<&str>) -> Result<String, String> {
        if *self.no_date.borrow() {
            return Err("cannot run /usr/bin/date".to_owned());
        }
        let zone = match zone {
            Some(z) => z.to_owned(),
            None if self.system_offsets.borrow().is_some() => {
                return Ok(self.system_offsets.borrow().clone().unwrap_or_default());
            }
            None => {
                let localtime = self.root.join("etc/localtime");
                match fs::read_link(&localtime) {
                    Ok(target) => target
                        .to_string_lossy()
                        .trim_start_matches("/usr/share/zoneinfo/")
                        .to_owned(),
                    Err(_) => match fs::read(&localtime).ok().as_deref() {
                        Some(b"TZif2utc") => "Etc/UTC".to_owned(),
                        Some(b"TZif2mad") => "Europe/Madrid".to_owned(),
                        _ => return Ok("+0000UTC +0000UTC".to_owned()),
                    },
                }
            }
        };
        offsets(&zone)
            .map(str::to_owned)
            .ok_or_else(|| format!("unknown zone {zone}"))
    }

    /// Como `localedef --prefix`: comprueba lo que recibe y añade el locale al archivo de la
    /// preparación, que crea si no está.
    fn compile_locale(&self, c: &Compile<'_>) -> Result<(), String> {
        self.calls
            .borrow_mut()
            .push(format!("localedef {} {}", c.name, c.source.display()));
        self.spend(self.localedef_ms.get());
        if *self.no_localedef.borrow() {
            return Err("localedef: cannot compile".to_owned());
        }
        let empty_cwd = fs::read_dir(c.cwd).is_ok_and(|mut d| d.next().is_none());
        if !empty_cwd || !c.source.is_file() || !c.alias.is_file() || c.charset != "UTF-8" {
            return Err(format!("unexpected inputs: {c:?}"));
        }
        let name = if *self.wrong_locale.borrow() {
            "xx_XX.utf8".to_owned()
        } else {
            normalized(c.name)
        };
        let mut f = fs::OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o644)
            .open(c.prefix.join("usr/lib/locale/locale-archive"))
            .map_err(|e| e.to_string())?;
        writeln!(f, "{name}").map_err(|e| e.to_string())
    }

    /// `C`, `C.utf8`, `POSIX` y lo del archivo vivo, salvo `unlisted`.
    fn locale_a(&self) -> Result<Vec<String>, String> {
        let mut names = vec!["C".to_owned(), "C.utf8".to_owned(), "POSIX".to_owned()];
        let archive = self.root.join("usr/lib/locale/locale-archive");
        if archive.exists() {
            names.extend(self.list_archive(&archive)?);
        }
        let unlisted = self.unlisted.borrow();
        names.retain(|n| !unlisted.contains(n));
        Ok(names)
    }

    fn now_mono(&self) -> Result<u64, String> {
        if let Some(actor) = self.on_mono.borrow_mut().take() {
            actor();
        }
        Ok(self.clock.get())
    }

    fn boot_id(&self) -> Result<String, String> {
        Ok(self.boot.borrow().clone())
    }

    fn now_boot(&self) -> Result<u64, String> {
        Ok(self.boot_clock.get())
    }

    fn session(&self) -> Result<crate::procfs::Session, String> {
        self.session.borrow().clone()
    }

    fn sleep(&self, d: std::time::Duration) {
        let ms = u64::try_from(d.as_millis()).unwrap();
        self.clock.set(self.clock.get() + ms);
        self.boot_clock.set(self.boot_clock.get() + ms);
    }

    fn networkd_reload(&self, _limit: std::time::Duration) -> Result<(), String> {
        self.log("networkctl reload".to_owned());
        let now = self.clock.get();
        match self.net.borrow_mut().as_mut() {
            Some(net) => net.reload(now),
            None => Err("this test does not observe the network".to_owned()),
        }
    }

    fn networkd_reconfigure(
        &self,
        interface: &str,
        _limit: std::time::Duration,
    ) -> Result<(), String> {
        self.log(format!("networkctl reconfigure {interface}"));
        self.spend(self.reconfigure_ms.get());
        let now = self.clock.get();
        match self.net.borrow_mut().as_mut() {
            Some(net) => net.reconfigure(interface, now),
            None => Err("this test does not observe the network".to_owned()),
        }
    }

    fn nm_load(&self, file: &str, uuid: &str, _limit: std::time::Duration) -> Result<(), String> {
        self.log(format!("LoadConnections {file} {uuid}"));
        match self.net.borrow_mut().as_mut() {
            Some(net) => net.load(file),
            None => Err("this test does not observe the network".to_owned()),
        }
    }

    /// Como `networkctl reconfigure`: lo que deja `up` llega a lo efectivo cuando toca.
    fn nm_up(
        &self,
        uuid: &str,
        interface: &str,
        _limit: std::time::Duration,
    ) -> Result<(), String> {
        self.log(format!("nmcli up {uuid} ifname {interface}"));
        self.spend(self.reconfigure_ms.get());
        let now = self.clock.get();
        match self.net.borrow_mut().as_mut() {
            Some(net) => net.reconfigure(interface, now),
            None => Err("this test does not observe the network".to_owned()),
        }
    }

    fn arm_timer(&self, unit: &str, after_ms: u64, id: &str) -> Result<(), String> {
        self.log(format!("systemd-run {unit} {after_ms} {id}"));
        if let Some(observe) = self.on_timer.borrow().as_ref() {
            observe();
        }
        if self.no_timer.get() {
            return Err("systemd-run: Failed to connect to bus".to_owned());
        }
        Ok(())
    }

    fn nm_load_holding(
        &self,
        file: &str,
        uuid: &str,
        _limit: std::time::Duration,
        _lock: Option<&crate::lock::LiveLock>,
    ) -> Result<(), String> {
        self.log(format!("LoadConnections {file} {uuid}"));
        let netplan = self
            .netplan
            .as_ref()
            .ok_or("this test does not run Netplan")?;
        netplan.load(file, &self.units)?;
        match self.net.borrow_mut().as_mut() {
            Some(net) => net.load(file),
            None => Err("this test does not observe the network".to_owned()),
        }
    }

    fn nm_barrier(&self, _limit: std::time::Duration) -> Result<(), String> {
        self.log("barrier".to_owned());
        match self
            .units
            .borrow()
            .get("NetworkManager.service")
            .map(String::as_str)
        {
            Some("active") => Ok(()),
            state => Err(format!("NetworkManager is {state:?}")),
        }
    }

    fn now_real(&self) -> Result<(i64, u32), String> {
        if let Some(actor) = self.on_mark.borrow_mut().take() {
            actor();
        }
        crate::procfs::real_coarse()
    }

    fn netplan_generate(&self, _limit: std::time::Duration) -> Result<(), String> {
        self.log("netplan generate".to_owned());
        self.netplan
            .as_ref()
            .ok_or("this test does not run Netplan")?
            .generate()
    }

    fn nm_stop(&self, _limit: std::time::Duration) -> Result<(), String> {
        self.log("systemctl stop NetworkManager".to_owned());
        self.units
            .borrow_mut()
            .insert("NetworkManager.service".to_owned(), "inactive".to_owned());
        Ok(())
    }

    fn nm_start(&self, _limit: std::time::Duration) -> Result<(), String> {
        self.log("systemctl start NetworkManager".to_owned());
        self.netplan
            .as_ref()
            .ok_or("this test does not run Netplan")?
            .start(&self.units)
    }

    fn stop_timer(&self, unit: &str) -> Result<(), String> {
        self.log(format!("systemctl stop {unit}.timer"));
        Ok(())
    }

    fn system_stopping(&self) -> Result<bool, String> {
        if self.stopping_unknown.get() {
            return Err("Failed to connect to bus".to_owned());
        }
        Ok(self.stopping.get())
    }

    fn unit_state(&self, unit: &str) -> Result<String, String> {
        Ok(self
            .units
            .borrow()
            .get(unit)
            .cloned()
            .unwrap_or_else(|| "inactive".to_owned()))
    }

    fn kill_holder(
        &self,
        pid: i32,
        starttime: u64,
        still: &dyn Fn() -> Result<bool, String>,
    ) -> Result<bool, String> {
        self.log(format!("kill {pid}"));
        crate::procfs::kill_if_still(pid, starttime, still)
    }
}

/// Un sistema con hostname `old` (persistido y del núcleo), su línea 127.0.1.1 y la zona Etc/UTC.
pub(crate) fn system(name: &str) -> TempRoot {
    let t = TempRoot::new(name);
    t.write("etc/hostname", b"old\n", 0o644);
    t.write(
        "etc/hosts",
        b"127.0.0.1\tlocalhost\n127.0.1.1\told\n# ajena\n",
        0o644,
    );
    for d in ["usr/share/zoneinfo/Etc", "usr/share/zoneinfo/Europe"] {
        t.mkdir_mode(d, 0o755);
    }
    t.write("usr/share/zoneinfo/Etc/UTC", b"TZif2utc", 0o644);
    t.write("usr/share/zoneinfo/Europe/Madrid", b"TZif2mad", 0o644);
    symlink("/usr/share/zoneinfo/Etc/UTC", t.abs("etc/localtime")).unwrap();
    t
}

const BOTH: &str = "  hostname: new\n  timezone: Europe/Madrid\n";

fn recipe(text: &str) -> (Vec<u8>, Recipe) {
    let bytes = format!("schema_version: 1\nsystem:\n{text}").into_bytes();
    let parsed = recipe::parse(&bytes).unwrap();
    (bytes, parsed)
}

fn planned(t: &TempRoot, sys: &Sys, text: &str, resolve: &[Field]) -> Planned {
    let (bytes, recipe) = recipe(text);
    plan(&Input {
        root: &t.root(),
        effects: sys,
        mounts: &no_mounts(),
        recipe: &recipe,
        recipe_bytes: &bytes,
        resolve_drift: &resolve
            .iter()
            .map(|f| (*f).into())
            .collect::<Vec<FieldId>>(),
        keep_managed: false,
        confirm_within: crate::planner::CONFIRM_DEFAULT,
        completed: &std::collections::BTreeMap::new(),
        state: None,
    })
}

/// Lo que hay bajo `etc/`: nombre y contenido o destino, para comparar antes y después.
fn tree(t: &TempRoot) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for entry in fs::read_dir(t.abs("etc")).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let meta = fs::symlink_metadata(&path).unwrap();
        let value = if meta.file_type().is_symlink() {
            format!("-> {}", fs::read_link(&path).unwrap().display())
        } else {
            use std::os::unix::fs::PermissionsExt;
            format!(
                "{:o} {:?}",
                meta.permissions().mode() & 0o7777,
                String::from_utf8_lossy(&fs::read(&path).unwrap())
            )
        };
        out.insert(name, value);
    }
    out
}

fn no_progress(_: Progress<'_>) {}

pub(crate) mod network;

pub(crate) mod apply_network;

pub(crate) mod netplan;

/// `ARM` y `execute` de `text`, con un corte programado en `point`.
fn apply(
    t: &TempRoot,
    sys: &Sys,
    text: &str,
    point: Option<Point>,
) -> Result<Result<Run, Cut>, ArmError> {
    let root = t.root();
    let store = Store::open(&root).unwrap();
    let planned = planned(t, sys, text, &[]);
    assert_eq!(
        planned.plan.status,
        PlanStatus::Planned,
        "{:?}",
        planned.plan.blocked
    );
    let mounts = no_mounts();
    let ctx = Ctx {
        root: &root,
        store: &store,
        actions: sys,
        mounts: &mounts,
        progress: &no_progress,
        lock: None,
    };
    let id = store.next_id().unwrap();
    let tx = arm(&ctx, id, &planned)?;
    cut::arm_at(point);
    let run = execute(&ctx, tx, &planned);
    cut::arm_at(None);
    Ok(run)
}

/// La transacción sin estado final que dejó un corte.
fn unfinished(t: &TempRoot) -> Transaction {
    let store = Store::open(&t.root()).unwrap();
    let mut open = store.unfinished().unwrap();
    assert_eq!(open.len(), 1);
    open.remove(0)
}

/// `debtune rollback` de la transacción sin estado final, con un corte en `point`.
fn recover(t: &TempRoot, sys: &Sys, point: Option<Point>) -> Result<Run, Cut> {
    let root = t.root();
    let store = Store::open(&root).unwrap();
    let tx = unfinished(t);
    let mounts = no_mounts();
    let ctx = Ctx {
        root: &root,
        store: &store,
        actions: sys,
        mounts: &mounts,
        progress: &no_progress,
        lock: None,
    };
    cut::arm_at(point);
    let run = rollback(&ctx, tx);
    cut::arm_at(None);
    run.map(|r| r.unwrap_or_else(|b| panic!("bloqueado: {:?}", b.conflicts)))
}

fn state(run: &Run) -> Option<TransactionState> {
    run.transaction.state()
}

fn index(t: &TempRoot) -> BTreeMap<String, Option<Value>> {
    let store = Store::open(&t.root()).unwrap();
    store
        .index_view()
        .unwrap()
        .fields
        .into_iter()
        .map(|(k, v)| (k, v.value))
        .collect()
}

#[test]
fn apply_writes_verifies_commits_and_records_the_index() {
    let t = system("exec-commit");
    let sys = Sys::new(&t, "old");
    let run = apply(&t, &sys, BOTH, None).unwrap().unwrap();
    assert_eq!(state(&run), Some(TransactionState::Committed), "{run:?}");
    assert!(run.warnings.is_empty(), "{:?}", run.warnings);
    assert_eq!(t.read("etc/hostname"), b"new\n");
    assert_eq!(
        t.read("etc/hosts"),
        b"127.0.0.1\tlocalhost\n127.0.1.1\tnew\n# ajena\n"
    );
    assert_eq!(
        fs::read_link(t.abs("etc/localtime")).unwrap(),
        Path::new("/usr/share/zoneinfo/Europe/Madrid")
    );
    assert_eq!(*sys.kernel.borrow(), "new");
    let outcome = run.transaction.outcome.clone().unwrap();
    assert!(
        outcome
            .checks
            .iter()
            .all(|c| c.result == CheckResult::Passed),
        "{outcome:?}"
    );
    assert_eq!(outcome.checks.len(), 5);
    assert!(
        run.transaction
            .fields
            .iter()
            .all(|f| f.result == Some(FieldResult::Verified))
    );
    assert_eq!(
        index(&t),
        BTreeMap::from([
            (
                "system.hostname".to_owned(),
                Some(Value::Text("new".into()))
            ),
            (
                "system.timezone".to_owned(),
                Some(Value::Text("Europe/Madrid".into()))
            ),
        ])
    );
    // Sin copias, temporales ni reserva.
    assert_eq!(t.names("etc"), ["hostname", "hosts", "localtime"]);
    let id = run.transaction.transaction_id.to_string();
    assert!(!t.exists(&format!("var/lib/debtune/transactions/{id}/reserve")));

    // CFG-02: la misma receta otra vez no tiene cambios.
    let again = planned(&t, &sys, BOTH, &[]);
    assert_eq!(
        again.plan.status,
        PlanStatus::NoChanges,
        "{:?}",
        again.plan.changes
    );
}

/// Los puntos de corte de `apply` anteriores al estado final, para `n` efectos.
fn apply_points(n: usize) -> Vec<Point> {
    let mut points = vec![Point::AfterPublish];
    for i in 0..n {
        points.extend([
            Point::BeforeEffect(i),
            Point::AfterEffect(i),
            Point::AfterDone(i),
        ]);
    }
    points.extend([Point::BeforeVerify, Point::BeforeFinal]);
    points
}

#[test]
fn a_cut_anywhere_before_the_final_state_is_rolled_back_by_rollback() {
    for point in apply_points(4) {
        let t = system("exec-cut");
        let sys = Sys::new(&t, "old");
        let before = tree(&t);
        let cut = apply(&t, &sys, BOTH, Some(point)).unwrap();
        assert_eq!(cut.err(), Some(Cut(point)));
        // La transacción reserva el target hasta la recuperación.
        let blocked = planned(&t, &sys, BOTH, &[]);
        assert_eq!(blocked.plan.status, PlanStatus::Blocked, "{point}");

        let run = recover(&t, &sys, None).unwrap();
        assert_eq!(
            state(&run),
            Some(TransactionState::RolledBack),
            "{point}: {run:?}"
        );
        assert_eq!(tree(&t), before, "{point}");
        assert_eq!(*sys.kernel.borrow(), "old", "{point}");
        assert!(index(&t).is_empty(), "{point}");
    }
}

#[test]
fn a_cut_rollback_is_repeated_until_it_ends() {
    // Cortes en la aplicación y, después, en cada punto de la reversión.
    for apply_cut in [Point::BeforeVerify, Point::AfterDone(1)] {
        for i in 0..4 {
            for point in [
                Point::BeforeRestore(i),
                Point::AfterRestore(i),
                Point::AfterRestored(i),
            ] {
                let t = system("exec-cut-rollback");
                let sys = Sys::new(&t, "old");
                let before = tree(&t);
                let _ = apply(&t, &sys, BOTH, Some(apply_cut)).unwrap();
                // Puede que el efecto `i` no se haya hecho: el punto no llega y la reversión
                // termina.
                match recover(&t, &sys, Some(point)) {
                    Err(cut) => {
                        assert_eq!(cut, Cut(point));
                        let run = recover(&t, &sys, None).unwrap();
                        assert_eq!(state(&run), Some(TransactionState::RolledBack), "{point}");
                    }
                    Ok(run) => {
                        assert_eq!(state(&run), Some(TransactionState::RolledBack), "{point}");
                    }
                }
                assert_eq!(tree(&t), before, "{apply_cut} {point}");
                assert_eq!(*sys.kernel.borrow(), "old");
            }
        }
    }
}

#[test]
fn a_cut_after_the_final_state_keeps_it_and_the_next_cleanup_finishes() {
    for point in [Point::AfterFinal, Point::BeforeIndex] {
        let t = system("exec-cut-final");
        let sys = Sys::new(&t, "old");
        let cut = apply(&t, &sys, BOTH, Some(point)).unwrap();
        assert_eq!(cut.err(), Some(Cut(point)));
        let store = Store::open(&t.root()).unwrap();
        assert!(store.unfinished().unwrap().is_empty(), "{point}");
        let id = store.transactions().unwrap().remove(0);
        assert_eq!(
            store.load(&id).unwrap().state(),
            Some(TransactionState::Committed)
        );
        // La limpieza retira lo anotado y el índice se reconstruye.
        let warnings = clean(&t.root(), &store).unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(
            t.names("etc"),
            ["hostname", "hosts", "localtime"],
            "{point}"
        );
        store.sync_index().unwrap();
        assert_eq!(index(&t).len(), 2, "{point}");
    }
}

#[test]
fn a_conflict_touches_nothing_and_a_half_written_field_is_unknown() {
    let t = system("exec-conflict");
    let sys = Sys::new(&t, "old");
    let root = t.root();
    let store = Store::open(&root).unwrap();
    let planned = planned(&t, &sys, BOTH, &[]);
    let mounts = no_mounts();
    // Otro actor cambia /etc/hosts justo antes de que DebTune lo escriba (efecto 1).
    let hosts = t.abs("etc/hosts");
    let progress = move |p: Progress<'_>| {
        if let Progress::Effect { index: 1, .. } = p {
            fs::write(&hosts, b"127.0.1.1 other\n").unwrap();
        }
    };
    let ctx = Ctx {
        root: &root,
        store: &store,
        actions: &sys,
        mounts: &mounts,
        progress: &progress,
        lock: None,
    };
    let tx = arm(&ctx, store.next_id().unwrap(), &planned).unwrap();
    let run = execute(&ctx, tx, &planned).unwrap();
    assert_eq!(state(&run), Some(TransactionState::Failed), "{run:?}");
    let outcome = run.transaction.outcome.unwrap();
    assert_eq!(outcome.conflicts[0].object, "/etc/hosts");
    // /etc/hostname se escribió y no se toca; el hostname queda desconocido en el índice.
    assert_eq!(t.read("etc/hostname"), b"new\n");
    assert_eq!(t.read("etc/hosts"), b"127.0.1.1 other\n");
    assert_eq!(
        index(&t).get("system.hostname"),
        Some(&None),
        "{:?}",
        run.transaction.fields
    );
    // La zona no se llegó a escribir: no entra en el índice.
    assert!(!index(&t).contains_key("system.timezone"));
}

/// `ARM` y `execute` de `BOTH` con `fail` programado justo antes de `ARM` (el estado ya abierto y
/// el plan hecho), para contar o hacer fallar solo sus llamadas.
fn arm_with_fault(t: &TempRoot, sys: &Sys, fail: Option<(Op, u32)>) -> Result<Run, ArmError> {
    let root = t.root();
    let store = Store::open(&root).unwrap();
    let planned = planned(t, sys, BOTH, &[]);
    let mounts = no_mounts();
    let ctx = Ctx {
        root: &root,
        store: &store,
        actions: sys,
        mounts: &mounts,
        progress: &no_progress,
        lock: None,
    };
    let id = store.next_id().unwrap();
    match fail {
        Some((op, n)) => fault::fail_nth(op, n, Errno::ENOSPC),
        None => fault::reset(),
    }
    arm(&ctx, id, &planned).map(|tx| execute(&ctx, tx, &planned).unwrap())
}

#[test]
fn arm_without_space_blocks_and_writes_nothing() {
    // Cuántas llamadas de cada tipo hacen `ARM` y `APPLY`, para hacer fallar cada una.
    let t = system("exec-arm-count");
    let sys = Sys::new(&t, "old");
    let run = arm_with_fault(&t, &sys, None).unwrap();
    assert_eq!(state(&run), Some(TransactionState::Committed));
    let counts = [
        (Op::Write, fault::count(Op::Write)),
        (Op::Create, fault::count(Op::Create)),
        (Op::Allocate, fault::count(Op::Allocate)),
    ];
    fault::reset();
    for (op, n) in counts {
        assert!(n > 0, "{op:?}");
        for k in 1..=n {
            let t = system("exec-arm-nospace");
            let sys = Sys::new(&t, "old");
            let before = tree(&t);
            let result = arm_with_fault(&t, &sys, Some((op, k)));
            fault::reset();
            match result {
                Err(ArmError::NoSpace(_)) => {
                    assert_eq!(tree(&t), before, "{op:?} {k}");
                    assert!(
                        t.names("var/lib/debtune/transactions").is_empty(),
                        "{op:?} {k}: {:?}",
                        t.names("var/lib/debtune/transactions")
                    );
                }
                // Esa llamada era ya de `APPLY` o de la reversión: todo queda como estaba, o
                // aplicado y verificado si el fallo cayó en algo que se rehace.
                // Si falló el guardado del estado final, no se anuncia: queda sin estado final, con
                // su aviso, para `rollback`.
                Ok(run) if !run.transaction.is_final() => {
                    assert!(
                        run.warnings.iter().any(|w| w.contains("final state")),
                        "{op:?} {k}: {run:?}"
                    );
                }
                Ok(run) => {
                    let st = state(&run);
                    assert!(
                        st == Some(TransactionState::RolledBack)
                            || st == Some(TransactionState::Committed),
                        "{op:?} {k}: {run:?}"
                    );
                    if st == Some(TransactionState::RolledBack) {
                        assert_eq!(tree(&t), before, "{op:?} {k}");
                    }
                }
                Err(other) => panic!("{op:?} {k}: {other:?}"),
            }
        }
    }
}

#[test]
fn a_record_without_space_after_arm_rolls_back() {
    // Las escrituras de `ARM`; la siguiente es el registro `applying` y la de después, `started`.
    let probe = system("exec-record-probe");
    let root = probe.root();
    let store = Store::open(&root).unwrap();
    let sys = Sys::new(&probe, "old");
    let planned = planned(&probe, &sys, BOTH, &[]);
    let mounts = no_mounts();
    let ctx = Ctx {
        root: &root,
        store: &store,
        actions: &sys,
        mounts: &mounts,
        progress: &no_progress,
        lock: None,
    };
    fault::reset();
    arm(&ctx, store.next_id().unwrap(), &planned).unwrap();
    let arm_writes = fault::count(Op::Write);
    fault::reset();
    for extra in [1, 2] {
        let t = system("exec-record-nospace");
        let sys = Sys::new(&t, "old");
        let before = tree(&t);
        let run = arm_with_fault(&t, &sys, Some((Op::Write, arm_writes + extra))).unwrap();
        fault::reset();
        assert_eq!(
            state(&run),
            Some(TransactionState::RolledBack),
            "{extra}: {run:?}"
        );
        assert_eq!(tree(&t), before);
        assert_eq!(*sys.kernel.borrow(), "old");
    }
}

#[test]
fn a_missing_or_recreated_copy_is_rebuilt_from_the_snapshot() {
    for recreate in [false, true] {
        let t = system("exec-copy");
        let sys = Sys::new(&t, "old");
        let before = tree(&t);
        let _ = apply(&t, &sys, BOTH, Some(Point::BeforeVerify)).unwrap();
        let tx = unfinished(&t);
        let copy = format!("etc/.hosts.debtune-{}-restore", tx.transaction_id);
        let copied = t.read(&copy);
        fs::remove_file(t.abs(&copy)).unwrap();
        if recreate {
            // Idéntica, quizá con el mismo inodo, pero otra hora de creación (§2.9): no es la
            // de DebTune. El reloj grueso avanza a saltos de unos 4 ms.
            std::thread::sleep(std::time::Duration::from_millis(20));
            t.write(&copy, &copied, 0o644);
        }
        let run = recover(&t, &sys, None).unwrap();
        assert_eq!(state(&run), Some(TransactionState::RolledBack), "{run:?}");
        let mut expected = before.clone();
        if recreate {
            // La entrada ajena no se consume ni se borra.
            expected.insert(
                copy.trim_start_matches("etc/").to_owned(),
                format!("644 {:?}", String::from_utf8_lossy(&copied)),
            );
            assert!(
                run.warnings.iter().any(|w| w.contains(".hosts.debtune-")),
                "{:?}",
                run.warnings
            );
        }
        assert_eq!(tree(&t), expected, "recreada: {recreate}");
    }
}

#[test]
fn a_regular_localtime_is_rolled_back_and_verified_with_its_offsets() {
    let t = system("exec-localtime-file");
    fs::remove_file(t.abs("etc/localtime")).unwrap();
    t.write("etc/localtime", b"TZif2utc", 0o644);
    let sys = Sys::new(&t, "old");
    let before = tree(&t);
    let _ = apply(
        &t,
        &sys,
        "  timezone: Europe/Madrid\n",
        Some(Point::BeforeVerify),
    )
    .unwrap();
    assert!(
        fs::read_link(t.abs("etc/localtime")).is_ok(),
        "ya es un enlace"
    );
    let run = recover(&t, &sys, None).unwrap();
    assert_eq!(state(&run), Some(TransactionState::RolledBack), "{run:?}");
    assert_eq!(tree(&t), before);
    let checks = run.transaction.outcome.unwrap().checks;
    assert!(
        checks.iter().all(|c| c.result == CheckResult::Passed),
        "{checks:?}"
    );
}

#[test]
fn a_failed_verification_rolls_back_and_an_unrunnable_one_is_unverified() {
    let t = system("exec-verify-failed");
    let mut sys = Sys::new(&t, "old");
    sys.ignore_set = true;
    let before = tree(&t);
    let run = apply(&t, &sys, BOTH, None).unwrap().unwrap();
    assert_eq!(state(&run), Some(TransactionState::RolledBack), "{run:?}");
    let outcome = run.transaction.outcome.unwrap();
    assert!(outcome.error.unwrap().starts_with("VERIFY_FAILED"));
    assert_eq!(tree(&t), before);

    let t = system("exec-unverified");
    let sys = Sys::new(&t, "old");
    let root = t.root();
    let store = Store::open(&root).unwrap();
    let planned = planned(&t, &sys, BOTH, &[]);
    let mounts = no_mounts();
    let no_date = &sys.no_date;
    let progress = |p: Progress<'_>| {
        if p == Progress::Verifying {
            *no_date.borrow_mut() = true;
        }
    };
    let ctx = Ctx {
        root: &root,
        store: &store,
        actions: &sys,
        mounts: &mounts,
        progress: &progress,
        lock: None,
    };
    let tx = arm(&ctx, store.next_id().unwrap(), &planned).unwrap();
    let run = execute(&ctx, tx, &planned).unwrap();
    assert_eq!(state(&run), Some(TransactionState::Unverified), "{run:?}");
    assert_eq!(t.read("etc/hostname"), b"new\n", "sin revertir");
    assert_eq!(index(&t).len(), 2);
}

#[test]
fn adopt_and_unmanage_only_change_the_index() {
    let t = system("exec-adopt");
    let sys = Sys::new(&t, "old");
    let before = tree(&t);
    // Declarado por primera vez y ya coincide: `adopt`.
    let run = apply(&t, &sys, "  hostname: old\n", None).unwrap().unwrap();
    assert_eq!(state(&run), Some(TransactionState::Committed));
    assert_eq!(tree(&t), before);
    assert_eq!(
        index(&t).get("system.hostname"),
        Some(&Some(Value::Text("old".into())))
    );
    // Fuera de la receta: `unmanage`.
    let run = apply(&t, &sys, "  timezone: Etc/UTC\n", None)
        .unwrap()
        .unwrap();
    assert_eq!(state(&run), Some(TransactionState::Committed));
    assert!(!index(&t).contains_key("system.hostname"));
    assert_eq!(tree(&t), before);
}

#[test]
fn arm_on_a_changed_object_is_stale_and_leaves_no_copy() {
    let t = system("exec-arm-stale");
    let sys = Sys::new(&t, "old");
    let root = t.root();
    let store = Store::open(&root).unwrap();
    let planned = planned(&t, &sys, BOTH, &[]);
    // El segundo efecto (/etc/hosts) cambia entre el plan y `ARM`: la copia del primero se borra.
    t.write("etc/hosts", b"127.0.1.1 changed\n", 0o644);
    let before = tree(&t);
    let mounts = no_mounts();
    let ctx = Ctx {
        root: &root,
        store: &store,
        actions: &sys,
        mounts: &mounts,
        progress: &no_progress,
        lock: None,
    };
    let err = arm(&ctx, store.next_id().unwrap(), &planned).unwrap_err();
    assert!(matches!(err, ArmError::Stale(_)), "{err:?}");
    assert_eq!(tree(&t), before);
    assert!(t.names("var/lib/debtune/transactions").is_empty());
}

#[test]
fn cleanup_removes_only_what_a_record_proves_was_created() {
    let t = system("exec-clean");
    let sys = Sys::new(&t, "old");
    let root = t.root();
    let store = Store::open(&root).unwrap();
    let planned = planned(&t, &sys, BOTH, &[]);
    let mounts = no_mounts();
    let ctx = Ctx {
        root: &root,
        store: &store,
        actions: &sys,
        mounts: &mounts,
        progress: &no_progress,
        lock: None,
    };
    // Un `ARM` completo que vuelve a ser `.partial`, como si un corte llegara antes de publicar:
    // su registro anota la identidad de cada copia.
    let id = store.next_id().unwrap();
    arm(&ctx, id.clone(), &planned).unwrap();
    fs::rename(
        t.abs(&format!("var/lib/debtune/transactions/{id}")),
        t.abs(&format!("var/lib/debtune/transactions/{id}.partial")),
    )
    .unwrap();
    // Ajeno: un fichero con nombre de copia de un id sin transacción.
    let foreign = "etc/.hosts.debtune-20260101T000000Z-0001-restore";
    t.write(foreign, b"ajeno\n", 0o644);
    let warnings = clean(&root, &store).unwrap();
    assert!(
        warnings.iter().any(|w| w.contains(id.as_str())),
        "{warnings:?}"
    );
    assert_eq!(
        t.names("etc"),
        [
            ".hosts.debtune-20260101T000000Z-0001-restore",
            "hostname",
            "hosts",
            "localtime"
        ]
    );
    assert_eq!(t.read(foreign), b"ajeno\n");
    assert!(t.names("var/lib/debtune/transactions").is_empty());

    // Una copia anotada cuya identidad ya no es la de DebTune (borrada y recreada) se deja, y su
    // `.partial` se conserva como prueba.
    let id = store.next_id().unwrap();
    arm(&ctx, id.clone(), &planned).unwrap();
    fs::rename(
        t.abs(&format!("var/lib/debtune/transactions/{id}")),
        t.abs(&format!("var/lib/debtune/transactions/{id}.partial")),
    )
    .unwrap();
    let copy = format!("etc/.hostname.debtune-{id}-restore");
    let bytes = t.read(&copy);
    fs::remove_file(t.abs(&copy)).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));
    t.write(&copy, &bytes, 0o644);
    let warnings = clean(&root, &store).unwrap();
    assert!(t.exists(&copy), "{warnings:?}");
    assert!(warnings.iter().any(|w| w.contains(".hostname.debtune-")));
    assert_eq!(
        t.names("var/lib/debtune/transactions"),
        [format!("{id}.partial")]
    );
}

#[test]
fn rollback_with_a_conflict_is_blocked_and_keeps_the_transaction() {
    let t = system("exec-rollback-conflict");
    let sys = Sys::new(&t, "old");
    let _ = apply(&t, &sys, BOTH, Some(Point::BeforeVerify)).unwrap();
    t.write("etc/hosts", b"127.0.1.1 third\n", 0o644);
    let root = t.root();
    let store = Store::open(&root).unwrap();
    let tx = unfinished(&t);
    let mounts = no_mounts();
    let ctx = Ctx {
        root: &root,
        store: &store,
        actions: &sys,
        mounts: &mounts,
        progress: &no_progress,
        lock: None,
    };
    let blocked = rollback(&ctx, tx).unwrap().unwrap_err();
    assert_eq!(blocked.conflicts[0].object, "/etc/hosts");
    // Nada se tocó y la transacción sigue sin estado final.
    assert_eq!(t.read("etc/hostname"), b"new\n");
    assert_eq!(*sys.kernel.borrow(), "new");
    assert_eq!(unfinished(&t).state(), Some(TransactionState::RollingBack));
    assert!(sys.calls.borrow().iter().all(|c| c != "sethostname old"));
}

#[test]
fn a_rollback_that_does_not_bring_back_the_effective_values_fails() {
    // Tras la reversión, el nombre anterior ya no resuelve: `hostname_resolvable` falla.
    let t = system("exec-rollback-resolves");
    let sys = Sys::new(&t, "old");
    let _ = apply(&t, &sys, BOTH, Some(Point::BeforeVerify)).unwrap();
    sys.unresolvable.borrow_mut().push("old".to_owned());
    let run = recover(&t, &sys, None).unwrap();
    assert_eq!(state(&run), Some(TransactionState::Failed), "{run:?}");

    // Tras la reversión, un proceso nuevo obtiene otra zona: `timezone_effective` falla.
    let t = system("exec-rollback-offsets");
    let sys = Sys::new(&t, "old");
    let _ = apply(&t, &sys, BOTH, Some(Point::BeforeVerify)).unwrap();
    *sys.system_offsets.borrow_mut() = Some("+0100CET +0200CEST".to_owned());
    let run = recover(&t, &sys, None).unwrap();
    assert_eq!(state(&run), Some(TransactionState::Failed), "{run:?}");
}

#[test]
fn a_final_state_that_cannot_be_saved_is_not_announced() {
    // Cuántas escrituras hace una transacción que llega a `committed`: la penúltima es el estado
    // final y la última, `managed.json`.
    let probe = system("exec-final-probe");
    let run = arm_with_fault(&probe, &Sys::new(&probe, "old"), None).unwrap();
    assert_eq!(state(&run), Some(TransactionState::Committed));
    let writes = fault::count(Op::Write);
    fault::reset();
    let t = system("exec-final-unsaved");
    let sys = Sys::new(&t, "old");
    let run = arm_with_fault(&t, &sys, Some((Op::Write, writes - 1))).unwrap();
    fault::reset();
    assert_eq!(state(&run), Some(TransactionState::Verifying), "{run:?}");
    assert!(
        run.warnings.iter().any(|w| w.contains("final state")),
        "{:?}",
        run.warnings
    );
    // En el disco sigue sin estado final: `rollback` la recupera.
    assert_eq!(unfinished(&t).state(), Some(TransactionState::Verifying));
}

#[test]
fn the_result_is_always_the_saved_transaction() {
    // Con un fallo en cualquier escritura, `fsync` o `rename` después de `ARM`, lo que devuelve
    // el executor es exactamente lo que quedó en el disco.
    let probe = system("exec-saved-probe");
    let _ = arm_with_fault(&probe, &Sys::new(&probe, "old"), None).unwrap();
    let counts: Vec<(Op, u32)> = [Op::Write, Op::Fsync, Op::Rename]
        .into_iter()
        .map(|op| (op, fault::count(op)))
        .collect();
    fault::reset();
    for (op, n) in counts {
        for k in 1..=n {
            let t = system("exec-saved");
            let sys = Sys::new(&t, "old");
            let result = arm_with_fault(&t, &sys, Some((op, k)));
            fault::reset();
            let Ok(run) = result else { continue };
            let store = Store::open(&t.root()).unwrap();
            let saved = store.load(&run.transaction.transaction_id).unwrap();
            assert_eq!(run.transaction, saved, "{op:?} {k}: {:?}", run.warnings);
        }
    }
}

#[test]
fn a_copy_that_cannot_be_inspected_keeps_its_record() {
    use std::os::unix::fs::PermissionsExt;
    let t = system("exec-uninspectable");
    let sys = Sys::new(&t, "old");
    let root = t.root();
    let store = Store::open(&root).unwrap();
    let planned = planned(&t, &sys, BOTH, &[]);
    let mounts = no_mounts();
    let ctx = Ctx {
        root: &root,
        store: &store,
        actions: &sys,
        mounts: &mounts,
        progress: &no_progress,
        lock: None,
    };
    let id = store.next_id().unwrap();
    arm(&ctx, id.clone(), &planned).unwrap();
    fs::rename(
        t.abs(&format!("var/lib/debtune/transactions/{id}")),
        t.abs(&format!("var/lib/debtune/transactions/{id}.partial")),
    )
    .unwrap();
    // /etc no se puede abrir: las copias no se pueden inspeccionar.
    fs::set_permissions(t.abs("etc"), fs::Permissions::from_mode(0o100)).unwrap();
    let warnings = clean(&root, &store).unwrap();
    fs::set_permissions(t.abs("etc"), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        warnings.iter().any(|w| w.contains("left unchecked")),
        "{warnings:?}"
    );
    assert_eq!(
        t.names("var/lib/debtune/transactions"),
        [format!("{id}.partial")]
    );
    assert!(t.exists(&format!("etc/.hosts.debtune-{id}-restore")));
}

#[test]
fn a_damaged_snapshot_is_never_published() {
    let t = system("exec-bad-snapshot");
    let sys = Sys::new(&t, "old");
    let _ = apply(&t, &sys, BOTH, Some(Point::BeforeVerify)).unwrap();
    let tx = unfinished(&t);
    let id = tx.transaction_id.to_string();
    let hosts = tx
        .effects
        .iter()
        .position(|e| e.object == "/etc/hosts")
        .unwrap();
    // Sin copia, y con el snapshot «antes» de /etc/hosts dañado.
    fs::remove_file(t.abs(&format!("etc/.hosts.debtune-{id}-restore"))).unwrap();
    let snapshot = format!("var/lib/debtune/transactions/{id}/snapshots/{hosts}.before");
    t.write(&snapshot, b"damaged\n", 0o600);
    let written = t.read("etc/hosts");
    let run = recover(&t, &sys, None).unwrap();
    assert_eq!(state(&run), Some(TransactionState::Failed), "{run:?}");
    assert_eq!(t.read("etc/hosts"), written, "no se publica");
}

#[test]
fn an_object_changed_after_it_was_written_leaves_its_field_unknown() {
    let t = system("exec-changed-after-done");
    let sys = Sys::new(&t, "old");
    let root = t.root();
    let store = Store::open(&root).unwrap();
    let planned = planned(&t, &sys, BOTH, &[]);
    let mounts = no_mounts();
    // Otro actor cambia /etc/hostname cuando DebTune ya lo escribió (efecto 0).
    let hostname = t.abs("etc/hostname");
    let progress = move |p: Progress<'_>| {
        if let Progress::Effect { index: 1, .. } = p {
            fs::write(&hostname, b"foreign\n").unwrap();
        }
    };
    let ctx = Ctx {
        root: &root,
        store: &store,
        actions: &sys,
        mounts: &mounts,
        progress: &progress,
        lock: None,
    };
    let tx = arm(&ctx, store.next_id().unwrap(), &planned).unwrap();
    let run = execute(&ctx, tx, &planned).unwrap();
    assert_eq!(state(&run), Some(TransactionState::Failed), "{run:?}");
    let hostname = run
        .transaction
        .fields
        .iter()
        .find(|f| f.field == "system.hostname")
        .unwrap();
    assert_eq!(hostname.result, Some(FieldResult::Unknown));
    assert_eq!(index(&t).get("system.hostname"), Some(&None));
}

#[test]
fn a_copy_without_identity_is_left_with_a_warning_and_its_record_is_kept() {
    let t = system("exec-no-btime");
    let sys = Sys::new(&t, "old");
    let root = t.root();
    let store = Store::open(&root).unwrap();
    let planned = planned(&t, &sys, BOTH, &[]);
    let mounts = no_mounts();
    let ctx = Ctx {
        root: &root,
        store: &store,
        actions: &sys,
        mounts: &mounts,
        progress: &no_progress,
        lock: None,
    };
    // La primera copia se crea sin `btime`.
    let id = store.next_id().unwrap();
    fault::fail_nth(Op::Btime, 1, Errno::ENOSYS);
    arm(&ctx, id.clone(), &planned).unwrap();
    fault::reset();
    fs::rename(
        t.abs(&format!("var/lib/debtune/transactions/{id}")),
        t.abs(&format!("var/lib/debtune/transactions/{id}.partial")),
    )
    .unwrap();
    let warnings = clean(&root, &store).unwrap();
    assert!(
        warnings
            .iter()
            .any(|w| w.contains(".hostname.debtune-") && w.contains("not recorded")),
        "{warnings:?}"
    );
    assert!(t.exists(&format!("etc/.hostname.debtune-{id}-restore")));
    assert_eq!(
        t.names("var/lib/debtune/transactions"),
        [format!("{id}.partial")]
    );
}

#[test]
fn signals_are_held_while_the_guard_lives() {
    use nix::sys::signal::{SigHandler, SigSet, Signal, raise, signal};
    let blocked = |s: Signal| SigSet::thread_get_mask().unwrap().contains(s);
    let guard = super::Signals::block();
    for s in [Signal::SIGINT, Signal::SIGTERM, Signal::SIGHUP] {
        assert!(blocked(s), "{s}");
    }
    // Una señal que llega mientras tanto queda pendiente, sin efecto: `sigwait` la recoge (solo
    // tras comprobar que está bloqueada; si no, esperaría para siempre).
    // SAFETY: SIG_IGN no ejecuta código del programa; se restaura al final.
    let previous = unsafe { signal(Signal::SIGHUP, SigHandler::SigIgn) }.unwrap();
    raise(Signal::SIGHUP).unwrap();
    let mut hup = SigSet::empty();
    hup.add(Signal::SIGHUP);
    assert_eq!(hup.wait().unwrap(), Signal::SIGHUP);
    drop(guard);
    // SAFETY: la disposición anterior.
    unsafe { signal(Signal::SIGHUP, previous) }.unwrap();
    assert!(!blocked(Signal::SIGHUP), "se restaura la máscara");
}

// Locales (P2-3b): `/etc/locale.gen`, el archivo preparado y publicado, y el fichero de locale.

/// Un sistema con el paquete locales (el de las pruebas del adaptador), con el archivo en el
/// formato de texto de `Sys` y solo `en_US.utf8` compilado.
pub(crate) fn locale_system(name: &str) -> TempRoot {
    let t = crate::adapters::locale::tests::locales(name);
    t.write("usr/lib/locale/locale-archive", b"en_US.utf8\n", 0o644);
    t
}

pub(crate) const LOCALES: &str =
    "  locale:\n    default: de_DE.UTF-8\n    generate: [en_US.UTF-8, de_DE.UTF-8]\n";

/// Lo que hay bajo `etc/` y `usr/lib/locale/`, con sus subdirectorios (también los restos de una
/// preparación): ruta y contenido, destino o modo, para comparar antes y después.
fn locale_tree(t: &TempRoot) -> BTreeMap<String, String> {
    fn walk(base: &Path, rel: &str, out: &mut BTreeMap<String, String>) {
        for entry in fs::read_dir(base.join(rel)).unwrap() {
            let name = format!("{rel}/{}", entry.unwrap().file_name().to_string_lossy());
            let path = base.join(&name);
            let meta = fs::symlink_metadata(&path).unwrap();
            let mode = meta.permissions().mode() & 0o7777;
            if meta.file_type().is_symlink() {
                let target = fs::read_link(&path).unwrap();
                out.insert(name, format!("-> {}", target.display()));
            } else if meta.is_dir() {
                out.insert(name.clone(), format!("dir {mode:o}"));
                walk(base, &name, out);
            } else {
                let bytes = fs::read(&path).unwrap();
                out.insert(
                    name,
                    format!("{mode:o} {:?}", String::from_utf8_lossy(&bytes)),
                );
            }
        }
    }
    let mut out = BTreeMap::new();
    for rel in ["etc", "usr/lib/locale"] {
        walk(t.path(), rel, &mut out);
    }
    out
}

#[test]
fn locales_are_prepared_published_verified_and_committed() {
    let t = locale_system("exec-locales");
    // La fuente es un enlace dentro de su base: `-i` recibe la resuelta, la de la huella.
    fs::rename(
        t.abs("usr/share/i18n/locales/de_DE"),
        t.abs("usr/share/i18n/locales/de_DE.src"),
    )
    .unwrap();
    symlink("de_DE.src", t.abs("usr/share/i18n/locales/de_DE")).unwrap();
    let sys = Sys::new(&t, "host");
    let run = apply(&t, &sys, LOCALES, None).unwrap().unwrap();
    assert_eq!(state(&run), Some(TransactionState::Committed), "{run:?}");
    assert!(run.warnings.is_empty(), "{:?}", run.warnings);
    // Primero lo que se genera; después el predeterminado, que así nombra uno ya compilado.
    let objects: Vec<&str> = run
        .transaction
        .effects
        .iter()
        .map(|e| e.object.as_str())
        .collect();
    assert_eq!(
        objects,
        ["/etc/locale.gen", locale::ARCHIVE, "/etc/locale.conf"]
    );
    assert_eq!(
        t.read("etc/locale.gen"),
        b"de_DE.UTF-8 UTF-8\nen_US.UTF-8 UTF-8\n"
    );
    assert_eq!(
        t.read("usr/lib/locale/locale-archive"),
        b"en_US.utf8\nde_DE.utf8\n"
    );
    assert_eq!(
        t.read("etc/locale.conf"),
        b"LANG=de_DE.UTF-8\nLC_TIME=en_GB.UTF-8\n"
    );
    // Solo se compila lo que falta, desde su fuente resuelta.
    let source = t.abs("usr/share/i18n/locales/de_DE.src");
    assert_eq!(
        *sys.calls.borrow(),
        [format!("localedef de_DE.UTF-8 {}", source.display())]
    );
    let checks = run.transaction.outcome.clone().unwrap().checks;
    assert_eq!(checks.len(), 2, "{checks:?}");
    assert!(
        checks.iter().all(|c| c.result == CheckResult::Passed),
        "{checks:?}"
    );
    // Sin preparación, copias, temporales ni reserva.
    assert_eq!(t.names("usr/lib/locale"), ["locale-archive"]);
    let m = fs::metadata(t.abs("usr/lib/locale/locale-archive")).unwrap();
    assert_eq!(
        m.permissions().mode() & 0o7777,
        0o644,
        "el modo del archivo"
    );
    assert_eq!(t.names("etc"), ["default", "locale.conf", "locale.gen"]);
    assert_eq!(
        index(&t),
        BTreeMap::from([
            (
                "system.locale.default".to_owned(),
                Some(Value::Text("de_DE.UTF-8".into()))
            ),
            (
                "system.locale.generate".to_owned(),
                Some(Value::List(vec![
                    "en_US.UTF-8".into(),
                    "de_DE.UTF-8".into()
                ]))
            ),
        ])
    );
    // CFG-02.
    let again = planned(&t, &sys, LOCALES, &[]);
    assert_eq!(
        again.plan.status,
        PlanStatus::NoChanges,
        "{:?}",
        again.plan.changes
    );
}

#[test]
fn a_cut_anywhere_in_a_locale_apply_is_rolled_back_by_rollback() {
    for absent in [false, true] {
        for point in apply_points(3) {
            let t = locale_system("exec-locales-cut");
            if absent {
                // Sin archivo: se crea (con en_US, que también falta), y la reversión lo quita.
                fs::remove_file(t.abs("usr/lib/locale/locale-archive")).unwrap();
                t.write(
                    "usr/share/i18n/locales/en_US",
                    b"LC_CTYPE\ncopy \"i18n\"\nEND LC_CTYPE\n",
                    0o644,
                );
            }
            let sys = Sys::new(&t, "host");
            let before = locale_tree(&t);
            let cut = apply(&t, &sys, LOCALES, Some(point)).unwrap();
            assert_eq!(cut.err(), Some(Cut(point)));
            let run = recover(&t, &sys, None).unwrap();
            assert_eq!(
                state(&run),
                Some(TransactionState::RolledBack),
                "{absent} {point}: {run:?}"
            );
            assert!(run.warnings.is_empty(), "{point}: {:?}", run.warnings);
            assert_eq!(locale_tree(&t), before, "{absent} {point}");
            assert!(index(&t).is_empty(), "{point}");
            // La reversión de cada campo se verifica contra lo que había.
            let checks = run.transaction.outcome.clone().unwrap().checks;
            assert_eq!(checks.len(), 2, "{point}: {checks:?}");
            assert!(
                checks.iter().all(|c| c.result == CheckResult::Passed),
                "{point}: {checks:?}"
            );
        }
    }
}

#[test]
fn a_cut_locale_rollback_is_repeated_until_it_ends() {
    for apply_cut in [Point::BeforeVerify, Point::AfterDone(1)] {
        for i in 0..3 {
            for point in [
                Point::BeforeRestore(i),
                Point::AfterRestore(i),
                Point::AfterRestored(i),
            ] {
                let t = locale_system("exec-locales-cut-rollback");
                let sys = Sys::new(&t, "host");
                let before = locale_tree(&t);
                let _ = apply(&t, &sys, LOCALES, Some(apply_cut)).unwrap();
                if let Err(cut) = recover(&t, &sys, Some(point)) {
                    assert_eq!(cut, Cut(point));
                    let run = recover(&t, &sys, None).unwrap();
                    assert_eq!(state(&run), Some(TransactionState::RolledBack), "{point}");
                }
                assert_eq!(locale_tree(&t), before, "{apply_cut} {point}");
            }
        }
    }
}

#[test]
fn an_archive_recompiled_by_another_actor_is_a_conflict_and_nothing_is_touched() {
    let t = locale_system("exec-locales-recompiled");
    let sys = Sys::new(&t, "host");
    let _ = apply(&t, &sys, LOCALES, Some(Point::BeforeVerify)).unwrap();
    // Otro actor recompila de_DE con el mismo nombre (`localedef --replace --add-to-archive`):
    // la misma lista, otros bytes.
    t.write(
        "usr/lib/locale/locale-archive",
        b"en_US.utf8\nde_DE.utf8\n# recompiled\n",
        0o644,
    );
    assert_eq!(
        sys.list_archive(&t.abs("usr/lib/locale/locale-archive"))
            .unwrap(),
        ["en_US.utf8", "de_DE.utf8"]
    );
    let after = locale_tree(&t);
    let root = t.root();
    let store = Store::open(&root).unwrap();
    let mounts = no_mounts();
    let ctx = Ctx {
        root: &root,
        store: &store,
        actions: &sys,
        mounts: &mounts,
        progress: &no_progress,
        lock: None,
    };
    let blocked = rollback(&ctx, unfinished(&t)).unwrap().unwrap_err();
    let objects: Vec<&str> = blocked
        .conflicts
        .iter()
        .map(|c| c.object.as_str())
        .collect();
    assert_eq!(objects, [locale::ARCHIVE]);
    assert_eq!(locale_tree(&t), after, "no se toca nada");
    assert!(!unfinished(&t).is_final());
}

#[test]
fn a_failed_or_wrong_compilation_blocks_arm_and_leaves_nothing() {
    for wrong in [false, true] {
        let t = locale_system("exec-locales-localedef");
        let sys = Sys::new(&t, "host");
        *sys.no_localedef.borrow_mut() = !wrong;
        *sys.wrong_locale.borrow_mut() = wrong;
        let before = locale_tree(&t);
        let err = apply(&t, &sys, LOCALES, None).unwrap_err();
        let ArmError::Failed(message) = err else {
            panic!("{wrong}: {err:?}");
        };
        assert!(message.contains("cannot prepare"), "{message}");
        if wrong {
            assert!(
                message.contains("de_DE.utf8") && message.contains("xx_XX.utf8"),
                "{message}"
            );
        }
        assert_eq!(locale_tree(&t), before, "{wrong}");
        assert!(t.names("var/lib/debtune/transactions").is_empty());
    }
}

#[test]
fn a_locale_that_locale_a_does_not_list_fails_verification_and_is_rolled_back() {
    let t = locale_system("exec-locales-locale-a");
    let sys = Sys::new(&t, "host");
    sys.unlisted.borrow_mut().push("de_DE.utf8".to_owned());
    let before = locale_tree(&t);
    let run = apply(&t, &sys, LOCALES, None).unwrap().unwrap();
    assert_eq!(state(&run), Some(TransactionState::RolledBack), "{run:?}");
    let outcome = run.transaction.outcome.clone().unwrap();
    assert!(
        outcome
            .error
            .as_deref()
            .is_some_and(|e| e.contains("VERIFY_FAILED")),
        "{outcome:?}"
    );
    let failed: Vec<&str> = outcome
        .checks
        .iter()
        .filter(|c| c.result == CheckResult::Failed)
        .map(|c| c.field.as_str())
        .collect();
    assert_eq!(failed, ["system.locale.generate"]);
    assert_eq!(locale_tree(&t), before);
}

#[test]
fn a_missing_or_damaged_archive_copy_is_handled_from_its_snapshot() {
    for damaged in [false, true] {
        let t = locale_system("exec-locales-copy");
        let sys = Sys::new(&t, "host");
        let before = locale_tree(&t);
        let _ = apply(&t, &sys, LOCALES, Some(Point::BeforeVerify)).unwrap();
        let tx = unfinished(&t);
        let id = tx.transaction_id.to_string();
        let archive = tx
            .effects
            .iter()
            .position(|e| e.object == locale::ARCHIVE)
            .unwrap();
        fs::remove_file(t.abs(&format!(
            "usr/lib/locale/.locale-archive.debtune-{id}-restore"
        )))
        .unwrap();
        if damaged {
            let snapshot = format!("var/lib/debtune/transactions/{id}/snapshots/{archive}.before");
            t.write(&snapshot, b"damaged\n", 0o600);
        }
        let published = t.read("usr/lib/locale/locale-archive");
        let run = recover(&t, &sys, None).unwrap();
        if damaged {
            // Uno dañado no se publica, ni queda su temporal.
            assert_eq!(state(&run), Some(TransactionState::Failed), "{run:?}");
            assert_eq!(t.read("usr/lib/locale/locale-archive"), published);
            assert!(
                !t.names("usr/lib/locale")
                    .iter()
                    .any(|n| n.contains("-undo")),
                "{:?}",
                t.names("usr/lib/locale")
            );
        } else {
            // Se rehace desde el snapshot, sin cargarlo en memoria.
            assert_eq!(state(&run), Some(TransactionState::RolledBack), "{run:?}");
            assert_eq!(locale_tree(&t), before);
        }
    }
}

#[test]
fn without_btime_the_preparation_is_left_and_the_archive_comes_from_its_snapshot() {
    // Las identidades que lee `ARM`: la copia de locale.gen (1), el snapshot del archivo (2), su
    // copia (3), la preparación (4), la copia del archivo en ella (5) y la de locale.conf (6).
    for (n, what) in [(3, "-restore"), (4, "-prep")] {
        let t = locale_system("exec-locales-no-btime");
        let sys = Sys::new(&t, "host");
        let root = t.root();
        let store = Store::open(&root).unwrap();
        let planned = planned(&t, &sys, LOCALES, &[]);
        let mounts = no_mounts();
        let ctx = Ctx {
            root: &root,
            store: &store,
            actions: &sys,
            mounts: &mounts,
            progress: &no_progress,
            lock: None,
        };
        let id = store.next_id().unwrap();
        fault::fail_nth(Op::Btime, n, Errno::ENOSYS);
        let tx = arm(&ctx, id.clone(), &planned).unwrap();
        fault::reset();
        let archive = tx
            .effects
            .iter()
            .position(|e| e.object == locale::ARCHIVE)
            .unwrap();
        assert_eq!(tx.effects[archive].restore_copy.is_none(), n == 3);
        assert_eq!(tx.effects[archive].prep.is_none(), n == 4);
        let before = t.read("usr/lib/locale/locale-archive");
        cut::arm_at(Some(Point::BeforeVerify));
        let _ = execute(&ctx, tx, &planned);
        cut::arm_at(None);
        let run = recover(&t, &sys, None).unwrap();
        assert_eq!(state(&run), Some(TransactionState::RolledBack), "{run:?}");
        assert_eq!(t.read("usr/lib/locale/locale-archive"), before);
        // Lo que no tiene identidad anotada se deja, con su aviso.
        let left = format!(".debtune-{id}{what}");
        assert!(
            run.warnings
                .iter()
                .any(|w| w.contains(&left) && w.contains("not recorded")),
            "{:?}",
            run.warnings
        );
        assert!(
            t.names("usr/lib/locale").iter().any(|e| e.contains(&left)),
            "{:?}",
            t.names("usr/lib/locale")
        );
    }
}

#[test]
fn the_preparation_is_removed_after_a_cut_after_the_final_state_and_from_a_partial() {
    let t = locale_system("exec-locales-final");
    let sys = Sys::new(&t, "host");
    let cut = apply(&t, &sys, LOCALES, Some(Point::AfterFinal)).unwrap();
    assert_eq!(cut.err(), Some(Cut(Point::AfterFinal)));
    let store = Store::open(&t.root()).unwrap();
    let id = store.transactions().unwrap().remove(0);
    assert!(t.exists(&format!("usr/lib/locale/.debtune-{id}-prep")));
    let warnings = clean(&t.root(), &store).unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(t.names("usr/lib/locale"), ["locale-archive"]);

    // Un `.partial` con registro: se retiran su preparación y sus copias.
    let t = locale_system("exec-locales-partial");
    let sys = Sys::new(&t, "host");
    let root = t.root();
    let store = Store::open(&root).unwrap();
    let planned = planned(&t, &sys, LOCALES, &[]);
    let mounts = no_mounts();
    let ctx = Ctx {
        root: &root,
        store: &store,
        actions: &sys,
        mounts: &mounts,
        progress: &no_progress,
        lock: None,
    };
    let before = locale_tree(&t);
    let id = store.next_id().unwrap();
    arm(&ctx, id.clone(), &planned).unwrap();
    fs::rename(
        t.abs(&format!("var/lib/debtune/transactions/{id}")),
        t.abs(&format!("var/lib/debtune/transactions/{id}.partial")),
    )
    .unwrap();
    let warnings = clean(&root, &store).unwrap();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert_eq!(locale_tree(&t), before);
    assert!(t.names("var/lib/debtune/transactions").is_empty());
}

#[test]
fn arm_of_locales_without_space_or_with_a_failed_call_leaves_nothing() {
    let arm_only = |t: &TempRoot, sys: &Sys, fail: Option<(Op, u32)>| {
        let root = t.root();
        let store = Store::open(&root).unwrap();
        let planned = planned(t, sys, LOCALES, &[]);
        let mounts = no_mounts();
        let ctx = Ctx {
            root: &root,
            store: &store,
            actions: sys,
            mounts: &mounts,
            progress: &no_progress,
            lock: None,
        };
        let id = store.next_id().unwrap();
        match fail {
            Some((op, n)) => fault::fail_nth(op, n, Errno::ENOSPC),
            None => fault::reset(),
        }
        let armed = arm(&ctx, id, &planned).map(drop);
        let counts =
            [Op::Create, Op::Write, Op::Fsync, Op::Rename].map(|op| (op, fault::count(op)));
        fault::reset();
        (armed, counts)
    };
    let probe = locale_system("exec-locales-arm-count");
    let (armed, counts) = arm_only(&probe, &Sys::new(&probe, "host"), None);
    armed.unwrap();
    let mut published = 0;
    for (op, n) in counts {
        assert!(n > 0, "{op:?}");
        for k in 1..=n {
            let t = locale_system("exec-locales-arm-fail");
            let sys = Sys::new(&t, "host");
            let before = locale_tree(&t);
            let (armed, _) = arm_only(&t, &sys, Some((op, k)));
            let err = armed.unwrap_err();
            assert!(
                matches!(err, ArmError::NoSpace(_) | ArmError::Failed(_)),
                "{op:?} {k}: {err:?}"
            );
            let store = Store::open(&t.root()).unwrap();
            let unfinished = store.unfinished().unwrap();
            if let Some(tx) = unfinished.first() {
                // El `rename` se hizo y falló el `fsync` de después: la transacción está
                // publicada en `armed`, el error lo dice con su id y `rollback` la cierra sin
                // tocar ningún objeto.
                let id = tx.transaction_id.as_str();
                assert!(
                    matches!(&err, ArmError::Failed(m)
                        if m.contains(&format!("transaction {id} was published"))
                            && m.contains(&format!("debtune rollback {id}"))
                            && !m.contains("cannot publish")),
                    "{op:?} {k}: {err:?}"
                );
                published += 1;
                let run = recover(&t, &sys, None).unwrap();
                assert_eq!(
                    state(&run),
                    Some(TransactionState::RolledBack),
                    "{op:?} {k}"
                );
            } else if matches!(&err, ArmError::Failed(m) if m.contains("cannot publish")) {
                // Quedó en `.partial` con su registro: la limpieza siguiente lo retira todo.
                let warnings = clean(&t.root(), &store).unwrap();
                assert_eq!(warnings.len(), 1, "{op:?} {k}: {warnings:?}");
            } else {
                assert!(
                    t.names("var/lib/debtune/transactions").is_empty(),
                    "{op:?} {k}: {err:?}"
                );
            }
            assert_eq!(locale_tree(&t), before, "{op:?} {k}: {err:?}");
        }
    }
    // Solo el último `fsync`, el de `transactions/` tras el `rename`, la deja publicada.
    assert_eq!(published, 1);
}

/// `ARM` de `LOCALES` sobre `t`, sin ejecutar.
fn arm_locales(t: &TempRoot, sys: &Sys) -> Result<(Transaction, Planned), ArmError> {
    let root = t.root();
    let store = Store::open(&root).unwrap();
    let planned = planned(t, sys, LOCALES, &[]);
    let mounts = no_mounts();
    let ctx = Ctx {
        root: &root,
        store: &store,
        actions: sys,
        mounts: &mounts,
        progress: &no_progress,
        lock: None,
    };
    arm(&ctx, store.next_id().unwrap(), &planned).map(|tx| (tx, planned))
}

/// `execute` de una transacción ya armada.
fn execute_armed(t: &TempRoot, sys: &Sys, tx: Transaction, planned: &Planned) -> Run {
    let root = t.root();
    let store = Store::open(&root).unwrap();
    let mounts = no_mounts();
    let ctx = Ctx {
        root: &root,
        store: &store,
        actions: sys,
        mounts: &mounts,
        progress: &no_progress,
        lock: None,
    };
    execute(&ctx, tx, planned).unwrap()
}

#[test]
fn an_archive_changed_since_the_plan_is_stale_and_leaves_nothing() {
    for absent in [false, true] {
        let t = locale_system("exec-locales-stale");
        if absent {
            fs::remove_file(t.abs("usr/lib/locale/locale-archive")).unwrap();
            t.write(
                "usr/share/i18n/locales/en_US",
                b"LC_CTYPE\ncopy \"i18n\"\nEND LC_CTYPE\n",
                0o644,
            );
        }
        let sys = Sys::new(&t, "host");
        let root = t.root();
        let store = Store::open(&root).unwrap();
        let planned = planned(&t, &sys, LOCALES, &[]);
        // Otro actor cambia el archivo (o lo crea) entre el plan y `ARM`.
        t.write(
            "usr/lib/locale/locale-archive",
            b"en_US.utf8\n# other\n",
            0o644,
        );
        let before = locale_tree(&t);
        let mounts = no_mounts();
        let ctx = Ctx {
            root: &root,
            store: &store,
            actions: &sys,
            mounts: &mounts,
            progress: &no_progress,
            lock: None,
        };
        let err = arm(&ctx, store.next_id().unwrap(), &planned).unwrap_err();
        assert!(matches!(err, ArmError::Stale(_)), "{absent}: {err:?}");
        assert_eq!(locale_tree(&t), before, "{absent}");
        assert!(sys.calls.borrow().is_empty(), "sin compilar nada");
        assert!(t.names("var/lib/debtune/transactions").is_empty());
    }
}

#[test]
fn a_preparation_that_was_replaced_or_changed_is_not_published() {
    for replaced in [false, true] {
        let t = locale_system("exec-locales-prep-changed");
        let sys = Sys::new(&t, "host");
        let before = locale_tree(&t);
        let (tx, planned) = arm_locales(&t, &sys).unwrap();
        let prep = format!("usr/lib/locale/.debtune-{}-prep", tx.transaction_id);
        let archive = format!("{prep}/usr/lib/locale/locale-archive");
        if replaced {
            // Otro directorio con el mismo nombre y el mismo contenido: no es el que se creó.
            let bytes = t.read(&archive);
            std::thread::sleep(std::time::Duration::from_millis(20));
            fs::remove_dir_all(t.abs(&prep)).unwrap();
            for d in ["", "/usr", "/usr/lib", "/usr/lib/locale"] {
                t.mkdir_mode(&format!("{prep}{d}"), 0o700);
            }
            t.write(&archive, &bytes, 0o644);
        } else {
            let mut bytes = t.read(&archive);
            bytes.extend_from_slice(b"# foreign\n");
            t.write(&archive, &bytes, 0o644);
        }
        let run = execute_armed(&t, &sys, tx, &planned);
        assert_eq!(state(&run), Some(TransactionState::RolledBack), "{run:?}");
        assert_eq!(t.read("usr/lib/locale/locale-archive"), b"en_US.utf8\n");
        if replaced {
            // La ajena se deja, con su aviso.
            assert!(
                run.warnings
                    .iter()
                    .any(|w| w.contains("-prep") && w.contains("not provably")),
                "{:?}",
                run.warnings
            );
            assert!(t.exists(&prep));
        } else {
            assert_eq!(locale_tree(&t), before);
        }
    }
}

#[test]
fn a_locale_that_is_no_longer_active_at_verify_fails_both_checks() {
    let t = locale_system("exec-locales-verify");
    let sys = Sys::new(&t, "host");
    let before = locale_tree(&t);
    let root = t.root();
    let store = Store::open(&root).unwrap();
    let planned = planned(&t, &sys, LOCALES, &[]);
    let mounts = no_mounts();
    // Otro actor vuelve a comentar de_DE en locale.gen justo antes de verificar.
    let locale_gen = t.abs("etc/locale.gen");
    let progress = move |p: Progress<'_>| {
        if p == Progress::Verifying {
            fs::write(&locale_gen, b"# de_DE.UTF-8 UTF-8\nen_US.UTF-8 UTF-8\n").unwrap();
        }
    };
    let ctx = Ctx {
        root: &root,
        store: &store,
        actions: &sys,
        mounts: &mounts,
        progress: &progress,
        lock: None,
    };
    let tx = arm(&ctx, store.next_id().unwrap(), &planned).unwrap();
    let run = execute(&ctx, tx, &planned).unwrap();
    assert_eq!(state(&run), Some(TransactionState::RolledBack), "{run:?}");
    let failed: Vec<&str> = run
        .transaction
        .outcome
        .as_ref()
        .unwrap()
        .checks
        .iter()
        .filter(|c| c.result == CheckResult::Failed)
        .map(|c| c.field.as_str())
        .collect();
    assert_eq!(failed, ["system.locale.generate", "system.locale.default"]);
    assert_eq!(locale_tree(&t), before);
}
