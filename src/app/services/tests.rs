//! Pruebas de las acciones de `services` (plan de P4, P4-4) con el estado real en un árbol
//! temporal y un systemd falso: lo que da `show`, la cola de jobs y lo que hace cada orden.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use super::*;
use crate::adapters::hostname::tests::no_mounts;
use crate::app::apply::rollback_at;
use crate::executor::tests::Sys;
use crate::fsops::tests::TempRoot;
use crate::model::TargetKind;

/// Lo que hace una orden de `systemctl` en el systemd falso: cómo acaba, cómo quedan las unidades
/// y la cola, y cómo quedan tras la espera de `SETTLE`.
struct Step {
    run: UnitRun,
    set: Vec<Unit>,
    jobs: Vec<&'static str>,
    later: Vec<Unit>,
    /// Las que `show` ya no puede leer tras la espera.
    hide: Vec<&'static str>,
    /// Los jobs que hay tras la espera.
    later_jobs: Vec<&'static str>,
}

impl Step {
    fn ok(set: Vec<Unit>) -> Self {
        Step {
            run: UnitRun::Exit {
                code: 0,
                stderr: String::new(),
            },
            set,
            jobs: Vec::new(),
            later: Vec::new(),
            hide: Vec::new(),
            later_jobs: Vec::new(),
        }
    }
}

struct Fake {
    units: RefCell<BTreeMap<String, Unit>>,
    jobs: RefCell<BTreeSet<String>>,
    pending: Vec<String>,
    files: BTreeMap<String, String>,
    dir: RefCell<BTreeMap<String, Entry>>,
    session: SessionFacts,
    steps: RefCell<Vec<Step>>,
    later: RefCell<Vec<Unit>>,
    hide: RefCell<Vec<&'static str>>,
    hidden: RefCell<BTreeSet<String>>,
    later_jobs: RefCell<Vec<&'static str>>,
    /// Un enlace que otro pone mientras DebTune cambia los suyos.
    intruder: RefCell<Option<(String, String)>>,
    calls: RefCell<Vec<String>>,
    now: Cell<u64>,
    boot: RefCell<String>,
    alive: Cell<bool>,
    register: Cell<bool>,
    fail_link: Cell<bool>,
    /// El enlace se cambia y después falla (el `fsync` del directorio).
    link_unsynced: Cell<bool>,
    /// Tras ese fallo, el directorio no se puede leer.
    blind: Cell<bool>,
    dark: Cell<bool>,
    /// Lo que pasa entre el arranque del lanzador y el `go`.
    spawn_delay: Cell<u64>,
}

const BOOT: &str = "b0b0b0b0-0000-4000-8000-000000000000";

impl Fake {
    fn new(units: Vec<Unit>) -> Self {
        let fake = Fake {
            units: RefCell::new(BTreeMap::new()),
            jobs: RefCell::new(BTreeSet::new()),
            pending: Vec::new(),
            files: BTreeMap::new(),
            dir: RefCell::new(BTreeMap::new()),
            session: SessionFacts::Ssh {
                server: Some("ssh.service".to_owned()),
                known_interface: true,
                tunnels: Vec::new(),
            },
            steps: RefCell::new(Vec::new()),
            later: RefCell::new(Vec::new()),
            hide: RefCell::new(Vec::new()),
            hidden: RefCell::new(BTreeSet::new()),
            later_jobs: RefCell::new(Vec::new()),
            intruder: RefCell::new(None),
            calls: RefCell::new(Vec::new()),
            now: Cell::new(1_000_000),
            boot: RefCell::new(BOOT.to_owned()),
            alive: Cell::new(false),
            register: Cell::new(true),
            fail_link: Cell::new(false),
            link_unsynced: Cell::new(false),
            blind: Cell::new(false),
            dark: Cell::new(false),
            spawn_delay: Cell::new(0),
        };
        fake.set(units);
        fake
    }

    fn set(&self, units: Vec<Unit>) {
        let mut map = self.units.borrow_mut();
        for u in units {
            for n in u.names.iter().chain(std::iter::once(&u.id)) {
                map.insert(n.clone(), u.clone());
            }
        }
    }

    fn step(&self, step: Step) {
        self.steps.borrow_mut().push(step);
    }

    fn calls(&self) -> Vec<String> {
        self.calls.borrow().clone()
    }
}

impl System for Fake {
    fn show(&self, names: &[String]) -> Result<Vec<Unit>, String> {
        if let Some(n) = names.iter().find(|n| self.hidden.borrow().contains(*n)) {
            return Err(format!("cannot read {n}"));
        }
        let units = self.units.borrow();
        names
            .iter()
            .map(|n| units.get(n).cloned().ok_or_else(|| format!("no unit {n}")))
            .collect()
    }
    fn pending_reload(&self) -> Result<Vec<String>, String> {
        Ok(self.pending.clone())
    }
    fn jobs(&self) -> Result<BTreeSet<String>, String> {
        Ok(self.jobs.borrow().clone())
    }
    fn unit_file(&self, path: &str) -> Result<String, String> {
        self.files
            .get(path)
            .cloned()
            .ok_or_else(|| format!("cannot read {path}"))
    }
    fn unit_dir(&self) -> Result<BTreeMap<String, Entry>, String> {
        if self.dark.get() {
            return Err("EIO".to_owned());
        }
        Ok(self.dir.borrow().clone())
    }
    fn session(&self) -> SessionFacts {
        self.session.clone()
    }
    fn systemctl(
        &self,
        args: &[&str],
        _limit: Duration,
        register: &mut dyn FnMut(Client) -> Result<(), String>,
    ) -> UnitRun {
        self.now.set(self.now.get() + self.spawn_delay.get());
        if !self.register.get()
            || register(Client {
                pid: 4242,
                starttime: 7,
            })
            .is_err()
        {
            return UnitRun::Spawn {
                error: "it was not run".to_owned(),
            };
        }
        self.calls.borrow_mut().push(args.join(" "));
        let step = self.steps.borrow_mut().remove(0);
        self.now.set(self.now.get() + 100);
        self.set(step.set);
        *self.jobs.borrow_mut() = step.jobs.iter().map(|j| (*j).to_owned()).collect();
        *self.later.borrow_mut() = step.later;
        *self.hide.borrow_mut() = step.hide;
        *self.later_jobs.borrow_mut() = step.later_jobs;
        step.run
    }
    fn link(&self, change: &LinkChange) -> Result<(), String> {
        if self.fail_link.get() {
            return Err(format!("{} exists", change.path));
        }
        let mut dir = self.dir.borrow_mut();
        if let Some((path, target)) = self.intruder.borrow_mut().take() {
            dir.insert(path, Entry::Link(target));
        }
        self.calls.borrow_mut().push(format!(
            "{} {}",
            if change.create { "ln" } else { "rm" },
            change.path
        ));
        if change.create {
            // Como `LiveSystem::link`: retira el temporal de un intento cortado.
            if let Some((d, name)) = change.path.rsplit_once('/') {
                dir.remove(&format!("{d}/.{name}.debtune-debtune"));
            }
            if dir.contains_key(&change.path) {
                return Err(format!("{} exists", change.path));
            }
            dir.insert(change.path.clone(), Entry::Link(change.target.clone()));
        } else if dir.remove(&change.path).is_none() {
            return Err(format!("{} is gone", change.path));
        }
        if self.link_unsynced.get() {
            self.dark.set(self.blind.get());
            return Err("cannot sync /etc/systemd/system: EIO".to_owned());
        }
        Ok(())
    }
    fn now_us(&self) -> u64 {
        self.now.get()
    }
    fn boot_id(&self) -> Result<String, String> {
        Ok(self.boot.borrow().clone())
    }
    fn alive(&self, _client: &Client) -> bool {
        self.alive.get()
    }
    fn sleep(&self, _time: Duration) {
        let later: Vec<Unit> = self.later.borrow_mut().drain(..).collect();
        self.set(later);
        let hide: Vec<String> = self
            .hide
            .borrow_mut()
            .drain(..)
            .map(str::to_owned)
            .collect();
        self.hidden.borrow_mut().extend(hide);
        let jobs: Vec<String> = self
            .later_jobs
            .borrow_mut()
            .drain(..)
            .map(str::to_owned)
            .collect();
        self.jobs.borrow_mut().extend(jobs);
    }
}

fn unit(id: &str, active: &str) -> Unit {
    Unit {
        id: id.to_owned(),
        names: vec![id.to_owned()],
        load_state: "loaded".to_owned(),
        active_state: active.to_owned(),
        sub_state: if active == "active" {
            "running"
        } else {
            "dead"
        }
        .to_owned(),
        unit_file_state: "disabled".to_owned(),
        kind: "simple".to_owned(),
        can_start: true,
        can_stop: true,
        can_reload: true,
        fragment_path: format!("/usr/lib/systemd/system/{id}"),
        invocation_id: if active == "active" {
            "i0".to_owned()
        } else {
            String::new()
        },
        ..Unit::default()
    }
}

/// `unit` arrancada después de `t0` con la invocación `inv`.
fn running(id: &str, inv: &str, t0: u64) -> Unit {
    let mut u = unit(id, "active");
    u.invocation_id = inv.to_owned();
    u.inactive_exit_us = t0 + 10;
    u.active_enter_us = t0 + 20;
    u
}

fn target() -> Target {
    Target {
        kind: TargetKind::Live,
        root: "/".into(),
    }
}

fn tree(name: &str) -> TempRoot {
    let t = TempRoot::new(name);
    t.mkdir_mode("run", 0o755);
    t.mkdir_mode("var/lib", 0o755);
    t
}

/// Una sesión abierta y autorizada sobre `t`, como la deja `open_at` sin el preflight de las
/// otras órdenes.
fn session(t: &TempRoot, sys: &Fake, action: ServiceAction, name: &str) -> ServiceSession {
    let root = t.root();
    let lock = lock::acquire(&root).unwrap();
    let store = Store::open(&root).unwrap();
    let plan = services_plan(sys, target(), action, name).unwrap();
    assert_eq!(plan.status, PlanStatus::Planned, "{:?}", plan.blocked);
    let id = store.next_id().unwrap();
    ServiceSession {
        store,
        _lock: lock,
        plan,
        id,
        shown: Instant::now(),
    }
}

fn stored(t: &TempRoot, id: &str) -> Transaction {
    Store::open(&t.root())
        .unwrap()
        .load(&TransactionId::parse(id).unwrap())
        .unwrap()
}

#[test]
fn a_plan_says_what_it_reaches_and_its_id_follows_what_was_read() {
    let mut cups = unit("cups.service", "active");
    cups.relations.insert(
        "RequiredBy".to_owned(),
        vec!["cups-browsed.service".to_owned()],
    );
    let mut alias = cups.clone();
    alias.names.push("printing.service".to_owned());
    let sys = Fake::new(vec![alias, unit("cups-browsed.service", "active")]);
    let plan = services_plan(&sys, target(), ServiceAction::Stop, "printing").unwrap();
    assert_eq!(plan.status, PlanStatus::Planned);
    assert_eq!(plan.unit, "cups.service");
    assert_eq!(plan.requested.as_deref(), Some("printing.service"));
    assert_eq!(plan.also_stops, ["cups-browsed.service"]);
    assert_eq!(plan.expected, "inactive");
    assert_eq!(plan.reversibility, Reversibility::Irreversible);
    assert_eq!(plan.session, "ssh (ssh.service)");
    let again = services_plan(&sys, target(), ServiceAction::Stop, "printing").unwrap();
    assert_eq!(again.plan_id, plan.plan_id, "the same reading, the same id");
    // Otra invocación de lo que arrastra cambia el plan.
    let mut browsed = unit("cups-browsed.service", "active");
    browsed.invocation_id = "i9".to_owned();
    sys.set(vec![browsed]);
    let changed = services_plan(&sys, target(), ServiceAction::Stop, "cups").unwrap();
    assert_ne!(changed.plan_id, plan.plan_id);
    let json = serde_json::to_value(&plan).unwrap();
    assert!(json.get("record").is_none(), "{json}");
    let bad = services_plan(&sys, target(), ServiceAction::Stop, "x.socket").unwrap_err();
    assert_eq!(bad.error.code, Some(ErrorCode::Unsupported));
    let missing = services_plan(&sys, target(), ServiceAction::Stop, "gone").unwrap_err();
    assert!(missing.error.message.contains("cannot read gone.service"));
}

#[test]
fn what_each_reached_unit_goes_through_is_part_of_the_plan_id() {
    // `side` está en lo que arrastra en los dos planes: primero solo se recarga; después, además,
    // el `OnFailure=` la para por `Conflicts=`.
    let mut ok = unit("ok.service", "active");
    ok.relations.insert(
        "PropagatesReloadTo".to_owned(),
        vec!["side.service".to_owned()],
    );
    ok.relations
        .insert("OnFailure".to_owned(), vec!["hook.service".to_owned()]);
    let sys = Fake::new(vec![
        ok,
        unit("side.service", "active"),
        unit("hook.service", "inactive"),
    ]);
    let first = services_plan(&sys, target(), ServiceAction::Reload, "ok").unwrap();
    assert!(first.also_stops.is_empty());
    let mut hook = unit("hook.service", "inactive");
    hook.relations
        .insert("Conflicts".to_owned(), vec!["side.service".to_owned()]);
    sys.set(vec![hook]);
    let second = services_plan(&sys, target(), ServiceAction::Reload, "ok").unwrap();
    assert_eq!(second.also_stops, ["side.service"]);
    assert_ne!(second.plan_id, first.plan_id);
}

#[test]
fn start_is_launched_through_the_gate_and_committed_when_it_stays() {
    let t = tree("svc-start");
    let sys = Fake::new(vec![unit("ok.service", "inactive")]);
    let s = session(&t, &sys, ServiceAction::Start, "ok");
    let t0 = sys.now.get();
    sys.step(Step::ok(vec![running("ok.service", "i1", t0)]));
    let id = s.transaction_id().to_owned();
    let result = s.execute_with(&sys, target()).unwrap();
    assert_eq!(
        result.state,
        Some(TransactionState::Committed),
        "{result:?}"
    );
    assert_eq!(
        sys.calls(),
        ["--no-ask-password --job-mode=fail start -- ok.service"]
    );
    let tx = stored(&t, &id);
    assert_eq!(tx.state(), Some(TransactionState::Committed));
    let record = tx.service.unwrap();
    assert_eq!(
        record.client,
        Some(Client {
            pid: 4242,
            starttime: 7
        })
    );
    assert_eq!(record.sent_at_us, Some(t0));
    assert_eq!(record.boot_id, BOOT);
    assert_eq!(record.after.unwrap().invocation_id, "i1");
}

#[test]
fn what_cannot_be_read_after_the_command_leaves_it_unverified() {
    // El rechazo de systemd sería `failed`, pero sin leer lo que arrastra no hay pruebas.
    let t = tree("svc-unread-reach");
    let mut ok = unit("ok.service", "inactive");
    ok.relations
        .insert("Wants".to_owned(), vec!["helper.service".to_owned()]);
    let sys = Fake::new(vec![ok, unit("helper.service", "inactive")]);
    let s = session(&t, &sys, ServiceAction::Start, "ok");
    assert_eq!(s.plan().also_starts, ["helper.service"]);
    sys.step(Step {
        run: ran_refused(),
        hide: vec!["helper.service"],
        ..Step::ok(vec![])
    });
    let result = s.execute_with(&sys, target()).unwrap();
    assert_eq!(
        result.state,
        Some(TransactionState::Unverified),
        "{result:?}"
    );
    assert!(result.note.unwrap().contains("cannot read what it reaches"));
    // Ni sin la segunda lectura de `start`.
    let t = tree("svc-unread-settled");
    let sys = Fake::new(vec![unit("ok.service", "inactive")]);
    let s = session(&t, &sys, ServiceAction::Start, "ok");
    let t0 = sys.now.get();
    sys.step(Step {
        hide: vec!["ok.service"],
        ..Step::ok(vec![running("ok.service", "i1", t0)])
    });
    let result = s.execute_with(&sys, target()).unwrap();
    assert_eq!(
        result.state,
        Some(TransactionState::Unverified),
        "{result:?}"
    );
    assert!(
        result
            .note
            .unwrap()
            .contains("cannot read ok.service again")
    );
}

/// El rechazo de `RefuseManualStart`, antes de cualquier job (spike de P4-4, punto 2).
fn ran_refused() -> UnitRun {
    UnitRun::Exit {
        code: 4,
        stderr: "Operation refused, unit ok.service may be requested by dependency only".to_owned(),
    }
}

#[test]
fn an_activation_begun_before_the_go_is_not_the_commands() {
    // `t0` se toma justo antes del `go`: lo que empezó mientras se lanzaba no es de la orden.
    let t = tree("svc-t0");
    let sys = Fake::new(vec![unit("ok.service", "inactive")]);
    let s = session(&t, &sys, ServiceAction::Start, "ok");
    let launched = sys.now.get();
    sys.spawn_delay.set(50);
    sys.step(Step::ok(vec![running("ok.service", "i1", launched)]));
    let result = s.execute_with(&sys, target()).unwrap();
    assert_eq!(
        result.state,
        Some(TransactionState::Unverified),
        "{result:?}"
    );
    assert!(result.note.unwrap().contains("already starting or running"));
}

#[test]
fn a_job_queued_while_checking_keeps_the_target_reserved() {
    // El servicio falla en la espera y su `OnFailure=` encola un job: no hay final todavía.
    let t = tree("svc-late-job");
    let mut ok = unit("ok.service", "inactive");
    ok.relations
        .insert("OnFailure".to_owned(), vec!["alarm.service".to_owned()]);
    let sys = Fake::new(vec![ok, unit("alarm.service", "inactive")]);
    let s = session(&t, &sys, ServiceAction::Start, "ok");
    let id = s.transaction_id().to_owned();
    let t0 = sys.now.get();
    let mut dead = running("ok.service", "i1", t0);
    dead.active_state = "failed".to_owned();
    sys.step(Step {
        later: vec![dead],
        later_jobs: vec!["alarm.service"],
        ..Step::ok(vec![running("ok.service", "i1", t0)])
    });
    let result = s.execute_with(&sys, target()).unwrap();
    assert_eq!(result.state, None, "{result:?}");
    let tx = stored(&t, &id);
    assert!(!tx.is_final() && tx.service.unwrap().waiting);
}

#[test]
fn a_final_state_that_was_not_saved_is_unknown() {
    let t = tree("svc-unsaved");
    let sys = Fake::new(vec![unit("ok.service", "inactive")]);
    let s = session(&t, &sys, ServiceAction::Start, "ok");
    let id = s.transaction_id().to_owned();
    let t0 = sys.now.get();
    sys.step(Step::ok(vec![running("ok.service", "i1", t0)]));
    s.execute_with(&sys, target()).unwrap();
    // `transition` deja el final en memoria aunque no lo guarde.
    let tx = stored(&t, &id);
    assert_eq!(tx.state(), Some(TransactionState::Committed));
    let s = session(&t, &sys, ServiceAction::Stop, "ok");
    let plan = s.plan().clone();
    let result = s.result(&plan, &tx, Err("cannot save transaction: EIO".to_owned()));
    assert_eq!(result.state, Some(TransactionState::Unknown));
    assert!(result.note.unwrap().contains("cannot save"));
}

#[test]
fn a_wait_that_was_not_saved_is_unknown_and_says_why() {
    let t = tree("svc-wait-unsaved");
    let mut ok = unit("ok.service", "inactive");
    ok.relations
        .insert("OnFailure".to_owned(), vec!["alarm.service".to_owned()]);
    let sys = Fake::new(vec![ok, unit("alarm.service", "inactive")]);
    let s = session(&t, &sys, ServiceAction::Start, "ok");
    let id = s.transaction_id().to_owned();
    let t0 = sys.now.get();
    let mut dead = running("ok.service", "i1", t0);
    dead.active_state = "failed".to_owned();
    sys.step(Step {
        later: vec![dead],
        later_jobs: vec!["alarm.service"],
        ..Step::ok(vec![running("ok.service", "i1", t0)])
    });
    s.execute_with(&sys, target()).unwrap();
    // La marca de espera en memoria, como la deja `act` cuando falla su guardado.
    let tx = stored(&t, &id);
    assert!(tx.service.as_ref().unwrap().waiting);
    sys.set(vec![unit("ok.service", "inactive")]);
    sys.jobs.borrow_mut().clear();
    let s = session(&t, &sys, ServiceAction::Start, "ok");
    let plan = s.plan().clone();
    let result = s.result(&plan, &tx, Err("cannot save transaction: EIO".to_owned()));
    assert_eq!(result.state, Some(TransactionState::Unknown), "{result:?}");
    let note = result.note.unwrap();
    assert!(
        note.contains("stays open and reserves the target")
            && note.contains("cannot save transaction: EIO"),
        "{note}"
    );
}

#[test]
fn a_service_that_dies_or_loops_after_starting_is_partial() {
    let t = tree("svc-dies");
    let sys = Fake::new(vec![unit("ok.service", "inactive")]);
    let s = session(&t, &sys, ServiceAction::Start, "ok");
    let t0 = sys.now.get();
    let mut dead = running("ok.service", "i1", t0);
    dead.active_state = "failed".to_owned();
    sys.step(Step {
        later: vec![dead],
        ..Step::ok(vec![running("ok.service", "i1", t0)])
    });
    let result = s.execute_with(&sys, target()).unwrap();
    assert_eq!(result.state, Some(TransactionState::Partial), "{result:?}");
    assert_eq!(
        result.after.unwrap().active_state,
        "failed",
        "the last reading is kept"
    );
}

#[test]
fn a_deadline_without_jobs_waits_without_claiming_a_job_runs() {
    let t = tree("svc-deadline-no-jobs");
    let sys = Fake::new(vec![unit("ok.service", "inactive")]);
    let s = session(&t, &sys, ServiceAction::Start, "ok");
    sys.step(Step {
        run: UnitRun::Deadline,
        ..Step::ok(vec![])
    });
    let id = s.transaction_id().to_owned();
    let result = s.execute_with(&sys, target()).unwrap();
    assert_eq!(result.state, None, "{result:?}");
    let note = result.note.unwrap();
    assert!(
        note.contains("showed no job") && !note.contains("still runs"),
        "{note}"
    );
    assert!(stored(&t, &id).service.unwrap().waiting);
}

#[test]
fn a_job_still_queued_leaves_the_target_reserved_until_reconcile_sees_it_end() {
    let t = tree("svc-waiting");
    let sys = Fake::new(vec![unit("ok.service", "inactive")]);
    let s = session(&t, &sys, ServiceAction::Start, "ok");
    sys.step(Step {
        run: UnitRun::Deadline,
        jobs: vec!["ok.service"],
        ..Step::ok(vec![])
    });
    let id = s.transaction_id().to_owned();
    let result = s.execute_with(&sys, target()).unwrap();
    assert_eq!(result.state, None, "no final state while the job runs");
    let note = result.note.unwrap();
    assert!(
        note.contains("stays open") && note.contains("systemd still has jobs for ok.service"),
        "{note}"
    );
    let store = Store::open(&t.root()).unwrap();
    let tx = stored(&t, &id);
    assert!(!tx.is_final());
    assert!(tx.service.as_ref().unwrap().waiting);
    let err = reconcile(&store, &sys).unwrap_err();
    assert_eq!(err.error.code, Some(ErrorCode::TargetLocked));
    assert!(
        err.error.message.contains("jobs for ok.service"),
        "{}",
        err.error.message
    );
    // `rollback` no la cierra: DebTune no deshace servicios.
    let e = rollback_at(t.root(), &Sys::new(&t, "old"), no_mounts(), &id).unwrap_err();
    assert_eq!(e.error.code, Some(ErrorCode::Unsupported));
    assert!(
        e.error.message.contains("does not undo"),
        "{}",
        e.error.message
    );
    assert!(!stored(&t, &id).is_final());
    // El job acaba: se cierra sin actuar.
    sys.jobs.borrow_mut().clear();
    sys.set(vec![running("ok.service", "i1", 0)]);
    reconcile(&store, &sys).unwrap();
    let tx = stored(&t, &id);
    assert_eq!(tx.state(), Some(TransactionState::Unverified));
    assert!(
        tx.outcome
            .unwrap()
            .error
            .unwrap()
            .contains("it was not checked")
    );
}

#[test]
fn reconcile_keeps_the_reservation_while_the_client_lives_and_ends_with_another_boot() {
    let t = tree("svc-reconcile");
    let sys = Fake::new(vec![unit("ok.service", "inactive")]);
    let s = session(&t, &sys, ServiceAction::Start, "ok");
    // DebTune murió con la orden en marcha: la transacción quedó en `acting`.
    sys.register.set(false);
    sys.step(Step::ok(vec![]));
    let id = s.transaction_id().to_owned();
    let _ = s.execute_with(&sys, target()).unwrap();
    let store = Store::open(&t.root()).unwrap();
    let mut tx = stored(&t, &id);
    {
        let r = tx.service.as_mut().unwrap();
        r.phase = ServicePhase::Acting;
        r.client = Some(Client {
            pid: 4242,
            starttime: 7,
        });
    }
    store
        .transition(&mut tx, TransactionState::Applying)
        .unwrap();
    sys.alive.set(true);
    let err = reconcile(&store, &sys).unwrap_err();
    assert!(
        err.error.message.contains("systemctl still runs"),
        "{}",
        err.error.message
    );
    // Otro arranque: nada suyo puede seguir.
    *sys.boot.borrow_mut() = "another".to_owned();
    sys.jobs.borrow_mut().insert("ok.service".to_owned());
    reconcile(&store, &sys).unwrap();
    let tx = stored(&t, &id);
    assert_eq!(tx.state(), Some(TransactionState::Unverified));
    assert!(
        tx.outcome
            .unwrap()
            .error
            .unwrap()
            .contains("may not have finished")
    );
}

#[test]
fn a_client_that_cannot_be_registered_sends_nothing() {
    let t = tree("svc-register");
    let sys = Fake::new(vec![unit("ok.service", "active")]);
    let s = session(&t, &sys, ServiceAction::Stop, "ok");
    sys.register.set(false);
    let result = s.execute_with(&sys, target()).unwrap();
    assert!(sys.calls().is_empty(), "systemctl did not run");
    assert_eq!(result.state, Some(TransactionState::Failed), "{result:?}");
}

#[test]
fn what_changed_since_the_plan_or_its_age_makes_it_stale() {
    let t = tree("svc-stale");
    let sys = Fake::new(vec![unit("ok.service", "active")]);
    let s = session(&t, &sys, ServiceAction::Stop, "ok");
    let mut other = unit("ok.service", "active");
    other.invocation_id = "i7".to_owned();
    sys.set(vec![other]);
    let err = s.execute_with(&sys, target()).unwrap_err();
    assert_eq!(err.error.code, Some(ErrorCode::PlanStale));
    assert!(sys.calls().is_empty());
    let t = tree("svc-ttl");
    let sys = Fake::new(vec![unit("ok.service", "active")]);
    let mut s = session(&t, &sys, ServiceAction::Stop, "ok");
    s.shown = Instant::now() - PLAN_TTL - Duration::from_secs(1);
    let err = s.execute_with(&sys, target()).unwrap_err();
    assert_eq!(err.error.code, Some(ErrorCode::PlanStale));
    assert!(err.error.message.contains("expired"));
}

fn installable(sys: &mut Fake) {
    sys.files.insert(
        "/usr/lib/systemd/system/ok.service".to_owned(),
        "[Service]\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target\n".to_owned(),
    );
}

const WANTS: &str = "/etc/systemd/system/multi-user.target.wants/ok.service";

#[test]
fn enable_creates_the_planned_links_reloads_and_checks() {
    let t = tree("svc-enable");
    let mut sys = Fake::new(vec![unit("ok.service", "inactive")]);
    installable(&mut sys);
    let s = session(&t, &sys, ServiceAction::Enable, "ok");
    assert_eq!(s.plan().links.len(), 1);
    assert!(s.plan().reloads_systemd);
    let mut enabled = unit("ok.service", "inactive");
    enabled.unit_file_state = "enabled".to_owned();
    sys.step(Step::ok(vec![enabled]));
    let result = s.execute_with(&sys, target()).unwrap();
    assert_eq!(
        result.state,
        Some(TransactionState::Committed),
        "{result:?}"
    );
    assert_eq!(
        sys.calls(),
        [format!("ln {WANTS}"), "daemon-reload".to_owned()]
    );
    assert_eq!(result.links.len(), 1);
}

#[test]
fn a_link_taken_since_the_plan_makes_enable_stale() {
    let t = tree("svc-enable-taken");
    let mut sys = Fake::new(vec![unit("ok.service", "inactive")]);
    installable(&mut sys);
    let s = session(&t, &sys, ServiceAction::Enable, "ok");
    sys.dir
        .borrow_mut()
        .insert(WANTS.to_owned(), Entry::Link("/elsewhere".to_owned()));
    let err = s.execute_with(&sys, target()).unwrap_err();
    assert_eq!(err.error.code, Some(ErrorCode::PlanStale));
    assert!(sys.calls().is_empty(), "nothing written, no reload");
}

#[test]
fn a_link_that_cannot_be_made_fails_enable_without_the_reload() {
    let t = tree("svc-enable-fails");
    let mut sys = Fake::new(vec![unit("ok.service", "inactive")]);
    installable(&mut sys);
    let s = session(&t, &sys, ServiceAction::Enable, "ok");
    sys.fail_link.set(true);
    let result = s.execute_with(&sys, target()).unwrap();
    assert_eq!(result.state, Some(TransactionState::Failed), "{result:?}");
    let note = result.note.unwrap();
    assert!(
        note.contains("no link was changed") && note.contains(&format!("{WANTS} exists")),
        "{note}"
    );
    assert!(!sys.calls().iter().any(|c| c == "daemon-reload"));
}

#[test]
fn another_link_made_meanwhile_is_not_committed() {
    let t = tree("svc-enable-intruder");
    let mut sys = Fake::new(vec![unit("ok.service", "inactive")]);
    installable(&mut sys);
    let s = session(&t, &sys, ServiceAction::Enable, "ok");
    *sys.intruder.borrow_mut() = Some((
        "/etc/systemd/system/graphical.target.wants/ok.service".to_owned(),
        "/usr/lib/systemd/system/ok.service".to_owned(),
    ));
    let mut enabled = unit("ok.service", "inactive");
    enabled.unit_file_state = "enabled".to_owned();
    sys.step(Step::ok(vec![enabled]));
    let result = s.execute_with(&sys, target()).unwrap();
    assert_eq!(result.state, Some(TransactionState::Partial), "{result:?}");
    assert!(
        result
            .note
            .unwrap()
            .contains("the links are not the ones planned")
    );
}

#[test]
fn enable_again_after_a_cut_one_is_committed() {
    // El temporal que dejó el intento cortado se retira: no es un cambio de enlaces.
    let t = tree("svc-enable-retry");
    let mut sys = Fake::new(vec![unit("ok.service", "inactive")]);
    installable(&mut sys);
    sys.dir.borrow_mut().insert(
        "/etc/systemd/system/multi-user.target.wants/.ok.service.debtune-debtune".to_owned(),
        Entry::Link("/usr/lib/systemd/system/ok.service".to_owned()),
    );
    let s = session(&t, &sys, ServiceAction::Enable, "ok");
    let mut enabled = unit("ok.service", "inactive");
    enabled.unit_file_state = "enabled".to_owned();
    sys.step(Step::ok(vec![enabled]));
    let result = s.execute_with(&sys, target()).unwrap();
    assert_eq!(
        result.state,
        Some(TransactionState::Committed),
        "{result:?}"
    );
}

#[test]
fn a_link_made_before_its_error_counts_as_made() {
    // El enlace queda y falla el `fsync`: no es `failed`, y la nota dice cómo quitarlo.
    let t = tree("svc-enable-unsynced");
    let mut sys = Fake::new(vec![unit("ok.service", "inactive")]);
    installable(&mut sys);
    let s = session(&t, &sys, ServiceAction::Enable, "ok");
    let id = s.transaction_id().to_owned();
    sys.link_unsynced.set(true);
    let result = s.execute_with(&sys, target()).unwrap();
    assert_eq!(result.state, Some(TransactionState::Partial), "{result:?}");
    let note = result.note.unwrap();
    assert!(
        note.contains("cannot sync") && note.contains(&format!("rm {WANTS}")),
        "{note}"
    );
    assert!(!sys.calls().iter().any(|c| c == "daemon-reload"));
    assert_eq!(stored(&t, &id).service.unwrap().links_done.len(), 1);
    // Sin poder mirar el directorio tras el error, no se sabe qué cambió.
    let t = tree("svc-enable-blind");
    let mut sys = Fake::new(vec![unit("ok.service", "inactive")]);
    installable(&mut sys);
    let s = session(&t, &sys, ServiceAction::Enable, "ok");
    sys.link_unsynced.set(true);
    sys.blind.set(true);
    let result = s.execute_with(&sys, target()).unwrap();
    assert_eq!(
        result.state,
        Some(TransactionState::Unverified),
        "{result:?}"
    );
    assert!(result.note.unwrap().contains("cannot tell what changed"));
}

#[test]
fn a_temporary_left_by_a_cut_enable_does_not_block_the_next() {
    let t = tree("svc-link-temp");
    let wants = "etc/systemd/system/multi-user.target.wants";
    t.mkdir_mode(wants, 0o755);
    let leftover = format!("{wants}/.ok.service.debtune-debtune");
    let root = t.root();
    let change = LinkChange {
        create: true,
        path: WANTS.to_owned(),
        target: "/etc/systemd/system/ok.service".to_owned(),
    };
    // Otra cosa con el nombre del temporal no se toca, y bloquea.
    std::os::unix::fs::symlink("/elsewhere", t.abs(&leftover)).unwrap();
    assert!(LiveSystem::bare(&root).link(&change).is_err());
    assert_eq!(
        std::fs::read_link(t.abs(&leftover)).unwrap(),
        Path::new("/elsewhere")
    );
    // El mismo enlace, de un intento cortado, se retira.
    std::fs::remove_file(t.abs(&leftover)).unwrap();
    std::os::unix::fs::symlink(&change.target, t.abs(&leftover)).unwrap();
    LiveSystem::bare(&root).link(&change).unwrap();
    assert_eq!(
        std::fs::read_link(t.abs(&format!("{wants}/ok.service"))).unwrap(),
        Path::new("/etc/systemd/system/ok.service")
    );
    assert!(!t.exists(&leftover));
}

#[test]
fn disable_with_a_hand_made_link_is_blocked() {
    let mut sys = Fake::new(vec![{
        let mut u = unit("ok.service", "active");
        u.unit_file_state = "enabled".to_owned();
        u
    }]);
    installable(&mut sys);
    let link = Entry::Link("/usr/lib/systemd/system/ok.service".to_owned());
    sys.dir.borrow_mut().insert(WANTS.to_owned(), link.clone());
    sys.dir.borrow_mut().insert(
        "/etc/systemd/system/graphical.target.wants/ok.service".to_owned(),
        link,
    );
    let plan = services_plan(&sys, target(), ServiceAction::Disable, "ok").unwrap();
    assert_eq!(plan.status, PlanStatus::Blocked);
    assert!(plan.blocked[0].message.contains("graphical.target.wants"));
}

#[test]
fn access_from_the_console_asks_for_the_unit_name() {
    let mut sys = Fake::new(vec![unit("ssh.service", "active")]);
    let plan = services_plan(&sys, target(), ServiceAction::Restart, "ssh").unwrap();
    assert_eq!(plan.status, PlanStatus::Blocked, "over SSH");
    sys.session = SessionFacts::Console;
    let plan = services_plan(&sys, target(), ServiceAction::Restart, "ssh").unwrap();
    assert_eq!(plan.status, PlanStatus::Planned);
    assert!(plan.confirm_unit);
    assert_eq!(plan.session, "console");
}

#[test]
fn a_service_transaction_reserves_the_other_write_preflights() {
    // `reconcile` sin transacciones de servicios no pregunta nada a systemd.
    let t = tree("svc-none");
    let store = Store::open(&t.root()).unwrap();
    let sys = Fake::new(Vec::new());
    reconcile(&store, &sys).unwrap();
    assert!(sys.calls().is_empty());
}

/// El cliente de `systemctl` va en su propio grupo de procesos: el SIGHUP del terminal que se
/// corta, que llega a todo el grupo de DebTune, no lo mata a medias. Sin `go`, la puerta sale sin
/// ejecutar `systemctl`.
#[test]
fn the_systemctl_client_is_out_of_debtune_s_process_group() {
    use nix::unistd::{Pid, getpgid};
    let mut seen = None;
    let run = gated_systemctl(&["--version"], Duration::from_secs(5), &mut |client| {
        let pid = Pid::from_raw(client.pid);
        seen = Some((pid, getpgid(Some(pid)).map_err(|e| e.to_string())?));
        Err("not authorized in this test".to_owned())
    });
    assert!(matches!(run, UnitRun::Spawn { .. }), "{run:?}");
    let (pid, group) = seen.unwrap();
    assert_eq!(group, pid, "its own group");
    assert_ne!(group, getpgid(None).unwrap());
}
