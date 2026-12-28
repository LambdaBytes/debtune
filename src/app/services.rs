//! `services.plan` y las acciones de `services` (plan de P4, P4-4): una unidad `.service` por
//! transacción, con el plan bajo el bloqueo de DebTune, la autorización en un terminal, la orden a
//! systemd tras una puerta y la comprobación de lo que quedó. Sin vuelta atrás automática.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::io::{Read as _, Write as _};
use std::net::IpAddr;
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::Serialize;

use super::ErrorResponse;
use super::apply::{PLAN_TTL, Screen, error, interactive, lock_error, on_platform, privileged};
use crate::adapters::{Cause, FIXED_PATH};
use crate::executor::services::{self as model, Access, Entry, SessionFacts, Unit};
use crate::fsops::{Dir, Object, Root};
use crate::inventory::Sources;
use crate::lock::{self, LiveLock};
use crate::model::{
    API_VERSION, ErrorCode, NetworkBackend, PlanStatus, Reversibility, Target, TransactionState,
};
use crate::planner::{Risk, digest};
use crate::procfs;
use crate::state::{
    Client, LinkChange, ServiceAction, ServicePhase, ServiceRecord, StateError, Store, Transaction,
    TransactionId, UnitRun, UnitState,
};

const SYSTEMCTL: &str = "/usr/bin/systemctl";
/// La puerta del lanzador (plan de P4-4): `systemctl` solo se ejecuta tras leer `go`, que
/// DebTune escribe después de anotar el proceso. Si DebTune muere antes, lee EOF y no envía nada.
const GATE: &str = r#"IFS= read -r go && [ "$go" = go ] && exec /usr/bin/systemctl "$@""#;
/// El plazo de la orden: más que el `TimeoutStartSec` de 90 s por omisión de systemd.
pub const SERVICE_LIMIT: Duration = Duration::from_secs(150);
/// Lo que se espera a la segunda lectura de `start` y `restart`: un servicio que muere al
/// arrancar ya está `failed` (spike de P4-4, punto 2).
const SETTLE: Duration = Duration::from_secs(3);
/// La etiqueta de los temporales de los enlaces de `enable`.
const TEMP_TAG: &str = "debtune";
/// El plazo de las lecturas de `systemctl show` y `list-jobs`.
const READ_LIMIT: Duration = Duration::from_secs(20);

/// Lo que se lee y se hace en el sistema: `LiveSystem` en el vivo, uno falso en los tests.
pub trait System {
    /// Un bloque de `systemctl show` por nombre, en su orden.
    fn show(&self, names: &[String]) -> Result<Vec<Unit>, String>;
    /// Las unidades cargadas con `NeedDaemonReload=yes`.
    fn pending_reload(&self) -> Result<Vec<String>, String>;
    /// Las unidades con un job en la cola de systemd.
    fn jobs(&self) -> Result<BTreeSet<String>, String>;
    /// Un fichero de unidad o un drop-in, por su ruta absoluta.
    fn unit_file(&self, path: &str) -> Result<String, String>;
    /// Las entradas de `UNIT_DIR` y de sus `*.wants`, `*.requires` y `*.upholds`.
    fn unit_dir(&self) -> Result<BTreeMap<String, Entry>, String>;
    fn session(&self) -> SessionFacts;
    /// `systemctl ARGS` tras la puerta: `register` anota el proceso antes de darle paso; si falla,
    /// no se envía nada.
    fn systemctl(
        &self,
        args: &[&str],
        limit: Duration,
        register: &mut dyn FnMut(Client) -> Result<(), String>,
    ) -> UnitRun;
    /// Crea o quita el enlace de `change`; sin tocar nada si la ruta no está como se espera.
    fn link(&self, change: &LinkChange) -> Result<(), String>;
    /// `CLOCK_MONOTONIC` en µs, el reloj de los `*TimestampMonotonic` de systemd.
    fn now_us(&self) -> u64;
    fn boot_id(&self) -> Result<String, String>;
    /// Si el cliente anotado sigue vivo.
    fn alive(&self, client: &Client) -> bool;
    fn sleep(&self, time: Duration);
}

/// El plan de una acción, `services.plan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ServicePlan {
    pub api_version: u32,
    pub target: Target,
    pub action: ServiceAction,
    /// La unidad, por su `Id`.
    pub unit: String,
    /// El nombre pedido, si era un alias.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested: Option<String>,
    /// Lo que identifica lo autorizado: la acción, la unidad tal como se leyó, lo que arrastra, los
    /// enlaces y desde dónde se actúa.
    pub plan_id: String,
    pub status: PlanStatus,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked: Vec<Cause>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    pub before: UnitState,
    /// Lo que se espera después: `active`, `inactive`, `enabled` o `disabled`.
    pub expected: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub also_stops: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub also_starts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub also_reloads: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<LinkChange>,
    /// `enable` y `disable` recargan la configuración de systemd.
    pub reloads_systemd: bool,
    pub risk: Risk,
    /// Siempre `irreversible`: DebTune no deshace ninguna acción (decisión 3 del usuario).
    pub reversibility: Reversibility,
    /// Desde dónde se actúa: `console`, `ssh` o `inconclusive`, con el motivo.
    pub session: String,
    /// Si hay que escribir el nombre de la unidad para autorizarla (de acceso, desde la consola).
    pub confirm_unit: bool,
    #[serde(skip)]
    record: Planned,
}

#[cfg(test)]
impl ServicePlan {
    /// Un plan `planned` de `action` sobre `unit` en marcha y habilitada, desde la consola y sin
    /// lo que guarda para ejecutar: para las pruebas de la TUI, que no pueden escribirlo.
    pub(crate) fn sample(action: ServiceAction, unit: &str) -> ServicePlan {
        ServicePlan {
            api_version: API_VERSION,
            target: Target {
                kind: crate::model::TargetKind::Live,
                root: "/".into(),
            },
            action,
            unit: unit.to_owned(),
            requested: None,
            plan_id: format!("sha256:{}", "5e7c".repeat(16)),
            status: PlanStatus::Planned,
            blocked: Vec::new(),
            warnings: Vec::new(),
            before: UnitState {
                id: unit.to_owned(),
                active_state: "active".to_owned(),
                sub_state: "running".to_owned(),
                invocation_id: "0123456789abcdef0123456789abcdef".to_owned(),
                unit_file_state: "enabled".to_owned(),
            },
            expected: expected(action).to_owned(),
            also_stops: Vec::new(),
            also_starts: Vec::new(),
            also_reloads: Vec::new(),
            links: Vec::new(),
            reloads_systemd: action.links(),
            risk: Risk {
                level: crate::model::RiskLevel::Low,
                reasons: Vec::new(),
            },
            reversibility: Reversibility::Irreversible,
            session: "console".to_owned(),
            confirm_unit: false,
            record: Planned::default(),
        }
    }
}

/// Lo que el plan guarda para ejecutar: no se muestra.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Planned {
    before: Unit,
    reach: BTreeSet<String>,
    reached: BTreeMap<String, (String, String)>,
}

/// Lo que identifica un plan de servicios.
#[derive(Serialize)]
struct Authorized<'a> {
    target: &'a Target,
    action: ServiceAction,
    unit: &'a UnitState,
    fragment: &'a str,
    reach: Vec<(&'a str, &'a str, &'a str)>,
    stops: &'a BTreeSet<String>,
    starts: &'a BTreeSet<String>,
    reloads: &'a BTreeSet<String>,
    links: &'a [LinkChange],
    blocked: Vec<&'a str>,
    risk: &'a Risk,
    confirm_unit: bool,
    session: &'a str,
}

fn expected(action: ServiceAction) -> &'static str {
    match action {
        ServiceAction::Start | ServiceAction::Restart | ServiceAction::Reload => "active",
        ServiceAction::Stop => "inactive",
        ServiceAction::Enable => "enabled",
        ServiceAction::Disable => "disabled",
    }
}

/// `services.plan` de `action` sobre `name`. Sin el estado de la unidad no hay plan: error sin
/// código (DA-10: exit 4). Lo que impide autorizarla lo deja `blocked`, con su causa.
pub fn services_plan(
    sys: &dyn System,
    target: Target,
    action: ServiceAction,
    name: &str,
) -> Result<ServicePlan, ErrorResponse> {
    let id = model::unit_name(name).map_err(|e| error(Some(ErrorCode::Unsupported), e))?;
    let mut shown = sys
        .show(std::slice::from_ref(&id))
        .map_err(|e| error(None, format!("cannot read {id} from systemd: {e}")))?;
    let unit = shown
        .pop()
        .ok_or_else(|| error(None, format!("systemd gave nothing for {id}")))?;
    let mut reached: BTreeMap<String, Unit> = BTreeMap::new();
    let reach = model::reach(action, &unit, &mut |names: &[String]| {
        let units = sys.show(names)?;
        for u in &units {
            reached.insert(u.id.clone(), u.clone());
        }
        Ok(units)
    });
    let links = if action.links() {
        links_for(sys, action, &unit)
    } else {
        Ok(Vec::new())
    };
    let pending = if action.links() {
        match sys.pending_reload() {
            Ok(units) => units,
            Err(e) => vec![format!("(cannot read them: {e})")],
        }
    } else {
        Vec::new()
    };
    let facts = sys.session();
    let access = model::classify(&facts);
    let a = model::assess(&model::Facts {
        action,
        unit: &unit,
        reach: &reach,
        reached: &reached,
        links: &links,
        pending_reload: &pending,
        access: &access,
    });
    let session = match &access {
        Access::Console => "console".to_owned(),
        Access::Ssh { server } => format!("ssh ({server})"),
        Access::Inconclusive(why) => format!("inconclusive: {why}"),
    };
    let blocked: Vec<Cause> = a
        .blocked
        .iter()
        .map(|b| {
            Cause::at(
                b.missing.then_some(ErrorCode::MissingDependency),
                None,
                b.message.clone(),
            )
        })
        .collect();
    let status = if !blocked.is_empty() {
        PlanStatus::Blocked
    } else if a.no_changes {
        PlanStatus::NoChanges
    } else {
        PlanStatus::Planned
    };
    let reach = reach.unwrap_or_default();
    let names = |set: &BTreeSet<String>| set.iter().cloned().collect::<Vec<_>>();
    let seen: BTreeMap<String, (String, String)> = reach
        .watch
        .iter()
        .filter(|n| **n != unit.id)
        .filter_map(|n| reached.get(n))
        .map(|u| {
            (
                u.id.clone(),
                (u.active_state.clone(), u.invocation_id.clone()),
            )
        })
        .collect();
    let links = links.unwrap_or_default();
    let before = unit.state();
    let plan_id = digest(&Authorized {
        target: &target,
        action,
        unit: &before,
        fragment: &unit.fragment_path,
        reach: seen
            .iter()
            .map(|(id, (s, i))| (id.as_str(), s.as_str(), i.as_str()))
            .collect(),
        stops: &reach.cut,
        starts: &reach.starts,
        reloads: &reach.reloads,
        links: &links,
        blocked: a.blocked.iter().map(|b| b.message.as_str()).collect(),
        risk: &a.risk,
        confirm_unit: a.access,
        session: &session,
    });
    Ok(ServicePlan {
        api_version: API_VERSION,
        target,
        action,
        requested: (id != unit.id).then(|| id.clone()),
        unit: unit.id.clone(),
        plan_id,
        status,
        blocked,
        warnings: a.warnings,
        before,
        expected: expected(action).to_owned(),
        also_stops: names(&reach.cut),
        also_starts: names(&reach.starts),
        also_reloads: names(&reach.reloads),
        links,
        reloads_systemd: action.links(),
        risk: a.risk,
        reversibility: Reversibility::Irreversible,
        session,
        confirm_unit: a.access,
        record: Planned {
            before: unit,
            reach: reach.watch,
            reached: seen,
        },
    })
}

/// `services.plan` en el sistema vivo: no necesita root ni escribe nada.
pub fn services_plan_live(
    sources: &Sources<'_>,
    action: ServiceAction,
    name: &str,
) -> Result<ServicePlan, ErrorResponse> {
    let root = Root::live()
        .map_err(|e| error(None, format!("cannot open the root of the target: {e}")))?;
    let sys = LiveSystem::new(sources, &root);
    services_plan(&sys, super::query::target(sources), action, name)
}

/// Los enlaces que cambiaría `enable` o `disable`: los de su `[Install]` (fichero y drop-ins)
/// frente a lo que hay en `UNIT_DIR`.
fn links_for(
    sys: &dyn System,
    action: ServiceAction,
    unit: &Unit,
) -> Result<Vec<LinkChange>, String> {
    if unit.fragment_path.is_empty() {
        return Err("systemd gives no unit file for it".to_owned());
    }
    let mut texts = vec![sys.unit_file(&unit.fragment_path)?];
    for path in &unit.drop_in_paths {
        texts.push(sys.unit_file(path)?);
    }
    let install = model::install_section(&texts);
    let expected = model::install_links(unit, &install)?;
    model::link_changes(action, unit, &expected, &sys.unit_dir()?)
}

/// La transacción de servicios sin final de `store`: las cierra si ya no queda nada suyo en
/// systemd, y si no, `TARGET_LOCKED` (plan de P4-4, `services::reconcile`). Lo llama quien va a
/// escribir, con el bloqueo de DebTune tomado: el proceso que la armó ya no vive.
pub(super) fn reconcile(store: &Store, sys: &dyn System) -> Result<(), ErrorResponse> {
    let unfinished = store.unfinished().map_err(|e| {
        error(
            None,
            format!("the state in /var/lib/debtune is damaged: {e}"),
        )
    })?;
    for mut tx in unfinished.into_iter().filter(|t| t.service.is_some()) {
        let Some(record) = tx.service.clone() else {
            continue;
        };
        let id = tx.transaction_id.clone();
        let reserved = |why: String| {
            error(
                Some(ErrorCode::TargetLocked),
                format!(
                    "transaction {id} acts on {} and reserves the target: {why}",
                    record.unit
                ),
            )
        };
        let same_boot = sys
            .boot_id()
            .map_err(|e| reserved(format!("cannot read the boot id: {e}")))?
            == record.boot_id;
        if same_boot {
            if record.client.as_ref().is_some_and(|c| sys.alive(c)) {
                return Err(reserved(
                    "its systemctl still runs; see debtune status".into(),
                ));
            }
            busy(sys, &record).map_err(reserved)?;
            if record.phase == ServicePhase::Acting {
                // Una petición enviada que systemd aún no ha encolado (decisión 6: residuo aceptado).
                sys.sleep(Duration::from_secs(1));
                busy(sys, &record).map_err(reserved)?;
            }
        }
        let note = match record.phase {
            ServicePhase::Acting => "the action may not have finished",
            ServicePhase::Verifying => "it was not checked",
        };
        let after = sys
            .show(std::slice::from_ref(&record.unit))
            .ok()
            .and_then(|mut u| u.pop());
        let now = after.as_ref().map_or_else(String::new, |u| {
            format!(
                "; now {} is {} ({})",
                u.id, u.active_state, u.unit_file_state
            )
        });
        finish(
            store,
            &mut tx,
            TransactionState::Unverified,
            format!("{note}{now}"),
            after.map(|u| u.state()),
        )
        .map_err(|e| error(None, e))?;
    }
    Ok(())
}

/// `Err` si systemd tiene un job de la unidad o de lo que arrastra, o si no se puede saber.
fn busy(sys: &dyn System, record: &ServiceRecord) -> Result<(), String> {
    let jobs = sys
        .jobs()
        .map_err(|e| format!("cannot read systemd's jobs: {e}"))?;
    let mine: Vec<&String> = std::iter::once(&record.unit)
        .chain(&record.reach)
        .filter(|u| jobs.contains(*u))
        .collect();
    if mine.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "systemd still has jobs for {}; see debtune status",
            mine.iter()
                .map(|u| u.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ))
    }
}

/// Guarda el final de `tx` y quita su reserva.
fn finish(
    store: &Store,
    tx: &mut Transaction,
    state: TransactionState,
    note: String,
    after: Option<UnitState>,
) -> Result<(), String> {
    if let Some(record) = tx.service.as_mut() {
        record.after = after;
        record.waiting = false;
    }
    tx.outcome = Some(crate::state::Outcome {
        conflicts: Vec::new(),
        checks: Vec::new(),
        error: (!note.is_empty()).then_some(note),
    });
    store
        .transition(tx, state)
        .map_err(|e| format!("cannot save transaction {}: {e}", tx.transaction_id))?;
    let _ = store.release_reserve(&tx.transaction_id);
    Ok(())
}

/// El resultado de una acción de `services`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ServiceResult {
    pub api_version: u32,
    pub transaction_id: String,
    pub action: ServiceAction,
    pub unit: String,
    /// `None` si la transacción sigue sin final, a la espera de systemd: `note` dice por qué.
    pub state: Option<TransactionState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<ErrorCode>,
    pub before: UnitState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<UnitState>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<LinkChange>,
    /// Por qué no acabó `committed`, y qué hacer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// `services` abierto: el bloqueo de DebTune tomado, el plan calculado bajo él y el identificador
/// de su transacción.
pub struct ServiceSession {
    store: Store,
    _lock: LiveLock,
    plan: ServicePlan,
    id: TransactionId,
    shown: Instant,
}

/// Lo que da abrir una acción: una sesión que autorizar, o el plan si no hay nada que hacer o está
/// bloqueado.
pub enum ServiceOpened {
    Session(Box<ServiceSession>),
    Plan(Box<ServicePlan>),
}

/// La pregunta del nombre de una unidad de acceso, desde la consola (decisión 2 del usuario).
pub const UNIT_PROMPT: &str = "Type the name of the unit to authorize it: ";

/// Una acción en el sistema vivo: root, un terminal para autorizar (DA-08 v1) y systemd.
pub fn services_open(
    sources: &Sources<'_>,
    action: ServiceAction,
    name: &str,
    screen: Screen,
) -> Result<ServiceOpened, ErrorResponse> {
    privileged()?;
    interactive("services", screen)?;
    on_platform(sources)?;
    if !Path::new("/run/systemd/system").is_dir() {
        return Err(error(
            Some(ErrorCode::Unsupported),
            "services needs systemd running: nothing was changed".to_owned(),
        ));
    }
    let root = Root::live()
        .map_err(|e| error(None, format!("cannot open the root of the target: {e}")))?;
    let sys = LiveSystem::new(sources, &root);
    open_at(&root, sources, &sys, action, name)
}

/// El preflight de escritura y el plan, sobre `root`.
pub(super) fn open_at(
    root: &Root,
    sources: &Sources<'_>,
    sys: &dyn System,
    action: ServiceAction,
    name: &str,
) -> Result<ServiceOpened, ErrorResponse> {
    let lock = lock::acquire(root).map_err(lock_error)?;
    let store =
        Store::open(root).map_err(|e| error(None, format!("cannot open the state: {e}")))?;
    crate::executor::clean(root, &store)
        .map_err(|e| error(None, format!("cannot clean up the state: {e}")))?;
    super::upgrade::reconcile(root, &store, sources.tools())?;
    reconcile(&store, sys)?;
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
    let plan = services_plan(sys, super::query::target(sources), action, name)?;
    if plan.status != PlanStatus::Planned {
        return Ok(ServiceOpened::Plan(Box::new(plan)));
    }
    let id = store
        .next_id()
        .map_err(|e| error(None, format!("cannot name the transaction: {e}")))?;
    Ok(ServiceOpened::Session(Box::new(ServiceSession {
        store,
        _lock: lock,
        plan,
        id,
        shown: Instant::now(),
    })))
}

impl ServiceSession {
    pub fn plan(&self) -> &ServicePlan {
        &self.plan
    }

    pub fn transaction_id(&self) -> &str {
        self.id.as_str()
    }

    /// No se autorizó: nada cambió.
    pub fn decline(self) -> ErrorResponse {
        error(
            Some(ErrorCode::ApprovalRequired),
            "the action was not authorized: nothing was changed".to_owned(),
        )
    }

    /// Aplica la acción autorizada en el sistema vivo.
    pub fn execute(self, sources: &Sources<'_>) -> Result<ServiceResult, ErrorResponse> {
        let root = Root::live()
            .map_err(|e| error(None, format!("cannot open the root of the target: {e}")))?;
        let sys = LiveSystem::new(sources, &root);
        let target = super::query::target(sources);
        self.execute_with(&sys, target)
    }

    /// Vuelve a comprobar el plan (el plazo y lo leído, que tiene que ser lo mismo), arma la
    /// transacción y aplica. Desde que hay transacción, nunca un error: lo que falle sale en el
    /// resultado, porque el CLI daría un error por bloqueo previo (DA-10).
    pub(super) fn execute_with(
        self,
        sys: &dyn System,
        target: Target,
    ) -> Result<ServiceResult, ErrorResponse> {
        let stale = |why: &str| error(Some(ErrorCode::PlanStale), why.to_owned());
        if self.shown.elapsed() > PLAN_TTL {
            return Err(stale("the plan expired: plan again"));
        }
        let again = services_plan(sys, target, self.plan.action, &self.plan.unit)?;
        if again.status != PlanStatus::Planned || again.plan_id != self.plan.plan_id {
            return Err(stale(
                "the unit, what it reaches or this session changed since the plan was shown: \
                 nothing was changed; plan again",
            ));
        }
        let boot_id = sys
            .boot_id()
            .map_err(|e| error(None, format!("cannot read the boot id: {e}")))?;
        let plan = again;
        let state = |e: StateError| error(None, format!("cannot save the state: {e}"));
        let mut partial = self
            .store
            .arm_with(
                self.id.clone(),
                crate::model::TargetKind::Live,
                &plan.plan_id,
                Vec::new(),
                Vec::new(),
            )
            .map_err(state)?;
        let record = ServiceRecord {
            action: plan.action,
            unit: plan.unit.clone(),
            before: plan.before.clone(),
            reach: plan.record.reach.iter().cloned().collect(),
            links: plan.links.clone(),
            phase: ServicePhase::Acting,
            waiting: false,
            boot_id,
            sent_at_us: None,
            client: None,
            run: None,
            reload_run: None,
            links_done: Vec::new(),
            after: None,
        };
        partial
            .update(|tx| tx.service = Some(record))
            .map_err(state)?;
        let mut tx = match partial.publish() {
            Ok(tx) => tx,
            // Publicada sin `fsync`: no se actúa sobre una reserva que un corte podría perder.
            Err(StateError::Unsynced(e)) => {
                let mut tx = self.store.load(&self.id).map_err(state)?;
                let note = format!(
                    "transaction {} was published but could not be synced ({e}): nothing was done",
                    self.id
                );
                let saved = finish(
                    &self.store,
                    &mut tx,
                    TransactionState::Failed,
                    note.clone(),
                    None,
                );
                return Ok(self.result(&plan, &tx, saved.map(|()| None)));
            }
            Err(e) => return Err(state(e)),
        };
        let acted = act(&self.store, sys, &plan, &mut tx);
        Ok(self.result(&plan, &tx, acted))
    }

    /// `acted`: lo que devolvió `act`, por qué espera o lo que no se pudo guardar.
    fn result(
        &self,
        plan: &ServicePlan,
        tx: &Transaction,
        acted: Result<Option<String>, String>,
    ) -> ServiceResult {
        let (why, trouble) = match acted {
            Ok(why) => (why, None),
            Err(e) => (None, Some(e)),
        };
        let record = tx.service.as_ref();
        // Lo que no se pudo guardar no cuenta: `tx` puede llevar un final que no está en disco.
        let saved = trouble.is_none();
        let state = tx.state().filter(|s| saved && crate::state::is_final(*s));
        let note = tx.outcome.as_ref().and_then(|o| o.error.clone());
        let note = match (note, trouble) {
            (Some(n), Some(t)) => Some(format!("{n}; {t}")),
            (n, t) => n.or(t),
        };
        let waiting = record.is_some_and(|r| r.waiting);
        ServiceResult {
            api_version: API_VERSION,
            transaction_id: self.id.as_str().to_owned(),
            action: plan.action,
            unit: plan.unit.clone(),
            // Sin poder guardar el final, su estado no se sabe: `unknown` (exit 7). Una espera que
            // no se pudo guardar tampoco consta en disco.
            state: if waiting && saved {
                None
            } else {
                Some(state.unwrap_or(TransactionState::Unknown))
            },
            code: None,
            before: plan.before.clone(),
            after: record.and_then(|r| r.after.clone()),
            links: record.map(|r| r.links_done.clone()).unwrap_or_default(),
            note: match (waiting, note.or(why)) {
                (false, note) => note,
                (true, n) => Some(format!(
                    "the transaction stays open and reserves the target: {}",
                    n.unwrap_or_else(|| {
                        "systemd may still have jobs for the action; see debtune status".to_owned()
                    })
                )),
            },
        }
    }
}

/// Aplica la acción de una transacción publicada y la cierra, o la deja sin final mientras systemd
/// pueda tener su job: entonces `Ok` lleva por qué. `Err` es lo que no se pudo guardar, tras el
/// motivo si era una espera.
fn act(
    store: &Store,
    sys: &dyn System,
    plan: &ServicePlan,
    tx: &mut Transaction,
) -> Result<Option<String>, String> {
    let action = plan.action;
    let before = &plan.record.before;
    let save = |tx: &Transaction| {
        store
            .save(tx)
            .map_err(|e| format!("cannot save transaction {}: {e}", tx.transaction_id))
    };
    // La orden: los enlaces y la recarga, o el verbo de systemctl.
    let mut reload_run = None;
    let mut links_before = BTreeMap::new();
    let run = if action.links() {
        // Los enlaces de la unidad antes de tocarlos: la diferencia final tiene que ser el plan.
        match sys.unit_dir() {
            Ok(entries) => links_before = model::unit_links(before, &entries),
            Err(e) => {
                return finish(
                    store,
                    tx,
                    TransactionState::Failed,
                    format!(
                        "cannot read {} before changing the links ({e}): nothing was changed",
                        model::UNIT_DIR
                    ),
                    None,
                )
                .map(|()| None);
            }
        }
        let mut done = Vec::new();
        let mut failure = None;
        let mut unseen = None;
        for change in &plan.links {
            match sys.link(change) {
                Ok(()) => done.push(change.clone()),
                Err(e) => {
                    // Un error tras el efecto (el `fsync` del directorio): manda lo que se ve.
                    match sys.unit_dir() {
                        Ok(entries) if left_as_planned(&entries, change) => {
                            done.push(change.clone());
                        }
                        Ok(_) => {}
                        Err(read) => unseen = Some(format!("cannot read {}: {read}", change.path)),
                    }
                    failure = Some(e);
                    break;
                }
            }
        }
        rec(tx, plan).links_done = done.clone();
        save(tx)?;
        if let (Some(e), Some(read)) = (&failure, unseen) {
            return finish(
                store,
                tx,
                TransactionState::Unverified,
                format!(
                    "cannot change the links: {e}; {read}, so DebTune cannot tell what changed"
                ),
                None,
            )
            .map(|()| None);
        }
        match failure {
            Some(e) => UnitRun::Spawn {
                error: format!("cannot change the links: {e}"),
            },
            None => {
                let run = launch(store, sys, tx, &["daemon-reload"])?;
                reload_run = Some(run.clone());
                run
            }
        }
    } else {
        launch(
            store,
            sys,
            tx,
            &[
                "--no-ask-password",
                "--job-mode=fail",
                action.as_str(),
                "--",
                &plan.unit,
            ],
        )?
    };
    {
        let r = rec(tx, plan);
        if action.links() {
            r.reload_run = reload_run.clone();
        } else {
            r.run = Some(run.clone());
        }
        r.phase = ServicePhase::Verifying;
    }
    save(tx)?;
    // Mientras systemd tenga jobs de la acción, no hay final: el target sigue reservado. Se mira
    // también justo antes de cerrar: lo que acaba en la espera puede encolar sus `OnFailure=`.
    let wait = |tx: &mut Transaction, why: String| -> Result<Option<String>, String> {
        rec(tx, plan).waiting = true;
        save(tx)
            .map(|()| Some(why.clone()))
            .map_err(|e| format!("{why}; {e}"))
    };
    let close = |tx: &mut Transaction,
                 state: TransactionState,
                 note: String,
                 after: Option<UnitState>|
     -> Result<Option<String>, String> {
        if run.maybe_sent() {
            if let Err(why) = busy(sys, rec(tx, plan)) {
                return wait(tx, why);
            }
        }
        finish(store, tx, state, note, after).map(|()| None)
    };
    let pending = if run.maybe_sent() {
        busy(sys, rec(tx, plan)).err()
    } else {
        None
    };
    let deadline = matches!(run, UnitRun::Deadline).then(|| {
        "systemctl did not end in time and systemd showed no job for the action, so DebTune \
         cannot tell whether it ran; see debtune status"
            .to_owned()
    });
    if let Some(why) = pending.or(deadline) {
        return wait(tx, why);
    }
    let read_unit = || {
        sys.show(std::slice::from_ref(&plan.unit))
            .ok()
            .and_then(|mut u| u.pop())
    };
    let Some(after) = read_unit() else {
        return close(
            tx,
            TransactionState::Unverified,
            format!(
                "{}; cannot read {} afterwards",
                model::describe(&run),
                plan.unit
            ),
            None,
        );
    };
    // Sin una lectura no hay pruebas en ningún sentido: `unverified`.
    let unread = |what: &str| format!("{}; cannot read {what} afterwards", model::describe(&run));
    let settled = if matches!(action, ServiceAction::Start | ServiceAction::Restart) {
        sys.sleep(SETTLE);
        let Some(settled) = read_unit() else {
            let note = unread(&format!("{} again", plan.unit));
            return close(tx, TransactionState::Unverified, note, Some(after.state()));
        };
        Some(settled)
    } else {
        None
    };
    let names: Vec<String> = plan.record.reached.keys().cloned().collect();
    let reach_after: BTreeMap<String, (String, String)> = if names.is_empty() {
        BTreeMap::new()
    } else {
        match sys.show(&names) {
            Ok(units) => units
                .into_iter()
                .map(|u| (u.id.clone(), (u.active_state, u.invocation_id)))
                .collect(),
            Err(e) => {
                let note = unread(&format!("what it reaches ({e})"));
                let last = settled.as_ref().unwrap_or(&after).state();
                return close(tx, TransactionState::Unverified, note, Some(last));
            }
        }
    };
    let sent_at = rec(tx, plan).sent_at_us.unwrap_or_else(|| sys.now_us());
    let links_exact = action.links() && links_exact(sys, before, &links_before, &plan.links);
    let links_done = rec(tx, plan).links_done.clone();
    let (state, note) = model::verdict(
        action,
        before,
        &model::Observed {
            run: &run,
            reload_run: reload_run.as_ref(),
            sent_at_us: sent_at,
            after: &after,
            settled: settled.as_ref(),
            reach_before: &plan.record.reached,
            reach_after: &reach_after,
            links_done: &links_done,
            links_exact,
        },
    );
    let last = settled.as_ref().unwrap_or(&after);
    close(tx, state, note, Some(last.state()))
}

/// El registro de servicios de `tx`, que `execute_with` publica con ella.
fn rec<'t>(tx: &'t mut Transaction, plan: &ServicePlan) -> &'t mut ServiceRecord {
    tx.service.get_or_insert_with(|| unreachable_record(plan))
}

/// Si los enlaces de `unit` cambiaron exactamente como dice el plan desde `before`.
fn links_exact(
    sys: &dyn System,
    unit: &Unit,
    before: &BTreeMap<String, Entry>,
    links: &[LinkChange],
) -> bool {
    let Ok(entries) = sys.unit_dir() else {
        return false;
    };
    let after = model::unit_links(unit, &entries);
    let changed: BTreeSet<&String> = before
        .keys()
        .chain(after.keys())
        .filter(|p| before.get(*p) != after.get(*p))
        .collect();
    let planned: BTreeSet<&String> = links.iter().map(|l| &l.path).collect();
    changed == planned && links.iter().all(|l| left_as_planned(&after, l))
}

/// Si la ruta de `change` está como la deja el cambio.
fn left_as_planned(entries: &BTreeMap<String, Entry>, change: &LinkChange) -> bool {
    match entries.get(&change.path) {
        Some(Entry::Link(t)) => change.create && *t == change.target,
        None => !change.create,
        Some(Entry::Other) => false,
    }
}

/// La orden `systemctl ARGS` de la transacción, con su cliente anotado antes de darle paso.
fn launch(
    store: &Store,
    sys: &dyn System,
    tx: &mut Transaction,
    args: &[&str],
) -> Result<UnitRun, String> {
    let mut registered = Ok(());
    let run = {
        let mut register = |client: Client| -> Result<(), String> {
            if let Some(r) = tx.service.as_mut() {
                r.client = Some(client);
            }
            let saved = store
                .save(tx)
                .map_err(|e| format!("cannot save transaction {}: {e}", tx.transaction_id));
            if let Err(e) = &saved {
                registered = Err(e.clone());
            }
            // `t0`, justo antes del `go`: lo que systemd marque después es de esta orden.
            if let Some(r) = tx.service.as_mut() {
                r.sent_at_us = Some(sys.now_us());
            }
            saved
        };
        sys.systemctl(args, SERVICE_LIMIT, &mut register)
    };
    registered?;
    Ok(run)
}

fn unreachable_record(plan: &ServicePlan) -> ServiceRecord {
    // `execute_with` publica la transacción con su registro: no falta nunca.
    ServiceRecord {
        action: plan.action,
        unit: plan.unit.clone(),
        before: plan.before.clone(),
        reach: Vec::new(),
        links: Vec::new(),
        phase: ServicePhase::Acting,
        waiting: false,
        boot_id: String::new(),
        sent_at_us: None,
        client: None,
        run: None,
        reload_run: None,
        links_done: Vec::new(),
        after: None,
    }
}

/// El sistema vivo. Sin `sources` (los preflights de escritura de otras órdenes, que solo
/// reconcilian), la sesión no se clasifica.
pub struct LiveSystem<'a> {
    sources: Option<&'a Sources<'a>>,
    root: &'a Root,
}

impl<'a> LiveSystem<'a> {
    pub fn new(sources: &'a Sources<'a>, root: &'a Root) -> Self {
        LiveSystem {
            sources: Some(sources),
            root,
        }
    }

    pub fn bare(root: &'a Root) -> Self {
        LiveSystem {
            sources: None,
            root,
        }
    }
}

fn systemctl_read(args: &[&str]) -> Result<String, String> {
    crate::inventory::command_output_within(SYSTEMCTL, args, READ_LIMIT)
}

impl System for LiveSystem<'_> {
    fn show(&self, names: &[String]) -> Result<Vec<Unit>, String> {
        let props = model::PROPERTIES.join(",");
        let mut args = vec!["show", "-p", props.as_str(), "--"];
        args.extend(names.iter().map(String::as_str));
        let units = model::parse_units(&systemctl_read(&args)?)?;
        if units.len() != names.len() {
            return Err(format!(
                "systemctl show gave {} units for {} names",
                units.len(),
                names.len()
            ));
        }
        Ok(units)
    }

    fn pending_reload(&self) -> Result<Vec<String>, String> {
        let text = systemctl_read(&["show", "--property=Id,NeedDaemonReload", "*"])?;
        Ok(text
            .split("\n\n")
            .filter(|b| b.lines().any(|l| l == "NeedDaemonReload=yes"))
            .filter_map(|b| b.lines().find_map(|l| l.strip_prefix("Id=")))
            .map(str::to_owned)
            .collect())
    }

    fn jobs(&self) -> Result<BTreeSet<String>, String> {
        let text = systemctl_read(&["list-jobs", "--no-legend", "--plain"])?;
        Ok(text
            .lines()
            .filter_map(|l| l.split_whitespace().nth(1))
            .map(str::to_owned)
            .collect())
    }

    fn unit_file(&self, path: &str) -> Result<String, String> {
        std::fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))
    }

    fn unit_dir(&self) -> Result<BTreeMap<String, Entry>, String> {
        let mut entries = BTreeMap::new();
        let top = Path::new(model::UNIT_DIR);
        let list = |dir: &Path| -> Result<Vec<std::fs::DirEntry>, String> {
            std::fs::read_dir(dir)
                .and_then(|it| it.collect::<Result<Vec<_>, _>>())
                .map_err(|e| format!("cannot list {}: {e}", dir.display()))
        };
        let entry = |path: &Path| match std::fs::read_link(path) {
            Ok(target) => Entry::Link(target.to_string_lossy().into_owned()),
            Err(_) => Entry::Other,
        };
        for e in list(top)? {
            let path = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            let is_dir = e.file_type().is_ok_and(|t| t.is_dir());
            if is_dir
                && [".wants", ".requires", ".upholds"]
                    .iter()
                    .any(|s| name.ends_with(s))
            {
                for inner in list(&path)? {
                    let p = inner.path();
                    entries.insert(p.to_string_lossy().into_owned(), entry(&p));
                }
            } else if !is_dir {
                entries.insert(path.to_string_lossy().into_owned(), entry(&path));
            }
        }
        Ok(entries)
    }

    fn session(&self) -> SessionFacts {
        let Some(sources) = self.sources else {
            return SessionFacts::Unknown("the session is not read here".to_owned());
        };
        match procfs::session() {
            Ok(procfs::Session::Console) => SessionFacts::Console,
            Ok(procfs::Session::Ssh { local, .. }) => match procfs::session_server_unit() {
                Ok(server) => SessionFacts::Ssh {
                    server,
                    known_interface: known_interface(sources, local),
                    tunnels: tunnels(self.root.path()),
                },
                Err(e) => SessionFacts::Unknown(e),
            },
            // Bajo sshd, la conexión está en los fd del `sshd-session`, que son de root.
            Err(e)
                if !nix::unistd::geteuid().is_root() && procfs::session_server_unit().is_ok() =>
            {
                SessionFacts::Unknown(format!(
                    "without root it cannot read the connection of this SSH session, {e}; \
                     sudo debtune services plan can"
                ))
            }
            Err(e) => SessionFacts::Unknown(e),
        }
    }

    fn systemctl(
        &self,
        args: &[&str],
        limit: Duration,
        register: &mut dyn FnMut(Client) -> Result<(), String>,
    ) -> UnitRun {
        gated_systemctl(args, limit, register)
    }

    fn link(&self, change: &LinkChange) -> Result<(), String> {
        let rel = change
            .path
            .strip_prefix('/')
            .ok_or_else(|| format!("{} is not absolute", change.path))?;
        let (dir_rel, name) = rel
            .rsplit_once('/')
            .ok_or_else(|| format!("{} has no directory", change.path))?;
        let unit_dir = model::UNIT_DIR.trim_start_matches('/');
        let dir = if dir_rel == unit_dir {
            self.root.dir(Path::new(dir_rel))
        } else {
            let sub = dir_rel
                .strip_prefix(unit_dir)
                .and_then(|s| s.strip_prefix('/'))
                .ok_or_else(|| format!("{} is outside {}", change.path, model::UNIT_DIR))?;
            self.root
                .dir(Path::new(unit_dir))
                .and_then(|d| d.ensure_subdir(sub, 0o755))
        }
        .map_err(|e| e.to_string())?;
        if change.create {
            // El temporal de un intento cortado (el mismo enlace con su nombre) se retira, o
            // `create_symlink_new` fallaría siempre; otra cosa con ese nombre no se toca.
            let temp = Dir::temp_name(OsStr::new(name), TEMP_TAG);
            let ours = Object::Symlink {
                target: change.target.clone(),
            };
            if dir.describe(&temp).map_err(|e| e.to_string())? == ours {
                dir.remove(&temp)
                    .map_err(|e| format!("cannot remove {}: {e}", temp.to_string_lossy()))?;
            }
            dir.create_symlink_new(name, &change.target, TEMP_TAG)
                .map_err(|e| format!("cannot create {}: {e}", change.path))
        } else {
            let wanted = Object::Symlink {
                target: change.target.clone(),
            };
            let found = dir.describe(name).map_err(|e| e.to_string())?;
            if found != wanted {
                return Err(format!(
                    "{} changed since the plan: it was not removed",
                    change.path
                ));
            }
            dir.remove(name)
                .map(|_| ())
                .map_err(|e| format!("cannot remove {}: {e}", change.path))
        }
    }

    fn now_us(&self) -> u64 {
        nix::time::clock_gettime(nix::time::ClockId::CLOCK_MONOTONIC).map_or(0, |t| {
            u64::try_from(t.tv_sec()).unwrap_or(0) * 1_000_000
                + u64::try_from(t.tv_nsec()).unwrap_or(0) / 1_000
        })
    }

    fn boot_id(&self) -> Result<String, String> {
        procfs::boot_id()
    }

    fn alive(&self, client: &Client) -> bool {
        procfs::stat(client.pid).is_ok_and(|s| s.starttime == client.starttime && s.state != 'Z')
    }

    fn sleep(&self, time: Duration) {
        std::thread::sleep(time);
    }
}

/// Si `local` es una dirección IPv4 de una interfaz Ethernet o Wi-Fi gestionada por systemd-networkd,
/// NetworkManager o ifupdown, cuyos servicios son de acceso (plan de P4-4, «Clasificación»).
fn known_interface(sources: &Sources<'_>, local: IpAddr) -> bool {
    let IpAddr::V4(local) = local else {
        return false;
    };
    let Ok(text) = sources.tools().ip_addresses() else {
        return false;
    };
    let Ok(links) = serde_json::from_str::<Vec<serde_json::Value>>(&text) else {
        return false;
    };
    let local = local.to_string();
    let Some(name) = links.iter().find_map(|l| {
        let has = l["addr_info"]
            .as_array()?
            .iter()
            .any(|a| a["local"].as_str() == Some(local.as_str()));
        has.then(|| l["ifname"].as_str().map(str::to_owned))
            .flatten()
    }) else {
        return false;
    };
    let sys = sources.root().join("sys/class/net").join(&name);
    let read = |f: &str| std::fs::read_to_string(sys.join(f)).unwrap_or_default();
    let devtype = read("uevent")
        .lines()
        .find_map(|l| l.strip_prefix("DEVTYPE=").map(str::to_owned));
    let wifi = sys.join("wireless").exists() || devtype.as_deref() == Some("wlan");
    let ethernet = read("type").trim() == "1" && devtype.is_none();
    if !(wifi || ethernet) {
        return false;
    }
    crate::inventory::owners(sources).is_ok_and(|o| {
        o.interfaces.get(&name).is_some_and(|owner| {
            matches!(
                owner.backend,
                NetworkBackend::SystemdNetworkd
                    | NetworkBackend::NetworkManager
                    | NetworkBackend::Ifupdown
            )
        })
    })
}

/// Los tipos ARP de las interfaces de túnel (`if_arp.h`): PPP, IPIP, IP6IP6, SIT, GRE, IP6GRE y
/// `NONE` (tun y WireGuard).
const TUNNEL_TYPES: [&str; 7] = ["512", "768", "769", "776", "778", "823", "65534"];
/// Los `DEVTYPE` de los túneles de tipo Ethernet.
const TUNNEL_DEVTYPES: [&str; 6] = [
    "wireguard",
    "vxlan",
    "geneve",
    "gretap",
    "ip6gretap",
    "bareudp",
];

/// Las interfaces de túnel que no están `down` (decisión 4 del usuario).
fn tunnels(root: &Path) -> Vec<String> {
    let net = root.join("sys/class/net");
    let Ok(dir) = std::fs::read_dir(&net) else {
        return vec!["(cannot list /sys/class/net)".to_owned()];
    };
    let mut found: Vec<String> = dir
        .filter_map(Result::ok)
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let path = e.path();
            let read = |f: &str| std::fs::read_to_string(path.join(f)).unwrap_or_default();
            if read("operstate").trim() == "down" {
                return None;
            }
            let devtype = read("uevent")
                .lines()
                .find_map(|l| l.strip_prefix("DEVTYPE=").map(str::to_owned))
                .unwrap_or_default();
            let tunnel = TUNNEL_TYPES.contains(&read("type").trim())
                || TUNNEL_DEVTYPES.contains(&devtype.as_str())
                || path.join("tun_flags").exists();
            tunnel.then_some(name)
        })
        .collect();
    found.sort();
    found
}

/// `systemctl ARGS` tras la puerta `GATE` (plan de P4-4): el hijo muere con el hilo que lo
/// lanza (`PR_SET_PDEATHSIG`, que se conserva en el `exec`) y no envía nada hasta leer `go`, que se
/// escribe cuando `register` ha guardado su identidad.
fn gated_systemctl(
    args: &[&str],
    limit: Duration,
    register: &mut dyn FnMut(Client) -> Result<(), String>,
) -> UnitRun {
    let parent = nix::unistd::getpid().as_raw();
    let mut command = Command::new("/bin/sh");
    command
        .args(["-c", GATE, "sh"])
        .args(args)
        .env_clear()
        .env("PATH", FIXED_PATH)
        .env("LC_ALL", "C")
        .env("SYSTEMD_PAGER", "")
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        // Fuera del grupo de DebTune: el SIGHUP del terminal que se corta, o el SIGINT de Ctrl+C,
        // no lo matan a medias. Muere con DebTune por `PDEATHSIG`.
        .process_group(0);
    // SAFETY: entre `fork` y `exec` solo `prctl(2)` y `getppid(2)`, async-signal-safe.
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            // El padre murió antes de `prctl`: nadie anotará este proceso.
            if libc::getppid() != parent {
                libc::_exit(127);
            }
            Ok(())
        });
    }
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(e) => {
            return UnitRun::Spawn {
                error: format!("cannot run {SYSTEMCTL}: {e}"),
            };
        }
    };
    let pid = i32::try_from(child.id()).unwrap_or(i32::MAX);
    let registered = procfs::stat(pid)
        .map(|s| Client {
            pid,
            starttime: s.starttime,
        })
        .and_then(register);
    let mut stdin = child.stdin.take();
    if let Err(e) = registered {
        // Sin `go`, el hijo lee EOF y sale sin ejecutar `systemctl`.
        drop(stdin);
        let _ = child.wait();
        return UnitRun::Spawn {
            error: format!("it was not run: {e}"),
        };
    }
    if let Some(go) = stdin.as_mut() {
        let _ = go.write_all(b"go\n");
    }
    drop(stdin);
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if start.elapsed() >= limit => break None,
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(_) => break None,
        }
    };
    let Some(status) = status else {
        let _ = child.kill();
        let _ = child.wait();
        return UnitRun::Deadline;
    };
    let mut stderr = String::new();
    if let Some(mut err) = child.stderr.take() {
        let mut bytes = Vec::new();
        let _ = err.by_ref().take(4096).read_to_end(&mut bytes);
        stderr = String::from_utf8_lossy(&bytes)
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
    }
    use std::os::unix::process::ExitStatusExt as _;
    match (status.code(), status.signal()) {
        (Some(code), _) => UnitRun::Exit { code, stderr },
        (None, Some(signal)) => UnitRun::Signal { signal },
        (None, None) => UnitRun::Deadline,
    }
}

#[cfg(test)]
mod tests;
