//! Pruebas de `apply` y `rollback` de `app` sobre árboles temporales (plan de P2, §2.9): la
//! sesión, la autorización, la vigencia, el bloqueo y la recuperación, con el executor real.

use std::os::unix::fs::symlink;
use std::time::Duration;

use super::{ApplyRequest, ApplySession, NO_SYSTEMD, Opened, Progress, rollback_at};
use crate::adapters::Actions;
use crate::adapters::hostname::tests::no_mounts;
use crate::adapters::{Field, FieldId};
use crate::app::{ChangeKind, Edits, PlanRequest, RecipeSource, accepts, plan_at};
use crate::executor::cut::{self, Point};
use crate::executor::tests::{LOCALES, Sys, locale_system, system};
use crate::fsops::sha256_hex;
use crate::fsops::tests::TempRoot;
use crate::lock;
use crate::model::{ErrorCode, PlanStatus, TransactionState};
use crate::state::FieldResult;
use crate::state::{Managed, ManagedField, TransactionId, Value};

fn recipe(t: &TempRoot, text: &str) -> ApplyRequest {
    t.write(
        "recipe.yaml",
        format!("schema_version: 1\nsystem:\n{text}").as_bytes(),
        0o644,
    );
    ApplyRequest {
        recipe: RecipeSource::File(t.abs("recipe.yaml")),
        resolve_drift: Vec::new(),
        keep_managed: false,
        confirm_within: None,
        network_edits: Vec::new(),
    }
}

const BOTH: &str = "  hostname: new\n  timezone: Europe/Madrid\n";

fn open<'a>(t: &TempRoot, sys: &'a Sys, text: &str) -> Opened<'a> {
    ApplySession::open_at(t.root(), sys, no_mounts(), &recipe(t, text))
        .unwrap_or_else(|e| panic!("{e:?}"))
}

fn session<'a>(t: &TempRoot, sys: &'a Sys, text: &str) -> Box<ApplySession<'a>> {
    match open(t, sys, text) {
        Opened::Session(s) => s,
        Opened::Plan { plan, .. } => panic!("sin sesión: {:?}", plan.blocked),
    }
}

pub(super) fn quiet(_: Progress<'_>) {}

#[test]
fn an_authorized_session_commits_and_shows_its_transaction_id() {
    let t = system("app-apply");
    let sys = Sys::new(&t, "old");
    let s = session(&t, &sys, BOTH);
    let id = s.transaction_id().to_owned();
    assert!(s.warnings().iter().any(|w| w.contains("systemd")), "D8");
    let plan_id = s.plan().plan_id.clone();
    let result = s.execute(&plan_id, &quiet).unwrap();
    assert_eq!(result.state, TransactionState::Committed);
    assert_eq!(result.transaction_id, id, "el id mostrado");
    assert_eq!(result.operation, "config.apply");
    assert!(result.verified && !result.rollback.needed && !result.rollback.available);
    assert_eq!(result.changed, 4);
    // El bloqueo se soltó con la sesión.
    drop(lock::acquire(&t.root()).unwrap());
    // CFG-02: otra vez, sin cambios ni transacción.
    match open(&t, &sys, BOTH) {
        Opened::Plan { plan, .. } => assert_eq!(plan.status, PlanStatus::NoChanges),
        Opened::Session(_) => panic!("debía ser no_changes"),
    }
}

/// El aviso de D8 sale solo sin systemd como init (plan de P2, §2.10); `apply` sigue sin
/// bloquearse por él (la prueba anterior confirma sin systemd).
#[test]
fn the_systemd_warning_shows_only_when_systemd_is_not_the_init() {
    let t = system("app-no-systemd");
    let sys = Sys::new(&t, "old");
    assert_eq!(session(&t, &sys, BOTH).warnings(), [NO_SYSTEMD]);

    let t = system("app-systemd");
    t.mkdir_mode("run/systemd/system", 0o755);
    let sys = Sys::new(&t, "old");
    assert_eq!(session(&t, &sys, BOTH).warnings(), [] as [&str; 0]);

    // Si no se puede saber, lo dice, sin afirmar que systemd no es el init.
    let t = system("app-systemd-unknown");
    t.mkdir_mode("run", 0o755);
    symlink("/tmp", t.abs("run/systemd")).unwrap();
    let sys = Sys::new(&t, "old");
    let s = session(&t, &sys, BOTH);
    let [warning] = s.warnings() else {
        panic!("{:?}", s.warnings());
    };
    assert!(
        warning.starts_with("cannot tell whether this system runs systemd ("),
        "{warning}"
    );
}

#[test]
fn a_declined_expired_changed_or_other_plan_changes_nothing() {
    let t = system("app-stale");
    let sys = Sys::new(&t, "old");
    let hostname = t.read("etc/hostname");

    let s = session(&t, &sys, BOTH);
    assert_eq!(s.decline().error.code, Some(ErrorCode::ApprovalRequired));

    let s = session(&t, &sys, BOTH);
    let e = s.execute("sha256:otro", &quiet).unwrap_err();
    assert_eq!(e.error.code, Some(ErrorCode::PlanStale));

    let mut s = session(&t, &sys, BOTH);
    s.age(super::PLAN_TTL + Duration::from_secs(1));
    let plan_id = s.plan().plan_id.clone();
    let e = s.execute(&plan_id, &quiet).unwrap_err();
    assert_eq!(e.error.code, Some(ErrorCode::PlanStale));
    assert!(e.error.message.contains("expired"), "{}", e.error.message);

    // Una fuente de la huella (el TZif de la zona) cambia entre mostrar y autorizar.
    let s = session(&t, &sys, BOTH);
    t.write("usr/share/zoneinfo/Europe/Madrid", b"TZif2other", 0o644);
    let plan_id = s.plan().plan_id.clone();
    let e = s.execute(&plan_id, &quiet).unwrap_err();
    assert_eq!(e.error.code, Some(ErrorCode::PlanStale));

    assert_eq!(t.read("etc/hostname"), hostname);
    assert!(t.names("var/lib/debtune/transactions").is_empty());
}

/// `updates check --refresh` (plan de P4, P4-3) respeta la reserva igual que `apply` (DA-06): con
/// una transacción interrumpida no llega a APT.
#[test]
fn an_interrupted_transaction_stops_the_refresh_of_the_lists() {
    use std::sync::atomic::AtomicBool;
    let t = system("app-refresh-reserved");
    let sys = Sys::new(&t, "old");
    let s = session(&t, &sys, BOTH);
    let id = s.transaction_id().to_owned();
    let plan_id = s.plan().plan_id.clone();
    cut::arm_at(Some(Point::BeforeVerify));
    let interrupted = s.execute(&plan_id, &quiet);
    cut::arm_at(None);
    assert!(interrupted.is_err());
    let stop = AtomicBool::new(false);
    let never = |_| panic!("apt-get update no tenía que correr");
    let sources = crate::inventory::Sources::new(t.path(), &crate::inventory::LiveKernel);
    let e = crate::app::refresh::refresh_at(&t.root(), &sources, &stop, &never).unwrap_err();
    assert_eq!(e.error.code, Some(ErrorCode::TargetLocked));
    assert!(e.error.message.contains(&id), "{}", e.error.message);
}

#[test]
fn a_held_lock_or_an_interrupted_transaction_locks_the_target() {
    let t = system("app-locked");
    let sys = Sys::new(&t, "old");
    let held = lock::acquire(&t.root()).unwrap();
    let e = ApplySession::open_at(t.root(), &sys, no_mounts(), &recipe(&t, BOTH))
        .err()
        .unwrap();
    assert_eq!(e.error.code, Some(ErrorCode::TargetLocked));
    drop(held);

    // Una transacción interrumpida reserva el target hasta `rollback`.
    let s = session(&t, &sys, BOTH);
    let id = s.transaction_id().to_owned();
    let plan_id = s.plan().plan_id.clone();
    cut::arm_at(Some(Point::BeforeVerify));
    let interrupted = s.execute(&plan_id, &quiet);
    cut::arm_at(None);
    assert!(interrupted.is_err());
    match open(&t, &sys, BOTH) {
        Opened::Plan { plan, .. } => {
            assert_eq!(plan.blocked[0].code, Some(ErrorCode::TargetLocked));
            assert!(plan.blocked[0].message.contains(&id));
        }
        Opened::Session(_) => panic!("debía estar bloqueado"),
    }

    let result = rollback_at(t.root(), &sys, no_mounts(), &id).unwrap();
    assert_eq!(result.state, TransactionState::RolledBack);
    assert_eq!(result.operation, "config.rollback");
    assert!(result.rollback.needed);
    assert_eq!(t.read("etc/hostname"), b"old\n");
    // Ya es final: no se revierte otra vez.
    let e = rollback_at(t.root(), &sys, no_mounts(), &id).unwrap_err();
    assert_eq!(e.error.code, Some(ErrorCode::Unsupported));
    assert!(
        e.error.message.contains("final state"),
        "{}",
        e.error.message
    );
}

#[test]
fn rollback_refuses_what_is_not_the_interrupted_transaction() {
    let t = system("app-rollback-refused");
    let sys = Sys::new(&t, "old");
    for (id, says) in [
        ("nope", "not a transaction id"),
        ("20260101T000000Z-0001", "does not exist"),
    ] {
        let e = rollback_at(t.root(), &sys, no_mounts(), id).unwrap_err();
        assert_eq!(e.error.code, Some(ErrorCode::Unsupported), "{id}");
        assert!(e.error.message.contains(says), "{id}: {}", e.error.message);
    }
    // Un objeto cambiado por otro: bloqueo previo con DRIFT_CONFLICT, y la transacción sigue.
    let s = session(&t, &sys, BOTH);
    let id = s.transaction_id().to_owned();
    let plan_id = s.plan().plan_id.clone();
    cut::arm_at(Some(Point::BeforeVerify));
    let _ = s.execute(&plan_id, &quiet);
    cut::arm_at(None);
    t.write("etc/hosts", b"127.0.1.1 third\n", 0o644);
    let e = rollback_at(t.root(), &sys, no_mounts(), &id).unwrap_err();
    assert_eq!(e.error.code, Some(ErrorCode::DriftConflict));
    assert!(
        e.error.message.contains("/etc/hosts"),
        "{}",
        e.error.message
    );
}

#[test]
fn locales_are_applied_through_the_session() {
    // Un sistema con el paquete locales: generate y default en una sola transacción.
    let t = locale_system("app-locales");
    let sys = Sys::new(&t, "old");
    let s = session(&t, &sys, LOCALES);
    let ids: Vec<FieldId> = s.plan().changes.iter().map(|c| c.id.clone()).collect();
    assert_eq!(
        ids,
        [
            FieldId::from(Field::LocaleGenerate),
            FieldId::from(Field::LocaleDefault)
        ]
    );
    let plan_id = s.plan().plan_id.clone();
    let result = s.execute(&plan_id, &quiet).unwrap();
    assert_eq!(result.state, TransactionState::Committed, "{result:?}");
    assert_eq!(result.changed, 3);
    assert!(
        result
            .fields
            .iter()
            .all(|f| f.result == Some(FieldResult::Verified)),
        "{result:?}"
    );
    match open(&t, &sys, LOCALES) {
        Opened::Plan { plan, .. } => assert_eq!(plan.status, PlanStatus::NoChanges),
        Opened::Session(_) => panic!("debía ser no_changes"),
    }
}

/// Las ediciones de la TUI como texto, con o sin `keep_managed` (plan de P2, §2.11).
fn edits(text: &str, keep_managed: bool) -> ApplyRequest {
    ApplyRequest {
        recipe: RecipeSource::Inline(format!("schema_version: 1\nsystem:\n{text}")),
        resolve_drift: Vec::new(),
        keep_managed,
        confirm_within: None,
        network_edits: Vec::new(),
    }
}

fn session_of<'a>(t: &TempRoot, sys: &'a Sys, request: &ApplyRequest) -> Box<ApplySession<'a>> {
    match ApplySession::open_at(t.root(), sys, no_mounts(), request) {
        Ok(Opened::Session(s)) => s,
        Ok(Opened::Plan { plan, .. }) => panic!("sin sesión: {:?}", plan.blocked),
        Err(e) => panic!("{e:?}"),
    }
}

/// Unas ediciones con `keep_managed` se completan con lo gestionado que no declaran: nada deja
/// de gestionarse y lo planificado, también su huella, es la receta completada. Sin la opción,
/// como en la CLI, lo no declarado deja de gestionarse.
#[test]
fn keep_managed_completes_the_edits_with_what_is_managed() {
    let t = system("app-keep-managed");
    let sys = Sys::new(&t, "old");
    let s = session(&t, &sys, BOTH);
    let plan_id = s.plan().plan_id.clone();
    assert_eq!(
        s.execute(&plan_id, &quiet).unwrap().state,
        TransactionState::Committed
    );

    let s = session_of(&t, &sys, &edits("  hostname: other\n", false));
    let unmanaged: Vec<_> = s
        .plan()
        .changes
        .iter()
        .filter(|c| c.kind == ChangeKind::Unmanage)
        .map(|c| c.id.clone())
        .collect();
    assert_eq!(unmanaged, [FieldId::from(Field::Timezone)]);
    drop(s);

    // `plan` (sin sesión ni bloqueo) completa igual cuando puede leer el estado.
    let request = |keep_managed| PlanRequest {
        recipe: RecipeSource::Inline("schema_version: 1\nsystem:\n  hostname: other\n".to_owned()),
        resolve_drift: Vec::new(),
        keep_managed,
        confirm_within: None,
        network_edits: Vec::new(),
    };
    let unmanages = |keep_managed| {
        plan_at(&t.root(), sys.effects(), &request(keep_managed))
            .unwrap()
            .changes
            .iter()
            .filter(|c| c.kind == ChangeKind::Unmanage)
            .count()
    };
    assert_eq!((unmanages(false), unmanages(true)), (1, 0));

    let s = session_of(&t, &sys, &edits("  hostname: other\n", true));
    assert!(
        s.plan()
            .changes
            .iter()
            .all(|c| c.kind != ChangeKind::Unmanage),
        "{:?}",
        s.plan().changes
    );
    let completed = "schema_version: 1\nsystem:\n  hostname: \"other\"\n  timezone: \
                     \"Europe/Madrid\"\n";
    assert_eq!(
        s.plan().recipe_fingerprint,
        format!("sha256:{}", sha256_hex(completed.as_bytes()))
    );
    let plan_id = s.plan().plan_id.clone();
    assert_eq!(
        s.execute(&plan_id, &quiet).unwrap().state,
        TransactionState::Committed
    );
    // Los dos siguen gestionados: la misma receta completa no tiene nada que hacer.
    let both = "  hostname: other\n  timezone: Europe/Madrid\n";
    match ApplySession::open_at(t.root(), &sys, no_mounts(), &edits(both, false)).unwrap() {
        Opened::Plan { plan, .. } => assert_eq!(plan.status, PlanStatus::NoChanges),
        Opened::Session(s) => panic!("debía ser no_changes: {:?}", s.plan().changes),
    }
}

/// El mismo texto como fichero o como `Inline` es la misma receta y da el mismo plan.
#[test]
fn a_recipe_as_a_file_or_as_text_gives_the_same_plan() {
    let t = system("app-inline");
    let sys = Sys::new(&t, "old");
    let file = session(&t, &sys, BOTH).plan().clone();
    let text = session_of(&t, &sys, &edits(BOTH, false)).plan().clone();
    assert_eq!(text.plan_id, file.plan_id);
    assert_eq!(text.recipe_fingerprint, file.recipe_fingerprint);
}

/// Un campo gestionado con el último valor desconocido no se puede declarar: completar bloquea
/// en vez de dejarlo de gestionar sin decirlo. Lo que declaran las ediciones no se completa.
#[test]
fn a_managed_field_with_an_unknown_value_blocks_the_completion() {
    let edits =
        crate::model::recipe::parse(b"schema_version: 1\nsystem:\n  hostname: other\n").unwrap();
    let id = TransactionId::parse("20261111T120000Z-0001").unwrap();
    let entry = |value| ManagedField {
        value,
        transaction_id: id.clone(),
    };
    let mut managed = Managed::default();
    managed
        .fields
        .insert("system.hostname".to_owned(), entry(None));
    let (recipe, _) = super::super::plan::complete(edits.clone(), &managed).unwrap();
    assert_eq!(recipe, edits, "lo declarado no se toca");

    managed
        .fields
        .insert("system.timezone".to_owned(), entry(None));
    let e = super::super::plan::complete(edits.clone(), &managed).unwrap_err();
    assert!(
        e.error.message.starts_with(
            "system.timezone is managed but its last applied value is \
                                     unknown"
        ),
        "{}",
        e.error.message
    );
    managed.fields.insert(
        "system.timezone".to_owned(),
        entry(Some(Value::List(vec!["Etc/UTC".to_owned()]))),
    );
    let e = super::super::plan::complete(edits, &managed).unwrap_err();
    assert!(
        e.error.message.contains("wrong type"),
        "{}",
        e.error.message
    );
}

/// Completar no hace crecer una receta válida por encima del límite: `generate` se
/// escribe sin repetidos, como lo lee `desired`, y por eso entre comillas cabe.
#[test]
fn completing_a_recipe_near_the_size_bound_does_not_block_it() {
    let names = "en_US.UTF-8, ".repeat(75_000);
    let text = format!("schema_version: 1\nsystem:\n  locale:\n    generate: [{names}]\n");
    assert!(
        text.len() < crate::model::recipe::MAX_BYTES,
        "{}",
        text.len()
    );
    let read = crate::model::recipe::parse(text.as_bytes()).unwrap();
    let (recipe, bytes) = super::super::plan::complete(read, &Managed::default())
        .unwrap_or_else(|e| panic!("{}", e.error.message));
    let generate = recipe
        .system
        .and_then(|s| s.locale)
        .and_then(|l| l.generate);
    assert_eq!(generate, Some(vec!["en_US.UTF-8".to_owned()]));
    assert!(bytes.len() < 100, "{}", bytes.len());
}

/// Las ediciones de la TUI son una receta con solo los campos editados, que se lee como tal
/// (plan de P2, §2.11); sin ediciones, una receta que no declara nada.
#[test]
fn edits_are_a_recipe_with_only_the_edited_fields() {
    let read = |e: &Edits| match e.recipe() {
        RecipeSource::Inline(text) => crate::model::recipe::parse(text.as_bytes()).unwrap(),
        RecipeSource::File(f) => panic!("{f:?}"),
    };
    let none = Edits::default();
    assert!(none.is_empty());
    let system = read(&none).system.unwrap();
    assert_eq!(
        (system.hostname, system.timezone, system.locale),
        (None, None, None)
    );
    let edits = Edits {
        hostname: Some("null".to_owned()),
        locale_generate: Some(vec!["de_DE.UTF-8".to_owned(), "en_US.UTF-8".to_owned()]),
        ..Edits::default()
    };
    assert!(!edits.is_empty());
    let system = read(&edits).system.unwrap();
    assert_eq!(system.hostname.as_deref(), Some("null"));
    assert_eq!(system.timezone, None);
    let locale = system.locale.unwrap();
    assert_eq!(locale.default, None);
    assert_eq!(
        locale.generate,
        Some(vec!["de_DE.UTF-8".to_owned(), "en_US.UTF-8".to_owned()])
    );
}

/// `accepts` es la regla de la receta para cada campo.
#[test]
fn accepts_follows_the_recipe_rules() {
    assert!(accepts(Field::Hostname, "bd-gateway") && !accepts(Field::Hostname, "BD"));
    assert!(accepts(Field::Timezone, "Europe/Madrid") && !accepts(Field::Timezone, "../etc"));
    for field in [Field::LocaleDefault, Field::LocaleGenerate] {
        assert!(accepts(field, "de_DE.UTF-8") && !accepts(field, "german"));
    }
}

/// Una sesión de `apply` sobre la red de `executor::tests::apply_network`, con la receta `text`
/// entera (no la de sistema de `recipe`).
fn network_session<'a>(t: &TempRoot, sys: &'a Sys, text: &str) -> Box<ApplySession<'a>> {
    t.write("network.yaml", text.as_bytes(), 0o644);
    let request = ApplyRequest {
        recipe: RecipeSource::File(t.abs("network.yaml")),
        resolve_drift: Vec::new(),
        keep_managed: false,
        confirm_within: Some(300),
        network_edits: Vec::new(),
    };
    match ApplySession::open_at(t.root(), sys, no_mounts(), &request)
        .unwrap_or_else(|e| panic!("{e:?}"))
    {
        Opened::Session(s) => s,
        Opened::Plan { plan, .. } => panic!("sin sesión: {:#?}", plan.blocked),
    }
}

#[test]
fn a_network_change_through_the_session_awaits_confirmation_with_its_deadline() {
    use crate::executor::tests::apply_network::{MOVE, system as network_system};
    let (t, sys) = network_system("app-apply-network");
    let s = network_session(&t, &sys, MOVE);
    let plan_id = s.plan().plan_id.clone();
    assert_eq!(
        s.plan().recovery.map(|r| r.confirm_seconds),
        Some(300),
        "--confirm-within entra en el plan"
    );
    let result = s.execute(&plan_id, &quiet).unwrap();
    assert_eq!(result.state, TransactionState::AwaitingConfirmation);
    assert!(!result.verified);
    assert!(result.rollback.available);
    // 60 s de `APPLY` y `VERIFY` más los 300 de confirmar, en el reloj de la prueba.
    assert!(sys.calls()[0].ends_with(&format!(" 360000 {}", result.transaction_id)));
    assert!(result.deadline.is_some());
    // Una segunda escritura encuentra el target reservado y dice cómo cerrarlo.
    let request = ApplyRequest {
        recipe: RecipeSource::File(t.abs("network.yaml")),
        resolve_drift: Vec::new(),
        keep_managed: false,
        confirm_within: None,
        network_edits: Vec::new(),
    };
    let Opened::Plan { plan, .. } = ApplySession::open_at(t.root(), &sys, no_mounts(), &request)
        .unwrap_or_else(|e| panic!("{e:?}"))
    else {
        panic!("abrió otra sesión con el target reservado");
    };
    let locked = plan
        .blocked
        .iter()
        .find(|c| c.code == Some(ErrorCode::TargetLocked))
        .unwrap_or_else(|| panic!("{:#?}", plan.blocked));
    assert!(
        locked
            .message
            .contains(&format!("debtune confirm {}", result.transaction_id)),
        "{}",
        locked.message
    );
}

#[test]
fn a_network_plan_that_only_adopts_commits_through_the_session() {
    use crate::executor::tests::apply_network::{ADOPT, system as network_system};
    let (t, sys) = network_system("app-adopt-network");
    let s = network_session(&t, &sys, ADOPT);
    let plan_id = s.plan().plan_id.clone();
    let result = s.execute(&plan_id, &quiet).unwrap();
    assert_eq!(result.state, TransactionState::Committed);
    assert_eq!(result.deadline, None);
    assert!(sys.calls().is_empty(), "{:?}", sys.calls());
}

#[test]
fn the_terminal_interface_never_reaches_a_network_change() {
    use crate::executor::tests::apply_network::{ADOPT, system as network_system};
    use crate::executor::tests::network::WAN;
    // `network.interfaces.wan.ipv4.method` gestionado (dhcp), y después cambiado por otro actor.
    let (t, sys) = network_system("app-tui-no-network");
    let s = network_session(&t, &sys, ADOPT);
    let plan_id = s.plan().plan_id.clone();
    assert_eq!(
        s.execute(&plan_id, &quiet).unwrap().state,
        TransactionState::Committed
    );
    t.write(
        WAN.trim_start_matches('/'),
        b"[Match]\nName=wan0\n\n[Network]\nAddress=192.0.2.10/24\n",
        0o644,
    );
    // Como la TUI: la receta de sus ediciones, que no lleva red, completada con lo gestionado, y
    // la deriva de un campo de red sobrescrita. La TUI no escribe red hasta P3-5, que dirá cómo
    // confirmar: si un día llega a un cambio de red, esta prueba falla.
    let request = ApplyRequest {
        recipe: RecipeSource::Inline("schema_version: 1\nsystem:\n  timezone: Etc/UTC\n".into()),
        resolve_drift: vec!["network.interfaces.wan.ipv4.method".to_owned()],
        keep_managed: true,
        confirm_within: None,
        network_edits: Vec::new(),
    };
    let plan = match ApplySession::open_at(t.root(), &sys, no_mounts(), &request) {
        Ok(Opened::Session(s)) => s.plan().clone(),
        Ok(Opened::Plan { plan, .. }) => *plan,
        Err(e) => panic!("{e:?}"),
    };
    assert!(
        plan.changes.iter().all(|c| c.id.system().is_some()),
        "{:?}",
        plan.changes
    );
    assert_eq!(plan.recovery, None);
    assert!(sys.calls().is_empty(), "{:?}", sys.calls());
}

mod network_edits;
