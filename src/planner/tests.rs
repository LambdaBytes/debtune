//! Pruebas del planner sobre árboles temporales (plan de P2, §4, P2-2): ninguna escritura,
//! `no_changes` al coincidir, cada causa de `blocked` con su código, deriva con tres valores,
//! adoptar, sobrescribir y dejar de gestionar, CFG-03 y las huellas.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

use super::{
    ChangeKind, DriftEntry, Input, ManagedEntry, Plan, TransactionRef, plan, status_state,
};
use crate::adapters::hostname::tests::{Kernel, no_mounts};
use crate::adapters::{Field, FieldId};
use crate::fsops::tests::TempRoot;
use crate::model::recipe::{self, Recipe};
use crate::model::{ErrorCode, PlanStatus, RiskReason, TargetKind, TransactionState};
use crate::state::{Change, FieldRecord, FieldResult, Previous, Store, Value};

/// Un sistema con hostname `old` (persistido y del kernel), su línea 127.0.1.1 y la zona Etc/UTC.
fn system(name: &str) -> TempRoot {
    let t = TempRoot::new(name);
    t.write("etc/hostname", b"old\n", 0o644);
    t.write(
        "etc/hosts",
        b"127.0.0.1\tlocalhost\n127.0.1.1\told\n",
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

fn recipe(text: &str) -> (Vec<u8>, Recipe) {
    let bytes = format!("schema_version: 1\nsystem:\n{text}").into_bytes();
    let parsed = recipe::parse(&bytes).unwrap();
    (bytes, parsed)
}

fn plan_for(t: &TempRoot, kernel: &'static str, text: &str, resolve: &[Field]) -> Plan {
    let (bytes, recipe) = recipe(text);
    plan(&Input {
        root: &t.root(),
        effects: &Kernel(kernel),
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
    .plan
}

/// Deja `field = value` como último aplicado, con una transacción `committed`.
fn applied(t: &TempRoot, field: Field, value: &str) {
    applied_value(t, field, Value::Text(value.to_owned()));
}

fn applied_value(t: &TempRoot, field: Field, value: Value) {
    let s = Store::open(&t.root()).unwrap();
    let record = FieldRecord {
        field: field.as_str().to_owned(),
        change: Change::Set,
        previous: Previous {
            persisted: None,
            effective: None,
            resolvable: None,
        },
        written: Some(value),
        result: Some(FieldResult::Verified),
    };
    let mut tx = s
        .arm(TargetKind::Live, "plan", vec![record], vec![])
        .unwrap()
        .publish()
        .unwrap();
    s.transition(&mut tx, TransactionState::Committed).unwrap();
    s.release_reserve(&tx.transaction_id).unwrap();
    s.sync_index().unwrap();
}

/// Rutas, tipos, tamaños y contenido de todo el árbol.
fn fingerprint(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let meta = fs::symlink_metadata(&path).unwrap();
            let line = if meta.is_dir() {
                stack.push(path.clone());
                format!("{} dir", path.display())
            } else if meta.file_type().is_symlink() {
                format!("{} -> {:?}", path.display(), fs::read_link(&path).unwrap())
            } else {
                format!("{} {:?}", path.display(), fs::read(&path).unwrap())
            };
            out.push(line);
        }
    }
    out.sort();
    out
}

#[test]
fn planning_writes_nothing_with_or_without_state() {
    let t = system("plan-nowrite");
    let before = fingerprint(t.path());
    let p = plan_for(
        &t,
        "old",
        "  hostname: new\n  timezone: Europe/Madrid\n",
        &[],
    );
    assert_eq!(p.status, PlanStatus::Planned);
    assert_eq!(fingerprint(t.path()), before, "sin estado");

    applied(&t, Field::Hostname, "old");
    let before = fingerprint(t.path());
    plan_for(&t, "old", "  hostname: new\n", &[]);
    assert_eq!(fingerprint(t.path()), before, "con estado");
}

#[test]
fn a_new_value_is_a_set_with_its_effects_risk_and_verifications() {
    let t = system("plan-set");
    let p = plan_for(&t, "old", "  hostname: new\n", &[]);
    assert_eq!(p.status, PlanStatus::Planned, "{:?}", p.blocked);
    assert_eq!(p.changes.len(), 1);
    let c = &p.changes[0];
    assert_eq!(
        (c.id.clone(), c.kind),
        (Field::Hostname.into(), ChangeKind::Set)
    );
    assert_eq!(c.before, Some(Value::Text("old".into())));
    assert_eq!(c.before_effective, Some(Value::Text("old".into())));
    assert_eq!(c.after, Some(Value::Text("new".into())));
    assert_eq!(c.owned_files, ["/etc/hostname", "/etc/hosts"]);
    let objects: Vec<&str> = p.effects.iter().map(|e| e.object.as_str()).collect();
    assert_eq!(objects, ["/etc/hostname", "/etc/hosts", "kernel.hostname"]);
    assert_eq!(p.risk.reasons, [RiskReason::HostnameChangeAffectsServices]);
    assert_eq!(p.verification.len(), 3);
    assert_eq!(p.drift, Some(vec![]));
    assert!(p.plan_id.starts_with("sha256:") && p.plan_id.len() == 71);
    assert_eq!(
        plan_for(&t, "old", "  hostname: new\n", &[]).plan_id,
        p.plan_id,
        "reproducible"
    );
}

#[test]
fn a_first_declaration_that_already_matches_is_adopted_then_no_changes() {
    let t = system("plan-adopt");
    let p = plan_for(&t, "old", "  hostname: old\n", &[]);
    assert_eq!(p.status, PlanStatus::Planned);
    assert_eq!(p.changes[0].kind, ChangeKind::Adopt);
    assert!(p.effects.is_empty() && p.changes[0].owned_files.is_empty());

    applied(&t, Field::Hostname, "old");
    let p = plan_for(&t, "old", "  hostname: old\n", &[]);
    assert_eq!(p.status, PlanStatus::NoChanges, "{p:?}");
    assert!(p.changes.is_empty());
}

#[test]
fn drift_blocks_until_resolved_and_shows_three_values() {
    let t = system("plan-drift");
    applied(&t, Field::Hostname, "managed");
    let p = plan_for(&t, "old", "  hostname: new\n", &[]);
    assert_eq!(p.status, PlanStatus::Blocked);
    assert_eq!(p.blocked[0].code, Some(ErrorCode::DriftConflict));
    let d = &p.drift.as_ref().unwrap()[0];
    assert_eq!(d.desired, Some(Value::Text("new".into())));
    assert_eq!(d.last_applied, Some(Value::Text("managed".into())));
    assert_eq!(d.current, Some(Value::Text("old".into())));

    // Aunque el deseado coincida con el actual (DA-03).
    let p = plan_for(&t, "old", "  hostname: old\n", &[]);
    assert_eq!(p.status, PlanStatus::Blocked);

    let p = plan_for(&t, "old", "  hostname: new\n", &[Field::Hostname]);
    assert_eq!(p.status, PlanStatus::Planned);
    assert_eq!(p.changes[0].kind, ChangeKind::Set, "sobrescribir");
    let p = plan_for(&t, "old", "  hostname: old\n", &[Field::Hostname]);
    assert_eq!(p.changes[0].kind, ChangeKind::Adopt, "adoptar");
    assert!(p.effects.is_empty());
}

#[test]
fn a_different_kernel_name_is_drift_and_prevents_adopting() {
    let t = system("plan-effective");
    applied(&t, Field::Hostname, "old");
    let p = plan_for(&t, "transient", "  hostname: old\n", &[]);
    assert_eq!(p.status, PlanStatus::Blocked);
    let d = &p.drift.as_ref().unwrap()[0];
    assert_eq!(d.current_effective, Some(Value::Text("transient".into())));
    let p = plan_for(&t, "transient", "  hostname: old\n", &[Field::Hostname]);
    assert_eq!(p.changes[0].kind, ChangeKind::Set, "solo el kernel difiere");
    let objects: Vec<&str> = p.effects.iter().map(|e| e.object.as_str()).collect();
    assert_eq!(objects, ["kernel.hostname"]);
}

#[test]
fn a_managed_key_left_out_of_the_recipe_is_unmanaged() {
    let t = system("plan-unmanage");
    applied(&t, Field::Timezone, "Etc/UTC");
    let p = plan_for(&t, "old", "  hostname: old\n", &[]);
    let unmanage = p.changes.iter().find(|c| c.id == Field::Timezone).unwrap();
    assert_eq!(unmanage.kind, ChangeKind::Unmanage);
    assert_eq!(unmanage.before, Some(Value::Text("Etc/UTC".into())));
    assert_eq!(unmanage.after, None);
}

#[test]
fn an_unfinished_transaction_locks_the_target() {
    let t = system("plan-locked");
    let s = Store::open(&t.root()).unwrap();
    let id = s
        .arm(TargetKind::Live, "plan", vec![], vec![])
        .unwrap()
        .publish()
        .unwrap()
        .transaction_id;
    let p = plan_for(&t, "old", "  hostname: new\n", &[]);
    assert_eq!(p.status, PlanStatus::Blocked);
    assert_eq!(p.blocked[0].code, Some(ErrorCode::TargetLocked));
    assert!(p.blocked[0].message.contains(id.as_str()));
    assert!(p.blocked[0].message.contains("debtune rollback"));
}

/// Una de paquetes no se revierte: el bloqueo no propone `rollback` (plan de P4, P4-3).
#[test]
fn an_unfinished_package_transaction_locks_the_target_without_rollback() {
    let t = system("plan-locked-packages");
    let s = Store::open(&t.root()).unwrap();
    let mut partial = s.arm(TargetKind::Live, "plan", vec![], vec![]).unwrap();
    partial
        .update(|tx| {
            tx.packages = Some(crate::state::PackageRecord {
                mode: crate::state::UpgradeMode::Upgrade,
                actions: Vec::new(),
                worker: None,
                phase: crate::state::PackagePhase::Waiting,
                download_exit: None,
                install_exit: None,
            })
        })
        .unwrap();
    let id = partial.publish().unwrap().transaction_id;
    let p = plan_for(&t, "old", "  hostname: new\n", &[]);
    assert_eq!(p.blocked[0].code, Some(ErrorCode::TargetLocked));
    let message = &p.blocked[0].message;
    assert!(message.contains(id.as_str()), "{message}");
    assert!(
        message.contains("it changes packages and its worker was waiting; see debtune status"),
        "{message}"
    );
    assert!(!message.contains("rollback"), "{message}");
    let got = status_state(&t.root(), &Kernel("old"), &no_mounts(), None);
    let reserved = got.transaction.unwrap();
    assert_eq!(reserved.transaction_id, id.to_string());
    assert_eq!(reserved.phase, Some(crate::state::PackagePhase::Waiting));
}

#[test]
fn status_without_state_manages_nothing() {
    let t = system("status-absent");
    let got = status_state(&t.root(), &Kernel("old"), &no_mounts(), None);
    assert_eq!(got.managed, Some(vec![]));
    assert_eq!(got.drift, Some(vec![]));
    assert_eq!(got.transaction, None);
    assert!(got.warnings.is_empty(), "{:?}", got.warnings);
}

#[test]
fn status_lists_what_is_managed_and_its_drift_with_the_desired_value() {
    let t = system("status-ready");
    applied(&t, Field::Hostname, "managed");
    applied(&t, Field::Timezone, "Etc/UTC");
    let ids = t.names("var/lib/debtune/transactions");
    let (_, desired) = recipe("  hostname: wanted\n");
    let got = status_state(&t.root(), &Kernel("kernel"), &no_mounts(), Some(&desired));
    assert_eq!(
        got.managed,
        Some(vec![
            ManagedEntry {
                field: Field::Hostname.into(),
                value: Some(Value::Text("managed".into())),
                transaction_id: ids[0].clone(),
            },
            ManagedEntry {
                field: Field::Timezone.into(),
                value: Some(Value::Text("Etc/UTC".into())),
                transaction_id: ids[1].clone(),
            },
        ])
    );
    // La zona sigue como se aplicó; el hostname no, y el deseado sale de la receta.
    assert_eq!(
        got.drift,
        Some(vec![DriftEntry {
            field: Field::Hostname.into(),
            desired: Some(Value::Text("wanted".into())),
            last_applied: Some(Value::Text("managed".into())),
            current: Some(Value::Text("old".into())),
            current_effective: Some(Value::Text("kernel".into())),
        }])
    );
    assert_eq!(got.transaction, None);
    assert!(got.warnings.is_empty(), "{:?}", got.warnings);

    let got = status_state(&t.root(), &Kernel("kernel"), &no_mounts(), None);
    assert_eq!(
        got.drift.unwrap()[0].desired,
        None,
        "sin receta, sin deseado"
    );
}

#[test]
fn status_shows_the_transaction_that_reserves_the_target() {
    let t = system("status-unfinished");
    let s = Store::open(&t.root()).unwrap();
    let tx = s
        .arm(TargetKind::Live, "plan", vec![], vec![])
        .unwrap()
        .publish()
        .unwrap();
    let got = status_state(&t.root(), &Kernel("old"), &no_mounts(), None);
    assert_eq!(
        got.transaction,
        Some(TransactionRef {
            transaction_id: tx.transaction_id.to_string(),
            state: tx.history.last().map(|h| h.state),
            deadline: None,
            phase: None,
            service: None,
        })
    );
    assert_eq!(got.managed, Some(vec![]));
}

#[test]
fn status_says_that_the_next_apply_removes_a_preparation_a_cut_left() {
    let t = system("status-partial");
    let s = Store::open(&t.root()).unwrap();
    // `arm` sin `publish`: lo que deja un corte durante `ARM`.
    let id = s
        .arm(TargetKind::Live, "plan", vec![], vec![])
        .unwrap()
        .transaction()
        .transaction_id
        .clone();
    let got = status_state(&t.root(), &Kernel("old"), &no_mounts(), None);
    assert_eq!(got.transaction, None);
    assert_eq!(
        got.warnings,
        vec![format!(
            "the preparation of transaction {id} was not published, so nothing was applied; \
             unless a debtune apply is running, the next apply removes it or says why it cannot"
        )]
    );
}

#[test]
fn status_of_an_unreadable_or_damaged_state_is_unknown_with_its_reason() {
    use std::os::unix::fs::PermissionsExt;
    let t = system("status-unreadable");
    applied(&t, Field::Hostname, "old");
    let dir = t.abs("var/lib/debtune");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o000)).unwrap();
    let got = status_state(&t.root(), &Kernel("old"), &no_mounts(), None);
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        (got.managed, got.drift, got.transaction),
        (None, None, None)
    );
    assert!(
        got.warnings[0].contains("cannot be read"),
        "{:?}",
        got.warnings
    );

    let tx = t.names("var/lib/debtune/transactions").remove(0);
    t.write(
        &format!("var/lib/debtune/transactions/{tx}/transaction.json"),
        b"{broken",
        0o600,
    );
    let got = status_state(&t.root(), &Kernel("old"), &no_mounts(), None);
    assert_eq!(
        (got.managed, got.drift, got.transaction),
        (None, None, None)
    );
    assert!(got.warnings[0].contains("damaged"), "{:?}", got.warnings);
}

#[test]
fn a_damaged_transaction_blocks_but_a_damaged_index_is_rebuilt() {
    let t = system("plan-damaged");
    applied(&t, Field::Hostname, "old");
    t.write("var/lib/debtune/managed.json", b"{broken", 0o600);
    let p = plan_for(&t, "old", "  hostname: old\n", &[]);
    assert_eq!(p.status, PlanStatus::NoChanges, "{:?}", p.blocked);

    let tx = t.names("var/lib/debtune/transactions").remove(0);
    t.write(
        &format!("var/lib/debtune/transactions/{tx}/transaction.json"),
        b"{broken",
        0o600,
    );
    let p = plan_for(&t, "old", "  hostname: old\n", &[]);
    assert_eq!(p.status, PlanStatus::Blocked);
    assert_eq!(p.blocked[0].code, None);
    assert!(p.blocked[0].message.contains("damaged"), "{:?}", p.blocked);
}

#[test]
fn an_unreadable_state_leaves_drift_unknown_and_the_plan_informative() {
    use std::os::unix::fs::PermissionsExt;
    let t = system("plan-unreadable");
    applied(&t, Field::Hostname, "managed");
    let dir = t.abs("var/lib/debtune");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o000)).unwrap();
    let p = plan_for(&t, "old", "  hostname: new\n", &[]);
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(p.drift, None);
    assert_eq!(p.status, PlanStatus::Planned, "{:?}", p.blocked);
    assert!(p.warnings.iter().any(|w| w.contains("informative")));
}

#[test]
fn a_recipe_with_only_the_hostname_touches_nothing_else_cfg03() {
    let t = system("plan-cfg03");
    let p = plan_for(&t, "old", "  hostname: new\n", &[]);
    assert!(p.changes.iter().all(|c| c.id == Field::Hostname));
    assert!(
        p.effects.iter().all(
            |e| ["/etc/hostname", "/etc/hosts", "kernel.hostname"].contains(&e.object.as_str())
        )
    );
    // Cambiar la zona del sistema no cambia un plan que no la toca.
    symlink(
        "/usr/share/zoneinfo/Europe/Madrid",
        t.abs("etc/localtime.new"),
    )
    .unwrap();
    fs::rename(t.abs("etc/localtime.new"), t.abs("etc/localtime")).unwrap();
    assert_eq!(
        plan_for(&t, "old", "  hostname: new\n", &[]).plan_id,
        p.plan_id
    );
}

fn plan_locales(t: &TempRoot, archive: Vec<&'static str>, text: &str, resolve: &[Field]) -> Plan {
    use crate::adapters::locale::tests::Fake;
    let (bytes, recipe) = recipe(text);
    plan(&Input {
        root: &t.root(),
        effects: &Fake(archive),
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
    .plan
}

const LOCALES: &str =
    "  locale:\n    default: de_DE.UTF-8\n    generate: [en_US.UTF-8, de_DE.UTF-8]\n";

#[test]
fn locales_are_planned_with_their_effects_and_the_archive_space() {
    use crate::adapters::locale::tests::locales;
    let t = locales("plan-locales");
    let p = plan_locales(&t, vec!["en_US.utf8"], LOCALES, &[]);
    assert_eq!(p.status, PlanStatus::Planned, "{:?}", p.blocked);
    let kinds: Vec<(Field, ChangeKind)> = p
        .changes
        .iter()
        .map(|c| (c.id.system().unwrap_or_else(|| panic!("{}", c.id)), c.kind))
        .collect();
    // Lo que se genera va antes que el predeterminado, que así nunca nombra uno sin compilar.
    assert_eq!(
        kinds,
        [
            (Field::LocaleGenerate, ChangeKind::Set),
            (Field::LocaleDefault, ChangeKind::Set)
        ]
    );
    let generate = &p.changes[0];
    assert_eq!(
        generate.before,
        Some(Value::List(vec!["en_US.UTF-8".into()]))
    );
    let objects: Vec<&str> = p.effects.iter().map(|e| e.object.as_str()).collect();
    assert_eq!(
        objects,
        [
            "/etc/locale.gen",
            "/usr/lib/locale/locale-archive",
            "/etc/locale.conf"
        ]
    );
    // El archivo: copia, preparación con lo añadido y el anterior mapeado.
    let estimate = crate::adapters::locale::ADDED_ESTIMATE;
    assert!(p.space[0].required > 3 * 1000 + estimate, "{:?}", p.space);
    assert!(
        p.verification
            .contains(&crate::model::Verification::LocalesGenerated)
    );
}

#[test]
fn a_generated_locale_that_disappeared_is_drift() {
    use crate::adapters::locale::tests::locales;
    let t = locales("plan-locales-drift");
    let s = Store::open(&t.root()).unwrap();
    let record = FieldRecord {
        field: Field::LocaleGenerate.as_str().to_owned(),
        change: Change::Set,
        previous: Previous {
            persisted: None,
            effective: None,
            resolvable: None,
        },
        written: Some(Value::List(vec!["de_DE.UTF-8".into()])),
        result: Some(FieldResult::Verified),
    };
    let mut tx = s
        .arm(TargetKind::Live, "plan", vec![record], vec![])
        .unwrap()
        .publish()
        .unwrap();
    s.transition(&mut tx, TransactionState::Committed).unwrap();
    s.sync_index().unwrap();
    let text = "  locale:\n    generate: [de_DE.UTF-8]\n";
    // de_DE se aplicó, pero ya no está activo ni compilado.
    let p = plan_locales(&t, vec!["en_US.utf8"], text, &[]);
    assert_eq!(p.status, PlanStatus::Blocked);
    assert_eq!(p.blocked[0].code, Some(ErrorCode::DriftConflict));
    let d = &p.drift.as_ref().unwrap()[0];
    assert_eq!(
        d.last_applied,
        Some(Value::List(vec!["de_DE.UTF-8".into()]))
    );
    assert_eq!(d.current, Some(Value::List(vec![])));
    let p = plan_locales(&t, vec!["en_US.utf8"], text, &[Field::LocaleGenerate]);
    assert_eq!(
        p.changes[0].kind,
        ChangeKind::Set,
        "sobrescribir: generarlo otra vez"
    );
}

#[test]
fn a_default_that_will_not_be_generated_is_invalid_for_this_target() {
    use crate::adapters::locale::tests::locales;
    let t = locales("plan-locales-default");
    let p = plan_locales(
        &t,
        vec!["en_US.utf8"],
        "  locale:\n    default: de_DE.UTF-8\n",
        &[],
    );
    assert_eq!(p.status, PlanStatus::Blocked);
    assert_eq!(p.blocked[0].code, Some(ErrorCode::InvalidRecipe));
    assert_eq!(p.blocked[0].field, Some(Field::LocaleDefault.into()));
}

#[test]
fn a_changed_zone_source_or_object_changes_the_fingerprints() {
    let t = system("plan-fingerprints");
    let text = "  timezone: Europe/Madrid\n";
    let p = plan_for(&t, "old", text, &[]);
    t.write("usr/share/zoneinfo/Europe/Madrid", b"TZif2other", 0o644);
    let q = plan_for(&t, "old", text, &[]);
    assert_ne!(q.observed_revision, p.observed_revision, "fuente TZif");
    assert_ne!(q.plan_id, p.plan_id);
    assert_eq!(q.recipe_fingerprint, p.recipe_fingerprint);

    let other = plan_for(&t, "old", "  timezone: Europe/Madrid # x\n", &[]);
    assert_ne!(
        other.recipe_fingerprint, q.recipe_fingerprint,
        "otros bytes de receta"
    );
}

#[test]
fn each_input_of_localedef_changes_the_observed_revision_and_the_plan_id() {
    use crate::adapters::locale::tests::locales;
    let t = locales("plan-locale-inputs");
    let text = "  locale:\n    generate: [de_DE.UTF-8]\n";
    let mut last = plan_locales(&t, vec!["en_US.utf8"], text, &[]);
    assert_eq!(last.status, PlanStatus::Planned, "{:?}", last.blocked);
    // Cada entrada de la regla de §2.8; la última solo la ve el listado del directorio.
    t.mkdir_mode("usr/sbin", 0o755);
    for (path, bytes, mode, what) in [
        (
            "usr/bin/localedef",
            &b"ELF localedef 2"[..],
            0o755,
            "el binario",
        ),
        ("usr/bin/gzip", b"ELF gzip 2", 0o755, "gzip en el PATH fijo"),
        (
            "usr/share/locale/locale.alias",
            b"german de_DE.UTF-8\n",
            0o644,
            "los alias",
        ),
        (
            "usr/share/i18n/charmaps/UTF-8.gz",
            b"gz charmap 2",
            0o644,
            "el charmap",
        ),
        (
            "usr/share/i18n/locales/de_DE",
            b"LC_CTYPE\ncopy \"i18n\"\nEND LC_CTYPE\n",
            0o644,
            "la fuente",
        ),
        (
            "usr/share/i18n/locales/i18n_ctype",
            b"LC_CTYPE\n%\nEND LC_CTYPE\n",
            0o644,
            "un copy de un copy",
        ),
        (
            "usr/share/i18n/locales/fr_FR",
            b"LC_CTYPE\nEND LC_CTYPE\n",
            0o644,
            "un fichero nuevo",
        ),
        (
            "usr/share/i18n/charmaps/ISO-8859-1.gz",
            b"gz",
            0o644,
            "un charmap nuevo",
        ),
        // Antes en el PATH: sin permiso de ejecución se salta, pero cuenta; con él, es el que se
        // ejecuta.
        (
            "usr/sbin/gzip",
            b"ELF other gzip",
            0o644,
            "un gzip no ejecutable antes",
        ),
        (
            "usr/sbin/gzip",
            b"ELF other gzip",
            0o755,
            "ese gzip, ya ejecutable",
        ),
    ] {
        t.write(path, bytes, mode);
        let p = plan_locales(&t, vec!["en_US.utf8"], text, &[]);
        assert_eq!(p.status, PlanStatus::Planned, "{what}: {:?}", p.blocked);
        assert_ne!(p.observed_revision, last.observed_revision, "{what}");
        assert_ne!(p.plan_id, last.plan_id, "{what}");
        last = p;
    }
    // El mismo número de entradas y del mismo tipo, con otro nombre.
    fs::rename(
        t.abs("usr/share/i18n/locales/fr_FR"),
        t.abs("usr/share/i18n/locales/it_IT"),
    )
    .unwrap();
    let p = plan_locales(&t, vec!["en_US.utf8"], text, &[]);
    assert_ne!(p.observed_revision, last.observed_revision, "un nombre");
    assert_ne!(p.plan_id, last.plan_id, "un nombre");
}

/// Los locales de las pruebas con de_DE y en_US activos y compilados, y los dos como último
/// `generate` aplicado.
fn two_generated(name: &str) -> TempRoot {
    use crate::adapters::locale::tests::locales;
    let t = locales(name);
    t.write(
        "etc/locale.gen",
        b"de_DE.UTF-8 UTF-8\nen_US.UTF-8 UTF-8\n",
        0o644,
    );
    let both = vec!["de_DE.UTF-8".to_owned(), "en_US.UTF-8".to_owned()];
    applied_value(&t, Field::LocaleGenerate, Value::List(both));
    t
}

#[test]
fn generate_is_additive_so_a_locale_left_out_of_the_recipe_is_not_drift() {
    let t = two_generated("plan-generate-additive");
    let archive = vec!["de_DE.utf8", "en_US.utf8"];
    let p = plan_locales(&t, archive, "  locale:\n    generate: [en_US.UTF-8]\n", &[]);
    // La deriva se mide frente a lo último aplicado (los dos siguen ahí), no frente a la receta.
    assert_eq!(p.drift, Some(vec![]));
    assert!(
        p.blocked
            .iter()
            .all(|c| c.code != Some(ErrorCode::DriftConflict)),
        "{:?}",
        p.blocked
    );
}

/// Reducir `generate` registra la lista nueva con un `adopt`, aunque no haya nada que escribir:
/// si no, el índice sigue con el locale que la receta ya no pide, y quitarlo fuera de DebTune
/// daría una deriva falsa (backlog, hallado al revisar P3-2).
#[test]
fn narrowing_generate_records_the_new_list() {
    let t = two_generated("plan-generate-narrow");
    let archive = vec!["de_DE.utf8", "en_US.utf8"];
    let p = plan_locales(&t, archive, "  locale:\n    generate: [en_US.UTF-8]\n", &[]);
    let generate: Vec<_> = p
        .changes
        .iter()
        .filter(|c| c.id == Field::LocaleGenerate)
        .collect();
    assert_eq!(generate.len(), 1, "{:?}", p.changes);
    assert_eq!(generate[0].kind, ChangeKind::Adopt);
    assert_eq!(
        generate[0].after,
        Some(Value::List(vec!["en_US.UTF-8".to_owned()]))
    );
    assert!(
        p.effects.is_empty(),
        "no hay nada que escribir: {:?}",
        p.effects
    );
}

/// Ampliar `generate` con un locale ya compilado, o solo reordenarla, no registra nada: no hay
/// nada que escribir ni un locale que deje de pedirse.
#[test]
fn widening_or_reordering_generate_is_no_change() {
    use crate::adapters::locale::tests::locales;
    let t = locales("plan-generate-widen");
    t.write(
        "etc/locale.gen",
        b"de_DE.UTF-8 UTF-8\nen_US.UTF-8 UTF-8\n",
        0o644,
    );
    applied_value(
        &t,
        Field::LocaleGenerate,
        Value::List(vec!["en_US.UTF-8".to_owned()]),
    );
    let archive = vec!["de_DE.utf8", "en_US.utf8"];
    let p = plan_locales(
        &t,
        archive.clone(),
        "  locale:\n    generate: [en_US.UTF-8, de_DE.UTF-8]\n",
        &[],
    );
    assert_eq!(p.status, PlanStatus::NoChanges, "{:?}", p.changes);
    let t = two_generated("plan-generate-reorder");
    let p = plan_locales(
        &t,
        archive,
        "  locale:\n    generate: [en_US.UTF-8, de_DE.UTF-8]\n",
        &[],
    );
    assert_eq!(p.status, PlanStatus::NoChanges, "{:?}", p.changes);
}

#[test]
fn status_measures_generate_against_the_last_applied_list() {
    use crate::adapters::locale::tests::Fake;
    let t = two_generated("status-generate");
    let got = status_state(
        &t.root(),
        &Fake(vec!["de_DE.utf8", "en_US.utf8"]),
        &no_mounts(),
        None,
    );
    assert_eq!(got.drift, Some(vec![]));
    let got = status_state(&t.root(), &Fake(vec!["en_US.utf8"]), &no_mounts(), None);
    let drift = got.drift.unwrap();
    assert_eq!(
        drift[0].current,
        Some(Value::List(vec!["en_US.UTF-8".into()])),
        "de_DE ya no está compilado"
    );
    assert!(got.warnings.is_empty(), "{:?}", got.warnings);

    // Sin poder leer `locale.gen`, el actual es desconocido y `status` dice por qué.
    use std::os::unix::fs::PermissionsExt;
    let gen_path = t.abs("etc/locale.gen");
    fs::set_permissions(&gen_path, fs::Permissions::from_mode(0o000)).unwrap();
    let got = status_state(&t.root(), &Fake(vec!["en_US.utf8"]), &no_mounts(), None);
    fs::set_permissions(&gen_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(got.drift.unwrap()[0].current, None);
    assert!(
        got.warnings[0].starts_with("the current value of system.locale.generate cannot be read"),
        "{:?}",
        got.warnings
    );
}

#[test]
fn each_blocking_cause_carries_its_code_and_field() {
    let t = system("plan-causes");
    let p = plan_for(&t, "old", "  timezone: Nope/Nope\n", &[]);
    assert_eq!(p.status, PlanStatus::Blocked);
    assert_eq!(p.blocked[0].code, Some(ErrorCode::InvalidRecipe));
    assert_eq!(p.blocked[0].field, Some(Field::Timezone.into()));
    assert!(p.changes.is_empty() && p.effects.is_empty());
}

#[test]
fn a_tree_without_var_lib_has_no_state_but_no_room_for_it_either() {
    let t = system("plan-no-var-lib");
    fs::remove_dir_all(t.abs("var")).unwrap();
    let p = plan_for(&t, "old", "  hostname: old\n", &[]);
    assert_eq!(
        p.changes[0].kind,
        ChangeKind::Adopt,
        "estado ausente: adoptar"
    );
    assert_eq!(p.drift, Some(vec![]));
    // Sin /var/lib no se puede consultar dónde iría el estado: no se asegura la reversión.
    assert_eq!(p.status, PlanStatus::Blocked);
    assert_eq!(p.blocked[0].code, Some(ErrorCode::RollbackUnavailable));
}

#[test]
fn a_state_directory_that_is_not_private_blocks_as_damaged() {
    use std::os::unix::fs::PermissionsExt;
    let t = system("plan-state-mode");
    applied(&t, Field::Hostname, "old");
    let dir = t.abs("var/lib/debtune");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    let p = plan_for(&t, "old", "  hostname: old\n", &[]);
    assert_eq!(p.status, PlanStatus::Blocked);
    assert_eq!(p.blocked[0].code, None);
    assert!(p.blocked[0].message.contains("not 700"), "{:?}", p.blocked);
}

#[test]
fn an_unreadable_transaction_with_a_readable_store_blocks() {
    use std::os::unix::fs::PermissionsExt;
    let t = system("plan-tx-unreadable");
    applied(&t, Field::Hostname, "old");
    let tx = t.names("var/lib/debtune/transactions").remove(0);
    let dir = t.abs(&format!("var/lib/debtune/transactions/{tx}"));
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o000)).unwrap();
    let p = plan_for(&t, "old", "  hostname: old\n", &[]);
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(p.status, PlanStatus::Blocked);
    assert_eq!(p.blocked[0].code, None);
    assert!(p.blocked[0].message.contains("damaged"), "{:?}", p.blocked);
}

#[test]
fn drift_is_shown_and_blocks_even_when_the_adapter_has_other_causes() {
    let t = system("plan-drift-and-cloud");
    applied(&t, Field::Hostname, "managed");
    t.mkdir_mode("etc/cloud", 0o755);
    t.write("etc/cloud/cloud.cfg", b"#cloud-config\n", 0o644);
    let p = plan_for(&t, "old", "  hostname: new\n", &[]);
    let codes: Vec<_> = p.blocked.iter().map(|c| c.code).collect();
    assert!(codes.contains(&Some(ErrorCode::DriftConflict)), "{codes:?}");
    assert!(
        codes.contains(&Some(ErrorCode::AmbiguousBackend)),
        "{codes:?}"
    );
    assert_eq!(p.drift.as_ref().map(Vec::len), Some(1));
}

#[test]
fn an_index_without_transactions_is_damaged_not_absent() {
    let t = system("plan-index-alone");
    applied(&t, Field::Hostname, "old");
    fs::remove_dir_all(t.abs("var/lib/debtune/transactions")).unwrap();
    let p = plan_for(&t, "old", "  hostname: old\n", &[]);
    assert_eq!(p.status, PlanStatus::Blocked);
    assert!(
        p.blocked[0].message.contains("managed.json"),
        "{:?}",
        p.blocked
    );
}

#[test]
fn space_counts_whole_blocks_for_each_file_and_directory() {
    let t = system("plan-space");
    let p = plan_for(&t, "old", "  hostname: new\n", &[]);
    assert_eq!(p.status, PlanStatus::Planned, "{:?}", p.blocked);
    // Un árbol temporal: /etc y /var/lib en el mismo sistema de ficheros, una sola entrada.
    assert_eq!(p.space.len(), 1, "{:?}", p.space);
    let space = t.root().dir(Path::new("etc")).unwrap().space().unwrap();
    let hosts_old = b"127.0.0.1\tlocalhost\n127.0.1.1\told\n".len() as u64;
    let hosts_new = b"127.0.0.1\tlocalhost\n127.0.1.1\tnew\n".len() as u64;
    // Copia y temporal de /etc/hostname (4 bytes cada uno) y de /etc/hosts, en bloques.
    let objects = [4, 4, hosts_old, hosts_new]
        .iter()
        .map(|b| space.allocated(*b))
        .sum::<u64>();
    // Junto al estado: los mismos como snapshots, la reserva y los dos directorios, más
    // transaction.json y su temporal.
    // Bloques de más por entradas nuevas: copia y temporal de los dos ficheros (4); junto al
    // estado, reserva, transaction.json, su temporal y cuatro snapshots (7), y en el primer uso
    // cuatro directorios nuevos (/var/lib/debtune, transactions/, <id>.partial/ y snapshots/),
    // cada uno con su entrada y su primer bloque (8).
    let without_record = objects
        + objects
        + space.allocated(crate::state::RESERVE_BYTES)
        + (4 + 7 + 8) * space.block;
    let required = p.space[0].required;
    assert!(required > without_record, "{required} <= {without_record}");
    assert_eq!(required % space.block, 0);
    assert!(
        objects >= 4 * space.block,
        "cada fichero ocupa al menos un bloque"
    );
}

#[test]
fn the_reserve_is_measured_where_arm_creates_it() {
    use super::{StateView, state_space_dir};
    let ready = StateView::Ready {
        index: crate::state::Managed::default(),
        unfinished: vec![],
    };
    assert_eq!(state_space_dir(&ready), "var/lib/debtune/transactions");
    assert_eq!(state_space_dir(&StateView::Absent), "var/lib");
    assert_eq!(
        state_space_dir(&StateView::Unreadable(String::new())),
        "var/lib"
    );
}

#[test]
fn the_state_directories_that_do_not_exist_yet_are_counted() {
    use super::{StateView, state_dirs};
    let ready = StateView::Ready {
        index: crate::state::Managed::default(),
        unfinished: vec![],
    };
    assert_eq!(state_dirs(&ready), 2);
    assert_eq!(state_dirs(&StateView::Absent), 4);
    assert_eq!(state_dirs(&StateView::Unreadable(String::new())), 4);
}

#[test]
fn the_record_estimate_bounds_the_transaction_json_that_the_store_writes() {
    use crate::state::{
        Change, Description, EffectRecord, EffectStatus, FieldRecord, FieldResult, Previous,
    };
    let t = system("plan-record");
    let (bytes, recipe) = recipe("  hostname: new\n  timezone: Europe/Madrid\n");
    let planned = plan(&Input {
        root: &t.root(),
        effects: &Kernel("old"),
        mounts: &no_mounts(),
        recipe: &recipe,
        recipe_bytes: &bytes,
        resolve_drift: &[],
        keep_managed: false,
        confirm_within: crate::planner::CONFIRM_DEFAULT,
        completed: &std::collections::BTreeMap::new(),
        state: None,
    });
    let estimate = super::record_size(
        &planned.plan.changes,
        &planned.effects,
        &planned.owners,
        &planned.network,
    );
    // El registro que escribiría `apply` con estos campos y efectos, por el historial completo.
    let fields = planned
        .plan
        .changes
        .iter()
        .map(|c| FieldRecord {
            field: c.id.path(),
            change: Change::Set,
            previous: Previous {
                persisted: c.before.clone(),
                // Lo que guarda `ARM`: el nombre del núcleo, o los offsets de la zona.
                effective: Some(
                    c.before_effective
                        .clone()
                        .unwrap_or_else(|| Value::Text("+0100CET +0200CEST".to_owned())),
                ),
                resolvable: Some(true),
            },
            written: c.after.clone(),
            result: Some(FieldResult::Restored),
        })
        .collect();
    let identity = crate::fsops::Identity {
        dev: u64::MAX,
        ino: u64::MAX,
        btime_sec: u64::MAX,
        btime_nsec: u32::MAX,
    };
    let effects = planned
        .effects
        .iter()
        .zip(&planned.owners)
        .map(|(e, field)| EffectRecord {
            field: field.path(),
            object: e.object.clone(),
            before: e.before.clone(),
            after: e.after.clone().unwrap_or(Description::Absent),
            status: EffectStatus::Restoring,
            restore_copy: Some(identity),
            prep: Some(identity),
            role: None,
        })
        .collect();
    let s = Store::open(&t.root()).unwrap();
    let mut tx = s
        .arm(TargetKind::Live, &planned.plan.plan_id, fields, effects)
        .unwrap()
        .publish()
        .unwrap();
    // El `outcome` más largo que puede dejar el executor: un conflicto por efecto y cada
    // verificación de cada campo al aplicar y al revertir, con los textos en su máximo.
    let long = "x".repeat(crate::state::MAX_DETAIL);
    tx.outcome = Some(crate::state::Outcome {
        conflicts: tx
            .effects
            .iter()
            .map(|e| crate::state::Conflict {
                object: e.object.clone(),
                reason: long.clone(),
            })
            .collect(),
        checks: planned
            .plan
            .changes
            .iter()
            .flat_map(|c| {
                let long = long.clone();
                [crate::state::Stage::Apply, crate::state::Stage::Rollback]
                    .into_iter()
                    .flat_map(move |stage| {
                        let long = long.clone();
                        c.id.system()
                            .map_or(&[][..], Field::verifications)
                            .iter()
                            .map(move |v| crate::state::Check {
                                field: c.id.path(),
                                stage,
                                check: *v,
                                result: crate::state::CheckResult::Unavailable,
                                detail: Some(long.clone()),
                            })
                    })
            })
            .collect(),
        error: Some(long.clone()),
    });
    for state in &super::LONGEST_HISTORY[1..] {
        s.transition(&mut tx, *state).unwrap();
    }
    let written = fs::metadata(t.abs(&format!(
        "var/lib/debtune/transactions/{}/transaction.json",
        tx.transaction_id
    )))
    .unwrap()
    .len();
    assert!(estimate >= written, "{estimate} < {written}");
}

#[test]
fn a_file_system_without_room_blocks_with_rollback_unavailable() {
    let entries = [super::SpaceEntry {
        path: "/etc".to_owned(),
        required: 10,
        available: 9,
    }];
    let causes = super::space_causes(&entries);
    assert_eq!(causes.len(), 1);
    assert_eq!(causes[0].code, Some(ErrorCode::RollbackUnavailable));
    assert!(
        super::space_causes(&[super::SpaceEntry {
            available: 10,
            ..entries[0].clone()
        }])
        .is_empty()
    );
}

#[test]
fn symbolic_links_and_their_restore_copies_are_counted() {
    use crate::adapters::PlannedEffect;
    use crate::state::Description;
    let t = system("plan-space-links");
    Store::open(&t.root()).unwrap();
    let ready = super::StateView::Ready {
        index: crate::state::Managed::default(),
        unfinished: vec![],
    };
    // Un /etc/localtime con un destino largo, que no cabe en el inodo y ocupa un bloque.
    let long = format!("/usr/share/zoneinfo/{}", "x".repeat(102));
    let effects = [PlannedEffect {
        object: "/etc/localtime".to_owned(),
        before: Description::Symlink {
            target: long.clone(),
        },
        after: Some(Description::Symlink {
            target: "/usr/share/zoneinfo/Europe/Madrid".to_owned(),
        }),
        content: None,
        extra: 0,
        builds: Vec::new(),
        netplan: None,
    }];
    let root = t.root();
    let space = root.dir(Path::new("etc")).unwrap().space().unwrap();
    let entries = super::space_needed(&root, &ready, 0, &effects).unwrap();
    assert_eq!(entries.len(), 1, "{entries:?}");
    // La copia y el enlace nuevo, con un bloque más cada uno por su entrada en /etc.
    let links = space.allocated(long.len() as u64) + space.allocated(33) + 2 * space.block;
    // La reserva; reserva, transaction.json y su temporal como entradas (3); y los dos
    // directorios de la transacción con su entrada y su primer bloque (4).
    let state = space.allocated(crate::state::RESERVE_BYTES) + (3 + 4) * space.block;
    assert_eq!(entries[0].required, links + state);
}
