//! Pruebas de `state` en directorios temporales: preparación, publicación y cortes de DA-03,
//! fallos provocados en cada escritura (`fsops::fault`), reglas del índice y su reconstrucción.

use std::cell::Cell;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::rc::Rc;

use nix::errno::Errno;

use super::{
    Change, Description, EffectRecord, EffectStatus, FieldRecord, FieldResult, Managed, Previous,
    RESERVE_BYTES, STATE_VERSION, StateError, Store, Transaction, TransactionId, Value, Which,
    to_json,
};
use crate::fsops::fault::{self, Op};
use crate::fsops::tests::{TempRoot, each_failure};
use crate::model::{TargetKind, TransactionState};

/// 2026-11-05T09:30:12Z.
const T0: i64 = 1_793_871_012;

/// Un reloj fijo que las pruebas pueden mover.
fn clock(start: i64) -> (Rc<Cell<i64>>, super::Clock) {
    let now = Rc::new(Cell::new(start));
    let c = Rc::clone(&now);
    (now, Box::new(move || Ok(c.get())))
}

fn store(t: &TempRoot, start: i64) -> (Rc<Cell<i64>>, Store) {
    let (now, c) = clock(start);
    (now, Store::open_with_clock(&t.root(), c).unwrap())
}

fn hostname_field(written: &str, result: Option<FieldResult>) -> FieldRecord {
    FieldRecord {
        field: "system.hostname".to_owned(),
        change: Change::Set,
        previous: Previous {
            persisted: Some(Value::Text("old".to_owned())),
            effective: Some(Value::Text("old".to_owned())),
            resolvable: None,
        },
        written: Some(Value::Text(written.to_owned())),
        result,
    }
}

fn effect() -> EffectRecord {
    EffectRecord {
        field: "system.hostname".to_owned(),
        object: "/etc/hostname".to_owned(),
        before: Description::File {
            sha256: "a".repeat(64),
            size: 4,
            mode: 0o644,
            uid: 0,
            gid: 0,
        },
        after: Description::Value {
            value: "new".to_owned(),
        },
        status: EffectStatus::Pending,
        restore_copy: None,
        prep: None,
        role: None,
    }
}

/// Prepara, publica y deja en `state` una transacción con `fields`.
fn finished(s: &Store, fields: Vec<FieldRecord>, state: TransactionState) -> Transaction {
    let partial = s
        .arm(TargetKind::Live, "plan-id", fields, vec![effect()])
        .unwrap();
    let mut tx = partial.publish().unwrap();
    s.transition(&mut tx, state).unwrap();
    tx
}

const TX_DIR: &str = "var/lib/debtune/transactions";

#[test]
fn arm_builds_the_partial_with_the_reserve_and_publish_renames_it() {
    let t = TempRoot::new("arm");
    let (_, s) = store(&t, T0);
    let partial = s
        .arm(
            TargetKind::Live,
            "plan-id",
            vec![hostname_field("new", None)],
            vec![effect()],
        )
        .unwrap();
    let id = partial.transaction().transaction_id.clone();
    assert!(id.as_str().starts_with("20261105T093012Z-"), "{id}");
    let p = format!("{TX_DIR}/{id}.partial");
    assert_eq!(t.names(&p), ["reserve", "snapshots", "transaction.json"]);
    assert_eq!(
        fs::metadata(t.abs(&format!("{p}/reserve"))).unwrap().len(),
        RESERVE_BYTES
    );
    for (rel, mode) in [
        ("var/lib/debtune", 0o700),
        (TX_DIR, 0o700),
        (p.as_str(), 0o700),
        (&format!("{p}/snapshots"), 0o700),
        (&format!("{p}/transaction.json"), 0o600),
    ] {
        let m = fs::metadata(t.abs(rel)).unwrap();
        assert_eq!(m.mode() & 0o7777, mode, "{rel}");
    }
    partial.snapshot(0, Which::Before, b"old\n").unwrap();

    let tx = partial.publish().unwrap();
    assert_eq!(t.names(TX_DIR), [id.to_string()]);
    assert_eq!(s.load(&id).unwrap(), tx);
    assert_eq!(tx.state(), Some(TransactionState::Armed));
    assert_eq!(tx.history[0].at, "2026-11-05T09:30:12Z");
    assert_eq!(
        s.snapshot(&id, 0, Which::Before).unwrap().as_deref(),
        Some(&b"old\n"[..])
    );
    assert_eq!(s.snapshot(&id, 0, Which::After).unwrap(), None);
}

#[test]
fn without_space_for_the_reserve_arm_is_no_space_and_leaves_nothing() {
    let t = TempRoot::new("arm-nospace");
    let (_, s) = store(&t, T0);
    fault::fail_nth(Op::Allocate, 1, Errno::ENOSPC);
    let err = s
        .arm(TargetKind::Live, "plan-id", vec![], vec![])
        .err()
        .unwrap();
    fault::reset();
    assert!(matches!(err, StateError::NoSpace(_)), "{err}");
    assert!(t.names(TX_DIR).is_empty());
}

#[test]
fn a_failure_at_any_step_of_arm_leaves_no_partial() {
    let t = TempRoot::new("arm-faults");
    let (_, s) = store(&t, T0);
    let setup = || {
        for name in t.names(TX_DIR) {
            fs::remove_dir_all(t.abs(&format!("{TX_DIR}/{name}"))).unwrap();
        }
    };
    let run = || {
        s.arm(TargetKind::Live, "plan-id", vec![], vec![effect()])
            .map(drop)
    };
    let ops = [
        Op::Create,
        Op::Chown,
        Op::Write,
        Op::Fsync,
        Op::Rename,
        Op::Allocate,
    ];
    let tried = each_failure(&ops, &setup, &run, &|op, i, _, err: &StateError| {
        assert!(t.names(TX_DIR).is_empty(), "{op:?} {i}: {err}");
    });
    assert!(tried >= 10, "pocas llamadas probadas: {tried}");
}

#[test]
fn a_failure_while_saving_keeps_a_whole_transaction_json() {
    let t = TempRoot::new("save-faults");
    let (_, s) = store(&t, T0);
    let tx = s
        .arm(TargetKind::Live, "plan-id", vec![], vec![effect()])
        .unwrap()
        .publish()
        .unwrap();
    let id = tx.transaction_id.clone();
    let armed = tx.clone();
    let mut applying = tx.clone();
    applying.history.push(super::HistoryEntry {
        state: TransactionState::Applying,
        at: "2026-11-05T09:30:13Z".to_owned(),
    });
    let setup = || s.save(&armed).unwrap();
    let run = || s.save(&applying);
    let ops = [Op::Create, Op::Chown, Op::Write, Op::Fsync, Op::Rename];
    each_failure(&ops, &setup, &run, &|op, i, _, err: &StateError| {
        let now = s.load(&id).unwrap();
        assert!(now == armed || now == applying, "{op:?} {i}: {err}");
        assert_eq!(
            t.names(&format!("{TX_DIR}/{id}")),
            ["reserve", "snapshots", "transaction.json"],
            "{op:?} {i}: temporal sin borrar"
        );
    });
}

#[test]
fn publish_never_replaces_an_existing_transaction() {
    let t = TempRoot::new("publish-noreplace");
    let (_, s) = store(&t, T0);
    let partial = s.arm(TargetKind::Live, "plan-id", vec![], vec![]).unwrap();
    let id = partial.transaction().transaction_id.clone();
    t.mkdir_mode(&format!("{TX_DIR}/{id}"), 0o700);
    let err = partial.publish().err().unwrap();
    assert!(
        matches!(&err, StateError::Fs(e) if e.errno() == Some(Errno::EEXIST)),
        "{err}"
    );
}

#[test]
fn a_publish_is_published_only_once_its_rename_is_done() {
    // El primer `fsync` de `publish` es el del `.partial`, antes del `rename`; el segundo, el de
    // `transactions/`, después.
    for (n, published) in [(1, false), (2, true)] {
        let t = TempRoot::new("publish-fsync");
        let (_, s) = store(&t, T0);
        let partial = s.arm(TargetKind::Live, "plan-id", vec![], vec![]).unwrap();
        let id = partial.transaction().transaction_id.clone();
        fault::fail_nth(Op::Fsync, n, Errno::EIO);
        let err = partial.publish().err().unwrap();
        fault::reset();
        let unfinished: Vec<TransactionId> = s
            .unfinished()
            .unwrap()
            .into_iter()
            .map(|tx| tx.transaction_id)
            .collect();
        if published {
            assert!(matches!(&err, StateError::Unsynced(_)), "{n}: {err}");
            assert_eq!(unfinished, [id.clone()], "{n}");
            assert_eq!(t.names(TX_DIR), [id.as_str()], "{n}");
        } else {
            assert!(matches!(&err, StateError::Fs(_)), "{n}: {err}");
            assert!(unfinished.is_empty(), "{n}: {unfinished:?}");
            assert_eq!(t.names(TX_DIR), [format!("{id}.partial")], "{n}");
        }
    }
}

#[test]
fn a_partial_left_by_a_cut_is_removed_and_reported() {
    let t = TempRoot::new("partial-cut");
    let (_, s) = store(&t, T0);
    let partial = s.arm(TargetKind::Live, "plan-id", vec![], vec![]).unwrap();
    let id = partial.transaction().transaction_id.clone();
    drop(partial); // corte: ni publicado ni descartado
    assert!(s.transactions().unwrap().is_empty(), "no reserva el target");
    assert_eq!(s.remove_partials().unwrap(), [id]);
    assert!(t.names(TX_DIR).is_empty());

    let partial = s.arm(TargetKind::Live, "plan-id", vec![], vec![]).unwrap();
    partial.discard().unwrap();
    assert!(t.names(TX_DIR).is_empty());
}

#[test]
fn ids_follow_the_creation_order_within_a_second_and_if_the_clock_goes_back() {
    let t = TempRoot::new("ids");
    let (now, s) = store(&t, T0);
    let mut ids = Vec::new();
    for step in [0, 0, 0, -3600, 1] {
        now.set(now.get() + step);
        let tx = s
            .arm(TargetKind::Live, "plan-id", vec![], vec![])
            .unwrap()
            .publish()
            .unwrap();
        ids.push(tx.transaction_id);
    }
    let mut sorted = ids.clone();
    sorted.sort();
    assert_eq!(ids, sorted, "el orden de los textos es el de creación");
    assert_eq!(s.transactions().unwrap(), ids);
    sorted.dedup();
    assert_eq!(sorted.len(), ids.len());
}

#[test]
fn transaction_ids_have_the_da03_shape() {
    assert!(TransactionId::parse("20261105T093012Z-3f9a").is_some());
    for bad in [
        "20261105T093012Z-3F9A",
        "20261105T093012Z-3f9",
        "20261105T093012-3f9a",
        "2026110T5093012Z-3f9a",
        "20261105T093012Z_3f9a",
        "../20261105T093012Z",
        "",
    ] {
        assert!(TransactionId::parse(bad).is_none(), "{bad}");
    }
}

#[test]
fn unfinished_transactions_are_the_published_ones_without_a_final_state() {
    let t = TempRoot::new("unfinished");
    let (_, s) = store(&t, T0);
    let mut tx = s
        .arm(TargetKind::Live, "plan-id", vec![], vec![])
        .unwrap()
        .publish()
        .unwrap();
    s.transition(&mut tx, TransactionState::Applying).unwrap();
    assert_eq!(s.unfinished().unwrap(), [tx.clone()]);
    s.transition(&mut tx, TransactionState::Committed).unwrap();
    assert!(s.unfinished().unwrap().is_empty());
    assert!(s.release_reserve(&tx.transaction_id).unwrap());
    assert!(!s.release_reserve(&tx.transaction_id).unwrap());
}

#[test]
fn the_index_follows_the_da03_rules_for_each_final_state() {
    let t = TempRoot::new("index-rules");
    let (now, s) = store(&t, T0);
    let step = || now.set(now.get() + 1);

    let a = finished(
        &s,
        vec![hostname_field("a", None)],
        TransactionState::Committed,
    );
    step();
    let m = s.sync_index().unwrap();
    assert_eq!(
        m.fields["system.hostname"].value,
        Some(Value::Text("a".into()))
    );
    assert_eq!(m.fields["system.hostname"].transaction_id, a.transaction_id);

    // rolled_back: nada cambia.
    finished(
        &s,
        vec![hostname_field("b", None)],
        TransactionState::RolledBack,
    );
    step();
    assert_eq!(
        s.sync_index().unwrap().fields["system.hostname"].value,
        Some(Value::Text("a".into()))
    );

    // failed con el campo escrito y no restaurado: queda lo escrito.
    finished(
        &s,
        vec![hostname_field("c", Some(FieldResult::Written))],
        TransactionState::Failed,
    );
    step();
    assert_eq!(
        s.sync_index().unwrap().fields["system.hostname"].value,
        Some(Value::Text("c".into()))
    );

    // partial con el campo restaurado: no cambia.
    finished(
        &s,
        vec![hostname_field("d", Some(FieldResult::Restored))],
        TransactionState::Partial,
    );
    step();
    assert_eq!(
        s.sync_index().unwrap().fields["system.hostname"].value,
        Some(Value::Text("c".into()))
    );

    // unknown: desconocido.
    finished(
        &s,
        vec![hostname_field("e", None)],
        TransactionState::Unknown,
    );
    step();
    assert_eq!(
        s.sync_index().unwrap().fields["system.hostname"].value,
        None
    );

    // unmanage solo cuenta en committed.
    let unmanage = FieldRecord {
        change: Change::Unmanage,
        written: None,
        ..hostname_field("x", None)
    };
    finished(&s, vec![unmanage.clone()], TransactionState::Failed);
    step();
    assert!(
        s.sync_index()
            .unwrap()
            .fields
            .contains_key("system.hostname")
    );
    let last = finished(&s, vec![unmanage], TransactionState::Committed);
    let m = s.sync_index().unwrap();
    assert!(m.fields.is_empty());
    assert_eq!(m.last_transaction, Some(last.transaction_id));
}

#[test]
fn an_index_left_behind_by_a_cut_is_rebuilt_and_queries_do_not_write_it() {
    let t = TempRoot::new("index-cut");
    let (now, s) = store(&t, T0);
    finished(
        &s,
        vec![hostname_field("a", None)],
        TransactionState::Committed,
    );
    s.sync_index().unwrap();
    now.set(now.get() + 1);
    // Corte entre el estado final de transaction.json y managed.json.
    let b = finished(
        &s,
        vec![hostname_field("b", None)],
        TransactionState::Committed,
    );
    let on_disk = t.read("var/lib/debtune/managed.json");

    let view = s.index_view().unwrap();
    assert_eq!(view.last_transaction, Some(b.transaction_id.clone()));
    assert_eq!(
        view.fields["system.hostname"].value,
        Some(Value::Text("b".into()))
    );
    assert_eq!(
        t.read("var/lib/debtune/managed.json"),
        on_disk,
        "la consulta no escribe"
    );

    assert_eq!(s.sync_index().unwrap(), view);
    let stored: Managed = serde_json::from_slice(&t.read("var/lib/debtune/managed.json")).unwrap();
    assert_eq!(stored, view);
    assert_eq!(stored.state_version, STATE_VERSION);
}

#[test]
fn an_unreadable_index_is_rebuilt_but_an_unreadable_transaction_is_an_error() {
    let t = TempRoot::new("corrupt");
    let (_, s) = store(&t, T0);
    let a = finished(
        &s,
        vec![hostname_field("a", None)],
        TransactionState::Committed,
    );
    t.write("var/lib/debtune/managed.json", b"{not json", 0o600);
    assert_eq!(
        s.sync_index().unwrap().last_transaction,
        Some(a.transaction_id.clone())
    );

    let path = format!("{TX_DIR}/{}/transaction.json", a.transaction_id);
    t.write(&path, b"{\"state_version\": 1}", 0o600);
    let err = s.load(&a.transaction_id).unwrap_err();
    assert!(matches!(err, StateError::Corrupt { .. }), "{err}");
    assert!(matches!(s.index_view(), Err(StateError::Corrupt { .. })));
}

#[test]
fn queries_on_a_target_without_state_create_nothing() {
    let t = TempRoot::new("no-state");
    assert!(Store::open_existing(&t.root()).unwrap().is_none());
    assert!(t.names("var/lib").is_empty());
}

#[test]
fn the_largest_v1_transaction_fits_ten_times_in_the_reserve() {
    // `/usr/share/i18n/SUPPORTED` de Debian 13 tiene 509 locales y el nombre más largo, 17
    // caracteres (P2-1): 600 nombres de 24 caracteres en cada lugar donde puede ir la lista.
    let locales: Vec<String> = (0..600)
        .map(|i| format!("xx_XX.UTF-8@modif{i:06}"))
        .collect();
    let list = || Some(Value::List(locales.clone()));
    let text = |s: &str| Some(Value::Text(s.repeat(4)));
    let field = |name: &str, value: Option<Value>| FieldRecord {
        field: name.to_owned(),
        change: Change::Set,
        previous: Previous {
            persisted: value.clone(),
            effective: value.clone(),
            resolvable: Some(false),
        },
        written: value,
        result: Some(FieldResult::Restored),
    };
    let file = Description::File {
        sha256: "f".repeat(64),
        size: u64::MAX,
        mode: 0o7777,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let objects = [
        "/etc/hostname",
        "/etc/hosts",
        "kernel.hostname",
        "/etc/localtime",
        "/etc/timezone",
        "/etc/locale.gen",
        "/usr/lib/locale/locale-archive",
        "/etc/locale.conf",
    ];
    let states = [
        TransactionState::Armed,
        TransactionState::Applying,
        TransactionState::Verifying,
        TransactionState::RollingBack,
        TransactionState::RolledBack,
        TransactionState::RollingBack,
        TransactionState::Failed,
        TransactionState::Unknown,
    ];
    let tx = Transaction {
        state_version: STATE_VERSION,
        transaction_id: TransactionId::parse("20261105T093012Z-3f9a").unwrap(),
        target: super::TargetRecord {
            kind: TargetKind::Live,
        },
        plan: super::PlanRecord {
            plan_id: "p".repeat(64),
        },
        history: states
            .iter()
            .map(|s| super::HistoryEntry {
                state: *s,
                at: "2026-11-05T09:30:12Z".to_owned(),
            })
            .collect(),
        fields: vec![
            field(
                "system.hostname",
                text("a-63-character-label-a-63-character-"),
            ),
            field("system.timezone", text("America/Argentina/ComodRivadavia")),
            field("system.locale.default", text("ca_ES.UTF-8@valencia")),
            field("system.locale.generate", list()),
        ],
        effects: objects
            .iter()
            .map(|o| EffectRecord {
                field: "system.hostname".to_owned(),
                object: (*o).to_owned(),
                before: file.clone(),
                after: Description::Symlink {
                    target: "/usr/share/zoneinfo/America/Argentina/ComodRivadavia".to_owned(),
                },
                status: EffectStatus::Restoring,
                restore_copy: Some(crate::fsops::Identity {
                    dev: u64::MAX,
                    ino: u64::MAX,
                    btime_sec: u64::MAX,
                    btime_nsec: u32::MAX,
                }),
                prep: Some(crate::fsops::Identity {
                    dev: u64::MAX,
                    ino: u64::MAX,
                    btime_sec: u64::MAX,
                    btime_nsec: u32::MAX,
                }),
                role: None,
            })
            .collect(),
        // Un conflicto por objeto y cada verificación de cada campo al aplicar y al revertir, con
        // los textos en `MAX_DETAIL`.
        outcome: Some(super::Outcome {
            conflicts: objects
                .iter()
                .map(|o| super::Conflict {
                    object: (*o).to_owned(),
                    reason: "x".repeat(super::MAX_DETAIL),
                })
                .collect(),
            checks: crate::adapters::Field::ALL
                .iter()
                .flat_map(|field| {
                    [super::Stage::Apply, super::Stage::Rollback]
                        .into_iter()
                        .flat_map(move |stage| {
                            field.verifications().iter().map(move |v| super::Check {
                                field: field.as_str().to_owned(),
                                stage,
                                check: *v,
                                result: super::CheckResult::Unavailable,
                                detail: Some("x".repeat(super::MAX_DETAIL)),
                            })
                        })
                })
                .collect(),
            error: Some("x".repeat(super::MAX_DETAIL)),
        }),
        // Sin red: el registro de red se suma con `ARM` de la red (P3-3b2).
        network: None,
        packages: None,
        service: None,
    };
    let size = to_json(&tx).unwrap().len() as u64;
    assert!(
        size * 10 <= RESERVE_BYTES,
        "{size} bytes no caben diez veces en {RESERVE_BYTES}"
    );
}

#[test]
fn snapshots_can_be_copied_without_loading_them() {
    let t = TempRoot::new("snapshot-copy");
    let big = vec![7u8; 3 * 64 * 1024 + 5];
    t.write("usr/lib/locale/locale-archive", &big, 0o644);
    let (_, s) = store(&t, T0);
    let partial = s.arm(TargetKind::Live, "plan-id", vec![], vec![]).unwrap();
    let src = t
        .root()
        .dir(std::path::Path::new("usr/lib/locale"))
        .unwrap();
    let object = partial
        .snapshot_copy(0, Which::Before, &src, "locale-archive")
        .unwrap();
    let id = partial.publish().unwrap().transaction_id;
    assert_eq!(
        s.snapshot(&id, 0, Which::Before).unwrap(),
        Some(big.clone())
    );
    assert_eq!(
        Description::from(object),
        Description::File {
            sha256: crate::fsops::sha256_hex(&big),
            size: big.len() as u64,
            mode: 0o600,
            uid: nix::unistd::geteuid().as_raw(),
            gid: nix::unistd::getegid().as_raw(),
        }
    );
}

#[test]
fn a_temp_left_by_a_cut_before_its_rename_does_not_block_the_next_write() {
    let t = TempRoot::new("stale-state-temp");
    let (_, s) = store(&t, T0);
    let mut tx = finished(
        &s,
        vec![hostname_field("a", None)],
        TransactionState::Applying,
    );
    let id = tx.transaction_id.to_string();
    // Un corte entre el fsync del temporal y su rename deja estos dos ficheros.
    t.write(
        &format!("{TX_DIR}/{id}/.transaction.json.debtune-{id}"),
        b"{\"half\": true}\n",
        0o600,
    );
    t.write(
        &format!("var/lib/debtune/.managed.json.debtune-{id}"),
        b"{\"half\": true}\n",
        0o600,
    );
    s.transition(&mut tx, TransactionState::Committed).unwrap();
    assert_eq!(s.load(&tx.transaction_id).unwrap(), tx);
    assert_eq!(
        s.sync_index().unwrap().last_transaction,
        Some(tx.transaction_id.clone())
    );
    assert_eq!(
        t.names(&format!("{TX_DIR}/{id}")),
        ["reserve", "snapshots", "transaction.json"]
    );
    assert_eq!(t.names("var/lib/debtune"), ["managed.json", "transactions"]);
}

#[test]
fn an_exhausted_suffix_advances_the_stamp_instead_of_failing() {
    let t = TempRoot::new("ids-exhausted");
    let (now, s) = store(&t, T0);
    t.mkdir_mode(&format!("{TX_DIR}/20261105T093012Z-fffe"), 0o700);
    let arm = |s: &Store| {
        s.arm(TargetKind::Live, "plan-id", vec![], vec![])
            .unwrap()
            .publish()
            .unwrap()
            .transaction_id
    };
    assert_eq!(arm(&s).as_str(), "20261105T093012Z-ffff");
    let next = arm(&s);
    assert!(next.as_str().starts_with("20261105T093013Z-"), "{next}");
    // Con el reloj una hora atrás, la marca sigue por delante de la última.
    now.set(T0 - 3600);
    let later = arm(&s);
    assert!(later > next, "{later} <= {next}");
    assert_eq!(s.transactions().unwrap().last(), Some(&later));
}

#[test]
fn a_transaction_id_that_is_not_after_the_existing_ones_is_refused() {
    let t = TempRoot::new("arm-with-old-id");
    let (_, s) = store(&t, T0);
    let published = s
        .arm(TargetKind::Live, "plan-id", vec![], vec![])
        .unwrap()
        .publish()
        .unwrap()
        .transaction_id;
    let earlier = TransactionId::parse("20000101T000000Z-0000").unwrap();
    for id in [published, earlier] {
        assert!(
            matches!(
                s.arm_with(id.clone(), TargetKind::Live, "plan-id", vec![], vec![]),
                Err(StateError::Corrupt { .. })
            ),
            "{id}"
        );
    }
    assert_eq!(t.names("var/lib/debtune/transactions").len(), 1);
}

#[test]
fn an_adopt_counts_like_a_set_and_a_rolled_back_one_changes_nothing() {
    let adopt = |value: &str| FieldRecord {
        change: Change::Adopt,
        ..hostname_field(value, Some(FieldResult::Written))
    };
    let t = TempRoot::new("index-adopt");
    let (_, s) = store(&t, T0);
    finished(&s, vec![adopt("kept")], TransactionState::RolledBack);
    assert!(s.index_view().unwrap().fields.is_empty(), "revertida");
    finished(&s, vec![adopt("adopted")], TransactionState::Committed);
    assert_eq!(
        s.index_view().unwrap().fields["system.hostname"].value,
        Some(Value::Text("adopted".into()))
    );
}

/// El `transaction.json` de `tx` como lo escribía la versión 1: sin la clave `network`.
fn as_v1(tx: &Transaction) -> Vec<u8> {
    let mut json = serde_json::to_value(tx).unwrap();
    let object = json.as_object_mut().unwrap();
    object.remove("network");
    object.insert("state_version".to_owned(), 1.into());
    serde_json::to_vec_pretty(&json).unwrap()
}

#[test]
fn a_v1_transaction_is_read_without_network_and_saved_as_the_current_version() {
    let t = TempRoot::new("state-v1");
    let (_, s) = store(&t, T0);
    let tx = finished(
        &s,
        vec![hostname_field("a", None)],
        TransactionState::Applying,
    );
    let path = format!("{TX_DIR}/{}/transaction.json", tx.transaction_id);
    t.write(&path, &as_v1(&tx), 0o600);
    // Un índice de la v1, con la misma transacción.
    t.write(
        "var/lib/debtune/managed.json",
        b"{\"state_version\": 1, \"last_transaction\": null, \"fields\": {}}\n",
        0o600,
    );
    let mut read = s.load(&tx.transaction_id).unwrap();
    assert_eq!(read.state_version, STATE_VERSION);
    assert_eq!(read.network, None);
    assert_eq!(read, tx);
    s.transition(&mut read, TransactionState::Committed)
        .unwrap();
    let saved: serde_json::Value = serde_json::from_slice(&t.read(&path)).unwrap();
    assert_eq!(saved["state_version"], STATE_VERSION);
    assert_eq!(saved["network"], serde_json::Value::Null);
    let index = s.sync_index().unwrap();
    assert_eq!(index.state_version, STATE_VERSION);
    assert_eq!(index.last_transaction, Some(tx.transaction_id.clone()));

    // Una versión posterior no se lee: es estado dañado (fail-closed).
    let mut future = serde_json::to_value(&read).unwrap();
    future["state_version"] = (STATE_VERSION + 1).into();
    t.write(&path, &serde_json::to_vec(&future).unwrap(), 0o600);
    let err = s.load(&tx.transaction_id).unwrap_err();
    assert!(
        err.to_string().contains(&format!(
            "state_version {} is not one of 1 to {STATE_VERSION}",
            STATE_VERSION + 1
        )),
        "{err}"
    );
}

/// El registro de red de la versión 3 dice con qué se reactiva cada interfaz (plan de P3, §2.9):
/// una de la versión 2, que solo escribía networkd, se lee con networkd y se guarda ya como de la
/// 3; en una de la 3 que no lo diga no se adivina: es estado dañado. Uno de
/// NetworkManager vuelve igual.
#[test]
fn the_network_record_says_how_each_interface_is_reactivated() {
    use super::{Batch, InterfaceRecord, LinkRecord, Reactivate};
    let t = TempRoot::new("state-v3-reactivate");
    let (_, s) = store(&t, T0);
    let interface = |name: &str, reactivate: Option<Reactivate>| InterfaceRecord {
        id: name.to_owned(),
        name: name.to_owned(),
        batch: Batch::Other,
        destinations: Vec::new(),
        before: LinkRecord::default(),
        reactivate,
    };
    let nm = Reactivate::NetworkManager {
        file: "/etc/NetworkManager/system-connections/lan.nmconnection".to_owned(),
        uuid: "2ea1bcd4-9ecf-489a-87f3-d59bd178bb75".to_owned(),
        netplan: None,
    };
    let mut partial = s
        .arm(TargetKind::Live, "plan-id", Vec::new(), vec![effect()])
        .unwrap();
    partial
        .update(|tx| {
            tx.network = Some(super::NetworkRecord {
                boot_id: "b".to_owned(),
                deadline_mono: 1,
                deadline: "2026-11-19T09:32:12Z".to_owned(),
                timer: None,
                applied_boot: None,
                remote: false,
                holder: None,
                interfaces: vec![
                    interface("wan0", Some(Reactivate::Networkd)),
                    interface("lan0", Some(nm.clone())),
                ],
            });
        })
        .unwrap();
    let tx = partial.publish().unwrap();
    let path = format!("{TX_DIR}/{}/transaction.json", tx.transaction_id);
    let saved: serde_json::Value = serde_json::from_slice(&t.read(&path)).unwrap();
    let interfaces = &saved["network"]["interfaces"];
    assert_eq!(
        interfaces[0]["reactivate"],
        serde_json::json!({"backend": "systemd-networkd"})
    );
    assert_eq!(
        interfaces[1]["reactivate"],
        serde_json::json!({
            "backend": "NetworkManager",
            "file": "/etc/NetworkManager/system-connections/lan.nmconnection",
            "uuid": "2ea1bcd4-9ecf-489a-87f3-d59bd178bb75"
        })
    );
    assert_eq!(s.load(&tx.transaction_id).unwrap(), tx);

    // La versión 2, sin `reactivate`: networkd.
    let mut v2 = saved.clone();
    v2["state_version"] = 2.into();
    for i in v2["network"]["interfaces"].as_array_mut().unwrap() {
        i.as_object_mut().unwrap().remove("reactivate");
    }
    t.write(&path, &serde_json::to_vec(&v2).unwrap(), 0o600);
    let read = s.load(&tx.transaction_id).unwrap();
    assert_eq!(read.state_version, STATE_VERSION);
    let reactivate: Vec<_> = read
        .network
        .unwrap()
        .interfaces
        .into_iter()
        .map(|i| i.reactivate)
        .collect();
    assert_eq!(
        reactivate,
        [Some(Reactivate::Networkd), Some(Reactivate::Networkd)]
    );

    // Un `null` no es que falte, en la 2 ni en la 3.
    for version in [2, 3] {
        let mut null = v2.clone();
        null["state_version"] = version.into();
        for i in null["network"]["interfaces"].as_array_mut().unwrap() {
            i["reactivate"] = serde_json::Value::Null;
        }
        t.write(&path, &serde_json::to_vec(&null).unwrap(), 0o600);
        assert!(
            matches!(s.load(&tx.transaction_id), Err(StateError::Corrupt { .. })),
            "null en la versión {version}"
        );
    }

    // La versión 3 sin `reactivate`: dañado.
    let mut v3 = v2;
    v3["state_version"] = 3.into();
    t.write(&path, &serde_json::to_vec(&v3).unwrap(), 0o600);
    let err = s.load(&tx.transaction_id).unwrap_err();
    assert!(matches!(err, StateError::Corrupt { .. }), "{err}");
    assert!(
        err.to_string()
            .contains("does not say how to reactivate wan0"),
        "{err}"
    );

    // La versión 2 no podía decirlo: un `reactivate` en ella es dañado.
    let mut forged = saved.clone();
    forged["state_version"] = 2.into();
    t.write(&path, &serde_json::to_vec(&forged).unwrap(), 0o600);
    let err = s.load(&tx.transaction_id).unwrap_err();
    assert!(
        err.to_string()
            .contains("says how to reactivate wan0, which state_version 2 cannot say"),
        "{err}"
    );

    // Una preparación (`.partial`) de la 3 sin gestor no se toma por buena.
    let mut partial = s
        .arm(TargetKind::Live, "plan-id", Vec::new(), vec![effect()])
        .unwrap();
    partial
        .update(|tx| {
            tx.network = Some(super::NetworkRecord {
                boot_id: "b".to_owned(),
                deadline_mono: 1,
                deadline: "2026-11-19T09:32:12Z".to_owned(),
                timer: None,
                applied_boot: None,
                remote: false,
                holder: None,
                interfaces: vec![interface("eth9", None)],
            });
        })
        .unwrap();
    let partials = s.partials().unwrap();
    assert_eq!(partials.len(), 1);
    assert!(partials[0].1.is_none(), "{:?}", partials[0].1);
    drop(partial);

    // Un gestor que no es ninguno de los dos, o una clave de más: dañado.
    let mut odd = saved;
    odd["network"]["interfaces"][1]["reactivate"]["extra"] = 1.into();
    t.write(&path, &serde_json::to_vec(&odd).unwrap(), 0o600);
    assert!(matches!(
        s.load(&tx.transaction_id),
        Err(StateError::Corrupt { .. })
    ));
}

#[test]
fn the_network_mark_stays_while_a_network_transaction_is_unfinished() {
    let t = TempRoot::new("network-mark");
    let (_, s) = store(&t, T0);
    s.mark_network_pending().unwrap();
    assert!(s.network_pending().unwrap());
    let mut partial = s
        .arm(TargetKind::Live, "plan-id", Vec::new(), vec![effect()])
        .unwrap();
    partial
        .update(|tx| {
            tx.network = Some(super::NetworkRecord {
                boot_id: "b".to_owned(),
                deadline_mono: 1,
                deadline: "2026-11-05T09:32:12Z".to_owned(),
                timer: None,
                applied_boot: None,
                remote: false,
                holder: None,
                interfaces: Vec::new(),
            });
        })
        .unwrap();
    let mut tx = partial.publish().unwrap();
    assert!(!s.clear_network_pending().unwrap(), "sin estado final");
    assert!(s.network_pending().unwrap());
    // Una transacción sin red sin estado final no la retiene.
    finished(&s, Vec::new(), TransactionState::Applying);
    s.transition(&mut tx, TransactionState::RolledBack).unwrap();
    assert!(s.clear_network_pending().unwrap());
    assert!(!s.network_pending().unwrap());
    assert!(!s.clear_network_pending().unwrap(), "ya no estaba");
}

/// La versión 4 (plan de P3, §2.10): el registro de Netplan de un perfil de NetworkManager y el
/// papel de sus efectos, con su forma serializada. Una de la 3 que los tenga es estado dañado: esa
/// versión no podía escribirlos.
#[test]
fn a_netplan_profile_is_recorded_with_the_roles_of_its_effects() {
    use super::{
        Batch, InterfaceRecord, LinkRecord, ManagerWritten, Mark, MarkKind, NetplanRecord,
        Prediction, Reactivate, Role,
    };
    let t = TempRoot::new("state-v4-netplan");
    let (_, s) = store(&t, T0);
    let reactivate = Reactivate::NetworkManager {
        file: "/run/NetworkManager/system-connections/netplan-eth0.nmconnection".to_owned(),
        uuid: "88fe0a39-a16b-33aa-8f14-2252a9a3cd74".to_owned(),
        netplan: Some(NetplanRecord {
            yaml: "/etc/netplan/90-NM-88fe0a39-a16b-33aa-8f14-2252a9a3cd74.yaml".to_owned(),
            id: "eth0".to_owned(),
            connection_id: "netplan-eth0".to_owned(),
            unbound: false,
        }),
    };
    let mut input = effect();
    input.role = Some(Role::Input);
    let mut yaml = effect();
    yaml.role = Some(Role::ManagerWritten(Box::new(ManagerWritten {
        predicted: vec![(Prediction::NormalizedBefore, "ab".to_owned())],
        marks: vec![Mark {
            kind: MarkKind::ApplyLoad,
            sec: 1,
            nsec: 2,
            inode: None,
        }],
        ..ManagerWritten::default()
    })));
    let mut partial = s
        .arm(TargetKind::Live, "plan-id", Vec::new(), vec![input, yaml])
        .unwrap();
    partial
        .update(|tx| {
            tx.network = Some(super::NetworkRecord {
                boot_id: "b".to_owned(),
                deadline_mono: 1,
                deadline: "2026-11-21T09:32:12Z".to_owned(),
                timer: None,
                applied_boot: None,
                remote: false,
                holder: None,
                interfaces: vec![InterfaceRecord {
                    id: "wan".to_owned(),
                    name: "eth0".to_owned(),
                    batch: Batch::Other,
                    destinations: Vec::new(),
                    before: LinkRecord::default(),
                    reactivate: Some(reactivate),
                }],
            });
        })
        .unwrap();
    let tx = partial.publish().unwrap();
    let path = format!("{TX_DIR}/{}/transaction.json", tx.transaction_id);
    let saved: serde_json::Value = serde_json::from_slice(&t.read(&path)).unwrap();
    assert_eq!(saved["state_version"], STATE_VERSION);
    assert_eq!(saved["effects"][0]["role"], "input");
    assert_eq!(
        saved["effects"][1]["role"]["manager_written"]["marks"],
        serde_json::json!([{"kind": "apply_load", "sec": 1, "nsec": 2, "inode": null}])
    );
    assert_eq!(
        saved["network"]["interfaces"][0]["reactivate"]["netplan"],
        serde_json::json!({
            "yaml": "/etc/netplan/90-NM-88fe0a39-a16b-33aa-8f14-2252a9a3cd74.yaml",
            "id": "eth0",
            "connection_id": "netplan-eth0",
            "unbound": false
        })
    );
    assert_eq!(s.load(&tx.transaction_id).unwrap(), tx);

    for (what, strip) in [("the profile", "role"), ("a role", "netplan")] {
        let mut v3 = saved.clone();
        v3["state_version"] = 3.into();
        // Solo uno de los dos: cualquiera de ellos basta para que sea dañado.
        if strip == "role" {
            for e in v3["effects"].as_array_mut().unwrap() {
                e.as_object_mut().unwrap().remove("role");
            }
        } else {
            v3["network"]["interfaces"][0]["reactivate"]
                .as_object_mut()
                .unwrap()
                .remove("netplan");
        }
        t.write(&path, &serde_json::to_vec(&v3).unwrap(), 0o600);
        let err = s.load(&tx.transaction_id).unwrap_err();
        assert!(
            err.to_string()
                .contains("records a Netplan profile of NetworkManager, which state_version 3"),
            "{what}: {err}"
        );
    }
}

/// El registro de paquetes es de la versión 5 (plan de P4, P4-3): vuelve igual, y en una
/// transacción de antes es estado dañado, porque esa versión no lo podía escribir.
#[test]
fn a_package_record_needs_state_version_5() {
    use super::{ActionKind, PackageAction, PackagePhase, PackageRecord, UpgradeMode, Worker};
    let t = TempRoot::new("state-v5-packages");
    let (_, s) = store(&t, T0);
    let mut tx = finished(&s, Vec::new(), TransactionState::Applying);
    tx.packages = Some(PackageRecord {
        mode: UpgradeMode::FullUpgrade,
        actions: vec![PackageAction {
            action: ActionKind::Upgrade,
            package: "dt-a".to_owned(),
            architecture: "amd64".to_owned(),
            installed: Some("1.0".to_owned()),
            version: Some("1.1".to_owned()),
            sha256: Some("8c".repeat(32)),
            origins: Vec::new(),
        }],
        worker: Some(Worker {
            pid: 42,
            starttime: 7,
            boot_id: "b".repeat(36),
            scope: "debtune-apt-x.scope".to_owned(),
        }),
        phase: PackagePhase::Installing,
        download_exit: Some(0),
        install_exit: None,
    });
    s.save(&tx).unwrap();
    assert_eq!(s.load(&tx.transaction_id).unwrap(), tx);
    let path = format!("{TX_DIR}/{}/transaction.json", tx.transaction_id);
    let mut old: serde_json::Value = serde_json::from_slice(&t.read(&path)).unwrap();
    old["state_version"] = 4.into();
    t.write(&path, &serde_json::to_vec(&old).unwrap(), 0o600);
    let err = s.load(&tx.transaction_id).unwrap_err();
    assert!(
        err.to_string()
            .contains("it records a package transaction, which state_version 4 cannot say"),
        "{err}"
    );
    // Sin registro de paquetes, una de la 4 se lee como de la 5.
    old["packages"] = serde_json::Value::Null;
    t.write(&path, &serde_json::to_vec(&old).unwrap(), 0o600);
    let read = s.load(&tx.transaction_id).unwrap();
    assert_eq!(read.state_version, STATE_VERSION);
    assert_eq!(read.packages, None);
}

fn service_record() -> super::ServiceRecord {
    use super::{
        Client, LinkChange, ServiceAction, ServicePhase, ServiceRecord, UnitRun, UnitState,
    };
    ServiceRecord {
        action: ServiceAction::Disable,
        unit: "cups.service".to_owned(),
        before: UnitState {
            id: "cups.service".to_owned(),
            active_state: "active".to_owned(),
            sub_state: "running".to_owned(),
            invocation_id: "a".repeat(32),
            unit_file_state: "enabled".to_owned(),
        },
        reach: vec!["cups-browsed.service".to_owned()],
        links: vec![LinkChange {
            create: false,
            path: "/etc/systemd/system/multi-user.target.wants/cups.service".to_owned(),
            target: "/usr/lib/systemd/system/cups.service".to_owned(),
        }],
        phase: ServicePhase::Verifying,
        waiting: false,
        boot_id: "b".repeat(36),
        sent_at_us: Some(284_694_728_531),
        client: Some(Client {
            pid: 42,
            starttime: 7,
        }),
        run: None,
        reload_run: Some(UnitRun::Exit {
            code: 0,
            stderr: String::new(),
        }),
        links_done: Vec::new(),
        after: None,
    }
}

/// El registro de servicios es de la versión 6 (plan de P4, P4-4): vuelve igual, en una
/// transacción de antes es estado dañado, y va solo, en el sistema vivo.
#[test]
fn a_service_record_needs_state_version_6_and_goes_alone() {
    let t = TempRoot::new("state-v6-services");
    let (_, s) = store(&t, T0);
    let mut tx = finished(&s, Vec::new(), TransactionState::Applying);
    // `finished` arma con un efecto de receta; una de servicios no lleva ninguno.
    tx.effects.clear();
    tx.service = Some(service_record());
    s.save(&tx).unwrap();
    assert_eq!(s.load(&tx.transaction_id).unwrap(), tx);
    let path = format!("{TX_DIR}/{}/transaction.json", tx.transaction_id);
    let good: serde_json::Value = serde_json::from_slice(&t.read(&path)).unwrap();
    let refused = |doc: &serde_json::Value, want: &str| {
        t.write(&path, &serde_json::to_vec(doc).unwrap(), 0o600);
        let err = s.load(&tx.transaction_id).unwrap_err();
        assert!(err.to_string().contains(want), "{err}");
    };
    let mut old = good.clone();
    old["state_version"] = 5.into();
    refused(
        &old,
        "it records a service transaction, which state_version 5 cannot say",
    );
    let mut mixed = good.clone();
    mixed["packages"] = serde_json::json!({
        "mode": "upgrade", "actions": [], "worker": null, "phase": "waiting"
    });
    refused(&mixed, "together with other changes");
    let mut image = good.clone();
    image["target"]["kind"] = "image".into();
    refused(&image, "outside the live system");
    let mut unknown = good.clone();
    unknown["service"]["extra"] = 1.into();
    refused(&unknown, "unknown field");
    // Sin registro de servicios, una de la 5 se lee como de la 6.
    let mut v5 = good;
    v5["state_version"] = 5.into();
    v5["service"] = serde_json::Value::Null;
    t.write(&path, &serde_json::to_vec(&v5).unwrap(), 0o600);
    let read = s.load(&tx.transaction_id).unwrap();
    assert_eq!(read.state_version, STATE_VERSION);
    assert_eq!(read.service, None);
}

/// Las marcas de la puerta (plan de P4, P4-3): enteras, sin reemplazar y sin temporales.
#[test]
fn the_marks_of_the_gate_are_written_once_and_whole() {
    let t = TempRoot::new("state-gate-marks");
    let (_, s) = store(&t, T0);
    let tx = finished(&s, Vec::new(), TransactionState::Applying);
    let id = &tx.transaction_id;
    assert!(!s.gated(id).unwrap());
    assert_eq!(s.vetoed(id).unwrap(), None);
    s.mark_gated(id).unwrap();
    assert!(s.gated(id).unwrap());
    assert!(
        s.mark_gated(id).is_err(),
        "a second mark does not replace the first"
    );
    s.mark_vetoed(id, "APT would leave out dt-old:all").unwrap();
    assert_eq!(
        s.vetoed(id).unwrap().as_deref(),
        Some("APT would leave out dt-old:all")
    );
    // Guardar la transacción no las toca.
    s.save(&tx).unwrap();
    assert!(s.gated(id).unwrap());
    let names = t.names(&format!("{TX_DIR}/{id}"));
    assert!(!names.iter().any(|n| n.starts_with('.')), "{names:?}");
}
