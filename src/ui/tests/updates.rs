//! System Updates como root (plan de P4, P4-3, objetivo C): sus botones, Review plan de los
//! paquetes, el modal `irreversible` y el seguimiento del trabajador, sin APT ni trabajador: el
//! estado recibe lo que daría el hilo de la sesión (`ui::UpgradeJob`).

use std::path::PathBuf;

use ratatui::Terminal;
use ratatui::backend::TestBackend;

use super::{board, golden, opened, render, text, truecolor, updates_response};
use crate::app::{
    ActionKind, Cause, Collection, PackageAction, PackageSpace, Refresh, RefreshStatus, Risk,
    Target, TransactionState, UpdatesPlan, UpgradeDone, UpgradeMode, UpgradeResult,
};
use crate::model::{
    CollectionStatus, ErrorCode, PlanStatus, Reversibility, RiskLevel, RiskReason, TargetKind,
};
use crate::ui::applies;
use crate::ui::input::Key;
use crate::ui::review::Session;
use crate::ui::state::{Action, Notice, Screen, State};
use crate::ui::theme::{Theme, ThemeName};
use crate::ui::upgrade::{Run, Slot};

fn action(
    kind: ActionKind,
    package: &str,
    installed: Option<&str>,
    version: Option<&str>,
    origin: &str,
) -> PackageAction {
    PackageAction {
        action: kind,
        package: package.into(),
        architecture: "amd64".into(),
        installed: installed.map(Into::into),
        version: version.map(Into::into),
        sha256: version.map(|_| "ab".repeat(32)),
        origins: if origin.is_empty() {
            vec![]
        } else {
            vec![origin.into()]
        },
    }
}

/// El plan de `full-upgrade` de la lectura de `updates_response`: una actualización, un alta y una
/// baja, con la descarga conocida y el espacio instalado desconocido.
fn full_upgrade() -> UpdatesPlan {
    UpdatesPlan {
        api_version: 1,
        target: Target {
            kind: TargetKind::Live,
            root: PathBuf::from("/"),
        },
        checked_at: "2026-12-12T10:15:00Z".into(),
        mode: UpgradeMode::FullUpgrade,
        plan_id: format!("sha256:{}", "c0ffee".repeat(10)),
        status: PlanStatus::Planned,
        blocked: vec![],
        actions: vec![
            action(
                ActionKind::Upgrade,
                "libssl3t64",
                Some("3.5.9-1~deb13u1"),
                Some("3.5.10-1~deb13u1"),
                "Debian-Security:13/stable-security",
            ),
            action(
                ActionKind::Install,
                "linux-image-6.12.58+deb13-amd64",
                None,
                Some("6.12.58-1"),
                "Debian:13.8/stable",
            ),
            action(
                ActionKind::Remove,
                "linux-image-6.12.38+deb13-amd64",
                Some("6.12.38-1"),
                None,
                "",
            ),
        ],
        space: PackageSpace {
            download_bytes: Some(103_215_104),
            installed_change_kib: None,
        },
        held: Some(vec!["linux-image-amd64".into()]),
        sources: updates_response().updates.sources,
        dpkg_audit: Some(String::new()),
        risk: Risk {
            level: RiskLevel::High,
            reasons: vec![RiskReason::PackagesWillBeRemoved],
        },
        reversibility: Reversibility::Irreversible,
        collection: Collection {
            status: CollectionStatus::Complete,
            warnings: vec![],
        },
    }
}

/// `upgrade`: solo la actualización, sin bajas, con el espacio conocido.
fn upgrade_only() -> UpdatesPlan {
    let mut plan = full_upgrade();
    plan.mode = UpgradeMode::Upgrade;
    plan.actions.truncate(1);
    plan.risk = Risk {
        level: RiskLevel::Low,
        reasons: vec![],
    };
    plan.space = PackageSpace {
        download_bytes: Some(2_048_000),
        installed_change_kib: Some(12),
    };
    plan
}

fn session() -> Session {
    Session {
        transaction_id: "20261212T101500Z-0001".into(),
        // 10:30:00 UTC.
        expires_at: 1_765_535_400,
    }
}

/// System Updates como root, con la lectura de APT y el foco en el menú.
fn admin_updates() -> State {
    let mut s = opened(Screen::Updates, Ok(board()));
    s.admin = true;
    s.updates = Some(Ok(updates_response()));
    s
}

/// Review plan de los paquetes de `mode` abierto desde su botón, con lo que dio el hilo.
fn reviewed(mode: UpgradeMode, opened: Result<(UpdatesPlan, Option<Session>), String>) -> State {
    let mut s = admin_updates();
    let at = match mode {
        UpgradeMode::Upgrade => 2,
        UpgradeMode::FullUpgrade => 3,
    };
    for _ in 0..at {
        s.key(Key::Tab);
    }
    assert_eq!(s.key(Key::Enter), Action::ReviewUpgrade(mode));
    s.upgrade_opened(opened);
    s
}

fn run(state: &State) -> Run {
    state.upgrade.as_ref().unwrap().run.clone().unwrap()
}

fn draw(terminal: &mut Terminal<TestBackend>, state: &mut State) {
    crate::ui::redraw(terminal, state, &truecolor()).unwrap();
}

fn typed(state: &mut State, text: &str) {
    for c in text.chars() {
        state.key(Key::Char(c));
    }
}

/// Los botones solo como root: sin root, `Tab` no hace nada y la pantalla dice cómo. Como root,
/// `Enter` sobre cada uno pide su acción; con APT leyéndose, solo el aviso. Un refresco que no
/// llegó a leer deja la lectura anterior y dice por qué; uno que falló, lo dice sobre la lectura.
#[test]
fn system_updates_has_its_buttons_only_as_root() {
    let dark = Theme::resolve(ThemeName::Dark, &truecolor());
    let mut diffs = Vec::new();
    let mut reader = admin_updates();
    reader.admin = false;
    assert_eq!(reader.key(Key::Tab), Action::None);
    let lines = crate::ui::view::screen_lines(&reader, &dark);
    let last = lines
        .last()
        .unwrap()
        .spans
        .iter()
        .map(|s| s.content.as_ref());
    assert_eq!(
        last.collect::<String>(),
        "Read only: sudo debtune refreshes the lists and applies updates from here."
    );

    let mut s = admin_updates();
    golden(
        "updates-admin-100x32",
        &text(&render(&mut s.clone(), &dark, 100, 32)),
        &mut diffs,
    );
    assert_eq!(s.key(Key::Tab), Action::Redraw);
    golden(
        "updates-admin-focused-80x24",
        &text(&render(&mut s, &dark, 80, 24)),
        &mut diffs,
    );
    assert_eq!(s.key(Key::Enter), Action::RefreshApt);
    // Mientras se lee o se refresca, ningún botón actúa.
    s.updates_reading = true;
    s.updates_refreshing = true;
    assert_eq!(s.key(Key::Enter), Action::Redraw);
    assert_eq!(
        s.notice,
        Some(Notice::Warn("Still reading the package lists.".into()))
    );
    assert!(text(&render(&mut s, &dark, 80, 24)).contains("Refreshing the package lists"));
    s.key(Key::Tab);
    assert_eq!(s.key(Key::Enter), Action::Redraw);
    assert_eq!(s.upgrade, None);

    // `APT_LOCKED` antes de refrescar: la lectura anterior se queda, y el motivo entero va en la
    // pantalla, porque en la línea de estado se cortaría el proceso.
    let locked = "APT_LOCKED: apt-get update was not run: /var/lib/apt/lists/lock is held by \
                  process 812 (python3): nothing was changed; try again when it ends";
    s.updates_refreshed(Err(locked.into()));
    assert!(!s.updates_reading && !s.updates_refreshing);
    assert_eq!(s.updates, Some(Ok(updates_response())));
    assert!(matches!(&s.notice, Some(Notice::Error(m)) if m.contains("System Updates says why")));
    let shown = text(&render(&mut s, &dark, 80, 24));
    assert!(
        shown.contains("Refresh APT failed: APT_LOCKED") && shown.contains("process 812 (python3)"),
        "{shown}"
    );
    // Un refresco que falló sí leyó: lo dice encima de la lectura.
    let mut failed = updates_response();
    failed.refresh = Some(Refresh {
        status: RefreshStatus::Failed,
        detail: Some("apt-get update failed (exit 100, 1 errors and 0 warnings)".into()),
    });
    s.updates_reading = true;
    s.updates_refreshing = true;
    s.updates_refreshed(Ok(failed));
    assert_eq!(s.updates_refused, None);
    assert!(text(&render(&mut s, &dark, 80, 24)).contains("The refresh failed: apt-get update"));

    // `Review upgrade plan`, que ya tiene el foco, abre Review plan mientras se calcula; solo `q`
    // sale de ahí.
    assert_eq!(
        s.key(Key::Enter),
        Action::ReviewUpgrade(UpgradeMode::Upgrade)
    );
    let up = s.upgrade.as_ref().unwrap();
    assert_eq!((up.mode, &up.plan), (UpgradeMode::Upgrade, &None));
    assert_eq!(s.key(Key::Esc), Action::Redraw);
    assert!(s.upgrade.is_some());
    assert!(matches!(&s.notice, Some(Notice::Warn(m)) if m.contains("still being computed")));
    assert_eq!(s.key(Key::Enter), Action::None);
    assert!(text(&render(&mut s, &dark, 80, 24)).contains("Computing the upgrade plan"));
    assert_eq!(s.key(Key::Char('q')), Action::Quit);
    assert!(diffs.is_empty(), "{}", diffs.join("\n"));
}

/// Review plan de los paquetes: el modo, el riesgo, que no se revierte, la transacción y su
/// plazo, el espacio (lo desconocido como `unknown`), los retenidos, cada acción con sus orígenes y
/// las bajas aparte. El foco empieza en `Cancel`, y `Cancel` y `Esc` cierran.
#[test]
fn the_package_plan_shows_removals_apart_and_what_is_unknown() {
    let dark = Theme::resolve(ThemeName::Dark, &truecolor());
    let mut diffs = Vec::new();
    let mut s = reviewed(
        UpgradeMode::FullUpgrade,
        Ok((full_upgrade(), Some(session()))),
    );
    let up = s.upgrade.as_ref().unwrap();
    assert_eq!(up.focus, 0, "Cancel");
    assert!(up.can_apply());
    let shown = text(&render(&mut s.clone(), &dark, 100, 32));
    golden("upgrade-review-100x32", &shown, &mut diffs);
    for expected in [
        "DebTune / Review plan",
        "HIGH · packages_will_be_removed",
        "no: packages cannot be rolled back",
        "20261212T101500Z-0001",
        "10:30:00 UTC",
        "download 98.4 MiB, installed unknown",
        "REMOVED (confirmed apart)",
    ] {
        assert!(shown.contains(expected), "{expected}:\n{shown}");
    }
    golden(
        "upgrade-review-80x24",
        &text(&render(&mut s.clone(), &dark, 80, 24)),
        &mut diffs,
    );
    // Moverse a `Apply & verify...` lo trae a la vista a 80x24.
    s.key(Key::Tab);
    let at_apply = text(&render(&mut s, &dark, 80, 24));
    assert!(at_apply.contains("> [ Apply & verify... ]"), "{at_apply}");
    s.key(Key::Tab);
    assert_eq!(s.key(Key::Enter), Action::Redraw);
    assert_eq!(s.upgrade, None, "Cancel cierra");
    let mut s = reviewed(UpgradeMode::Upgrade, Ok((upgrade_only(), Some(session()))));
    assert!(text(&render(&mut s, &dark, 80, 24)).contains("download 2.0 MiB, installed +12 KiB"));
    assert_eq!(s.key(Key::Esc), Action::Redraw);
    assert_eq!(s.upgrade, None, "Esc cierra");
    assert!(diffs.is_empty(), "{}", diffs.join("\n"));
}

/// Sin sesión, o con un plan que no está `planned`, no hay `Apply & verify...`; un plan que no se
/// pudo calcular dice por qué.
#[test]
fn a_plan_that_cannot_be_authorized_has_no_apply() {
    let dark = Theme::resolve(ThemeName::Dark, &truecolor());
    let mut nothing = upgrade_only();
    nothing.status = PlanStatus::NoChanges;
    nothing.actions.clear();
    let mut blocked = full_upgrade();
    blocked.status = PlanStatus::Blocked;
    blocked.blocked = vec![Cause {
        code: None,
        field: None,
        message: "dpkg --audit reports unfinished work: run sudo dpkg --configure -a".into(),
    }];
    for (opened, expected) in [
        (
            Ok((nothing, None)),
            "Nothing to upgrade with the package lists APT has.",
        ),
        (
            Ok((blocked, None)),
            "BLOCKED dpkg --audit reports unfinished work",
        ),
        (
            Err("APT_LOCKED: /var/lib/dpkg/lock-frontend is held by process 812 (apt-get)".into()),
            "The plan could not be computed:",
        ),
    ] {
        let mut s = reviewed(UpgradeMode::Upgrade, opened);
        let up = s.upgrade.as_ref().unwrap();
        assert!(!up.can_apply());
        assert_eq!(up.buttons(), [crate::ui::upgrade::Button::Cancel]);
        let shown = text(&render(&mut s, &dark, 100, 32));
        assert!(shown.contains(expected), "{expected}:\n{shown}");
        assert!(!shown.contains("Apply & verify"), "{shown}");
        assert_eq!(s.key(Key::Enter), Action::Redraw);
        assert_eq!(s.upgrade, None);
    }
}

/// El modal `irreversible` (glosario §13): el foco empieza en `Back`, `Enter` nunca aplica, el modo
/// se escribe igual y, con bajas, su casilla es obligatoria; solo `Space` sobre `Apply` aplica, con
/// el modal entero a la vista. Si el terminal cambia entre el dibujo y `Space`, no se aplica.
#[test]
fn the_irreversible_modal_asks_for_the_mode_and_the_removals() {
    let dark = Theme::resolve(ThemeName::Dark, &truecolor());
    let mut diffs = Vec::new();
    let mut s = reviewed(
        UpgradeMode::FullUpgrade,
        Ok((full_upgrade(), Some(session()))),
    );
    s.key(Key::Tab);
    assert_eq!(s.key(Key::Enter), Action::Redraw);
    let up = s.upgrade.as_ref().unwrap();
    assert_eq!(
        up.slots(),
        [Slot::Entry, Slot::Check, Slot::Back, Slot::Apply]
    );
    let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
    draw(&mut terminal, &mut s);
    let Run::Confirm {
        typed: entry,
        remove,
        focus,
        visible,
    } = run(&s)
    else {
        panic!("{:?}", run(&s));
    };
    assert_eq!(
        (entry.as_str(), remove, focus, visible),
        ("", false, 2, true)
    );
    golden(
        "upgrade-irreversible-80x24",
        &text(terminal.backend().buffer()),
        &mut diffs,
    );
    // `Space` sobre `Back` cierra; `Esc` también.
    assert_eq!(s.key(Key::Char(' ')), Action::Redraw);
    assert_eq!(s.upgrade.as_ref().unwrap().run, None);
    s.key(Key::Enter);
    assert_eq!(s.key(Key::Esc), Action::Redraw);
    assert_eq!(s.upgrade.as_ref().unwrap().run, None);
    s.key(Key::Enter);
    draw(&mut terminal, &mut s);

    // Sin el modo, `Apply` no aplica; `Enter` nunca.
    s.key(Key::Tab);
    assert_eq!(s.key(Key::Char(' ')), Action::Redraw);
    assert!(matches!(&s.notice, Some(Notice::Warn(m)) if m == "type the mode exactly"));
    for _ in 0..4 {
        assert_eq!(s.key(Key::Enter), Action::None);
        s.key(Key::Tab);
    }
    // Otro modo tampoco.
    s.key(Key::Tab);
    typed(&mut s, "upgrade");
    s.key(Key::BackTab);
    assert_eq!(s.key(Key::Char(' ')), Action::Redraw);
    assert!(matches!(&s.notice, Some(Notice::Warn(m)) if m == "type the mode exactly"));
    // El modo, sin la casilla de las bajas.
    s.key(Key::Tab);
    for _ in 0.."upgrade".len() {
        s.key(Key::Backspace);
    }
    typed(&mut s, "full-upgrade");
    s.key(Key::BackTab);
    assert_eq!(s.key(Key::Char(' ')), Action::Redraw);
    assert!(matches!(&s.notice, Some(Notice::Warn(m)) if m == "check the removals"));
    s.key(Key::Tab);
    s.key(Key::Tab);
    assert_eq!(s.key(Key::Char(' ')), Action::Redraw, "marca la casilla");
    s.key(Key::Tab);
    s.key(Key::Tab);
    draw(&mut terminal, &mut s);
    golden(
        "upgrade-irreversible-ready-100x32",
        &text(&render(&mut s.clone(), &dark, 100, 32)),
        &mut diffs,
    );
    assert!(applies(&s, &terminal));
    assert_eq!(s.key(Key::Char(' ')), Action::ExecuteUpgrade);

    // El terminal encoge entre el dibujo y `Space`: no aplica hasta otro dibujo, y a 70x20 el
    // modal no cabe.
    terminal.backend_mut().resize(70, 20);
    assert!(!applies(&s, &terminal));
    draw(&mut terminal, &mut s);
    assert!(applies(&s, &terminal));
    let Run::Confirm { visible, .. } = run(&s) else {
        panic!()
    };
    assert!(!visible, "a 70x20 no cabe");
    assert_eq!(s.key(Key::Char(' ')), Action::Redraw);
    assert!(matches!(&s.notice, Some(Notice::Warn(m)) if m.contains("enlarge the terminal")));
    terminal.backend_mut().resize(100, 32);
    draw(&mut terminal, &mut s);
    assert_eq!(s.notice, None);
    assert_eq!(s.key(Key::Char(' ')), Action::ExecuteUpgrade);

    // Sin bajas, no hay casilla: la entrada, `Back` (donde empieza) y `Apply`.
    let mut s = reviewed(UpgradeMode::Upgrade, Ok((upgrade_only(), Some(session()))));
    s.key(Key::Tab);
    s.key(Key::Enter);
    draw(&mut terminal, &mut s);
    assert_eq!(
        s.upgrade.as_ref().unwrap().slots(),
        [Slot::Entry, Slot::Back, Slot::Apply]
    );
    assert!(matches!(run(&s), Run::Confirm { focus: 1, .. }));
    // Un espacio en la entrada se queda en ella: `up grade` no es el modo.
    s.key(Key::Tab);
    s.key(Key::Tab);
    typed(&mut s, "up grade");
    assert!(matches!(run(&s), Run::Confirm { typed, .. } if typed == "up grade"));
    s.key(Key::Tab);
    s.key(Key::Tab);
    assert_eq!(s.key(Key::Char(' ')), Action::Redraw);
    assert!(matches!(&s.notice, Some(Notice::Warn(m)) if m == "type the mode exactly"));
    s.key(Key::Tab);
    for _ in 0.."up grade".len() {
        s.key(Key::Backspace);
    }
    typed(&mut s, "upgrade");
    s.key(Key::Tab);
    s.key(Key::Tab);
    assert_eq!(s.key(Key::Char(' ')), Action::ExecuteUpgrade);
    assert!(diffs.is_empty(), "{}", diffs.join("\n"));
}

/// Tras autorizar, la pantalla sigue al trabajador: sus pasos y el último progreso de dpkg, sin
/// barra. Hasta que habla, `q` solo avisa: salir cancelaría; después, sale y el trabajador sigue.
/// Su resultado (03 G) dice cada paquete, el código, la nota, el conffile conservado y el
/// reinicio; `Enter` cierra y vuelve a leer APT. Un rechazo antes de `ARM` no cambió nada, y si el
/// hilo acaba sin resultado, la pantalla lo dice.
#[test]
fn the_worker_is_followed_to_its_result() {
    let dark = Theme::resolve(ThemeName::Dark, &truecolor());
    let mut diffs = Vec::new();
    let mut s = reviewed(
        UpgradeMode::FullUpgrade,
        Ok((full_upgrade(), Some(session()))),
    );
    s.upgrade_applying();
    assert_eq!(s.upgrade.as_ref().unwrap().session, None);
    let starting = text(&render(&mut s, &dark, 80, 24));
    assert!(
        starting.contains("Checking the plan again and starting APT")
            && starting.contains("Starting: DebTune checks the plan again"),
        "{starting}"
    );
    assert_eq!(s.key(Key::Char('q')), Action::Redraw);
    assert!(matches!(&s.notice, Some(Notice::Warn(m)) if m.contains("may cancel the upgrade")));
    for line in [
        "Downloading the packages",
        "Installing the packages",
        "12% Preparing to configure libssl3t64",
        "57% Configuring libssl3t64",
    ] {
        s.upgrade_progressed(line.to_owned());
    }
    let Run::Running {
        transaction,
        steps,
        progress,
    } = run(&s)
    else {
        panic!("{:?}", run(&s));
    };
    assert_eq!(transaction, "20261212T101500Z-0001");
    assert_eq!(
        steps,
        ["Downloading the packages", "Installing the packages"]
    );
    assert_eq!(progress.as_deref(), Some("57% Configuring libssl3t64"));
    golden(
        "upgrade-running-80x24",
        &text(&render(&mut s.clone(), &dark, 80, 24)),
        &mut diffs,
    );
    assert_eq!(s.key(Key::Enter), Action::None);
    assert_eq!(s.key(Key::Esc), Action::None);
    assert_eq!(s.key(Key::Char('q')), Action::Quit);

    let plan = full_upgrade();
    let done = |action: &PackageAction, done| UpgradeDone {
        action: action.clone(),
        done,
    };
    s.upgrade_executed(Ok(UpgradeResult {
        api_version: 1,
        transaction_id: "20261212T101500Z-0001".into(),
        state: TransactionState::Partial,
        code: Some(ErrorCode::PartialApply),
        actions: vec![
            done(&plan.actions[0], Some(true)),
            done(&plan.actions[1], Some(false)),
            done(&plan.actions[2], None),
        ],
        note: Some(
            "dpkg left work unfinished: run sudo dpkg --configure -a, then debtune updates \
             check"
                .into(),
        ),
        reboot_required: Some(true),
        kept_conffiles: vec!["/etc/ssl/openssl.cnf".into()],
    }));
    let shown = text(&render(&mut s.clone(), &dark, 100, 32));
    golden("upgrade-result-100x32", &shown, &mut diffs);
    for expected in [
        "PARTIAL · 20261212T101500Z-0001",
        "PARTIAL_APPLY",
        "3.5.10-1~deb13u1 · Debian-Security:13/stable-security: done",
        "Debian:13.8/stable: not done",
        "6.12.38-1 removed: unknown",
        "/etc/ssl/openssl.cnf kept",
        "required: DebTune never reboots",
    ] {
        assert!(shown.contains(expected), "{expected}:\n{shown}");
    }
    assert_eq!(s.key(Key::Enter), Action::Refresh);
    assert_eq!(s.upgrade, None);

    // Un rechazo antes de `ARM`.
    let mut s = reviewed(
        UpgradeMode::FullUpgrade,
        Ok((full_upgrade(), Some(session()))),
    );
    s.upgrade_executed(Err(
        "PLAN_STALE: what APT would do changed since the plan was shown".into(),
    ));
    let shown = text(&render(&mut s, &dark, 80, 24));
    assert!(
        shown.contains("NOT APPLIED") && shown.contains("Nothing was changed"),
        "{shown}"
    );
    assert_eq!(s.key(Key::Enter), Action::Redraw);
    assert_eq!(s.upgrade, None);

    // El hilo acaba sin resultado mientras aplicaba: la transacción la cierra su trabajador.
    let mut s = reviewed(
        UpgradeMode::FullUpgrade,
        Ok((full_upgrade(), Some(session()))),
    );
    s.upgrade_applying();
    s.upgrade_stopped();
    assert!(matches!(run(&s), Run::Lost(m) if m.contains("its worker goes on")));
    assert_eq!(s.key(Key::Enter), Action::Refresh);
    // Mientras esperaba la autorización: ya no se puede autorizar.
    let mut s = reviewed(
        UpgradeMode::FullUpgrade,
        Ok((full_upgrade(), Some(session()))),
    );
    s.key(Key::Tab);
    s.key(Key::Enter);
    s.upgrade_stopped();
    let up = s.upgrade.as_ref().unwrap();
    assert_eq!((up.run.as_ref(), up.can_apply()), (None, false));
    assert!(diffs.is_empty(), "{}", diffs.join("\n"));
}
