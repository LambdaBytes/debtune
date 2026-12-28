//! Services como root (plan de P4, P4-4, S2): el foco en las unidades, sus acciones, Review plan
//! de una acción, el modal `irreversible` y el seguimiento hasta el resultado, sin systemd: el
//! estado recibe lo que daría el hilo de la sesión (`ui::ServiceJob`), que se prueba aparte.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use ratatui::Terminal;
use ratatui::backend::TestBackend;

use super::{board, golden, opened, render, text, truecolor};
use crate::app::{
    Cause, LinkChange, Risk, ServiceAction, ServicePlan, ServiceResult, TransactionState, UnitState,
};
use crate::model::{ErrorCode, PlanStatus, RiskLevel, RiskReason};
use crate::ui::input::Key;
use crate::ui::review::Session;
use crate::ui::services::{Button, Run};
use crate::ui::state::{Action, Notice, Screen, State};
use crate::ui::theme::{Theme, ThemeName};
use crate::ui::{ServiceEvent, ServiceJob, applies};

fn session() -> Session {
    Session {
        transaction_id: "20261215T101500Z-0001".into(),
        // 10:30:00 UTC.
        expires_at: 1_765_535_400,
    }
}

/// Services como root, con el foco en el menú.
fn admin_services() -> State {
    let mut s = opened(Screen::Services, Ok(board()));
    s.admin = true;
    s
}

/// `stop cron.service`, que también para otra unidad.
fn stop_cron() -> ServicePlan {
    let mut plan = ServicePlan::sample(ServiceAction::Stop, "cron.service");
    plan.also_stops = vec!["cron-report.service".into()];
    plan.warnings = vec!["its trigger can start it again: cron.socket".into()];
    plan
}

/// Review plan de `action` sobre `cron.service`, abierto desde sus acciones, con lo que dio el
/// hilo.
fn reviewed(
    action: ServiceAction,
    opened: Result<(ServicePlan, Option<Session>), String>,
) -> State {
    let mut s = admin_services();
    for _ in 0..4 {
        s.key(Key::Tab);
    }
    assert_eq!(s.focused_service().unwrap().id, "cron.service");
    assert_eq!(s.key(Key::Enter), Action::Redraw);
    let at = s
        .service_menu
        .as_ref()
        .unwrap()
        .actions
        .iter()
        .position(|a| *a == action)
        .unwrap();
    s.service_menu.as_mut().unwrap().focus = at;
    assert_eq!(s.key(Key::Enter), Action::ReviewService);
    s.service_opened(opened);
    s
}

fn run(state: &State) -> Run {
    state.service.as_ref().unwrap().run.clone().unwrap()
}

/// El texto de la pantalla en una línea, sin bordes: una frase que el ancho parte sigue entera.
fn flat(shown: &str) -> String {
    shown
        .lines()
        .map(|l| l.trim_matches(|c: char| "│┌┐└┘─█ ".contains(c)))
        .collect::<Vec<_>>()
        .join(" ")
}

fn status(state: &mut State, theme: &Theme) -> String {
    let shown = text(&render(state, theme, 80, 24));
    shown
        .lines()
        .nth(22)
        .unwrap_or_default()
        .trim_end()
        .to_owned()
}

/// Sin root, las unidades no reciben el foco y la pantalla dice cómo actuar. Como root, `Tab`
/// recorre las unidades en su orden y `Enter` muestra sus acciones con el foco en `Back`: el
/// `Enter` solo no pide ningún plan.
#[test]
fn units_take_the_focus_only_as_root() {
    let dark = Theme::resolve(ThemeName::Dark, &truecolor());
    let mut diffs = Vec::new();
    let mut reader = opened(Screen::Services, Ok(board()));
    assert_eq!(reader.key(Key::Tab), Action::None);
    assert_eq!(reader.key(Key::Enter), Action::None);
    assert_eq!(reader.service_menu, None);
    let lines = crate::ui::view::screen_lines(&reader, &dark);
    let last = lines
        .last()
        .unwrap()
        .spans
        .iter()
        .map(|s| s.content.as_ref());
    assert_eq!(
        last.collect::<String>(),
        "Read only: sudo debtune acts on services from here."
    );

    let mut s = admin_services();
    golden(
        "services-admin-100x32",
        &text(&render(&mut s.clone(), &dark, 100, 32)),
        &mut diffs,
    );
    assert_eq!(s.key(Key::Tab), Action::Redraw);
    assert_eq!(s.focused_service().unwrap().id, "bd-sensor.service");
    for _ in 0..3 {
        s.key(Key::Down);
    }
    assert_eq!(s.focused_service().unwrap().id, "cron.service");
    golden(
        "services-admin-focused-80x24",
        &text(&render(&mut s, &dark, 80, 24)),
        &mut diffs,
    );
    assert_eq!(s.key(Key::Enter), Action::Redraw);
    let menu = s.service_menu.as_ref().unwrap();
    assert_eq!(
        menu.actions,
        [
            ServiceAction::Stop,
            ServiceAction::Restart,
            ServiceAction::Reload,
            ServiceAction::Disable
        ]
    );
    assert_eq!((menu.focus, menu.focused()), (4, None), "Back");
    golden(
        "services-actions-80x24",
        &text(&render(&mut s, &dark, 80, 24)),
        &mut diffs,
    );
    assert_eq!(s.key(Key::Enter), Action::Redraw);
    assert_eq!((&s.service_menu, &s.service), (&None, &None));

    // Lo que se ofrece sale de lo que leyó el inventario: sin las que no harían nada.
    let start_disable = vec![ServiceAction::Start, ServiceAction::Disable];
    for (down, unit, expected) in [
        (-3_i32, "bd-sensor.service", vec![]),
        (1, "nginx.service", start_disable.clone()),
        (1, "apt-daily.service", vec![]),
        (3, "e2scrub_reap.service", start_disable),
    ] {
        for _ in 0..down.abs() {
            s.key(if down < 0 { Key::Up } else { Key::Down });
        }
        assert_eq!(s.focused_service().unwrap().id, unit);
        s.key(Key::Enter);
        let menu = s.service_menu.as_ref().unwrap();
        assert_eq!(menu.actions, expected, "{unit}");
        if expected.is_empty() {
            assert!(text(&render(&mut s, &dark, 80, 24)).contains("No action applies: systemd"));
        }
        assert_eq!(s.key(Key::Esc), Action::Redraw);
        assert_eq!(s.service_menu, None);
    }

    // Una acción abre su Review plan mientras se calcula; ahí solo `q` sale.
    s.key(Key::Enter);
    assert_eq!(s.key(Key::Up), Action::Redraw);
    assert_eq!(
        s.service_menu.as_ref().unwrap().focused(),
        Some(ServiceAction::Disable)
    );
    assert_eq!(s.key(Key::Enter), Action::ReviewService);
    assert_eq!(s.service_menu, None);
    let sr = s.service.as_ref().unwrap();
    assert_eq!(
        (sr.action, sr.unit.as_str(), &sr.plan),
        (ServiceAction::Disable, "e2scrub_reap.service", &None)
    );
    assert!(text(&render(&mut s, &dark, 80, 24)).contains("Computing the plan to disable"));
    assert_eq!(s.key(Key::Esc), Action::Redraw);
    assert!(matches!(&s.notice, Some(Notice::Warn(m)) if m.contains("still being computed")));
    assert_eq!(s.key(Key::Enter), Action::None);
    assert_eq!(s.key(Key::Char('q')), Action::Quit);
    assert!(diffs.is_empty(), "{}", diffs.join("\n"));
}

/// Review plan de una acción: la unidad, el estado, el riesgo, que no se deshace, la transacción y
/// su plazo, lo que arrastra y los avisos. El modal `irreversible` de los servicios no pide
/// escribir nada: el foco empieza en `Back`, `Enter` nunca aplica y solo `Space` sobre `Apply`
/// aplica, con el modal entero a la vista y el terminal del tamaño con el que se vio.
#[test]
fn the_irreversible_modal_applies_only_with_space_on_apply() {
    let dark = Theme::resolve(ThemeName::Dark, &truecolor());
    let mut diffs = Vec::new();
    let mut s = reviewed(ServiceAction::Stop, Ok((stop_cron(), Some(session()))));
    let sr = s.service.as_ref().unwrap();
    assert_eq!(
        (sr.focus, sr.buttons()),
        (0, vec![Button::Cancel, Button::Apply])
    );
    let shown = text(&render(&mut s.clone(), &dark, 100, 32));
    golden("service-review-100x32", &shown, &mut diffs);
    for expected in [
        "DebTune / Review plan",
        "PLANNED",
        "none: DebTune does not undo it",
        "20261215T101500Z-0001",
        "10:30:00 UTC",
        "active (running), enabled",
        "cron-report.service",
        "WARNING its trigger can start it again",
    ] {
        assert!(shown.contains(expected), "{expected}:\n{shown}");
    }
    golden(
        "service-review-80x24",
        &text(&render(&mut s.clone(), &dark, 80, 24)),
        &mut diffs,
    );

    s.key(Key::Tab);
    assert_eq!(s.key(Key::Enter), Action::Redraw);
    assert_eq!(
        run(&s),
        Run::Confirm {
            apply: false,
            visible: false
        }
    );
    // Antes de verse entero, `Apply` no aplica; tampoco `Enter`, en ningún sitio.
    s.key(Key::Tab);
    assert_eq!(s.key(Key::Char(' ')), Action::Redraw);
    assert_eq!(
        s.notice,
        Some(Notice::Warn(crate::ui::review::ENLARGE.into()))
    );
    s.key(Key::Tab);
    let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
    crate::ui::redraw(&mut terminal, &mut s, &truecolor()).unwrap();
    let shown = text(terminal.backend().buffer());
    golden("service-irreversible-80x24", &shown, &mut diffs);
    assert!(shown.contains("> [ Back ]"), "{shown}");
    assert_eq!(s.key(Key::Enter), Action::None);
    assert_eq!(s.key(Key::Char(' ')), Action::Redraw, "Space on Back");
    assert_eq!(s.service.as_ref().unwrap().run, None);

    assert_eq!(s.key(Key::Enter), Action::Redraw);
    s.key(Key::Right);
    crate::ui::redraw(&mut terminal, &mut s, &truecolor()).unwrap();
    assert_eq!(s.key(Key::Enter), Action::None);
    assert_eq!(s.key(Key::Char(' ')), Action::ExecuteService);
    assert!(applies(&s, &terminal));
    // Si el terminal cambió entre el dibujo y `Space`, no se aplica.
    terminal.backend_mut().resize(100, 32);
    assert!(!applies(&s, &terminal));
    assert_eq!(s.key(Key::Esc), Action::Redraw);
    assert_eq!(s.service.as_ref().unwrap().run, None);
    assert_eq!(s.key(Key::Esc), Action::Redraw);
    assert_eq!(s.service, None, "Esc cierra");
    assert!(diffs.is_empty(), "{}", diffs.join("\n"));
}

/// Sin sesión, o con un plan que no está `planned`, no hay `Apply & verify...`. Uno que para una
/// unidad de acceso (`high`) nunca se aplica en la TUI, aunque llegara con sesión: dice cómo
/// hacerlo por CLI desde la consola.
#[test]
fn a_plan_the_tui_does_not_apply_has_no_apply() {
    let dark = Theme::resolve(ThemeName::Dark, &truecolor());
    let mut access = ServicePlan::sample(ServiceAction::Stop, "ssh.service");
    access.risk = Risk {
        level: RiskLevel::High,
        reasons: vec![RiskReason::AccessServiceWillChange],
    };
    access.confirm_unit = true;
    let mut nothing = ServicePlan::sample(ServiceAction::Stop, "cron.service");
    nothing.status = PlanStatus::NoChanges;
    let mut blocked = stop_cron();
    blocked.status = PlanStatus::Blocked;
    blocked.blocked = vec![Cause {
        code: None,
        field: None,
        message: "cron.service cannot be stopped by hand".into(),
    }];
    for (opened, expected) in [
        (
            Ok((access.clone(), None)),
            "From the local console, sudo debtune services stop ssh.service does",
        ),
        (Ok((access, Some(session()))), "the TUI does not apply it"),
        (
            Ok((nothing, None)),
            "Nothing to do: cron.service is already inactive.",
        ),
        (
            Ok((blocked, None)),
            "BLOCKED cron.service cannot be stopped by hand",
        ),
        (
            Err("TARGET_LOCKED: transaction 20261215T091000Z-0003 has no final state".into()),
            "The plan could not be computed:",
        ),
    ] {
        let mut s = reviewed(ServiceAction::Stop, opened);
        let sr = s.service.as_ref().unwrap();
        assert!(!sr.can_apply());
        assert_eq!(sr.buttons(), [Button::Cancel]);
        let shown = text(&render(&mut s, &dark, 100, 32));
        assert!(flat(&shown).contains(expected), "{expected}:\n{shown}");
        assert!(!shown.contains("Apply & verify"), "{shown}");
        assert_eq!(s.key(Key::Enter), Action::Redraw);
        assert_eq!(s.service, None);
    }
}

/// Mientras se aplica no se atiende ninguna tecla salvo `Ctrl+C`, que sale esperando a que acabe;
/// después, el resultado con lo que quedó, y `Enter` lee el sistema otra vez. Un rechazo antes de
/// `ARM` no cambió nada; un hilo que acaba sin resultado lo dice.
#[test]
fn the_action_is_followed_to_its_result() {
    let dark = Theme::resolve(ThemeName::Dark, &truecolor());
    let mut diffs = Vec::new();
    let mut s = reviewed(ServiceAction::Stop, Ok((stop_cron(), Some(session()))));
    s.service_applying();
    assert_eq!(
        run(&s),
        Run::Running {
            transaction: "20261215T101500Z-0001".into(),
            leaving: false
        }
    );
    for key in [
        Key::Char('q'),
        Key::Esc,
        Key::Enter,
        Key::Char(' '),
        Key::Tab,
    ] {
        assert_eq!(s.key(key), Action::None, "{key:?}");
    }
    assert_eq!(
        status(&mut s.clone(), &dark),
        "Applying the action: keys are ignored until it ends."
    );
    golden(
        "service-running-80x24",
        &text(&render(&mut s.clone(), &dark, 80, 24)),
        &mut diffs,
    );
    assert_eq!(s.key(Key::Interrupt), Action::Quit);
    let mut leaving = s.clone();
    leaving.service_leaving();
    assert!(status(&mut leaving, &dark).starts_with("Leaving when the action ends"));

    let mut result = ServiceResult {
        api_version: 1,
        transaction_id: "20261215T101500Z-0001".into(),
        action: ServiceAction::Stop,
        unit: "cron.service".into(),
        state: Some(TransactionState::Committed),
        code: None,
        before: UnitState {
            id: "cron.service".into(),
            active_state: "active".into(),
            sub_state: "running".into(),
            invocation_id: "0123".into(),
            unit_file_state: "enabled".into(),
        },
        after: Some(UnitState {
            id: "cron.service".into(),
            active_state: "inactive".into(),
            sub_state: "dead".into(),
            invocation_id: String::new(),
            unit_file_state: "enabled".into(),
        }),
        links: vec![],
        note: None,
    };
    let mut done = s.clone();
    done.service_executed(Ok(result.clone()));
    let shown = text(&render(&mut done.clone(), &dark, 100, 32));
    golden("service-result-100x32", &shown, &mut diffs);
    assert!(
        shown.contains("COMMITTED · 20261215T101500Z-0001"),
        "{shown}"
    );
    assert_eq!(done.key(Key::Enter), Action::Refresh);
    assert_eq!(done.service, None);

    // Sin final mientras systemd tiene su job, y `partial` con los enlaces y la nota.
    result.state = None;
    result.after = None;
    result.note = Some(
        "the transaction stays open and reserves the target: systemd still has jobs for \
         cron.service; see debtune status"
            .into(),
    );
    let mut waiting = s.clone();
    waiting.service_executed(Ok(result.clone()));
    let shown = text(&render(&mut waiting, &dark, 100, 32));
    assert!(shown.contains("WAITING FOR SYSTEMD"), "{shown}");
    assert!(
        shown.contains("Note: the transaction stays open"),
        "{shown}"
    );
    result.action = ServiceAction::Disable;
    result.state = Some(TransactionState::Partial);
    result.links = vec![LinkChange {
        create: false,
        path: "/etc/systemd/system/multi-user.target.wants/cron.service".into(),
        target: "/usr/lib/systemd/system/cron.service".into(),
    }];
    let mut partial = s.clone();
    partial.service_executed(Ok(result));
    let shown = text(&render(&mut partial, &dark, 100, 32));
    assert!(
        shown.contains("PARTIAL") && shown.contains("remove /etc/systemd/system"),
        "{shown}"
    );

    // Un rechazo antes de `ARM` vuelve sin leer nada más.
    let mut refused = s.clone();
    refused.service_executed(Err(format!(
        "{}: the plan changed since it was shown: plan again",
        ErrorCode::PlanStale
    )));
    let shown = text(&render(&mut refused, &dark, 80, 24));
    assert!(
        shown.contains("NOT APPLIED") && shown.contains("PLAN_STALE"),
        "{shown}"
    );
    assert_eq!(refused.key(Key::Enter), Action::Redraw);

    // El hilo acabó sin resultado.
    let mut lost = s;
    lost.service_stopped();
    assert!(matches!(run(&lost), Run::Lost(m) if m.contains("20261215T101500Z-0001")));
    assert_eq!(lost.key(Key::Enter), Action::Refresh);
    assert!(diffs.is_empty(), "{}", diffs.join("\n"));
}

/// Soltar el trabajo de una acción autorizada espera a que su hilo acabe, que es quien guarda el
/// resultado: así cualquier salida de la TUI la espera. Sin autorizar, no espera: el hilo deja de
/// esperar `go` y aún no cambió nada.
#[test]
fn leaving_waits_only_for_an_authorized_action() {
    let ended = Arc::new(AtomicBool::new(false));
    let (release, hold) = mpsc::channel::<()>();
    let flag = Arc::clone(&ended);
    let mut job = ServiceJob::spawn(move |_, authorized| {
        if authorized.recv().is_ok() {
            let _ = hold.recv_timeout(Duration::from_millis(300));
            flag.store(true, Ordering::SeqCst);
        }
    })
    .unwrap();
    assert!(!job.running());
    assert!(job.authorize());
    assert!(job.running());
    drop(job);
    assert!(ended.load(Ordering::SeqCst), "dropping it waited");
    drop(release);

    let ended = Arc::new(AtomicBool::new(false));
    let (release, hold) = mpsc::channel::<()>();
    let flag = Arc::clone(&ended);
    let job = ServiceJob::spawn(move |_, _| {
        // Como un plan que aún se calcula.
        let _ = hold.recv_timeout(Duration::from_secs(10));
        flag.store(true, Ordering::SeqCst);
    })
    .unwrap();
    drop(job);
    assert!(!ended.load(Ordering::SeqCst), "dropping it did not wait");
    drop(release);

    // Cerrarlo ya con el plan (el hilo solo espera `go`) sí espera: el bloqueo queda libre.
    let ended = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&ended);
    let job = ServiceJob::spawn(move |_, authorized| {
        let _ = authorized.recv();
        std::thread::sleep(Duration::from_millis(100));
        flag.store(true, Ordering::SeqCst);
    })
    .unwrap();
    job.close();
    assert!(ended.load(Ordering::SeqCst), "closing it waited");

    // Lo que dice el hilo llega al estado; si acaba sin resultado tras autorizarla, se dice.
    let mut s = reviewed(ServiceAction::Stop, Ok((stop_cron(), None)));
    s.service.as_mut().unwrap().plan = None;
    let mut job = ServiceJob::spawn(|tx, authorized| {
        let opened = Ok((stop_cron(), Some(session())));
        let _ = tx.send(ServiceEvent::Opened(Box::new(opened)));
        let _ = authorized.recv();
    })
    .unwrap();
    while !job.poll(&mut s) {
        std::thread::yield_now();
    }
    assert!(s.service.as_ref().unwrap().can_apply());
    assert!(job.authorize());
    s.service_applying();
    while job.running() {
        job.poll(&mut s);
        std::thread::yield_now();
    }
    assert!(matches!(run(&s), Run::Lost(_)));
}

/// El modal solo aplica si se ve entero: un plan con muchos enlaces no cabe a 70x20, y `Space`
/// sobre `Apply` dice que se agrande el terminal; a 100x32 cabe y aplica.
#[test]
fn the_modal_applies_only_when_it_is_seen_whole() {
    let mut plan = ServicePlan::sample(ServiceAction::Disable, "cron.service");
    plan.links = (0..10)
        .map(|i| LinkChange {
            create: false,
            path: format!("/etc/systemd/system/target-{i}.target.wants/cron.service"),
            target: "/usr/lib/systemd/system/cron.service".into(),
        })
        .collect();
    let mut s = reviewed(ServiceAction::Disable, Ok((plan, Some(session()))));
    s.key(Key::Tab);
    s.key(Key::Enter);
    s.key(Key::Tab);
    let dark = Theme::resolve(ThemeName::Dark, &truecolor());
    render(&mut s, &dark, 70, 20);
    assert_eq!(
        run(&s),
        Run::Confirm {
            apply: true,
            visible: false
        }
    );
    assert_eq!(s.key(Key::Char(' ')), Action::Redraw);
    assert_eq!(
        s.notice,
        Some(Notice::Warn(crate::ui::review::ENLARGE.into()))
    );
    render(&mut s, &dark, 100, 32);
    assert_eq!(
        run(&s),
        Run::Confirm {
            apply: true,
            visible: true
        }
    );
    assert_eq!(s.key(Key::Char(' ')), Action::ExecuteService);
}

/// Tras leer el sistema otra vez, la unidad con el foco lo conserva aunque cambie de sitio (una
/// fallida que ya no lo está); si ya no está, nadie lo tiene.
#[test]
fn the_focus_follows_its_unit_across_a_refresh() {
    let mut s = admin_services();
    for _ in 0..4 {
        s.key(Key::Tab);
    }
    assert_eq!(s.focused_service().unwrap().id, "cron.service");
    let mut fixed = board();
    let units = &mut fixed.services.as_mut().unwrap().units;
    let nginx = units.iter_mut().find(|u| u.id == "nginx.service").unwrap();
    nginx.active_state = "active".into();
    nginx.sub_state = "running".into();
    s.refreshed(Ok(fixed.clone()));
    assert_eq!(s.focus, Some(2));
    assert_eq!(s.focused_service().unwrap().id, "cron.service");
    fixed
        .services
        .as_mut()
        .unwrap()
        .units
        .retain(|u| u.id != "cron.service");
    s.refreshed(Ok(fixed));
    assert_eq!(s.focus, None);
}

/// Las acciones dejan fuera la descripción de la unidad: con una muy larga, los botones y el foco
/// siguen a la vista, también al tamaño mínimo.
#[test]
fn the_actions_stay_in_view_whatever_the_description() {
    let dark = Theme::resolve(ThemeName::Dark, &truecolor());
    let mut long = board();
    let units = &mut long.services.as_mut().unwrap().units;
    let cron = units.iter_mut().find(|u| u.id == "cron.service").unwrap();
    cron.description = Some("a long description of what this daemon does ".repeat(30));
    let mut s = opened(Screen::Services, Ok(long));
    s.admin = true;
    for _ in 0..4 {
        s.key(Key::Tab);
    }
    s.key(Key::Enter);
    for (width, height) in [(80, 24), (70, 20)] {
        let shown = text(&render(&mut s, &dark, width, height));
        assert!(
            shown.contains("> [ Back ]") && shown.contains("[ Stop ]"),
            "{width}x{height}:\n{shown}"
        );
        assert!(!shown.contains("a long description"), "{shown}");
    }
}
