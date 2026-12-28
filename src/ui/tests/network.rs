//! La red en la TUI (plan de P3, §2.11, P3-5b): qué filas se editan y en qué orden, qué se acepta,
//! la deriva de red en Review plan por hoja y por destino, el riesgo que se aplica desde aquí, el
//! modal `high-risk` y el resultado en espera. Al final, el recorrido entero sobre la red simulada
//! de `executor::tests::apply_network`, con `ApplySession::open_at`.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::io;
use std::rc::Rc;

use ratatui::Terminal;
use ratatui::backend::{Backend, TestBackend, WindowSize};
use ratatui::buffer::Cell;
use ratatui::layout::{Position, Size};

use super::{
    board, failure, golden, interface, networkd_owner, opened, render, result, session, text,
    truecolor, views,
};
use crate::adapters::Actions;
use crate::adapters::hostname::tests::no_mounts;
use crate::app::{
    self, Activation, ApplySession, BackendNotice, ChangeEntry, ChangeKind, DriftEntry, FieldId,
    FieldView, InterfaceView, Management, NetKey, NetworkEdit, Plan, Recovery, TransactionState,
    Value,
};
use crate::executor::tests::apply_network::system;
use crate::executor::tests::network::{LAN, LAN_BEFORE, WAN, WAN_BEFORE, file};
use crate::model::{
    Capability, LinkState, NetworkBackend, PlanStatus, Reversibility, RiskLevel, RiskReason,
};
use crate::ui::edit::{Editable, Mode};
use crate::ui::input::{Input, Key};
use crate::ui::review::{Button, Run};
use crate::ui::state::{Action, Notice, Screen, State};
use crate::ui::theme::{Theme, ThemeName};
use crate::ui::{applies, execute, open_review};

fn at(interface: &str, key: NetKey) -> Editable {
    Editable::Network {
        interface: interface.to_owned(),
        key,
    }
}

fn list(items: &[&str]) -> Value {
    Value::List(items.iter().map(|s| (*s).to_owned()).collect())
}

fn text_value(s: &str) -> Value {
    Value::Text(s.to_owned())
}

/// `views()` con `wlan0` también editable: con DHCP, sin gestionar y sin DNS propios.
fn two_views() -> Vec<InterfaceView> {
    let mut v = views();
    let field = |key, configured| FieldView {
        key,
        configured,
        running: None,
        managed: None,
        locked: None,
    };
    v[1] = InterfaceView {
        name: "wlan0".into(),
        notice: BackendNotice::Owned,
        capability: Capability::Supported,
        management: Management::Unmanaged,
        cause: None,
        netplan: false,
        configured_read: true,
        fields: vec![
            field(NetKey::Ipv4Method, Some(text_value("dhcp"))),
            field(NetKey::Ipv4Addresses, Some(list(&[]))),
            field(NetKey::Ipv4Gateway, None),
            field(NetKey::AcceptDefaultRoute, Some(Value::Bool(true))),
            field(NetKey::UseDns, Some(Value::Bool(true))),
            field(NetKey::DnsMethod, Some(text_value("inherit"))),
            field(NetKey::DnsServers, Some(list(&[]))),
            field(NetKey::DnsSearch, Some(list(&[]))),
        ],
        routes: Vec::new(),
        routes_locked: None,
        running_routes: Some(Vec::new()),
    };
    v
}

fn networking(views: Vec<InterfaceView>) -> State {
    let mut state = opened(Screen::Networking, Ok(board()));
    state.networked(Ok(views));
    state
}

fn focused(state: &State) -> Option<Editable> {
    state.focused_target()
}

/// Escribe `text` en la fila de texto abierta, en lugar de lo que tenía.
fn retype(state: &mut State, text: &str) {
    if let Mode::Text { text: old, .. } = &state.mode {
        for _ in 0..old.chars().count() {
            state.key(Key::Backspace);
        }
    }
    for c in text.chars() {
        state.key(Key::Char(c));
    }
}

/// Mueve el foco con `Tab` hasta `target`.
fn focus_on(state: &mut State, target: &Editable) {
    for _ in 0..64 {
        if focused(state).as_ref() == Some(target) {
            return;
        }
        state.key(Key::Tab);
    }
    panic!("{target:?} no tiene el foco: {:?}", state.targets());
}

/// Una interfaz con un motivo para no escribirla, como la plataforma fuera de Debian 13 que pone
/// `app::networking`, no se edita.
#[test]
fn an_interface_with_a_cause_is_not_edited() {
    let names = |state: &State| -> Vec<String> {
        let views = state.editable_views();
        views.iter().map(|v| v.name.clone()).collect()
    };
    assert_eq!(names(&networking(two_views())), ["end0", "wlan0"]);
    let mut views = two_views();
    views[0].capability = Capability::ReadOnly;
    views[0].cause = Some(
        "DebTune changes the system only on Debian 13 for now, and os-release says \
         ID=\"ubuntu\", VERSION_ID=\"24.04\""
            .into(),
    );
    assert_eq!(names(&networking(views)), ["wlan0"]);
}

/// Las filas de cada interfaz que se edita, en el orden de Networking: sin las `locked` (la
/// búsqueda de `end0`, con un dominio de enrutamiento), cada grupo con las de su método, y
/// cambiar el método esconde o enseña filas y quita las ediciones de las que esconde.
#[test]
fn the_rows_of_each_editable_interface_are_focused_in_order() {
    let mut state = networking(two_views());
    assert_eq!(state.key(Key::Tab), Action::Redraw);
    let mut seen = Vec::new();
    for _ in 0..state.targets().len() {
        seen.push(focused(&state).unwrap());
        state.key(Key::Tab);
    }
    use NetKey::*;
    assert_eq!(
        seen,
        [
            at("end0", Ipv4Method),
            at("end0", Ipv4Addresses),
            at("end0", Ipv4Gateway),
            at("end0", DnsMethod),
            at("end0", DnsServers),
            at("end0", Routes),
            at("wlan0", Ipv4Method),
            at("wlan0", AcceptDefaultRoute),
            at("wlan0", UseDns),
            at("wlan0", DnsMethod),
            at("wlan0", DnsSearch),
            at("wlan0", Routes),
        ]
    );
    // Tras la última fila, `[ Review plan ]`.
    assert_eq!(focused(&state), None);
    assert_eq!(state.focus, Some(seen.len()));
    assert_eq!(state.key(Key::Enter), Action::Review);

    // `end0`: una pasarela editada se va al pasar a DHCP, que la prohíbe; sus filas cambian.
    focus_on(&mut state, &at("end0", Ipv4Gateway));
    state.key(Key::Enter);
    retype(&mut state, "192.0.2.254");
    state.key(Key::Enter);
    focus_on(&mut state, &at("end0", Ipv4Method));
    state.key(Key::Enter);
    assert!(matches!(state.mode, Mode::Pick { cursor: 1, .. }), "static");
    state.key(Key::Up);
    assert_eq!(state.key(Key::Enter), Action::Redraw);
    assert_eq!(
        state.net,
        [NetworkEdit {
            interface: "end0".into(),
            set: vec![(Ipv4Method, text_value("dhcp"))],
            ..NetworkEdit::default()
        }]
    );
    let end0: Vec<Editable> = state
        .targets()
        .into_iter()
        .take_while(|t| *t != at("wlan0", Ipv4Method))
        .collect();
    assert_eq!(
        end0,
        [
            at("end0", Ipv4Method),
            at("end0", AcceptDefaultRoute),
            at("end0", UseDns),
            at("end0", DnsMethod),
            at("end0", DnsServers),
            at("end0", Routes),
        ]
    );
    // Volver a lo configurado no es una edición, y la pasarela no vuelve.
    state.key(Key::Enter);
    state.key(Key::Down);
    state.key(Key::Enter);
    assert!(state.net.is_empty(), "{:?}", state.net);
    assert!(!state.pending());
}

/// Cada fila acepta lo que admite la receta, con sus lectores: un valor no válido no se guarda,
/// `Esc` descarta, una lista va separada por comas, una ruta nueva igual a una configurada no es
/// un cambio y sí o no se alterna. Con ediciones de red, `q` pregunta.
#[test]
fn a_network_row_takes_what_a_recipe_accepts() {
    let mut state = networking(two_views());
    focus_on(&mut state, &at("end0", NetKey::Ipv4Addresses));
    state.key(Key::Enter);
    assert!(
        matches!(&state.mode, Mode::Text { text, .. } if text == "192.0.2.50/24"),
        "{:?}",
        state.mode
    );
    retype(&mut state, "192.0.2.300/24");
    state.key(Key::Enter);
    assert!(
        matches!(&state.notice, Some(Notice::Error(m))
            if m.contains("addresses like 192.0.2.10/24")),
        "{:?}",
        state.notice
    );
    assert!(matches!(state.mode, Mode::Text { .. }), "no se acepta");
    state.key(Key::Esc);
    assert_eq!(state.mode, Mode::Navigate);
    assert!(state.net.is_empty());
    state.key(Key::Enter);
    retype(&mut state, "192.0.2.51/24, 192.0.2.52/24");
    state.key(Key::Enter);
    assert_eq!(
        state.net[0].set,
        [(
            NetKey::Ipv4Addresses,
            list(&["192.0.2.51/24", "192.0.2.52/24"])
        )]
    );

    focus_on(&mut state, &at("end0", NetKey::Routes));
    state.key(Key::Enter);
    retype(&mut state, "10.1.0.0/16 192.0.2.254");
    state.key(Key::Enter);
    assert!(matches!(&state.notice, Some(Notice::Error(m)) if m.contains("routes like")));
    // Cada ruta se guarda como la escribe `app`: la segunda, con espacios de más, es la
    // configurada.
    retype(
        &mut state,
        "10.1.0.0/16 via 192.0.2.254 metric 010, 10.0.0.0/8  via   192.0.2.254",
    );
    state.key(Key::Enter);
    assert_eq!(
        state.net[0].routes,
        ["10.1.0.0/16 via 192.0.2.254 metric 10"],
        "la segunda ya está configurada"
    );

    focus_on(&mut state, &at("wlan0", NetKey::AcceptDefaultRoute));
    assert_eq!(state.key(Key::Char(' ')), Action::Redraw);
    assert_eq!(
        state.net[1].set,
        [(NetKey::AcceptDefaultRoute, Value::Bool(false))]
    );
    state.key(Key::Enter);
    assert_eq!(state.net.len(), 1, "otra vez lo configurado");

    let dark = Theme::resolve(ThemeName::Dark, &truecolor());
    let mut diffs = Vec::new();
    focus_on(&mut state, &at("end0", NetKey::Ipv4Gateway));
    golden(
        "networking-edited-100x32",
        &text(&render(&mut state, &dark, 100, 32)),
        &mut diffs,
    );
    assert!(diffs.is_empty(), "{}", diffs.join("\n"));
    assert_eq!(state.key(Key::Char('q')), Action::Redraw);
    assert_eq!(state.mode, Mode::ConfirmQuit);
}

/// Un plan con deriva en `end0` (`uplink`): las direcciones, adoptables; la pasarela, que el
/// método declarado prohíbe (sin deseado), solo sobrescribible; y dos destinos de `routes`, uno
/// cambiado (adoptable) y otro que ya no tiene ruta (solo sobrescribible).
fn net_drift_plan() -> Plan {
    let mut plan = super::planned_plan(false);
    plan.status = PlanStatus::Blocked;
    plan.drift = Some(vec![
        DriftEntry {
            field: FieldId::network("uplink", NetKey::Ipv4Addresses),
            desired: Some(list(&["192.0.2.50/24"])),
            last_applied: Some(list(&["192.0.2.50/24"])),
            current: Some(list(&["192.0.2.60/24"])),
            current_effective: None,
        },
        DriftEntry {
            field: FieldId::network("uplink", NetKey::Ipv4Gateway),
            desired: None,
            last_applied: Some(text_value("192.0.2.1")),
            current: Some(text_value("192.0.2.2")),
            current_effective: None,
        },
        DriftEntry {
            field: FieldId::network("uplink", NetKey::Routes),
            desired: Some(list(&["10.0.0.0/8 via 192.0.2.254"])),
            last_applied: Some(list(&[
                "10.0.0.0/8 via 192.0.2.254",
                "172.16.0.0/12 via 192.0.2.254",
            ])),
            current: Some(list(&["10.0.0.0/8 via 192.0.2.253"])),
            current_effective: None,
        },
    ]);
    plan
}

fn route_at(destination: &str) -> super::super::net::NetAt {
    super::super::net::NetAt {
        interface: "end0".into(),
        what: super::super::net::NetWhat::Route(destination.into()),
    }
}

fn leaf_at(key: NetKey) -> super::super::net::NetAt {
    super::super::net::NetAt {
        interface: "end0".into(),
        what: super::super::net::NetWhat::Leaf(key),
    }
}

/// La deriva de red se resuelve en Review plan (decisión 4): por hoja y, en `routes`, destino a
/// destino, como intención en la `NetworkEdit` de su interfaz. Adoptar quita la edición de esa
/// hoja; solo se ofrece para un valor que la receta puede declarar; y si el plan con la adopción
/// no se puede calcular (no pasa `check`), se deshace, se dice por qué y se pide otra vez.
#[test]
fn network_drift_is_resolved_by_leaf_and_by_destination() {
    let mut state = networking(views());
    focus_on(&mut state, &at("end0", NetKey::Ipv4Addresses));
    state.key(Key::Enter);
    retype(&mut state, "192.0.2.70/24");
    state.key(Key::Enter);
    state.key(Key::Char('p'));
    state.reviewed(Ok(net_drift_plan()));
    let review = state.review.as_ref().unwrap();
    assert_eq!(
        review.buttons(),
        [
            Button::AdoptNet(leaf_at(NetKey::Ipv4Addresses)),
            Button::OverwriteNet(leaf_at(NetKey::Ipv4Addresses)),
            Button::OverwriteNet(leaf_at(NetKey::Ipv4Gateway)),
            Button::AdoptNet(route_at("10.0.0.0/8")),
            Button::OverwriteNet(route_at("10.0.0.0/8")),
            Button::OverwriteNet(route_at("172.16.0.0/12")),
            Button::Cancel,
            Button::Diff,
        ]
    );
    let dark = Theme::resolve(ThemeName::Dark, &truecolor());
    let mut diffs = Vec::new();
    golden(
        "review-net-drift-100x32",
        &text(&render(&mut state, &dark, 100, 32)),
        &mut diffs,
    );
    assert!(diffs.is_empty(), "{}", diffs.join("\n"));

    // Adoptar las direcciones quita su edición y lo pide como `adopt`.
    for _ in 0..6 {
        state.key(Key::BackTab);
    }
    assert_eq!(
        state.review.as_ref().unwrap().focused(),
        Button::AdoptNet(leaf_at(NetKey::Ipv4Addresses))
    );
    assert_eq!(state.key(Key::Enter), Action::Review);
    assert!(state.net.is_empty(), "{:?}", state.net);
    let adopted = NetworkEdit {
        interface: "end0".into(),
        adopt: vec![NetKey::Ipv4Addresses],
        ..NetworkEdit::default()
    };
    assert_eq!(state.network_edits(), [adopted.clone()]);

    // El plan con la adopción no pasa `check`: se deshace, con el motivo, y se pide otra vez.
    state.reviewed(Err(failure(
        "network.interfaces[0].ipv4.gateway: 192.0.2.1 is not in the network of an address",
    )));
    assert!(state.take_again());
    assert!(!state.take_again());
    assert!(
        matches!(&state.notice, Some(Notice::Warn(m))
            if m.contains("Adopt current was undone for end0 IPv4 address")),
        "{:?}",
        state.notice
    );
    assert_eq!(state.net[0].set.len(), 1, "la edición vuelve");
    assert!(state.network_edits()[0].adopt.is_empty());
    state.reviewed(Ok(net_drift_plan()));
    // La causa, entera, en el cuerpo de Review plan: en la línea de estado no cabe. Sin los bordes,
    // también el pulgar de la barra.
    let screen = text(&render(&mut state.clone(), &dark, 80, 24));
    let flat: String = screen
        .lines()
        .map(|l| l.trim_matches(|c: char| c == '│' || c == '█' || c == ' '))
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        flat.contains("NOT ADOPTED") && flat.contains("192.0.2.1 is not in the network of an"),
        "{screen}"
    );
    assert!(
        state
            .review
            .as_ref()
            .unwrap()
            .buttons()
            .contains(&Button::OverwriteNet(leaf_at(NetKey::Ipv4Addresses)))
    );

    // Sobrescribir la pasarela y decidir cada destino: cada decisión, en su lista.
    let press = |state: &mut State, button: Button| {
        let at = state
            .review
            .as_ref()
            .unwrap()
            .buttons()
            .iter()
            .position(|b| *b == button)
            .unwrap();
        state.review.as_mut().unwrap().focus = at;
        assert_eq!(state.key(Key::Enter), Action::Review);
        state.reviewed(Ok(net_drift_plan()));
    };
    press(
        &mut state,
        Button::OverwriteNet(leaf_at(NetKey::Ipv4Gateway)),
    );
    press(&mut state, Button::OverwriteNet(route_at("172.16.0.0/12")));
    press(&mut state, Button::AdoptNet(route_at("10.0.0.0/8")));
    let edits = state.network_edits();
    assert_eq!(edits[0].overwrite, [NetKey::Ipv4Gateway]);
    assert_eq!(edits[0].routes_overwrite, ["172.16.0.0/12"]);
    assert_eq!(edits[0].routes_adopt, ["10.0.0.0/8"]);
    assert!(
        !state.review.as_ref().unwrap().buttons().iter().any(
            |b| matches!(b, Button::AdoptNet(a) | Button::OverwriteNet(a)
                if a.what != leaf_at(NetKey::Ipv4Addresses).what)
        ),
        "ya decididos"
    );
    assert_eq!(
        state.review.as_ref().unwrap().undone,
        None,
        "solo el plan siguiente"
    );
    // Cerrar Review plan olvida las decisiones; las ediciones siguen.
    state.key(Key::Esc);
    assert_eq!(state.network_edits(), state.net);

    // Sin direcciones configuradas no hay nada que la receta pueda declarar: solo sobrescribir.
    let mut plan = net_drift_plan();
    plan.drift.as_mut().unwrap()[0].current = Some(list(&[]));
    state.reviewed(Ok(plan));
    let buttons = state.review.as_ref().unwrap().buttons();
    assert!(!buttons.contains(&Button::AdoptNet(leaf_at(NetKey::Ipv4Addresses))));
    assert!(buttons.contains(&Button::OverwriteNet(leaf_at(NetKey::Ipv4Addresses))));
}

/// Un plan de red listo para aplicar: un `set` de cada interfaz, `conditional`.
fn net_plan(level: RiskLevel) -> Plan {
    let mut plan = super::planned_plan(false);
    plan.changes = ["wan0", "lan0"]
        .iter()
        .map(|id| ChangeEntry {
            id: FieldId::network(id, NetKey::Ipv4Gateway),
            kind: ChangeKind::Set,
            before: None,
            before_effective: None,
            after: Some(text_value("192.0.2.1")),
            owned_files: Vec::new(),
            reversibility: Reversibility::Conditional,
        })
        .collect();
    plan.risk.level = level;
    plan.risk.reasons = vec![RiskReason::DefaultRouteWillChange];
    plan.activation = ["wan0", "lan0"]
        .iter()
        .map(|name| Activation {
            interface: (*name).to_owned(),
            backend: NetworkBackend::SystemdNetworkd,
            steps: vec![
                "networkctl reload".to_owned(),
                format!("networkctl reconfigure {name}"),
            ],
        })
        .collect();
    plan.recovery = Some(Recovery {
        apply_seconds: 60,
        confirm_seconds: 120,
    });
    plan
}

fn admin_net_review(plan: Plan) -> State {
    let mut state = networking(views());
    state.admin = true;
    state.reviewed_with(Ok(plan), Vec::new(), Some(session()));
    state
}

/// Lo que se aplica desde la TUI (decisiones 4 y 5): lo `conditional` ya no bloquea; un plan
/// `high` va por el modal `high-risk` si tiene la reversión automática y cómo se reactiva cada
/// interfaz; lo `irreversible` o `unsupported` sigue sin modal.
#[test]
fn risk_decides_the_modal_and_what_is_blocked() {
    type Broken = fn(&mut Plan);
    let cases: [(&str, RiskLevel, Broken, bool, bool); 6] = [
        ("low conditional", RiskLevel::Low, |_| {}, false, false),
        ("high", RiskLevel::High, |_| {}, false, true),
        (
            "high sin reversión",
            RiskLevel::High,
            |p| p.recovery = None,
            true,
            true,
        ),
        (
            "high sin reactivación",
            RiskLevel::High,
            |p| p.activation.clear(),
            true,
            true,
        ),
        (
            "irreversible",
            RiskLevel::Low,
            |p| p.changes[0].reversibility = Reversibility::Irreversible,
            true,
            false,
        ),
        (
            "unsupported",
            RiskLevel::High,
            |p| p.changes[0].reversibility = Reversibility::Unsupported,
            true,
            true,
        ),
    ];
    for (name, level, broken, blocked, high) in cases {
        let mut plan = net_plan(level);
        broken(&mut plan);
        let state = admin_net_review(plan);
        let review = state.review.as_ref().unwrap();
        assert_eq!(review.blocked_by_risk().is_some(), blocked, "{name}");
        assert_eq!(
            review.buttons().contains(&Button::Apply),
            !blocked,
            "{name}"
        );
        assert_eq!(review.needs_high_risk(), high, "{name}");
    }
    // `low` con motivos: el `advisory`.
    let mut state = admin_net_review(net_plan(RiskLevel::Low));
    state.key(Key::BackTab);
    assert_eq!(state.key(Key::Enter), Action::Redraw);
    assert!(matches!(
        state.review.as_ref().unwrap().run,
        Some(Run::Advisory { apply: false })
    ));
}

fn run(state: &State) -> Run {
    state.review.as_ref().unwrap().run.clone().unwrap()
}

/// Abre el modal `high-risk` de `state` y lo dibuja a `width`×`height`.
fn high_risk_open(state: &mut State, width: u16, height: u16) -> Terminal<TestBackend> {
    for _ in 0..8 {
        if state.review.as_ref().unwrap().focused() == Button::Apply {
            break;
        }
        state.key(Key::BackTab);
    }
    assert_eq!(
        state.review.as_ref().unwrap().focused(),
        Button::Apply,
        "{:?}",
        state.review.as_ref().unwrap().buttons()
    );
    assert_eq!(state.key(Key::Enter), Action::Redraw);
    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
    redraw(&mut terminal, state);
    terminal
}

/// Dibuja como la TUI (`ui::redraw`).
fn redraw(terminal: &mut Terminal<TestBackend>, state: &mut State) {
    crate::ui::redraw(terminal, state, &truecolor()).unwrap();
}

fn typed(state: &mut State, text: &str) {
    for c in text.chars() {
        state.key(Key::Char(c));
    }
}

/// El modal `high-risk` (decisión 5): el foco empieza en `Back`, `Enter` nunca
/// aplica, cada interfaz se escribe igual byte a byte y solo `Space` sobre `Apply` aplica, con el
/// modal entero a la vista. Más pequeño, `Apply` queda inactivo y dice por qué; si el terminal
/// encoge entre el dibujo y `Space`, no se aplica.
#[test]
fn the_high_risk_modal_asks_for_each_name_and_only_space_on_apply_applies() {
    let mut state = admin_net_review(net_plan(RiskLevel::High));
    let dark = Theme::resolve(ThemeName::Dark, &truecolor());
    let terminal = high_risk_open(&mut state, 80, 24);
    let Run::HighRisk {
        names,
        typed: entries,
        focus,
        visible,
    } = run(&state)
    else {
        panic!("{:?}", run(&state));
    };
    assert_eq!(names, ["wan0", "lan0"]);
    assert_eq!(entries, ["", ""]);
    assert_eq!(focus, 2, "Back");
    assert!(visible, "cabe a 80x24");
    let mut diffs = Vec::new();
    golden(
        "review-high-risk-80x24",
        &text(terminal.backend().buffer()),
        &mut diffs,
    );
    // `Space` sobre `Back` cierra; `Esc` también.
    assert_eq!(state.key(Key::Char(' ')), Action::Redraw);
    assert_eq!(state.review.as_ref().unwrap().run, None);
    let mut terminal = high_risk_open(&mut state, 80, 24);
    assert_eq!(state.key(Key::Esc), Action::Redraw);
    assert_eq!(state.review.as_ref().unwrap().run, None);
    let _t = high_risk_open(&mut state, 80, 24);

    // Sin los nombres, `Space` sobre `Apply` no aplica; `Enter` nunca.
    state.key(Key::Tab);
    assert_eq!(state.key(Key::Char(' ')), Action::Redraw);
    assert!(
        matches!(&state.notice, Some(Notice::Warn(m)) if m.contains("type each interface name"))
    );
    for _ in 0..3 {
        assert_eq!(state.key(Key::Enter), Action::None);
    }
    // Un nombre mal escrito tampoco.
    state.key(Key::Tab);
    typed(&mut state, "wan0");
    state.key(Key::Tab);
    typed(&mut state, "lan1");
    state.key(Key::Tab);
    state.key(Key::Tab);
    assert_eq!(state.key(Key::Char(' ')), Action::Redraw);
    assert!(
        matches!(run(&state), Run::HighRisk { focus: 3, .. }),
        "sigue abierto"
    );
    state.key(Key::BackTab);
    state.key(Key::BackTab);
    state.key(Key::Backspace);
    typed(&mut state, "0");
    state.key(Key::Tab);
    state.key(Key::Tab);
    for _ in 0..3 {
        assert_eq!(state.key(Key::Enter), Action::None, "Enter no aplica");
    }
    redraw(&mut terminal, &mut state);
    golden(
        "review-high-risk-ready-100x32",
        &text(&render(&mut state.clone(), &dark, 100, 32)),
        &mut diffs,
    );
    assert!(applies(&state, &terminal));
    assert_eq!(state.key(Key::Char(' ')), Action::Execute);

    // El terminal encoge entre el dibujo y `Space`: `Execute` no aplica hasta otro dibujo.
    terminal.backend_mut().resize(70, 20);
    assert!(!applies(&state, &terminal));
    redraw(&mut terminal, &mut state);
    assert!(applies(&state, &terminal));
    let Run::HighRisk { visible, .. } = run(&state) else {
        panic!()
    };
    assert!(!visible, "a 70x20 no cabe");
    assert_eq!(state.key(Key::Char(' ')), Action::Redraw);
    assert!(matches!(&state.notice, Some(Notice::Warn(m)) if m.contains("enlarge the terminal")));
    golden(
        "review-high-risk-70x20",
        &text(terminal.backend().buffer()),
        &mut diffs,
    );
    // Agrandado hasta verse entero, el aviso de tamaño ya no es cierto y se quita: Space aplicaría.
    // A un tamaño que tampoco cabe, sigue.
    terminal.backend_mut().resize(75, 21);
    redraw(&mut terminal, &mut state);
    assert!(matches!(&state.notice, Some(Notice::Warn(m)) if m.contains("enlarge the terminal")));
    terminal.backend_mut().resize(100, 32);
    redraw(&mut terminal, &mut state);
    assert_eq!(state.notice, None);
    assert!(!text(terminal.backend().buffer()).contains("enlarge the terminal"));
    assert!(applies(&state, &terminal));
    // Otro aviso sigue hasta la tecla siguiente, aunque cambie el tamaño.
    state.key(Key::BackTab);
    state.key(Key::BackTab);
    state.key(Key::Backspace);
    state.key(Key::Tab);
    state.key(Key::Tab);
    assert_eq!(state.key(Key::Char(' ')), Action::Redraw);
    terminal.backend_mut().resize(132, 43);
    redraw(&mut terminal, &mut state);
    assert!(
        matches!(&state.notice, Some(Notice::Warn(m)) if m.contains("type each interface name"))
    );
    assert!(diffs.is_empty(), "{}", diffs.join("\n"));
}

/// Detrás de un modal, Review plan es solo su marco: ni su texto ni sus botones asoman alrededor
/// del modal, y el único `> [` es el del modal; tampoco en monocromo. Al cerrarlo, Review recupera
/// el foco en `Apply & verify...` (#22).
#[test]
fn behind_a_modal_review_plan_shows_only_its_frame() {
    for (width, height) in [(80, 24), (100, 32)] {
        let mut state = admin_net_review(net_plan(RiskLevel::High));
        let mut terminal = high_risk_open(&mut state, width, height);
        let screen = text(terminal.backend().buffer());
        assert_eq!(screen.matches("> [").count(), 1, "{screen}");
        assert!(screen.contains("> [ Back ]"), "{screen}");
        assert!(!screen.contains("[ Cancel ]"), "{screen}");
        // La columna entre el borde de Review plan y el del modal, en blanco en todo el cuerpo.
        let lines: Vec<&str> = screen.lines().collect();
        let inside = &lines[3..lines.len() - 3];
        assert!(
            inside.iter().all(|l| l.chars().nth(1) == Some(' ')),
            "{screen}"
        );
        assert_eq!(state.key(Key::Esc), Action::Redraw);
        redraw(&mut terminal, &mut state);
        let screen = text(terminal.backend().buffer());
        assert!(screen.contains("> [ Apply & verify... ]"), "{screen}");
        state.theme = ThemeName::Mono;
        let terminal = high_risk_open(&mut state, width, height);
        let screen = text(terminal.backend().buffer());
        assert!(!screen.contains("Apply & verify"), "{screen}");
    }
}

/// Con NetworkManager y Netplan (Raspberry Pi OS), la reactivación son tres órdenes largas (las de
/// la VM `rpi`): el modal la resume en una línea y cabe entero a 80x24, y Review plan da las
/// órdenes exactas en ACTIVATION.
#[test]
fn the_modal_fits_at_80x24_with_the_activation_of_raspberry_pi_os() {
    let steps = [
        "busctl call org.freedesktop.NetworkManager /org/freedesktop/NetworkManager/Settings \
         org.freedesktop.NetworkManager.Settings LoadConnections as 1 \
         /run/NetworkManager/system-connections/netplan-ens3.nmconnection",
        "busctl get-property org.freedesktop.NetworkManager /org/freedesktop/NetworkManager \
         org.freedesktop.NetworkManager State",
        "nmcli -w 0 connection up uuid 88fe0a39-a16b-33aa-8f14-2252a9a3cd74 ifname ens3",
    ];
    let mut plan = net_plan(RiskLevel::High);
    plan.activation = vec![Activation {
        interface: "ens3".to_owned(),
        backend: NetworkBackend::NetworkManager,
        steps: steps.iter().map(|s| (*s).to_owned()).collect(),
    }];
    let mut state = admin_net_review(plan);
    let dark = Theme::resolve(ThemeName::Dark, &truecolor());
    // A lo ancho, cada orden cabe en su fila: las tres, enteras y en orden, bajo su interfaz.
    let review = text(&render(&mut state.clone(), &dark, 220, 60));
    let at = |needle: &str| {
        review
            .find(needle)
            .unwrap_or_else(|| panic!("falta {needle:?} en\n{review}"))
    };
    let order = [
        at("ACTIVATION"),
        at("ens3 (NetworkManager)"),
        at(steps[0]),
        at(steps[1]),
        at(steps[2]),
    ];
    assert!(order.windows(2).all(|w| w[0] < w[1]), "{order:?}\n{review}");
    let terminal = high_risk_open(&mut state, 80, 24);
    let Run::HighRisk { visible, .. } = run(&state) else {
        panic!("{:?}", run(&state));
    };
    let modal = text(terminal.backend().buffer());
    assert!(visible, "{modal}");
    assert!(
        modal.contains("NetworkManager loads its profile and brings it up"),
        "{modal}"
    );
}

/// Con un plan que no cabe a 80x24, mover el foco entre los botones de Review plan lleva la vista a
/// su botón: Enter no actúa sobre uno que no se ve. Subir sigue funcionando después.
#[test]
fn moving_the_focus_in_review_brings_its_button_into_view() {
    let mut state = admin_net_review(net_plan(RiskLevel::High));
    let dark = Theme::resolve(ThemeName::Dark, &truecolor());
    let screen = text(&render(&mut state, &dark, 80, 24));
    assert!(
        !screen.contains("[ Cancel ]"),
        "los botones quedan abajo\n{screen}"
    );
    for key in [Key::Tab, Key::BackTab, Key::BackTab] {
        state.key(key);
        let screen = text(&render(&mut state, &dark, 80, 24));
        let focused = format!("> [ {} ]", state.review.as_ref().unwrap().focused().label());
        assert!(
            screen.contains(&focused),
            "{key:?}: falta {focused:?}\n{screen}"
        );
    }
    let bottom = state.review.as_ref().unwrap().scroll;
    state.key(Key::PageUp);
    render(&mut state, &dark, 80, 24);
    assert!(
        state.review.as_ref().unwrap().scroll < bottom,
        "el foco no fija la vista"
    );
}

/// Un nombre de interfaz de 15 caracteres, el máximo de Linux (`enx` y la MAC, la Ethernet de la
/// Raspberry Pi 3B+ en Debian 13): en el modal, a 80x24, queda separado de lo que le sigue.
#[test]
fn a_long_interface_name_stays_apart_from_its_text_in_the_modal() {
    let name = "enxb827eb7d6f6f";
    let mut plan = net_plan(RiskLevel::High);
    plan.activation = vec![Activation {
        interface: name.to_owned(),
        backend: NetworkBackend::SystemdNetworkd,
        steps: vec![
            "networkctl reload".to_owned(),
            format!("networkctl reconfigure {name}"),
        ],
    }];
    let mut state = admin_net_review(plan);
    let terminal = high_risk_open(&mut state, 80, 24);
    let Run::HighRisk { visible, .. } = run(&state) else {
        panic!("{:?}", run(&state));
    };
    let modal = text(terminal.backend().buffer());
    assert!(visible, "{modal}");
    assert!(
        modal.contains(&format!(
            "{name} systemd-networkd reloads and reconfigures it"
        )),
        "{modal}"
    );
    assert!(modal.contains(&format!("  {name} []")), "{modal}");
}

/// El resultado en espera (plan de P3, §2.8): la transacción, `AWAITING CONFIRMATION`, la hora
/// límite y cómo confirmar, con el texto de la CLI; lo editado ya está escrito y se olvida.
#[test]
fn an_awaiting_result_says_how_to_confirm_and_clears_the_edits() {
    let mut state = admin_net_review(net_plan(RiskLevel::High));
    state.net = vec![NetworkEdit {
        interface: "end0".into(),
        set: vec![(NetKey::Ipv4Gateway, text_value("192.0.2.9"))],
        ..NetworkEdit::default()
    }];
    state.edits.hostname = Some("new-gw".into());
    state.applying();
    let mut awaiting = result(TransactionState::AwaitingConfirmation);
    awaiting.deadline = Some("2026-11-11T12:04:00Z".into());
    state.executed(Ok(awaiting));
    assert!(!state.pending());
    let dark = Theme::resolve(ThemeName::Dark, &truecolor());
    let screen = text(&render(&mut state, &dark, 80, 24));
    let instruction = app::confirm_instruction("20261111T120000Z-0001", "2026-11-11T12:04:00Z");
    let flat: String = screen
        .lines()
        .map(|l| l.trim_matches(|c: char| c == '│' || c == ' '))
        .collect::<Vec<_>>()
        .join(" ");
    assert!(flat.contains("AWAITING CONFIRMATION"), "{screen}");
    assert!(flat.contains("2026-11-11T12:04:00Z (UTC)"), "{screen}");
    assert!(flat.contains(&instruction[..40]), "{screen}\n{instruction}");
    let mut diffs = Vec::new();
    golden("review-awaiting-80x24", &screen, &mut diffs);
    assert!(diffs.is_empty(), "{}", diffs.join("\n"));
}

/// Un campo de red llena la columna de RESULT: queda separado de su resultado (en la Raspberry
/// Pi 3B+ salía `network.interfaces.lan.ipv4.methodverified`).
#[test]
fn a_long_field_stays_apart_from_its_result() {
    let mut state = admin_net_review(net_plan(RiskLevel::High));
    state.applying();
    let mut awaiting = result(TransactionState::AwaitingConfirmation);
    awaiting.fields[0].field = "network.interfaces.lan.ipv4.method".to_owned();
    awaiting.deadline = Some("2026-11-11T12:04:00Z".into());
    state.executed(Ok(awaiting));
    let dark = Theme::resolve(ThemeName::Dark, &truecolor());
    let screen = text(&render(&mut state, &dark, 80, 24));
    assert!(
        screen.contains("network.interfaces.lan.ipv4.method restored"),
        "{screen}"
    );
}

/// El inventario de la red simulada: `wan0` y `lan0`, de networkd.
fn bench_state(t: &crate::fsops::tests::TempRoot, sys: &crate::executor::tests::Sys) -> State {
    let mut r = board();
    let net = r.network.as_mut().unwrap();
    net.interfaces = ["wan0", "lan0"]
        .iter()
        .map(|name| crate::app::Interface {
            owner: networkd_owner(),
            ..interface(name, LinkState::Up, "52:54:00:00:00:01", &[])
        })
        .collect();
    let mut state = State::new(Ok(r), ThemeName::Dark);
    state.selected = Screen::ALL
        .iter()
        .position(|s| *s == Screen::Networking)
        .unwrap();
    state.open = true;
    state.admin = true;
    state.networked(app::networking_at(&t.root(), sys.effects()));
    state
}

/// Lo de `MOVE`, tecleado en Networking: `wan0` pasa de DHCP a una dirección estática y `lan0`
/// gana la pasarela.
fn type_move(state: &mut State) {
    focus_on(state, &at("wan0", NetKey::Ipv4Method));
    state.key(Key::Enter);
    state.key(Key::Down);
    state.key(Key::Enter);
    focus_on(state, &at("wan0", NetKey::Ipv4Addresses));
    state.key(Key::Enter);
    retype(state, "192.0.2.10/24");
    state.key(Key::Enter);
    focus_on(state, &at("lan0", NetKey::Ipv4Gateway));
    state.key(Key::Enter);
    retype(state, "198.51.100.1");
    state.key(Key::Enter);
    assert_eq!(state.key(Key::Char('p')), Action::Review);
}

/// Escribe en el modal `high-risk` el nombre de cada interfaz y deja el foco en `Apply`.
fn type_names(state: &mut State) {
    let Run::HighRisk { names, .. } = run(state) else {
        panic!("{:?}", run(state));
    };
    // Del foco en `Back`, a la primera entrada.
    state.key(Key::Tab);
    state.key(Key::Tab);
    for name in &names {
        typed(state, name);
        state.key(Key::Tab);
    }
    state.key(Key::Tab);
}

/// El recorrido entero: las teclas de Networking, Review plan, el modal y `execute` de la
/// TUI, sobre la red simulada con dos interfaces y la sesión de `ApplySession::open_at`. Antes de
/// aceptar el modal no se escribe nada, no hay transacción publicada ni `systemd-run`; el
/// temporizador de la reversión se arma antes del primer efecto, con los ficheros aún sin tocar
/// y el resultado espera confirmación con su instrucción.
#[test]
fn the_tui_applies_a_network_change_only_after_the_names_and_awaits_confirmation() {
    let (t, sys) = system("tui-net-walk");
    let mut state = bench_state(&t, &sys);
    let open = |r: &app::ApplyRequest| ApplySession::open_at(t.root(), &sys, no_mounts(), r);
    type_move(&mut state);
    let mut session = open_review(&mut state, &open);
    let review = state.review.as_ref().unwrap();
    let plan = review.plan.as_ref().unwrap();
    assert_eq!(plan.status, PlanStatus::Planned, "{:#?}", plan.blocked);
    assert_eq!(plan.risk.level, RiskLevel::High);
    assert!(session.is_some());

    let untouched = |why: &str| {
        assert_eq!(file(&t, WAN), WAN_BEFORE, "{why}");
        assert_eq!(file(&t, LAN), LAN_BEFORE, "{why}");
        let published = if t.exists("var/lib/debtune/transactions") {
            t.names("var/lib/debtune/transactions")
        } else {
            Vec::new()
        };
        assert!(published.is_empty(), "{why}: {published:?}");
        assert!(
            !sys.calls().iter().any(|c| c.starts_with("systemd-run")),
            "{why}: {:?}",
            sys.calls()
        );
    };
    untouched("Review plan");
    let mut terminal = high_risk_open(&mut state, 80, 24);
    untouched("el modal abierto");
    let Run::HighRisk { names, .. } = run(&state) else {
        panic!()
    };
    assert_eq!(names, ["wan0", "lan0"]);
    // Con un solo nombre, no.
    state.key(Key::Tab);
    state.key(Key::Tab);
    typed(&mut state, "wan0");
    for _ in 0..3 {
        state.key(Key::Tab);
    }
    assert_eq!(state.key(Key::Char(' ')), Action::Redraw);
    assert!(
        matches!(run(&state), Run::HighRisk { focus: 3, .. }),
        "sigue abierto"
    );
    untouched("un solo nombre");
    state.key(Key::Esc);
    let mut terminal2 = high_risk_open(&mut state, 80, 24);
    std::mem::swap(&mut terminal, &mut terminal2);
    type_names(&mut state);
    assert_eq!(state.key(Key::Enter), Action::None);
    untouched("Enter");

    // Lo que hay en los ficheros cuando se arma el temporizador.
    let at_timer: Rc<RefCell<Vec<String>>> = Rc::default();
    let seen = Rc::clone(&at_timer);
    let (wan, lan) = (t.abs(&WAN[1..]), t.abs(&LAN[1..]));
    *sys.on_timer.borrow_mut() = Some(Box::new(move || {
        for path in [&wan, &lan] {
            seen.borrow_mut()
                .push(std::fs::read_to_string(path).unwrap());
        }
    }));
    assert_eq!(state.key(Key::Char(' ')), Action::Execute);
    assert!(applies(&state, &terminal));
    let env = truecolor();
    execute(
        session.take().unwrap(),
        &mut state,
        &mut terminal,
        &env,
        &mut Input::default(),
    );
    assert_eq!(
        *at_timer.borrow(),
        [WAN_BEFORE, LAN_BEFORE],
        "al armar el temporizador"
    );
    let calls = sys.calls();
    let timer = calls.iter().position(|c| c.starts_with("systemd-run"));
    let first = calls.iter().position(|c| c.starts_with("networkctl"));
    assert!(
        matches!((timer, first), (Some(a), Some(b)) if a < b),
        "{calls:#?}"
    );
    let Run::Done(result) = run(&state) else {
        panic!("{:?}", run(&state));
    };
    assert_eq!(result.state, TransactionState::AwaitingConfirmation);
    assert!(result.deadline.is_some());
    assert_ne!(file(&t, LAN), LAN_BEFORE);
    assert!(state.net.is_empty());
    let dark = Theme::resolve(ThemeName::Dark, &truecolor());
    let screen = text(&render(&mut state, &dark, 100, 32));
    assert!(screen.contains("AWAITING CONFIRMATION"), "{screen}");
    assert!(
        screen.contains(&format!("debtune confirm {}", result.transaction_id)),
        "{screen}"
    );
}

/// Un cambio en lo configurado después de Review plan (otro escritor): `execute` lo para con
/// `PLAN_STALE` antes de armar nada y no escribe.
#[test]
fn a_change_after_review_is_not_applied_from_the_tui() {
    let (t, sys) = system("tui-net-stale");
    let mut state = bench_state(&t, &sys);
    let open = |r: &app::ApplyRequest| ApplySession::open_at(t.root(), &sys, no_mounts(), r);
    type_move(&mut state);
    let mut session = open_review(&mut state, &open);
    assert!(session.is_some());
    let mut terminal = high_risk_open(&mut state, 80, 24);
    type_names(&mut state);
    const ELSEWHERE: &str = "[Match]\nName=lan0\n\n[Network]\nAddress=198.51.100.7/24\n";
    t.write(&LAN[1..], ELSEWHERE.as_bytes(), 0o644);
    assert_eq!(
        state.key(Key::Char(' ')),
        Action::Execute,
        "{:?}",
        state.notice
    );
    execute(
        session.take().unwrap(),
        &mut state,
        &mut terminal,
        &truecolor(),
        &mut Input::default(),
    );
    let Run::Refused(why) = run(&state) else {
        panic!("{:?}", run(&state));
    };
    assert!(why.starts_with("PLAN_STALE"), "{why}");
    assert_eq!(file(&t, WAN), WAN_BEFORE);
    assert_eq!(file(&t, LAN), ELSEWHERE);
    assert!(!sys.calls().iter().any(|c| c.starts_with("systemd-run")));
    assert!(state.pending(), "las ediciones siguen");
}

/// Un terminal que contesta cada consulta de su tamaño con el siguiente de `sizes`, y el último
/// después: como uno que cambia de tamaño entre dos consultas.
struct Shifting {
    inner: TestBackend,
    sizes: RefCell<VecDeque<Size>>,
}

impl Backend for Shifting {
    fn draw<'a, I>(&mut self, content: I) -> io::Result<()>
    where
        I: Iterator<Item = (u16, u16, &'a Cell)>,
    {
        self.inner.draw(content)
    }
    fn hide_cursor(&mut self) -> io::Result<()> {
        self.inner.hide_cursor()
    }
    fn show_cursor(&mut self) -> io::Result<()> {
        self.inner.show_cursor()
    }
    fn get_cursor_position(&mut self) -> io::Result<Position> {
        self.inner.get_cursor_position()
    }
    fn set_cursor_position<P: Into<Position>>(&mut self, position: P) -> io::Result<()> {
        self.inner.set_cursor_position(position)
    }
    fn clear(&mut self) -> io::Result<()> {
        self.inner.clear()
    }
    fn size(&self) -> io::Result<Size> {
        let mut sizes = self.sizes.borrow_mut();
        let next = if sizes.len() > 1 {
            sizes.pop_front()
        } else {
            sizes.front().copied()
        };
        Ok(next.unwrap_or(Size {
            width: 80,
            height: 24,
        }))
    }
    fn window_size(&mut self) -> io::Result<WindowSize> {
        self.inner.window_size()
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// El modal se mide con el frame que se dibuja: si el terminal encoge entre una consulta de su
/// tamaño y el dibujo, y vuelve a crecer antes de `Space`, `visible` y el tamaño recordado son los
/// de lo que de verdad se vio, y `Execute` no aplica con otro tamaño.
/// Un espacio también se escribe: `wan 0` no es `wan0`, y el nombre va igual byte a byte.
#[test]
fn the_high_risk_modal_keeps_the_spaces_that_are_typed() {
    let mut state = admin_net_review(net_plan(RiskLevel::High));
    let _t = high_risk_open(&mut state, 80, 24);
    state.key(Key::Tab);
    state.key(Key::Tab);
    typed(&mut state, "wan 0");
    state.key(Key::Tab);
    typed(&mut state, "lan0");
    let Run::HighRisk { typed: entries, .. } = run(&state) else {
        panic!("{:?}", run(&state));
    };
    assert_eq!(entries, ["wan 0", "lan0"]);
    state.key(Key::Tab);
    state.key(Key::Tab);
    assert_eq!(state.key(Key::Char(' ')), Action::Redraw);
    assert!(
        matches!(&state.notice, Some(Notice::Warn(m)) if m.contains("type each interface name"))
    );
}

#[test]
fn the_high_risk_modal_is_measured_on_the_frame_that_is_drawn() {
    let mut state = admin_net_review(net_plan(RiskLevel::High));
    let _ = high_risk_open(&mut state, 80, 24);
    type_names(&mut state);
    let (big, small) = (
        Size {
            width: 80,
            height: 24,
        },
        Size {
            width: 65,
            height: 18,
        },
    );
    let mut terminal = Terminal::new(Shifting {
        inner: TestBackend::new(80, 24),
        sizes: RefCell::new([big].into()),
    })
    .unwrap();
    // Desde aquí: 80x24, después 65x18 y después otra vez 80x24.
    terminal.backend().sizes.replace([big, small, big].into());
    crate::ui::redraw(&mut terminal, &mut state, &truecolor()).unwrap();
    let area = terminal.get_frame().area();
    assert_eq!(
        state.drawn,
        (area.width, area.height),
        "lo medido es lo dibujado"
    );
    let Run::HighRisk { visible, .. } = run(&state) else {
        panic!("{:?}", run(&state));
    };
    assert_eq!(visible, area.width == 80, "{area:?}");
    assert!(
        !applies(&state, &terminal),
        "el tamaño cambió desde ese dibujo"
    );
}

/// Un método cambiado fuera de DebTune (`wan0` gestionada con DHCP, configurada ahora estática):
/// Networking enseña las filas del configurado y, al editar una, Review plan dice la deriva del
/// método para resolverla, en vez de rechazar la receta por mezclar los dos métodos.
#[test]
fn a_method_changed_outside_debtune_is_reviewed_as_drift() {
    let (t, sys) = system("tui-net-method-drift");
    const WAN_DHCP: &str = "schema_version: 1
network:
  interfaces:
    - id: wan
      match: { name: wan0 }
      ipv4:
        method: dhcp
";
    t.write("cli.yaml", WAN_DHCP.as_bytes(), 0o644);
    let cli = app::ApplyRequest {
        recipe: app::RecipeSource::File(t.abs("cli.yaml")),
        resolve_drift: Vec::new(),
        keep_managed: false,
        confirm_within: None,
        network_edits: Vec::new(),
    };
    let Ok(app::Opened::Session(s)) = ApplySession::open_at(t.root(), &sys, no_mounts(), &cli)
    else {
        panic!("sin sesión");
    };
    let id = s.plan().plan_id.clone();
    let done = s.execute(&id, &|_: app::Progress<'_>| {}).unwrap();
    assert_eq!(done.state, TransactionState::Committed);
    t.write(
        &WAN[1..],
        b"[Match]\nName=wan0\n\n[Network]\nAddress=192.0.2.10/24\n",
        0o644,
    );
    let mut state = bench_state(&t, &sys);
    focus_on(&mut state, &at("wan0", NetKey::Ipv4Addresses));
    state.key(Key::Enter);
    retype(&mut state, "192.0.2.11/24");
    state.key(Key::Enter);
    assert_eq!(state.key(Key::Char('p')), Action::Review);
    let open = |r: &app::ApplyRequest| ApplySession::open_at(t.root(), &sys, no_mounts(), r);
    let _session = open_review(&mut state, &open);
    let review = state.review.as_ref().unwrap();
    let plan = review.plan.as_ref().unwrap_or_else(|e| panic!("{e}"));
    assert!(
        plan.drift
            .iter()
            .flatten()
            .any(|d| d.field.path() == "network.interfaces.wan.ipv4.method"),
        "{:#?}",
        plan.drift
    );
    let method = super::super::net::NetAt {
        interface: "wan0".into(),
        what: super::super::net::NetWhat::Leaf(NetKey::Ipv4Method),
    };
    assert!(review.buttons().contains(&Button::AdoptNet(method.clone())));
    // Adoptar el método configurado: el plan escribe la dirección editada sobre él.
    let at = review
        .buttons()
        .iter()
        .position(|b| *b == Button::AdoptNet(method.clone()))
        .unwrap();
    state.review.as_mut().unwrap().focus = at;
    assert_eq!(state.key(Key::Enter), Action::Review);
    drop(_session);
    let _session = open_review(&mut state, &open);
    let plan = state.review.as_ref().unwrap().plan.as_ref().unwrap();
    assert_eq!(plan.status, PlanStatus::Planned, "{:#?}", plan.blocked);
}

/// La pantalla sigue a la fila con el foco y a la que se edita: Networking no cabe a 80x24.
#[test]
fn the_focused_row_stays_in_view() {
    let mut state = networking(two_views());
    let dark = Theme::resolve(ThemeName::Dark, &truecolor());
    focus_on(&mut state, &at("wlan0", NetKey::DnsSearch));
    let screen = text(&render(&mut state, &dark, 80, 24));
    assert!(screen.contains("> DNS search"), "{screen}");
    state.key(Key::Enter);
    let screen = text(&render(&mut state, &dark, 80, 24));
    assert!(screen.contains("> DNS search"), "{screen}");
    // Hacia arriba también.
    focus_on(&mut state, &at("end0", NetKey::Ipv4Method));
    let screen = text(&render(&mut state, &dark, 80, 24));
    assert!(screen.contains("> Address mode"), "{screen}");
}

/// Una fila más alta que el panel (una lista larga a 80x24) queda anclada a su principio, con el
/// marcador a la vista, y el desplazamiento no cambia de un dibujo a otro.
#[test]
fn a_row_taller_than_the_panel_keeps_its_marker_in_view() {
    let mut state = networking(two_views());
    let dark = Theme::resolve(ThemeName::Dark, &truecolor());
    let domains: Vec<String> = (0..120).map(|i| format!("d{i:03}.example.org")).collect();
    state.net = vec![NetworkEdit {
        interface: "wlan0".into(),
        set: vec![(NetKey::DnsSearch, Value::List(domains))],
        ..NetworkEdit::default()
    }];
    focus_on(&mut state, &at("wlan0", NetKey::DnsSearch));
    let first = text(&render(&mut state, &dark, 80, 24));
    assert!(first.contains("> DNS search"), "{first}");
    for _ in 0..3 {
        let again = text(&render(&mut state, &dark, 80, 24));
        assert_eq!(again, first, "otro dibujo, otro desplazamiento");
    }
}

/// Una lista de red larga se guarda entera, y al llegar al límite se avisa en vez de cortar.
#[test]
fn a_long_network_list_is_kept_whole() {
    let mut state = networking(two_views());
    focus_on(&mut state, &at("wlan0", NetKey::DnsSearch));
    state.key(Key::Enter);
    let domains: Vec<String> = (0..40).map(|i| format!("d{i:02}.example.org")).collect();
    typed(&mut state, &domains.join(", "));
    state.key(Key::Enter);
    assert_eq!(
        state.net[0].set,
        [(NetKey::DnsSearch, Value::List(domains))],
        "{:?}",
        state.notice
    );
    state.key(Key::Enter);
    retype(&mut state, &"a".repeat(super::super::net::MAX_TEXT));
    assert_eq!(state.notice, None);
    assert_eq!(state.key(Key::Char('b')), Action::Redraw);
    assert!(
        matches!(&state.notice, Some(Notice::Warn(m)) if m.contains("cannot be longer")),
        "{:?}",
        state.notice
    );
}
