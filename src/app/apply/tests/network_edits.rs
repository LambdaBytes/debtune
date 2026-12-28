//! Las ediciones de red de la TUI (plan de P3, §2.11) por `plan_at` y por la sesión de
//! `apply`, sobre la red de `executor::tests::apply_network`: la sección `network` que arma `app`,
//! lo que se toma de lo configurado y se vuelve a comprobar, la deriva de `routes` por
//! destino, lo que deja de gestionarse por el método y lo que escribe el editor.

use std::cell::Cell;

use super::quiet;
use crate::adapters::Actions;
use crate::adapters::NetKey;
use crate::adapters::hostname::tests::no_mounts;
use crate::app::{
    ApplyRequest, ApplySession, ChangeKind, NetworkEdit, Opened, Plan, PlanRequest, RecipeSource,
    confirm_at, plan_at,
};
use crate::executor::tests::Sys;
use crate::executor::tests::apply_network::{
    LAN_KEYFILE, LAN_KEYFILE_BEFORE, MOVE, system, system_with,
};
use crate::executor::tests::network::{LAN, LAN_AFTER, LAN_BEFORE, WAN, file};
use crate::fsops::tests::TempRoot;
use crate::model::{ErrorCode, PlanStatus, RiskLevel, TransactionState};
use crate::planner::{StateView, read_state};
use crate::state::Value;

const N: &str = "network.interfaces";

fn text(s: &str) -> Value {
    Value::Text(s.to_owned())
}

fn list(items: &[&str]) -> Value {
    Value::List(items.iter().map(|s| (*s).to_owned()).collect())
}

fn edit(name: &str) -> NetworkEdit {
    NetworkEdit {
        interface: name.to_owned(),
        ..NetworkEdit::default()
    }
}

/// Como la TUI: una receta sin campos, completada con lo gestionado, y las ediciones de red.
fn plan_request(edits: Vec<NetworkEdit>) -> PlanRequest {
    PlanRequest {
        recipe: RecipeSource::Inline("schema_version: 1\n".to_owned()),
        resolve_drift: Vec::new(),
        keep_managed: true,
        confirm_within: None,
        network_edits: edits,
    }
}

fn plan_of(t: &TempRoot, sys: &Sys, edits: Vec<NetworkEdit>) -> Plan {
    plan_at(&t.root(), sys.effects(), &plan_request(edits))
        .unwrap_or_else(|e| panic!("{}", e.error.message))
}

fn refused(t: &TempRoot, sys: &Sys, edits: Vec<NetworkEdit>) -> String {
    match plan_at(&t.root(), sys.effects(), &plan_request(edits)) {
        Ok(plan) => panic!("se planificó: {:#?}", plan.changes),
        Err(e) => e.error.message,
    }
}

fn session<'a>(t: &TempRoot, sys: &'a Sys, edits: Vec<NetworkEdit>) -> Box<ApplySession<'a>> {
    let request = ApplyRequest {
        recipe: RecipeSource::Inline("schema_version: 1\n".to_owned()),
        resolve_drift: Vec::new(),
        keep_managed: true,
        confirm_within: None,
        network_edits: edits,
    };
    match ApplySession::open_at(t.root(), sys, no_mounts(), &request)
        .unwrap_or_else(|e| panic!("{}", e.error.message))
    {
        Opened::Session(s) => s,
        Opened::Plan { plan, .. } => panic!("sin sesión: {:#?}", plan.blocked),
    }
}

/// La CLI con la receta `recipe`: su sesión.
fn cli_session<'a>(t: &TempRoot, sys: &'a Sys, recipe: &str) -> Box<ApplySession<'a>> {
    t.write("cli.yaml", recipe.as_bytes(), 0o644);
    let request = ApplyRequest {
        recipe: RecipeSource::File(t.abs("cli.yaml")),
        resolve_drift: Vec::new(),
        keep_managed: false,
        confirm_within: None,
        network_edits: Vec::new(),
    };
    match ApplySession::open_at(t.root(), sys, no_mounts(), &request)
        .unwrap_or_else(|e| panic!("{}", e.error.message))
    {
        Opened::Session(s) => s,
        Opened::Plan { plan, .. } => panic!("sin sesión: {:#?}", plan.blocked),
    }
}

/// Gestiona con la CLI lo que declara `recipe`, que solo adopta: queda `committed`.
fn managed_by_cli(t: &TempRoot, sys: &Sys, recipe: &str) {
    let s = cli_session(t, sys, recipe);
    let id = s.plan().plan_id.clone();
    assert_eq!(
        s.execute(&id, &quiet).unwrap().state,
        TransactionState::Committed
    );
}

fn kinds(plan: &Plan) -> Vec<(String, ChangeKind)> {
    plan.changes.iter().map(|c| (c.id.path(), c.kind)).collect()
}

fn change<'a>(plan: &'a Plan, path: &str) -> &'a crate::app::ChangeEntry {
    plan.changes
        .iter()
        .find(|c| c.id.path() == path)
        .unwrap_or_else(|| panic!("sin cambio en {path}: {:#?}", plan.changes))
}

/// La causa de `plan` con `code` en el campo `path`.
fn cause<'a>(plan: &'a Plan, code: ErrorCode, path: &str) -> &'a str {
    plan.blocked
        .iter()
        .find(|c| {
            c.code == Some(code) && c.field.as_ref().map(|f| f.path()).as_deref() == Some(path)
        })
        .map(|c| c.message.as_str())
        .unwrap_or_else(|| panic!("sin {code} en {path}: {:#?}", plan.blocked))
}

/// El contenido que la sesión escribiría en `object`.
fn written(s: &ApplySession<'_>, object: &str) -> String {
    let effect = s
        .planned
        .effects
        .iter()
        .find(|e| e.object == object)
        .unwrap_or_else(|| panic!("sin efecto en {object}"));
    String::from_utf8(effect.content.clone().unwrap()).unwrap()
}

/// Otro escritor cambia `object` a `text` justo antes de la lectura de la red número `at`.
fn another_writer(t: &TempRoot, sys: &Sys, at: u32, object: &str, text: &'static str) {
    let reads = Cell::new(0);
    let path = t.abs(object.trim_start_matches('/'));
    *sys.on_network.borrow_mut() = Some(Box::new(move || {
        reads.set(reads.get() + 1);
        if reads.get() == at {
            std::fs::write(&path, text).unwrap();
        }
    }));
}

/// `lan` gestionada por la CLI con su dirección.
const LAN_STATIC: &str = "schema_version: 1
network:
  interfaces:
    - id: lan
      match: { name: lan0 }
      ipv4:
        method: static
        addresses: [\"198.51.100.5/24\"]
";

/// `wan0` deja DHCP por una estática y `lan0` gana la pasarela: lo de `MOVE`, editado en la TUI.
fn move_edits() -> Vec<NetworkEdit> {
    vec![
        NetworkEdit {
            set: vec![
                (NetKey::Ipv4Method, text("static")),
                (NetKey::Ipv4Addresses, list(&["192.0.2.10/24"])),
            ],
            ..edit("wan0")
        },
        NetworkEdit {
            set: vec![(NetKey::Ipv4Gateway, text("198.51.100.1"))],
            ..edit("lan0")
        },
    ]
}

#[test]
fn an_edit_declares_the_rest_of_its_group_from_the_configuration_and_awaits_confirmation() {
    let (t, sys) = system("tui-net-move");
    let plan = plan_of(&t, &sys, move_edits());
    assert_eq!(plan.status, PlanStatus::Planned, "{:#?}", plan.blocked);
    // Sin estado, cada `id` es el nombre; lo que no se editó se toma de lo configurado y se adopta.
    assert_eq!(
        kinds(&plan),
        [
            (format!("{N}.wan0.match.name"), ChangeKind::Adopt),
            (format!("{N}.wan0.ipv4.method"), ChangeKind::Set),
            (format!("{N}.wan0.ipv4.addresses"), ChangeKind::Set),
            (format!("{N}.lan0.match.name"), ChangeKind::Adopt),
            (format!("{N}.lan0.ipv4.method"), ChangeKind::Adopt),
            (format!("{N}.lan0.ipv4.addresses"), ChangeKind::Adopt),
            (format!("{N}.lan0.ipv4.gateway"), ChangeKind::Set),
        ]
    );
    assert_eq!(plan.risk.level, RiskLevel::High);
    assert!(plan.recovery.is_some());
    // Escribe lo mismo que la CLI con la receta `MOVE`, que declara lo mismo.
    let (cli_t, cli_sys) = system("tui-net-move-cli");
    let cli = cli_session(&cli_t, &cli_sys, MOVE);
    let s = session(&t, &sys, move_edits());
    for object in [WAN, LAN] {
        assert_eq!(written(&s, object), written(&cli, object), "{object}");
    }
    let id = s.plan().plan_id.clone();
    let result = s.execute(&id, &quiet).unwrap();
    assert_eq!(result.state, TransactionState::AwaitingConfirmation);
    assert!(result.deadline.is_some());
    assert_eq!(file(&t, LAN), LAN_AFTER);
}

#[test]
fn a_managed_interface_is_completed_with_its_last_applied_value_and_its_drift_decided() {
    let (t, sys) = system("tui-net-managed");
    managed_by_cli(&t, &sys, LAN_STATIC);
    t.write(
        LAN.trim_start_matches('/'),
        b"[Match]\nName=lan0\n\n[Network]\nAddress=198.51.100.6/24\n",
        0o644,
    );
    let base = || NetworkEdit {
        set: vec![(NetKey::Ipv4Method, text("static"))],
        ..edit("lan0")
    };
    // Con el `id` que el índice ata a `lan0`, y las direcciones de lo último aplicado: deriva.
    let plan = plan_of(&t, &sys, vec![base()]);
    let why = cause(
        &plan,
        ErrorCode::DriftConflict,
        &format!("{N}.lan.ipv4.addresses"),
    );
    assert!(why.contains("changed outside DebTune"), "{why}");
    let adopted = plan_of(
        &t,
        &sys,
        vec![NetworkEdit {
            adopt: vec![NetKey::Ipv4Addresses],
            ..base()
        }],
    );
    assert_eq!(
        adopted.status,
        PlanStatus::Planned,
        "{:#?}",
        adopted.blocked
    );
    let c = change(&adopted, &format!("{N}.lan.ipv4.addresses"));
    assert_eq!(
        (c.kind, c.after.clone()),
        (ChangeKind::Adopt, Some(list(&["198.51.100.6/24"])))
    );
    assert_eq!(adopted.recovery, None);
    let overwritten = plan_of(
        &t,
        &sys,
        vec![NetworkEdit {
            overwrite: vec![NetKey::Ipv4Addresses],
            ..base()
        }],
    );
    assert_eq!(
        overwritten.status,
        PlanStatus::Planned,
        "{:#?}",
        overwritten.blocked
    );
    let c = change(&overwritten, &format!("{N}.lan.ipv4.addresses"));
    assert_eq!(
        (c.kind, c.after.clone()),
        (ChangeKind::Set, Some(list(&["198.51.100.5/24"])))
    );
    // Editada y adoptada a la vez no es una petición válida.
    let both = refused(
        &t,
        &sys,
        vec![NetworkEdit {
            set: vec![(NetKey::Ipv4Addresses, list(&["198.51.100.7/24"]))],
            adopt: vec![NetKey::Ipv4Addresses],
            ..edit("lan0")
        }],
    );
    assert!(both.contains("both edited and adopted"), "{both}");
}

#[test]
fn what_was_taken_from_the_configuration_is_never_written_if_it_changes_meanwhile() {
    // Completada sin `adopt`: las direcciones de `lan0` al editar su pasarela. Otro
    // escritor las cambia entre la lectura de la sección y la del planner.
    let (t, sys) = system("tui-net-race");
    another_writer(
        &t,
        &sys,
        2,
        LAN,
        "[Match]\nName=lan0\n\n[Network]\nAddress=198.51.100.7/24\n",
    );
    let plan = plan_of(&t, &sys, move_edits());
    let why = cause(
        &plan,
        ErrorCode::PlanStale,
        &format!("{N}.lan0.ipv4.addresses"),
    );
    assert!(
        why.contains("changed in its configuration while the plan was computed"),
        "{why}"
    );
    assert!(
        plan.changes
            .iter()
            .all(|c| c.id.path() != format!("{N}.lan0.ipv4.addresses")),
        "{:#?}",
        plan.changes
    );
    // Adoptada.
    let (t, sys) = system("tui-net-race-adopt");
    managed_by_cli(&t, &sys, LAN_STATIC);
    t.write(
        LAN.trim_start_matches('/'),
        b"[Match]\nName=lan0\n\n[Network]\nAddress=198.51.100.6/24\n",
        0o644,
    );
    another_writer(
        &t,
        &sys,
        2,
        LAN,
        "[Match]\nName=lan0\n\n[Network]\nAddress=198.51.100.8/24\n",
    );
    let plan = plan_of(
        &t,
        &sys,
        vec![NetworkEdit {
            set: vec![(NetKey::Ipv4Method, text("static"))],
            adopt: vec![NetKey::Ipv4Addresses],
            ..edit("lan0")
        }],
    );
    cause(
        &plan,
        ErrorCode::PlanStale,
        &format!("{N}.lan.ipv4.addresses"),
    );
    // Un destino adoptado mientras se escribe otro: sin el otro escritor, un `set` de
    // `routes` con B nueva y A igual (las editadas van antes que las adoptadas); con él, la causa
    // y ningún `set`.
    let routes = || {
        vec![NetworkEdit {
            routes: vec!["172.16.0.0/12 via 198.51.100.254".to_owned()],
            routes_adopt: vec!["10.0.0.0/8".to_owned()],
            ..edit("lan0")
        }]
    };
    let with_a = format!("{LAN_BEFORE}\n[Route]\nDestination=10.0.0.0/8\nGateway=198.51.100.254\n");
    let (t, sys) = system("tui-net-race-routes");
    t.write(LAN.trim_start_matches('/'), with_a.as_bytes(), 0o644);
    let plan = plan_of(&t, &sys, routes());
    let c = change(&plan, &format!("{N}.lan0.routes"));
    assert_eq!(
        (c.kind, c.after.clone()),
        (
            ChangeKind::Set,
            Some(list(&[
                "172.16.0.0/12 via 198.51.100.254",
                "10.0.0.0/8 via 198.51.100.254"
            ]))
        )
    );
    another_writer(
        &t,
        &sys,
        2,
        LAN,
        "[Match]\nName=lan0\n\n[Network]\nAddress=198.51.100.5/24\n\n[Route]\n\
         Destination=10.0.0.0/8\nGateway=198.51.100.253\n",
    );
    let plan = plan_of(&t, &sys, routes());
    let why = cause(&plan, ErrorCode::PlanStale, &format!("{N}.lan0.routes"));
    assert!(why.contains("10.0.0.0/8"), "{why}");
    assert!(
        plan.changes.iter().all(|c| c.kind != ChangeKind::Set),
        "{:#?}",
        plan.changes
    );
}

#[test]
fn the_terminal_interface_only_rewrites_the_routes_that_change() {
    // Adoptar A mientras se escribe B deja A byte a byte, con su comentario (DA-03); la CLI, que
    // declara A, la reescribe como hoy.
    let lan =
        format!("{LAN_BEFORE}\n[Route]\n# A\nDestination=10.0.0.0/8\nGateway=198.51.100.254\n");
    let (t, sys) = system("tui-net-routes-bytes");
    t.write(LAN.trim_start_matches('/'), lan.as_bytes(), 0o644);
    let s = session(
        &t,
        &sys,
        vec![NetworkEdit {
            routes: vec!["172.16.0.0/12 via 198.51.100.254".to_owned()],
            routes_adopt: vec!["10.0.0.0/8".to_owned()],
            ..edit("lan0")
        }],
    );
    let after = written(&s, LAN);
    assert!(after.starts_with(&lan), "{after}");
    assert!(
        after.ends_with("[Route]\nDestination=172.16.0.0/12\nGateway=198.51.100.254\n"),
        "{after}"
    );
    drop(s);
    let s = cli_session(
        &t,
        &sys,
        "schema_version: 1
network:
  interfaces:
    - id: lan
      match: { name: lan0 }
      routes:
        - destination: 10.0.0.0/8
          via: 198.51.100.254
        - destination: 172.16.0.0/12
          via: 198.51.100.254
",
    );
    assert!(!written(&s, LAN).contains("# A"));
    drop(s);
    // Con NetworkManager, igual con su `routeN`.
    let (t, sys) = system_with("tui-net-routes-keyfile", true);
    let keyfile = format!("{LAN_KEYFILE_BEFORE}# A\nroute1=10.0.0.0/8,198.51.100.254\n");
    t.write(
        LAN_KEYFILE.trim_start_matches('/'),
        keyfile.as_bytes(),
        0o600,
    );
    let s = session(
        &t,
        &sys,
        vec![NetworkEdit {
            routes: vec!["172.16.0.0/12 via 198.51.100.254".to_owned()],
            routes_adopt: vec!["10.0.0.0/8".to_owned()],
            ..edit("lan0")
        }],
    );
    let after = written(&s, LAN_KEYFILE);
    assert!(after.starts_with(&keyfile), "{after}");
    assert!(
        after.contains("route2=172.16.0.0/12,198.51.100.254\n"),
        "{after}"
    );
}

#[test]
fn the_drift_of_routes_is_decided_destination_by_destination() {
    let (t, sys) = system("tui-net-route-drift");
    let both = |a: &str, b: &str| {
        format!(
            "{LAN_BEFORE}\n[Route]\nDestination=10.0.0.0/8\nGateway={a}\n\n[Route]\n\
             Destination=172.16.0.0/12\nGateway={b}\n"
        )
    };
    t.write(
        LAN.trim_start_matches('/'),
        both("198.51.100.254", "198.51.100.254").as_bytes(),
        0o644,
    );
    managed_by_cli(
        &t,
        &sys,
        "schema_version: 1
network:
  interfaces:
    - id: lan
      match: { name: lan0 }
      routes:
        - destination: 10.0.0.0/8
          via: 198.51.100.254
        - destination: 172.16.0.0/12
          via: 198.51.100.254
",
    );
    t.write(
        LAN.trim_start_matches('/'),
        both("198.51.100.253", "198.51.100.252").as_bytes(),
        0o644,
    );
    let routes = format!("{N}.lan.routes");
    // Sin decidir ninguno: los dos destinos.
    let plan = plan_of(
        &t,
        &sys,
        vec![NetworkEdit {
            routes: vec!["192.168.0.0/16 via 198.51.100.254".to_owned()],
            ..edit("lan0")
        }],
    );
    let why = cause(&plan, ErrorCode::DriftConflict, &routes);
    assert!(
        why.contains("10.0.0.0/8") && why.contains("172.16.0.0/12"),
        "{why}"
    );
    // Decidido uno: el otro.
    let plan = plan_of(
        &t,
        &sys,
        vec![NetworkEdit {
            routes_adopt: vec!["10.0.0.0/8".to_owned()],
            ..edit("lan0")
        }],
    );
    let why = cause(&plan, ErrorCode::DriftConflict, &routes);
    assert!(
        why.contains("172.16.0.0/12") && !why.contains("10.0.0.0/8"),
        "{why}"
    );
    // Los dos: A adoptada con lo configurado y B sobrescrita con lo último aplicado.
    let decided = || {
        vec![NetworkEdit {
            routes_adopt: vec!["10.0.0.0/8".to_owned()],
            routes_overwrite: vec!["172.16.0.0/12".to_owned()],
            ..edit("lan0")
        }]
    };
    let plan = plan_of(&t, &sys, decided());
    assert_eq!(plan.status, PlanStatus::Planned, "{:#?}", plan.blocked);
    assert_eq!(
        change(&plan, &routes).after,
        Some(list(&[
            "10.0.0.0/8 via 198.51.100.253",
            "172.16.0.0/12 via 198.51.100.254"
        ]))
    );
    // La sesión conserva las decisiones hasta `execute`: sin ellas el recálculo daría otro plan.
    let s = session(&t, &sys, decided());
    let id = s.plan().plan_id.clone();
    if let Err(e) = s.execute(&id, &quiet) {
        panic!("{:?}: {}", e.error.code, e.error.message);
    }
}

#[test]
fn what_the_method_forbids_stops_being_managed() {
    // `wan` gestionada por DHCP con sus opciones; pasa a estática: las opciones dejan de
    // gestionarse, y tras `confirm` salen del índice.
    let (t, sys) = system("tui-net-unmanage");
    managed_by_cli(
        &t,
        &sys,
        "schema_version: 1
network:
  interfaces:
    - id: wan
      match: { name: wan0 }
      ipv4:
        method: dhcp
        dhcp: { accept_default_route: true, use_dns: true }
",
    );
    let edits = || {
        vec![NetworkEdit {
            set: vec![
                (NetKey::Ipv4Method, text("static")),
                (NetKey::Ipv4Addresses, list(&["192.0.2.10/24"])),
            ],
            ..edit("wan0")
        }]
    };
    let plan = plan_of(&t, &sys, edits());
    assert_eq!(plan.status, PlanStatus::Planned, "{:#?}", plan.blocked);
    for key in ["accept_default_route", "use_dns"] {
        assert_eq!(
            change(&plan, &format!("{N}.wan.ipv4.dhcp.{key}")).kind,
            ChangeKind::Unmanage
        );
    }
    let s = session(&t, &sys, edits());
    let id = s.plan().plan_id.clone();
    let result = s.execute(&id, &quiet).unwrap();
    assert_eq!(result.state, TransactionState::AwaitingConfirmation);
    let confirmed = confirm_at(t.root(), &sys, no_mounts(), &result.transaction_id)
        .unwrap_or_else(|e| panic!("{}", e.error.message));
    assert_eq!(confirmed.state, TransactionState::Committed);
    let StateView::Ready { index, .. } = read_state(&t.root()) else {
        panic!("sin estado");
    };
    let fields: Vec<&str> = index.fields.keys().map(String::as_str).collect();
    assert_eq!(
        fields,
        [
            "network.interfaces.wan.ipv4.addresses",
            "network.interfaces.wan.ipv4.method",
            "network.interfaces.wan.match.name",
        ]
    );
}

#[test]
fn going_to_dhcp_says_what_the_editor_removes_and_blocks_on_drift() {
    // `wan0` deja de tomar la ruta por defecto de DHCP, así `lan0` puede tomarla.
    let dhcp = || {
        vec![
            NetworkEdit {
                set: vec![(NetKey::AcceptDefaultRoute, Value::Bool(false))],
                ..edit("wan0")
            },
            NetworkEdit {
                set: vec![(NetKey::Ipv4Method, text("dhcp"))],
                ..edit("lan0")
            },
        ]
    };
    let (t, sys) = system("tui-net-to-dhcp");
    managed_by_cli(&t, &sys, LAN_STATIC);
    let plan = plan_of(&t, &sys, dhcp());
    assert_eq!(
        change(&plan, &format!("{N}.lan.ipv4.addresses")).kind,
        ChangeKind::Unmanage
    );
    assert!(
        plan.warnings.contains(
            &"network interface lan (lan0): the editor removes its addresses 198.51.100.5/24 \
              from its configuration"
                .to_owned()
        ),
        "{:#?}",
        plan.warnings
    );
    // Con deriva en las direcciones gestionadas: solo sobrescribiendo.
    t.write(
        LAN.trim_start_matches('/'),
        b"[Match]\nName=lan0\n\n[Network]\nAddress=198.51.100.6/24\n",
        0o644,
    );
    let plan = plan_of(&t, &sys, dhcp());
    cause(
        &plan,
        ErrorCode::DriftConflict,
        &format!("{N}.lan.ipv4.addresses"),
    );
    let drift = plan.drift.as_ref().unwrap();
    let entry = drift
        .iter()
        .find(|d| d.field.path() == format!("{N}.lan.ipv4.addresses"))
        .unwrap();
    assert_eq!(entry.desired, None);
    let mut edits = dhcp();
    edits[1].overwrite = vec![NetKey::Ipv4Addresses];
    let plan = plan_of(&t, &sys, edits);
    assert_eq!(
        change(&plan, &format!("{N}.lan.ipv4.addresses")).kind,
        ChangeKind::Unmanage
    );
    // Ni adoptarla ni editarla: la deriva se daría por resuelta sin sobrescribirla, o el valor se
    // descartaría sin decirlo.
    let mut edits = dhcp();
    edits[1].adopt = vec![NetKey::Ipv4Addresses];
    let why = refused(&t, &sys, edits);
    assert!(
        why.contains("ipv4.addresses cannot be adopted with ipv4.method dhcp"),
        "{why}"
    );
    let mut edits = dhcp();
    edits[1]
        .set
        .push((NetKey::Ipv4Addresses, list(&["198.51.100.7/24"])));
    let why = refused(&t, &sys, edits);
    assert!(
        why.contains("ipv4.addresses cannot be set with ipv4.method dhcp"),
        "{why}"
    );
    // Una que no se lee bloquea.
    t.write(
        LAN.trim_start_matches('/'),
        b"[Match]\nName=lan0\n\n[Network]\nAddress=garbage\n",
        0o644,
    );
    let plan = plan_of(&t, &sys, dhcp());
    let why = cause(
        &plan,
        ErrorCode::Unsupported,
        &format!("{N}.lan.ipv4.addresses"),
    );
    assert!(
        why.contains("stops being managed with ipv4.method dhcp"),
        "{why}"
    );
    // Con NetworkManager, también la pasarela, aunque no esté gestionada.
    let (t, sys) = system_with("tui-net-to-dhcp-nm", true);
    t.write(
        LAN_KEYFILE.trim_start_matches('/'),
        format!("{LAN_KEYFILE_BEFORE}gateway=198.51.100.1\n").as_bytes(),
        0o600,
    );
    let plan = plan_of(&t, &sys, dhcp());
    assert!(
        plan.warnings.contains(
            &"network interface lan0 (lan0): the editor removes its addresses 198.51.100.5/24 \
              and its gateway 198.51.100.1 from its configuration"
                .to_owned()
        ),
        "{:#?}",
        plan.warnings
    );
}

/// Con NetworkManager, cambiar solo los servidores DNS de un perfil cuyo `dns-search=` tiene un
/// `~dominio` se planifica: la búsqueda queda sin gestionar y su línea, como está.
#[test]
fn a_search_with_a_routing_domain_does_not_block_a_change_of_the_dns_servers() {
    let (t, sys) = system_with("tui-net-dns-search-nm", true);
    let search = "dns-search=~lab.example;Lab.example;ok.example;\n";
    t.write(
        LAN_KEYFILE.trim_start_matches('/'),
        format!("{LAN_KEYFILE_BEFORE}{search}").as_bytes(),
        0o600,
    );
    if let Some(net) = sys.net.borrow_mut().as_mut() {
        net.nm_mode = Some(Ok("systemd-resolved".to_owned()));
    }
    let servers = || {
        vec![NetworkEdit {
            set: vec![
                (NetKey::DnsMethod, text("static")),
                (NetKey::DnsServers, list(&["9.9.9.9"])),
            ],
            ..edit("lan0")
        }]
    };
    let plan = plan_of(&t, &sys, servers());
    assert_eq!(plan.status, PlanStatus::Planned, "{:#?}", plan.blocked);
    assert!(
        !kinds(&plan).iter().any(|(f, _)| f.ends_with("dns.search")),
        "{:#?}",
        plan.changes
    );
    let s = session(&t, &sys, servers());
    let after = written(&s, LAN_KEYFILE);
    assert!(after.contains(search), "{after}");
    assert!(after.contains("dns=9.9.9.9;\n"), "{after}");
}

#[test]
fn a_completed_recipe_does_not_declare_network_and_its_state_is_read_once() {
    let (t, sys) = system("tui-net-recipe");
    managed_by_cli(&t, &sys, LAN_STATIC);
    // Una receta completada con lo gestionado que declara `network` no se planifica, también sin
    // ediciones: su parte `network` solo sale de ellas.
    let request = PlanRequest {
        recipe: RecipeSource::Inline(LAN_STATIC.to_owned()),
        ..plan_request(Vec::new())
    };
    let why = plan_at(&t.root(), sys.effects(), &request)
        .unwrap_err()
        .error
        .message;
    assert!(why.contains("cannot declare network"), "{why}");
    let request = ApplyRequest {
        recipe: RecipeSource::Inline(LAN_STATIC.to_owned()),
        resolve_drift: Vec::new(),
        keep_managed: true,
        confirm_within: None,
        network_edits: Vec::new(),
    };
    let Err(e) = ApplySession::open_at(t.root(), &sys, no_mounts(), &request) else {
        panic!("abrió la sesión");
    };
    assert!(
        e.error.message.contains("cannot declare network"),
        "{}",
        e.error.message
    );
    // Sin bloqueo, el estado cambia después de la lectura que completa la receta: aquí desaparece
    // mientras se lee la red para armar la sección. El plan sale de esa misma lectura: `lan` sigue
    // gestionada con ese método y no hay nada que cambiar (con otra lectura, sin estado, se
    // registraría otra vez).
    let state = t.abs("var/lib/debtune");
    let reads = Cell::new(0);
    *sys.on_network.borrow_mut() = Some(Box::new(move || {
        reads.set(reads.get() + 1);
        if reads.get() == 1 {
            std::fs::remove_dir_all(&state).unwrap();
        }
    }));
    let plan = plan_of(
        &t,
        &sys,
        vec![NetworkEdit {
            set: vec![(NetKey::Ipv4Method, text("static"))],
            ..edit("lan0")
        }],
    );
    assert_eq!(
        (plan.status, plan.changes.len()),
        (PlanStatus::NoChanges, 0),
        "{:#?}",
        plan.changes
    );
}

#[test]
fn a_damaged_state_repaired_while_planning_is_not_mixed() {
    // La lectura que completa la receta da el estado dañado (`managed.json` sin `transactions`),
    // y se repara mientras se lee la red: el plan sale de esa misma lectura, bloqueado, y no deja
    // de gestionar lo que la receta no completó.
    let (t, sys) = system("tui-net-repaired");
    managed_by_cli(&t, &sys, LAN_STATIC);
    let (live, aside) = (
        t.abs("var/lib/debtune/transactions"),
        t.abs("var/lib/debtune/transactions.aside"),
    );
    std::fs::rename(&live, &aside).unwrap();
    assert!(matches!(read_state(&t.root()), StateView::Damaged(_)));
    let reads = Cell::new(0);
    *sys.on_network.borrow_mut() = Some(Box::new(move || {
        reads.set(reads.get() + 1);
        if reads.get() == 1 {
            std::fs::rename(&aside, &live).unwrap();
        }
    }));
    let plan = plan_of(
        &t,
        &sys,
        vec![NetworkEdit {
            set: vec![(NetKey::Ipv4Method, text("static"))],
            ..edit("lan0")
        }],
    );
    assert!(
        plan.blocked.iter().any(|c| c
            .message
            .contains("the state in /var/lib/debtune is damaged")),
        "{:#?}",
        plan.blocked
    );
    assert!(
        plan.changes.iter().all(|c| c.kind != ChangeKind::Unmanage),
        "{:#?}",
        plan.changes
    );
}
