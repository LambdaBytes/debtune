//! P3-2 (plan de P3, §2.7): la receta `network` con sus reglas de forma, el contexto de cada
//! interfaz en `plan`, la capacidad de red por interfaz de `inventory` y `status` (P3-2a), y el
//! plan de red: lo configurado, lo efectivo, la adopción, los resolvers, los cambios, la deriva,
//! la ruta por defecto, el riesgo y la reactivación (P3-2b). Lo observado sale de árboles de
//! fixtures con los ficheros y las salidas reales de las VMs (`FakeTools`): nada de aquí ejecuta
//! órdenes de red ni escribe en el sistema.

mod common;

use std::path::Path;

use common::board::*;
use common::network::*;
use debtune::adapters::Effects;
use debtune::app::{self, Plan, PlanRequest, RecipeSource, Sources};
use debtune::fsops::Root;
use debtune::inventory::{self, InodeFlags, NetworkState, Tools};
use debtune::model::recipe::{self, RecipeError};
use debtune::model::{ErrorCode, PlanStatus};
use serde_json::{Value, json};

const INTERFACES: &str = "/etc/network/interfaces";

fn parse(network: &str) -> Result<recipe::Recipe, RecipeError> {
    recipe::parse(format!("schema_version: 1\nnetwork:\n{network}").as_bytes())
}

/// El error de `network` con su código, su ruta y un trozo de su mensaje.
#[track_caller]
fn rejected(network: &str, path: &str, says: &str) -> RecipeError {
    let err = match parse(network) {
        Ok(r) => panic!("aceptada: {r:?}"),
        Err(e) => e,
    };
    assert_eq!(err.code, ErrorCode::InvalidRecipe, "{err}");
    assert_eq!(err.path.as_deref(), Some(path), "{err}");
    assert!(err.message.contains(says), "{err}");
    err
}

/// 03 C2, tal cual, y la parte de red de 03 C1 sin `ipv6` ni `wifi`, que quedan fuera de P3.
#[test]
fn the_examples_of_03_c1_and_c2_are_valid() {
    let c2 = parse(
        "  backend: detect
  interfaces:
    - id: internet
      match: { name: enp1s0 }
      ipv4:
        method: static
        addresses: [\"192.0.2.10/24\"]
        gateway: 192.0.2.1
      dns:
        method: static
        servers: [\"1.1.1.1\", \"9.9.9.9\"]

    - id: internal
      match: { name: enp2s0 }
      ipv4:
        method: static
        addresses: [\"198.51.100.10/24\"]
      routes:
        - destination: 10.0.0.0/8
          via: 198.51.100.1
          metric: 100
      dns:
        method: inherit
",
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let network = c2.network.unwrap_or_else(|| panic!("sin network"));
    let interfaces = network.interfaces.unwrap_or_default();
    assert_eq!(interfaces.len(), 2);
    let route = &interfaces[1].routes.as_deref().unwrap_or_default()[0];
    assert_eq!(route.destination.to_string(), "10.0.0.0/8");
    assert_eq!(route.metric, Some(100));

    parse(
        "  backend: systemd-networkd
  interfaces:
    - id: uplink
      match:
        name: end0
      ipv4:
        method: dhcp
        dhcp:
          accept_default_route: true
          use_dns: true
      dns:
        method: inherit
",
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let err = rejected(
        "  interfaces:\n    - id: a\n      match: {name: end0}\n      ipv6:\n        method: auto\n",
        "network.interfaces[0].ipv6",
        "unknown field `ipv6`",
    );
    assert_eq!(err.line, Some(6), "{err}");
}

#[test]
fn values_have_their_shape() {
    let one =
        |body: &str| format!("  interfaces:\n    - id: a\n      match: {{name: ens3}}\n{body}");
    rejected(
        "  interfaces:\n    - id: Uplink\n      match: {name: ens3}\n",
        "network.interfaces[0].id",
        "an interface id",
    );
    rejected(
        "  interfaces:\n    - id: a\n      match: {name: eth/0}\n",
        "network.interfaces[0].match.name",
        "an interface name",
    );
    rejected(
        "  backend: unknown\n",
        "network.backend",
        "detect, systemd-networkd",
    );
    rejected(
        &one("      ipv4: {method: manual}\n"),
        "network.interfaces[0].ipv4.method",
        "dhcp or static",
    );
    rejected(
        &one("      ipv4: {method: static, addresses: [192.0.2.0/24]}\n"),
        "network.interfaces[0].ipv4.addresses[0]",
        "not the network or broadcast",
    );
    rejected(
        &one("      ipv4: {method: static, addresses: [192.0.2.10/24], gateway: ~}\n"),
        "network.interfaces[0].ipv4.gateway",
        "null is not allowed",
    );
    rejected(
        &one("      routes: [{destination: 0.0.0.0/0, via: 192.0.2.1}]\n"),
        "network.interfaces[0].routes[0].destination",
        "the default route is set with ipv4.gateway",
    );
    rejected(
        &one("      dns: {method: static, servers: [1.1.1.1], search: [example.org.]}\n"),
        "network.interfaces[0].dns.search[0]",
        "a search domain",
    );
    rejected(
        "  interfaces: []\n",
        "network.interfaces",
        "the list is empty",
    );
}

#[test]
fn each_method_needs_and_forbids_its_fields() {
    let one =
        |body: &str| format!("  interfaces:\n    - id: a\n      match: {{name: ens3}}\n{body}");
    rejected(
        &one("      ipv4: {method: static}\n"),
        "network.interfaces[0].ipv4",
        "method static needs addresses",
    );
    rejected(
        &one("      ipv4: {method: static, addresses: []}\n"),
        "network.interfaces[0].ipv4.addresses",
        "at least one address",
    );
    rejected(
        &one("      ipv4: {method: static, addresses: [192.0.2.10/24], dhcp: {use_dns: true}}\n"),
        "network.interfaces[0].ipv4.dhcp",
        "dhcp settings need method dhcp",
    );
    rejected(
        &one("      ipv4: {method: dhcp, addresses: [192.0.2.10/24]}\n"),
        "network.interfaces[0].ipv4.addresses",
        "addresses need method static",
    );
    rejected(
        &one("      ipv4: {method: dhcp, gateway: 192.0.2.1}\n"),
        "network.interfaces[0].ipv4.gateway",
        "a gateway needs method static",
    );
    rejected(
        &one("      dns: {method: static}\n"),
        "network.interfaces[0].dns",
        "method static needs servers",
    );
    rejected(
        &one("      dns: {method: inherit, servers: [1.1.1.1]}\n"),
        "network.interfaces[0].dns.servers",
        "servers need method static",
    );
    // `search: []` es una lista exacta: ningún dominio.
    parse(&one("      dns: {method: inherit, search: []}\n")).unwrap_or_else(|e| panic!("{e}"));
}

#[test]
fn gateways_and_routes_stay_inside_the_networks_of_the_interface() {
    let one =
        |body: &str| format!("  interfaces:\n    - id: a\n      match: {{name: ens3}}\n{body}");
    let static_ = "      ipv4: {method: static, addresses: [192.0.2.10/24, 198.51.100.5/25]";
    rejected(
        &one(&format!("{static_}, gateway: 203.0.113.1}}\n")),
        "network.interfaces[0].ipv4.gateway",
        "is not a neighbour in a network of ipv4.addresses",
    );
    // Ni la dirección de red ni la de difusión son una máquina vecina.
    for edge in ["192.0.2.255", "192.0.2.0", "198.51.100.127"] {
        rejected(
            &one(&format!("{static_}, gateway: {edge}}}\n")),
            "network.interfaces[0].ipv4.gateway",
            "nor its network or broadcast address",
        );
        rejected(
            &one(&format!(
                "{static_}}}\n      routes: [{{destination: 10.0.0.0/8, via: {edge}}}]\n"
            )),
            "network.interfaces[0].routes[0].via",
            "nor its network or broadcast address",
        );
    }
    // En un /31 las dos direcciones son de máquina (RFC 3021).
    parse(&one(
        "      ipv4: {method: static, addresses: [192.0.2.0/31], gateway: 192.0.2.1}\n",
    ))
    .unwrap_or_else(|e| panic!("{e}"));
    rejected(
        &one(&format!("{static_}, gateway: 192.0.2.10}}\n")),
        "network.interfaces[0].ipv4.gateway",
        "is an address of this interface",
    );
    parse(&one(&format!("{static_}, gateway: 198.51.100.1}}\n"))).unwrap_or_else(|e| panic!("{e}"));
    rejected(
        &one(&format!(
            "{static_}}}\n      routes: [{{destination: 10.0.0.0/8, via: 198.51.100.200}}]\n"
        )),
        "network.interfaces[0].routes[0].via",
        "is not a neighbour",
    );
    // Con dhcp, `via` se comprueba en el plan, contra las direcciones efectivas.
    parse(&one(
        "      ipv4: {method: dhcp}\n      routes: [{destination: 10.0.0.0/8, via: 203.0.113.1}]\n",
    ))
    .unwrap_or_else(|e| panic!("{e}"));
}

#[test]
fn lists_and_interfaces_do_not_repeat() {
    let one =
        |body: &str| format!("  interfaces:\n    - id: a\n      match: {{name: ens3}}\n{body}");
    rejected(
        "  interfaces:\n    - id: a\n      match: {name: ens3}\n    - id: a\n      match: {name: ens4}\n",
        "network.interfaces[1].id",
        "network.interfaces[0] already has the id a",
    );
    let err = rejected(
        "  interfaces:\n    - id: a\n      match: {name: ens3}\n    - id: b\n      match: {name: ens3}\n",
        "network.interfaces[1].match.name",
        "already matches the interface ens3",
    );
    assert_eq!(err.line, Some(7), "{err}");
    rejected(
        &one("      ipv4: {method: static, addresses: [192.0.2.10/24, 192.0.2.10/25]}\n"),
        "network.interfaces[0].ipv4.addresses[1]",
        "repeats",
    );
    rejected(
        &one("      dns: {method: static, servers: [1.1.1.1, 1.1.1.1]}\n"),
        "network.interfaces[0].dns.servers[1]",
        "repeats",
    );
    rejected(
        &one("      dns: {method: inherit, search: [example.org, Example.ORG]}\n"),
        "network.interfaces[0].dns.search[1]",
        "repeats",
    );
    // networkd los ignora y resolved los contesta con este equipo (`is_localhost`, systemd 257).
    for name in [
        "localhost",
        "LOCALHOST.localdomain",
        "x.LocalHost",
        "a.localhost.localdomain",
    ] {
        rejected(
            &one(&format!(
                "      dns: {{method: inherit, search: [example.org, {name}]}}\n"
            )),
            "network.interfaces[0].dns.search[1]",
            &format!("{name} is a localhost name"),
        );
    }
    for name in ["localdomain", "localhostx", "localhost.example"] {
        let recipe = one(&format!(
            "      dns: {{method: inherit, search: [{name}]}}\n"
        ));
        assert!(parse(&recipe).is_ok(), "{name}");
    }
    rejected(
        &one(
            "      routes:\n        - {destination: 10.0.0.0/8, via: 192.0.2.1}\n        - \
             {destination: 10.0.0.0/8, via: 192.0.2.2, metric: 5}\n",
        ),
        "network.interfaces[0].routes[1]",
        "repeats the destination",
    );
    rejected(
        &one("      routes: []\n"),
        "network.interfaces[0].routes",
        "the list is empty",
    );
}

/// 03 C2: como mucho una fuente de ruta por defecto; una interfaz dhcp que no la da lo declara.
#[test]
fn at_most_one_default_route_is_declared() {
    let two = |second: &str| {
        format!(
            "  interfaces:\n    - id: wan\n      match: {{name: ens3}}\n      ipv4: {{method: \
             static, addresses: [192.0.2.10/24], gateway: 192.0.2.1}}\n    - id: lan\n      \
             match: {{name: ens4}}\n      ipv4: {second}\n"
        )
    };
    let err = rejected(
        &two("{method: dhcp}"),
        "network.interfaces[1].ipv4",
        "network.interfaces[0] (wan), network.interfaces[1] (lan) would each give a default route",
    );
    assert!(
        err.message.contains("dhcp.accept_default_route: false"),
        "{err}"
    );
    rejected(
        &two("{method: dhcp, dhcp: {accept_default_route: true}}"),
        "network.interfaces[1].ipv4",
        "would each give a default route",
    );
    parse(&two("{method: dhcp, dhcp: {accept_default_route: false}}"))
        .unwrap_or_else(|e| panic!("{e}"));
    parse(&two("{method: static, addresses: [198.51.100.10/24]}"))
        .unwrap_or_else(|e| panic!("{e}"));
}

/// `Effects` del plan con los owners del árbol y los gestores dados; lo demás no se usa.
struct Observed<'a> {
    tree: &'a Tree,
    tools: &'a FakeTools,
}

impl Effects for Observed<'_> {
    fn kernel_hostname(&self) -> Result<String, String> {
        Ok("debian".to_owned())
    }

    fn list_archive(&self, _archive: &Path) -> Result<Vec<String>, String> {
        Ok(Vec::new())
    }

    fn network(&self) -> Result<NetworkState, String> {
        let kernel = board_kernel();
        inventory::network_state(&Sources::new(&self.tree.0, &kernel).with_tools(self.tools))
    }

    fn recovery_problem(&self) -> Option<String> {
        Some(RECOVERY.to_owned())
    }

    fn tools(&self) -> &dyn Tools {
        self.tools
    }
}

/// Lo que dice `Observed` de la reversión de arranque: en un árbol de pruebas no está armada.
const RECOVERY: &str = "debtune-recover.service is not installed";

/// El plan de una receta con `network` en el árbol, con los gestores dados.
fn plan(tree: &Tree, tools: &FakeTools, network: &str) -> Plan {
    plan_with(tree, tools, &request(network)).unwrap_or_else(|e| panic!("plan: {e:?}"))
}

/// La petición de `plan` con la red `network`, sin más opciones.
fn request(network: &str) -> PlanRequest {
    PlanRequest {
        recipe: RecipeSource::Inline(format!("schema_version: 1\nnetwork:\n{network}")),
        resolve_drift: Vec::new(),
        keep_managed: false,
        confirm_within: None,
        network_edits: Vec::new(),
    }
}

fn plan_with(
    tree: &Tree,
    tools: &FakeTools,
    request: &PlanRequest,
) -> Result<Plan, app::ErrorResponse> {
    let root = Root::open(&tree.0, nix::unistd::geteuid()).unwrap_or_else(|e| panic!("{e}"));
    app::plan_at(&root, &Observed { tree, tools }, request)
}

/// Las causas del plan como `(código, mensaje)`.
fn causes(plan: &Plan) -> Vec<(Option<ErrorCode>, String)> {
    assert_eq!(plan.status, PlanStatus::Blocked, "{plan:?}");
    plan.blocked
        .iter()
        .map(|c| (c.code, c.message.clone()))
        .collect()
}

fn interface(id: &str, name: &str, backend: Option<&str>) -> String {
    let backend = backend.map_or(String::new(), |b| format!("      backend: {b}\n"));
    format!("    - id: {id}\n      match: {{name: {name}}}\n{backend}")
}

/// §2.7, en su orden: que exista, ambigüedad, expectativa, gestor que P3 escribe y `confirmed`.
#[test]
fn each_interface_gets_the_first_context_check_it_fails() {
    let tree = vm("plan-nd", &["ens3", "ens4"]);
    let nd = captured("nd");
    let got = causes(&plan(
        &tree,
        &nd,
        &format!(
            "  backend: systemd-networkd\n  interfaces:\n{}{}{}{}",
            interface("wan", "ens3", None),
            interface("lan", "ens4", Some("NetworkManager")),
            interface("ghost", "ens9", None),
            interface("board", "end0", Some("detect")),
        ),
    ));
    // wan pasa el contexto y no declara ningún campo: nada que planificar ni que bloquear.
    assert_eq!(
        got,
        vec![
            (
                Some(ErrorCode::Unsupported),
                "network interface lan (ens4): the recipe expects NetworkManager and its owner is \
                 systemd-networkd (confirmed): DebTune does not change the manager of an interface"
                    .to_owned()
            ),
            (
                Some(ErrorCode::InvalidRecipe),
                "network interface ghost (ens9): there is no such interface in /sys/class/net"
                    .to_owned()
            ),
            (
                Some(ErrorCode::Unsupported),
                "network interface board (end0): no manager configures it, and DebTune does not \
                 create a configuration of its own"
                    .to_owned()
            ),
        ]
    );
}

#[test]
fn ambiguous_netplan_and_inferred_owners_are_not_written() {
    let tree = vm("plan-cloud-nm", &["ens3", "ens4"]);
    tree.file(
        "/etc/netplan/50-cloud-init.yaml",
        "network:\n  version: 2\n  ethernets:\n    ens3:\n      dhcp4: true\n",
    );
    let got = causes(&plan(
        &tree,
        &captured("cl-nm"),
        &format!(
            "  interfaces:\n{}",
            interface("wan", "ens3", Some("netplan"))
        ),
    ));
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0].0, Some(ErrorCode::AmbiguousBackend), "{got:?}");
    assert!(got[0].1.contains("several managers claim it"), "{got:?}");

    let got = causes(&plan(
        &tree,
        &captured("cl"),
        &format!("  interfaces:\n{}", interface("wan", "ens3", None)),
    ));
    assert_eq!(got[0].0, Some(ErrorCode::Unsupported), "{got:?}");
    assert!(
        got[0]
            .1
            .contains("its owner is netplan (confirmed): only systemd-networkd and NetworkManager"),
        "{got:?}"
    );

    // Con networkd parado, su `.network` de `/etc` no se ve: sin señales. Un perfil de NM en
    // `/run` da solo `runtime`.
    let mut tools = captured("nm");
    tools.networkd = None;
    let profile = "/run/NetworkManager/system-connections/p3-ens3.nmconnection";
    let connections = tools.nm.as_ref().map(|(_, c)| c.clone());
    let connections = connections.unwrap_or_else(|| panic!("nm sin conexiones"));
    let connections = connections.map(|c| {
        c.replace(
            "/etc/NetworkManager/system-connections/p3-ens3.nmconnection",
            profile,
        )
    });
    if let Some((_, c)) = tools.nm.as_mut() {
        *c = connections;
    }
    let tree = vm("plan-nm-run", &["ens3", "ens4"]);
    let got = causes(&plan(
        &tree,
        &tools,
        &format!("  interfaces:\n{}", interface("wan", "ens3", None)),
    ));
    assert_eq!(
        got,
        vec![(
            Some(ErrorCode::Unsupported),
            "network interface wan (ens3): its owner is NetworkManager (inferred): writing needs \
             both its persisted configuration and the manager running"
                .to_owned()
        )]
    );
}

/// Si un detector de owner falla, las señales que faltan pueden cambiar el owner: ni la
/// expectativa, ni «sin gestor», ni `inferred`, ni que pase el contexto se pueden decir de ella, y
/// la causa lleva el aviso, sin código, como su capacidad `unknown`. Netplan e ifupdown
/// siguen sin escribirse.
#[test]
fn an_owner_that_cannot_be_known_blocks_without_a_code() {
    let tree = vm("plan-nd-failing", &["ens3", "ens4"]);
    tree.file(INTERFACES, "auto ens4\niface ens4 inet dhcp\n")
        .file("/run/network/ifstate.ens4", "ens4\n");
    let mut tools = captured("nd");
    tools.nm = Some((Err("nmcli: timeout".to_owned()), Ok(String::new())));
    let got = causes(&plan(
        &tree,
        &tools,
        &format!(
            "  interfaces:\n{}{}{}",
            interface("wan", "ens3", None),
            interface("board", "end0", Some("systemd-networkd")),
            interface("lan", "ens4", None),
        ),
    ));
    assert_eq!(got.len(), 3, "{got:?}");
    for (cause, start) in got.iter().zip([
        "network interface wan (ens3): its owner (systemd-networkd (confirmed)) cannot be known",
        "network interface board (end0): its owner (unknown) cannot be known",
    ]) {
        assert_eq!(cause.0, None, "{got:?}");
        assert!(cause.1.starts_with(start), "{got:?}");
        assert!(cause.1.contains("nmcli: timeout"), "{got:?}");
    }
    // ens4 está en ifupdown y en networkd a la vez: lo ambiguo sigue antes que el aviso.
    assert_eq!(got[2].0, Some(ErrorCode::AmbiguousBackend), "{got:?}");
}

/// ifupdown se detecta y no se escribe (D1), también si la receta lo espera; la expectativa va
/// antes que «sin gestor» y que `inferred`.
#[test]
fn ifupdown_and_the_order_of_the_checks() {
    let tree = vm("plan-nm-ifupdown", &["ens3", "ens4"]);
    tree.file(INTERFACES, "allow-hotplug ens4\niface ens4 inet dhcp\n")
        .file("/run/network/ifstate.ens4", "ens4\n");
    let got = causes(&plan(
        &tree,
        &captured("nm"),
        &format!(
            "  interfaces:\n{}{}",
            interface("lan", "ens4", Some("ifupdown")),
            interface("board", "end0", Some("NetworkManager")),
        ),
    ));
    assert_eq!(
        got,
        vec![
            (
                Some(ErrorCode::Unsupported),
                "network interface lan (ens4): its owner is ifupdown (confirmed): only \
                 systemd-networkd and NetworkManager can be written"
                    .to_owned()
            ),
            (
                Some(ErrorCode::Unsupported),
                "network interface board (end0): the recipe expects NetworkManager and its owner \
                 is unknown: DebTune does not change the manager of an interface"
                    .to_owned()
            ),
        ]
    );
}

/// Sin interfaces declaradas no hay nada de red que comprobar ni que bloquear.
#[test]
fn a_network_without_interfaces_plans_nothing() {
    let tree = vm("plan-no-interfaces", &["ens3"]);
    let got = plan(&tree, &captured("nd"), "  backend: NetworkManager\n");
    assert_eq!(got.status, PlanStatus::NoChanges, "{got:?}");
    assert!(got.blocked.is_empty(), "{got:?}");
}

/// La capacidad de cada interfaz de `inventory` y `status`, como pares `[interfaz, capacidad]`.
fn capabilities(tree: &Tree, tools: &FakeTools) -> (Value, Value) {
    let kernel = board_kernel();
    let sources = Sources::new(&tree.0, &kernel).with_tools(tools);
    let inventory = app::inventory(&sources).unwrap_or_else(|e| panic!("inventory: {e:?}"));
    let status = app::status(&sources).unwrap_or_else(|e| panic!("status: {e:?}"));
    let inventory = serde_json::to_value(inventory).unwrap_or_else(|e| panic!("{e}"));
    let status = serde_json::to_value(status).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        inventory["capabilities"], status["capabilities"],
        "inventory y status"
    );
    (inventory["capabilities"]["network"].clone(), status)
}

fn each(pairs: &[(&str, &str)]) -> Value {
    pairs
        .iter()
        .map(|(i, c)| json!({"interface": i, "capability": c}))
        .collect()
}

#[test]
fn each_interface_has_the_capability_of_its_owner() {
    let tree = vm("caps-nd", &["ens3", "ens4"]);
    let (got, status) = capabilities(&tree, &captured("nd"));
    assert_eq!(
        got,
        each(&[
            ("end0", "unsupported"),
            ("ens3", "read_only"),
            ("ens4", "read_only"),
            ("lo", "unsupported"),
        ])
    );
    assert_eq!(status["collection"]["status"], "complete", "{status}");

    let tree = vm("caps-cloud-nm", &["ens3", "ens4"]);
    tree.file(
        "/etc/netplan/50-cloud-init.yaml",
        "network:\n  version: 2\n  ethernets:\n    ens3:\n      dhcp4: true\n",
    );
    let (got, _) = capabilities(&tree, &captured("cl-nm"));
    assert_eq!(
        got[1],
        json!({"interface": "ens3", "capability": "ambiguous"})
    );
    let (got, _) = capabilities(&tree, &captured("cl"));
    assert_eq!(
        got[1],
        json!({"interface": "ens3", "capability": "unsupported"})
    );
}

/// Con un detector que falla, lo que no es ambiguo, Netplan ni ifupdown queda `unknown`, y
/// `status` dice por qué.
#[test]
fn a_failing_detector_leaves_the_capability_unknown() {
    let tree = vm("caps-failing", &["ens3", "ens4"]);
    let mut tools = captured("nd");
    tools.nm = Some((Err("nmcli: timeout".to_owned()), Ok(String::new())));
    let (got, status) = capabilities(&tree, &tools);
    assert_eq!(
        got,
        each(&[
            ("end0", "unknown"),
            ("ens3", "unknown"),
            ("ens4", "unknown"),
            ("lo", "unknown"),
        ])
    );
    assert_eq!(status["collection"]["status"], "partial", "{status}");
    let warnings = warnings(&status);
    assert!(
        warnings.iter().any(|w| w.contains("nmcli: timeout")),
        "{warnings:?}"
    );
}

/// Una interfaz cuyo nombre no es UTF-8 no tiene capacidad, y `status` lo avisa como `inventory`.
///
#[test]
fn an_interface_name_that_is_not_utf8_is_warned_in_status() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let tree = vm("caps-not-utf8", &["ens3"]);
    let odd = tree
        .at("/sys/class/net")
        .join(OsStr::from_bytes(b"eth\xff"));
    std::fs::create_dir(&odd).unwrap_or_else(|e| panic!("{}: {e}", odd.display()));
    let (got, status) = capabilities(&tree, &captured("nd"));
    assert_eq!(got.as_array().map(Vec::len), Some(3), "{got}");
    assert_eq!(status["collection"]["status"], "partial", "{status}");
    let warnings = warnings(&status);
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("whose name is not UTF-8")),
        "{warnings:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// P3-2b: el plan de red.

use debtune::app::{ChangeKind, Description, FieldId, Recovery, Value as FieldValue};
use debtune::model::{RiskLevel, RiskReason, TargetKind, TransactionState, Verification};
use debtune::state::{Change, FieldRecord, FieldResult, Previous, Store};

/// La VM `nd` con sus `.network` y su `/etc/resolv.conf`.
fn nd(name: &str) -> Tree {
    let tree = vm(name, &["ens3", "ens4"]);
    install(&tree, "nd");
    tree
}

/// La VM `nm` con sus keyfiles, `ens4` en ifupdown y su `/etc/resolv.conf`.
fn nm(name: &str) -> Tree {
    let tree = vm(name, &["ens3", "ens4"]);
    install(&tree, "nm");
    tree.file(INTERFACES, "allow-hotplug ens4\niface ens4 inet dhcp\n")
        .file("/run/network/ifstate.ens4", "ens4\n");
    tree
}

/// Deja `values` como lo último aplicado, con una transacción `committed`.
fn applied(tree: &Tree, values: &[(&str, FieldValue)]) {
    let values: Vec<(&str, Option<FieldValue>)> =
        values.iter().map(|(f, v)| (*f, Some(v.clone()))).collect();
    applied_or_unknown(tree, &values);
}

/// Como `applied`; con `None`, el campo queda en el índice con el valor desconocido.
fn applied_or_unknown(tree: &Tree, values: &[(&str, Option<FieldValue>)]) {
    let root = Root::open(&tree.0, nix::unistd::geteuid()).unwrap_or_else(|e| panic!("{e}"));
    let store = Store::open(&root).unwrap_or_else(|e| panic!("{e}"));
    let records = values
        .iter()
        .map(|(field, value)| FieldRecord {
            field: (*field).to_owned(),
            change: Change::Set,
            previous: Previous {
                persisted: None,
                effective: None,
                resolvable: None,
            },
            written: value.clone(),
            result: Some(FieldResult::Verified),
        })
        .collect();
    let mut tx = store
        .arm(TargetKind::Live, "plan", records, Vec::new())
        .and_then(|partial| partial.publish())
        .unwrap_or_else(|e| panic!("{e}"));
    store
        .transition(&mut tx, TransactionState::Committed)
        .unwrap_or_else(|e| panic!("{e}"));
    store
        .release_reserve(&tx.transaction_id)
        .unwrap_or_else(|e| panic!("{e}"));
}

fn text(s: &str) -> FieldValue {
    FieldValue::Text(s.to_owned())
}

fn list(items: &[&str]) -> FieldValue {
    FieldValue::List(items.iter().map(|s| (*s).to_owned()).collect())
}

/// Un cambio como `(ruta, tipo, antes, efectivo, después)`.
type Seen = (
    String,
    ChangeKind,
    Option<FieldValue>,
    Option<FieldValue>,
    Option<FieldValue>,
);

/// Los cambios del plan como `Seen`.
fn changes(plan: &Plan) -> Vec<Seen> {
    plan.changes
        .iter()
        .map(|c| {
            (
                c.id.to_string(),
                c.kind,
                c.before.clone(),
                c.before_effective.clone(),
                c.after.clone(),
            )
        })
        .collect()
}

/// Lo que ya está configurado se adopta, con su identidad, y el plan queda bloqueado hasta P3-3
/// con los cambios a la vista. Sin `set`, ni efecto, ni reactivación, ni riesgo.
#[test]
fn what_is_already_configured_is_adopted() {
    let tree = nd("p32b-adopt");
    let got = plan(
        &tree,
        &captured("nd"),
        "  interfaces:\n    - id: wan\n      match: {name: ens3}\n      ipv4: {method: dhcp, dhcp: \
         {accept_default_route: true, use_dns: true}}\n",
    );
    assert_eq!(
        changes(&got),
        vec![
            (
                "network.interfaces.wan.match.name".to_owned(),
                ChangeKind::Adopt,
                None,
                None,
                Some(text("ens3"))
            ),
            (
                "network.interfaces.wan.ipv4.method".to_owned(),
                ChangeKind::Adopt,
                Some(text("dhcp")),
                Some(text("dhcp")),
                Some(text("dhcp"))
            ),
            (
                "network.interfaces.wan.ipv4.dhcp.accept_default_route".to_owned(),
                ChangeKind::Adopt,
                Some(FieldValue::Bool(true)),
                None,
                Some(FieldValue::Bool(true))
            ),
            (
                "network.interfaces.wan.ipv4.dhcp.use_dns".to_owned(),
                ChangeKind::Adopt,
                Some(FieldValue::Bool(true)),
                None,
                Some(FieldValue::Bool(true))
            ),
        ]
    );
    // Solo adoptar no escribe ni arma nada: no necesita la reversión de arranque.
    assert_eq!(got.status, PlanStatus::Planned, "{:?}", got.blocked);
    assert!(
        got.effects.is_empty() && got.activation.is_empty(),
        "{got:?}"
    );
    assert_eq!(got.risk.level, RiskLevel::Low);
    assert_eq!(
        got.changes[1].owned_files,
        vec!["/etc/systemd/network/20-ens3.network".to_owned()]
    );
}

/// `status` lista los campos de red gestionados, con su transacción, y su deriva frente a lo
/// configurado, con el deseado de la receta del sistema (03, `managed` y `drift`).
#[test]
fn status_lists_the_managed_network_fields_and_their_drift() {
    let tree = nd("status-network");
    applied(
        &tree,
        &[
            ("network.interfaces.lan.match.name", text("ens3")),
            ("network.interfaces.lan.ipv4.method", text("dhcp")),
            (
                "network.interfaces.lan.ipv4.dhcp.accept_default_route",
                FieldValue::Bool(true),
            ),
        ],
    );
    let (_, status) = capabilities(&tree, &captured("nd"));
    let tx = status["last_transaction"]["transaction_id"].clone();
    assert!(tx.is_string(), "{status}");
    assert_eq!(
        status["managed"],
        json!([
            {"field": "network.interfaces.lan.ipv4.dhcp.accept_default_route", "value": true,
             "transaction_id": tx},
            {"field": "network.interfaces.lan.ipv4.method", "value": "dhcp", "transaction_id": tx},
            {"field": "network.interfaces.lan.match.name", "value": "ens3", "transaction_id": tx},
        ]),
        "{status}"
    );
    assert_eq!(status["drift"], json!([]), "{status}");

    // Cambiado por fuera: DHCP ya no le da la ruta por defecto.
    tree.file(
        "/etc/systemd/network/20-ens3.network",
        "[Match]\nName=ens3\n\n[Network]\nDHCP=ipv4\n\n[DHCPv4]\nUseGateway=no\nUseRoutes=no\n",
    )
    .file(
        "/etc/debtune/config.yaml",
        "schema_version: 1\n\nnetwork:\n  interfaces:\n    - id: lan\n      match: {name: ens3}\n      \
         ipv4: {method: dhcp, dhcp: {accept_default_route: true}}\n",
    );
    let (_, status) = capabilities(&tree, &captured("nd"));
    assert_eq!(
        status["drift"],
        json!([{
            "field": "network.interfaces.lan.ipv4.dhcp.accept_default_route",
            "desired": true,
            "last_applied": true,
            "current": false,
            "current_effective": null
        }]),
        "{status}"
    );
    assert_eq!(
        status["managed"].as_array().map(Vec::len),
        Some(3),
        "{status}"
    );
}

/// Una interfaz gestionada que no se puede leer: su deriva lleva el actual desconocido y el
/// motivo va en los avisos, como un campo de sistema que no se puede leer.
#[test]
fn status_warns_when_a_managed_interface_cannot_be_read() {
    let tree = nd("status-network-absent");
    applied(
        &tree,
        &[
            ("network.interfaces.lan.match.name", text("ens9")),
            ("network.interfaces.lan.ipv4.method", text("dhcp")),
        ],
    );
    let (_, status) = capabilities(&tree, &captured("nd"));
    assert_eq!(
        status["drift"],
        json!([{
            "field": "network.interfaces.lan.ipv4.method",
            "desired": null,
            "last_applied": "dhcp",
            "current": null,
            "current_effective": null
        }]),
        "{status}"
    );
    let warnings = warnings(&status);
    assert!(
        warnings.iter().any(|w| w
            .starts_with("the current values of network.interfaces.lan cannot be read: ")
            && w.contains("ens9")),
        "{warnings:?}"
    );
}

/// Lo que el plan no puede adoptar tampoco se compara en `status`: un `Problem` de la lectura deja
/// el actual desconocido, con el motivo.
#[test]
fn status_does_not_compare_a_field_the_plan_cannot_adopt() {
    let tree = nd("status-network-problem");
    applied(
        &tree,
        &[
            ("network.interfaces.lan.match.name", text("ens3")),
            (
                "network.interfaces.lan.ipv4.dhcp.accept_default_route",
                FieldValue::Bool(true),
            ),
        ],
    );
    tree.file(
        "/etc/systemd/network/20-ens3.network",
        "[Match]\nName=ens3\n\n[Network]\nDHCP=ipv4\n\n[DHCPv4]\nUseGateway=maybe\n",
    );
    let (_, status) = capabilities(&tree, &captured("nd"));
    assert_eq!(
        status["drift"],
        json!([{
            "field": "network.interfaces.lan.ipv4.dhcp.accept_default_route",
            "desired": null,
            "last_applied": true,
            "current": null,
            "current_effective": null
        }]),
        "{status}"
    );
    let warnings = warnings(&status);
    assert!(
        warnings.iter().any(|w| w.starts_with(
            "the current value of network.interfaces.lan.ipv4.dhcp.accept_default_route cannot \
             be read: "
        ) && w.contains("UseGateway=maybe")),
        "{warnings:?}"
    );
}

/// Sin `match.name` en el índice, la interfaz es la que la receta del sistema da a ese `id`, como
/// en el plan.
#[test]
fn status_binds_an_id_without_its_name_through_the_system_recipe() {
    let tree = nd("status-network-recipe-name");
    applied(
        &tree,
        &[("network.interfaces.lan.ipv4.method", text("dhcp"))],
    );
    tree.file(
        "/etc/debtune/config.yaml",
        "schema_version: 1\n\nnetwork:\n  interfaces:\n    - id: lan\n      match: {name: ens3}\n      \
         ipv4: {method: dhcp}\n",
    );
    let (_, status) = capabilities(&tree, &captured("nd"));
    assert_eq!(status["drift"], json!([]), "{status}");
    assert_eq!(
        status["managed"],
        json!([{
            "field": "network.interfaces.lan.ipv4.method",
            "value": "dhcp",
            "transaction_id": status["last_transaction"]["transaction_id"]
        }]),
        "{status}"
    );
}

/// Con `match.name` desconocido en el índice, la identidad no se sabe: `status` no toma el nombre
/// de la receta del sistema, como el plan.
#[test]
fn status_does_not_bind_an_id_whose_name_is_unknown() {
    let tree = nd("status-network-unknown-name");
    applied_or_unknown(
        &tree,
        &[
            ("network.interfaces.lan.match.name", None),
            ("network.interfaces.lan.ipv4.method", Some(text("dhcp"))),
        ],
    );
    tree.file(
        "/etc/debtune/config.yaml",
        "schema_version: 1\n\nnetwork:\n  interfaces:\n    - id: lan\n      match: {name: ens3}\n      \
         ipv4: {method: dhcp}\n",
    );
    let (_, status) = capabilities(&tree, &captured("nd"));
    assert_eq!(
        status["drift"],
        json!([{
            "field": "network.interfaces.lan.ipv4.method",
            "desired": "dhcp",
            "last_applied": "dhcp",
            "current": null,
            "current_effective": null
        }]),
        "{status}"
    );
    let warnings = warnings(&status);
    assert!(
        warnings.iter().any(|w| w
            == "the current values of network.interfaces.lan cannot be read: the name of its \
                interface is not known"),
        "{warnings:?}"
    );
}

/// Una ruta con opciones que la receta no gestiona a un destino que la receta del sistema declara
/// tampoco se compara, como en el plan, aunque no esté entre los destinos aplicados.
#[test]
fn status_does_not_compare_routes_with_options_to_a_desired_destination() {
    let tree = nd("status-network-route-options");
    applied(
        &tree,
        &[
            ("network.interfaces.lan.match.name", text("ens3")),
            ("network.interfaces.lan.routes", list(&[])),
        ],
    );
    tree.file(
        "/etc/systemd/network/20-ens3.network",
        "[Match]\nName=ens3\n\n[Network]\nDHCP=ipv4\n\n[Route]\nDestination=10.9.0.0/16\n\
         Gateway=10.0.2.2\nTable=100\n",
    )
    .file(
        "/etc/debtune/config.yaml",
        "schema_version: 1\n\nnetwork:\n  interfaces:\n    - id: lan\n      match: {name: ens3}\n      \
         ipv4: {method: dhcp}\n      routes: [{destination: 10.9.0.0/16, via: 10.0.2.2}]\n",
    );
    let (_, status) = capabilities(&tree, &captured("nd"));
    let drift = &status["drift"];
    assert_eq!(drift.as_array().map(Vec::len), Some(1), "{status}");
    assert_eq!(
        drift[0]["field"], "network.interfaces.lan.routes",
        "{status}"
    );
    assert_eq!(drift[0]["last_applied"], json!([]), "{status}");
    assert_eq!(drift[0]["current"], Value::Null, "{status}");
    let warnings = warnings(&status);
    assert!(
        warnings.iter().any(|w| w.starts_with(
            "the current value of network.interfaces.lan.routes cannot be read: the route to \
             10.9.0.0/16 has options"
        )),
        "{warnings:?}"
    );
}

/// Si la receta del sistema ata el `id` a otra interfaz, lo que pide no es de la interfaz que el
/// índice ata: `status` no lo compara con ella (el plan bloquea el cambio de identidad).
#[test]
fn status_ignores_what_the_recipe_wants_for_another_interface() {
    let tree = nd("status-network-other-interface");
    applied(
        &tree,
        &[
            ("network.interfaces.lan.match.name", text("ens3")),
            ("network.interfaces.lan.routes", list(&[])),
        ],
    );
    tree.file(
        "/etc/systemd/network/20-ens3.network",
        "[Match]\nName=ens3\n\n[Network]\nDHCP=ipv4\n\n[Route]\nDestination=10.9.0.0/16\n\
         Gateway=10.0.2.2\nTable=100\n",
    )
    .file(
        "/etc/debtune/config.yaml",
        "schema_version: 1\n\nnetwork:\n  interfaces:\n    - id: lan\n      match: {name: ens4}\n      \
         ipv4: {method: dhcp}\n      routes: [{destination: 10.9.0.0/16, via: 10.0.3.2}]\n",
    );
    let (_, status) = capabilities(&tree, &captured("nd"));
    assert_eq!(status["drift"], json!([]), "{status}");
    let warnings = warnings(&status);
    assert!(
        !warnings
            .iter()
            .any(|w| w.contains("network.interfaces.lan")),
        "{warnings:?}"
    );
}

/// Un perfil de Netplan se compara con el que NetworkManager tiene cargado en `/run`, sin cotejar
/// su YAML, y `status` lo dice.
#[test]
fn status_says_that_a_netplan_profile_is_compared_through_run() {
    let tree = rpi("status-rpi", &["ens3", "ens4"], true);
    applied(
        &tree,
        &[
            ("network.interfaces.lan.match.name", text("ens3")),
            ("network.interfaces.lan.ipv4.method", text("dhcp")),
        ],
    );
    let (_, status) = capabilities(&tree, &rpi_tools(&tree));
    assert_eq!(status["drift"], json!([]), "{status}");
    let warnings = warnings(&status);
    assert!(
        warnings.iter().any(|w| w
            .starts_with("network.interfaces.lan: its profile is kept by Netplan")
            && w.contains(RPI_RUN)),
        "{warnings:?}"
    );
}

/// La descripción de un fichero con `content` y el modo, el dueño y el grupo de `before`.
fn edited(before: &Description, content: &str) -> Description {
    let Description::File { mode, uid, gid, .. } = before else {
        panic!("no es un fichero: {before:?}");
    };
    Description::File {
        sha256: debtune::fsops::sha256_hex(content.as_bytes()),
        size: content.len() as u64,
        mode: *mode,
        uid: *uid,
        gid: *gid,
    }
}

/// `wan` (ens3) pasa a estática con su pasarela y `lan` (ens4) deja la ruta por defecto de DHCP.
const TO_STATIC: &str = "  interfaces:\n    - id: wan\n      match: {name: ens3}\n      ipv4: \
                         {method: static, addresses: [10.0.2.15/24], gateway: 10.0.2.2}\n    - \
                         id: lan\n      match: {name: ens4}\n      ipv4: {method: dhcp, dhcp: \
                         {accept_default_route: false}}\n";

/// Pasar a estática con su pasarela: los `set` con lo configurado, lo efectivo y lo deseado, cada
/// `.network` editado como `after` (plan de P3, §2.8), cómo se reactiva, los tres motivos de
/// riesgo (D14), las verificaciones de lo que cambia y los plazos de la reversión. La otra
/// interfaz deja de dar ruta por defecto, así que no hay dos.
#[test]
fn a_change_to_static_is_planned_with_its_effect_activation_and_risk() {
    let tree = nd("p32b-static");
    let got = plan(&tree, &captured("nd"), TO_STATIC);
    let got_changes = changes(&got);
    assert!(
        got_changes.contains(&(
            "network.interfaces.wan.ipv4.method".to_owned(),
            ChangeKind::Set,
            Some(text("dhcp")),
            Some(text("dhcp")),
            Some(text("static"))
        )),
        "{got_changes:?}"
    );
    assert!(got_changes.contains(&(
        "network.interfaces.wan.ipv4.addresses".to_owned(),
        ChangeKind::Set,
        Some(list(&[])),
        Some(list(&["10.0.2.15/24"])),
        Some(list(&["10.0.2.15/24"]))
    )));
    assert!(got_changes.contains(&(
        "network.interfaces.wan.ipv4.gateway".to_owned(),
        ChangeKind::Set,
        None,
        Some(text("10.0.2.2")),
        Some(text("10.0.2.2"))
    )));
    assert!(got_changes.contains(&(
        "network.interfaces.lan.ipv4.dhcp.accept_default_route".to_owned(),
        ChangeKind::Set,
        Some(FieldValue::Bool(true)),
        None,
        Some(FieldValue::Bool(false))
    )));
    // Lo bloquea `rollback_armed`: en un árbol de pruebas no están las unidades de la reversión
    // de arranque.
    assert_eq!(
        causes(&got),
        vec![(
            Some(ErrorCode::RollbackUnavailable),
            format!(
                "the network change cannot be rolled back after a reboot: {RECOVERY} (see the \
                 debtune-recover units)"
            ),
        )]
    );
    let objects: Vec<&str> = got.effects.iter().map(|e| e.object.as_str()).collect();
    assert_eq!(
        objects,
        [
            "/etc/systemd/network/20-ens3.network",
            "/etc/systemd/network/20-ens4.network"
        ]
    );
    assert!(matches!(
        got.effects[0].before,
        Description::File { size: 39, .. }
    ));
    assert_eq!(
        got.effects[0].after,
        Some(edited(
            &got.effects[0].before,
            "[Match]\nName=ens3\n\n[Network]\nDHCP=no\nAddress=10.0.2.15/24\nGateway=10.0.2.2\n"
        ))
    );
    assert_eq!(
        got.effects[1].after,
        Some(edited(
            &got.effects[1].before,
            "[Match]\nName=ens4\n\n[Network]\nDHCP=ipv4\n\n[DHCPv4]\nUseGateway=no\n\
             UseRoutes=no\n"
        ))
    );
    // Con resolved, el cambio de método también cambia los DNS de DHCP del enlace.
    assert_eq!(
        got.verification,
        [
            Verification::ConfiguredAddress,
            Verification::ConfiguredRoutes,
            Verification::ConfiguredDns,
            Verification::ManagementConnection
        ]
    );
    assert_eq!(
        got.recovery,
        Some(Recovery {
            apply_seconds: 60,
            confirm_seconds: 120
        })
    );
    assert_eq!(got.activation[0].interface, "ens3");
    assert_eq!(
        got.activation[0].steps,
        ["networkctl reload", "networkctl reconfigure ens3"]
    );
    assert_eq!(got.risk.level, RiskLevel::High);
    assert_eq!(
        got.risk.reasons,
        [
            RiskReason::ActiveManagementInterfaceWillChange,
            RiskReason::DefaultRouteWillChange,
            RiskReason::SystemDnsWillChange
        ]
    );
    assert!(
        got.changes
            .iter()
            .filter(|c| c.kind == ChangeKind::Set)
            .all(|c| c.reversibility == debtune::model::Reversibility::Conditional)
    );
}

/// 03 C2: no se crea una ruta por defecto si otra interfaz ya la tiene, aunque la receta no la
/// declare.
/// La propia interfaz cuenta: la que conserva su
/// fuente de ruta por defecto, el `Gateway=` que networkd deja al pasar a DHCP o una ruta a
/// `0.0.0.0/0` que la receta no gestiona, no acepta además la de DHCP.
#[test]
fn an_interface_does_not_take_the_dhcp_default_route_over_its_own() {
    let blocked_by_its_own = |got: &Plan| -> Vec<String> {
        got.blocked
            .iter()
            .filter(|c| c.message.contains("DHCP would give it a second one"))
            .map(|c| {
                format!(
                    "{:?} {:?} {}",
                    c.code,
                    c.field.as_ref().map(ToString::to_string),
                    c.message
                )
            })
            .collect()
    };
    // ens4 no da ruta por defecto: solo cuenta ens3.
    let lan = "    - id: lan\n      match: {name: ens4}\n      ipv4: {method: dhcp, dhcp: \
               {accept_default_route: false}}\n";
    let tree = nd("p35-own-default");
    let to_dhcp = |accept: &str| {
        format!(
            "  interfaces:\n    - id: wan\n      match: {{name: ens3}}\n      ipv4: {{method: \
             dhcp{accept}}}\n{lan}"
        )
    };

    // Estática con `Gateway=`, a DHCP aceptando su ruta: networkd conserva `Gateway=`.
    tree.file(
        "/etc/systemd/network/20-ens3.network",
        "[Match]\nName=ens3\n\n[Network]\nAddress=10.0.2.15/24\nGateway=10.0.2.2\n",
    );
    let got = plan(&tree, &captured("nd"), &to_dhcp(""));
    assert_eq!(
        blocked_by_its_own(&got),
        [
            "Some(InvalidRecipe) Some(\"network.interfaces.wan.ipv4.method\") network interface wan \
             (ens3): its \
             configuration keeps the gateway 10.0.2.2, and DHCP would give it a second one: \
             DebTune does not create a second default route; declare dhcp.accept_default_route: \
             false, or remove it by hand"
        ],
        "{:?}",
        got.blocked
    );
    // Rechazando la de DHCP, la suya es la única.
    let got = plan(
        &tree,
        &captured("nd"),
        &to_dhcp(", dhcp: {accept_default_route: false}"),
    );
    assert!(blocked_by_its_own(&got).is_empty(), "{:?}", got.blocked);

    // Con DHCP y `Gateway=`, rechazando la de DHCP: aceptarla daría dos.
    tree.file(
        "/etc/systemd/network/20-ens3.network",
        "[Match]\nName=ens3\n\n[Network]\nDHCP=ipv4\nGateway=10.0.2.2\n\n[DHCPv4]\n\
         UseGateway=no\nUseRoutes=no\n",
    );
    let got = plan(
        &tree,
        &captured("nd"),
        &to_dhcp(", dhcp: {accept_default_route: true}"),
    );
    assert_eq!(blocked_by_its_own(&got).len(), 1, "{:?}", got.blocked);
    assert!(
        blocked_by_its_own(&got)[0].starts_with(
            "Some(InvalidRecipe) Some(\"network.interfaces.wan.ipv4.dhcp.accept_default_route\")"
        ),
        "{:?}",
        got.blocked
    );

    // Una ruta a 0.0.0.0/0 en un [Route], que la receta no gestiona.
    tree.file(
        "/etc/systemd/network/20-ens3.network",
        "[Match]\nName=ens3\n\n[Network]\nAddress=10.0.2.15/24\n\n[Route]\nGateway=10.0.2.2\n",
    );
    let got = plan(&tree, &captured("nd"), &to_dhcp(""));
    assert!(
        blocked_by_its_own(&got)
            .iter()
            .any(|m| m.contains("keeps another form of default route")),
        "{:?}",
        got.blocked
    );

    // También con un prefijo que puede ser un 0 y no se lee (`/00`).
    tree.file(
        "/etc/systemd/network/20-ens3.network",
        "[Match]\nName=ens3\n\n[Network]\nAddress=10.0.2.15/24\n\n[Route]\n\
         Destination=0.0.0.0/00\nGateway=10.0.2.2\n",
    );
    let got = plan(&tree, &captured("nd"), &to_dhcp(""));
    assert!(
        blocked_by_its_own(&got)
            .iter()
            .any(|m| m.contains("keeps another form of default route")),
        "{:?}",
        got.blocked
    );

    // También por una pasarela IPv6: networkd la instala en la tabla IPv4 (VM `nd`, systemd
    // 257.13: `default via inet6 fe80::1`).
    tree.file(
        "/etc/systemd/network/20-ens3.network",
        "[Match]\nName=ens3\n\n[Network]\nAddress=10.0.2.15/24\n\n[Route]\n\
         Destination=0.0.0.0/0\nGateway=fe80::1\n",
    );
    let got = plan(&tree, &captured("nd"), &to_dhcp(""));
    assert!(
        blocked_by_its_own(&got)
            .iter()
            .any(|m| m.contains("keeps another form of default route, 0.0.0.0/0 ([Route])")),
        "{:?}",
        got.blocked
    );
    // Un `Gateway=` vacío de `[Network]` detrás la borra, como a todas las rutas declaradas hasta
    // ahí: no queda ruta por defecto (VM `nd`, systemd 257.13, 25-11-2026). Delante, no.
    tree.file(
        "/etc/systemd/network/20-ens3.network",
        "[Match]\nName=ens3\n\n[Network]\nAddress=10.0.2.15/24\n\n[Route]\n\
         Destination=0.0.0.0/0\nGateway=fe80::1\n\n[Network]\nGateway=\n",
    );
    let got = plan(&tree, &captured("nd"), &to_dhcp(""));
    assert!(blocked_by_its_own(&got).is_empty(), "{:?}", got.blocked);
    assert!(
        !got.blocked.iter().any(|c| c.message.contains("[Route]")),
        "{:?}",
        got.blocked
    );
    tree.file(
        "/etc/systemd/network/20-ens3.network",
        "[Match]\nName=ens3\n\n[Network]\nAddress=10.0.2.15/24\nGateway=\n\n[Route]\n\
         Destination=0.0.0.0/0\nGateway=fe80::1\n",
    );
    let got = plan(&tree, &captured("nd"), &to_dhcp(""));
    assert!(
        blocked_by_its_own(&got)
            .iter()
            .any(|m| m.contains("keeps another form of default route, 0.0.0.0/0 ([Route])")),
        "{:?}",
        got.blocked
    );

    // Un `[Route]` sin asignaciones no es ninguna ruta: networkd no la crea (VM `nd`, systemd
    // 257.13, 25-11-2026).
    tree.file(
        "/etc/systemd/network/20-ens3.network",
        "[Match]\nName=ens3\n\n[Network]\nAddress=10.0.2.15/24\n\n[Route]\n",
    );
    let got = plan(&tree, &captured("nd"), &to_dhcp(""));
    assert!(blocked_by_its_own(&got).is_empty(), "{:?}", got.blocked);

    // Sin destino, `Gateway=_ipv6ra` es la pasarela de los RA de IPv6: no es una ruta IPv4.
    tree.file(
        "/etc/systemd/network/20-ens3.network",
        "[Match]\nName=ens3\n\n[Network]\nAddress=10.0.2.15/24\n\n[Route]\nGateway=_ipv6ra\n",
    );
    let got = plan(&tree, &captured("nd"), &to_dhcp(""));
    assert!(blocked_by_its_own(&got).is_empty(), "{:?}", got.blocked);
    assert!(
        !got.blocked.iter().any(|c| c.message.contains("[Route]")),
        "{:?}",
        got.blocked
    );
    // Con `PreferredSource=` IPv4 es una ruta IPv4 por la pasarela de los RA.
    //
    tree.file(
        "/etc/systemd/network/20-ens3.network",
        "[Match]\nName=ens3\n\n[Network]\nAddress=10.0.2.15/24\n\n[Route]\n\
         PreferredSource=10.0.2.15\nGateway=_ipv6ra\n",
    );
    let got = plan(&tree, &captured("nd"), &to_dhcp(""));
    assert!(
        blocked_by_its_own(&got)
            .iter()
            .any(|m| m.contains("keeps another form of default route, 0.0.0.0/0 ([Route])")),
        "{:?}",
        got.blocked
    );

    // Varias `Gateway=`: el lector no deja ninguna como la pasarela, pero se quedan.
    //
    tree.file(
        "/etc/systemd/network/20-ens3.network",
        "[Match]\nName=ens3\n\n[Network]\nAddress=10.0.2.15/24\nGateway=10.0.2.2\n\
         Gateway=10.0.2.3\n",
    );
    let got = plan(&tree, &captured("nd"), &to_dhcp(""));
    assert!(
        blocked_by_its_own(&got).iter().any(|m| m
            .contains("keeps another form of default route, 0.0.0.0/0 via 10.0.2.2 (Gateway=)")),
        "{:?}",
        got.blocked
    );

    // `DefaultRouteOnDevice=` vale con su última asignación: `no` no deja ninguna.
    //
    tree.file(
        "/etc/systemd/network/20-ens3.network",
        "[Match]\nName=ens3\n\n[Network]\nAddress=10.0.2.15/24\nDefaultRouteOnDevice=yes\n\
         DefaultRouteOnDevice=no\n",
    );
    let got = plan(&tree, &captured("nd"), &to_dhcp(""));
    assert!(blocked_by_its_own(&got).is_empty(), "{:?}", got.blocked);
}

#[test]
fn a_second_default_route_is_not_created() {
    let tree = nd("p32b-second-default");
    let got = plan(
        &tree,
        &captured("nd"),
        "  interfaces:\n    - id: wan\n      match: {name: ens3}\n      ipv4: {method: static, \
         addresses: [10.0.2.15/24], gateway: 10.0.2.2}\n",
    );
    let found: Vec<_> = got
        .blocked
        .iter()
        .filter(|c| c.code == Some(ErrorCode::InvalidRecipe))
        .collect();
    assert_eq!(found.len(), 1, "{:?}", got.blocked);
    assert_eq!(
        found[0].field,
        Some(FieldId::parse("network.interfaces.wan.ipv4.gateway").unwrap_or_else(|| panic!()))
    );
    assert!(
        found[0]
            .message
            .contains("ens4 already has a default route (the running default route via 10.0.3.2)"),
        "{found:?}"
    );
    // Bloqueada, su fichero se muestra sin `after` (plan de P3, §2.8).
    assert_eq!(got.effects.len(), 1, "{:?}", got.effects);
    assert_eq!(got.effects[0].after, None);
    // Declarada con `accept_default_route: false`, ens4 conserva su `Gateway=` si lo tiene: no
    // basta.
    tree.file(
        "/etc/systemd/network/20-ens4.network",
        "[Match]\nName=ens4\n\n[Network]\nDHCP=ipv4\nGateway=10.0.3.2\n",
    );
    let got = plan(
        &tree,
        &captured("nd"),
        "  interfaces:\n    - id: wan\n      match: {name: ens3}\n      ipv4: {method: static, \
         addresses: [10.0.2.15/24], gateway: 10.0.2.2}\n    - id: lan\n      match: {name: \
         ens4}\n      ipv4: {method: dhcp, dhcp: {accept_default_route: false}}\n",
    );
    assert!(
        got.blocked.iter().any(|c| c
            .message
            .contains("ens4 already has a default route (the gateway 10.0.3.2)")),
        "{:?}",
        got.blocked
    );
}

/// Con NetworkManager, el keyfile editado en los dos sentidos del método (plan de P3, §2.9): a
/// estática con una ruta, y de vuelta a DHCP sin ruta por defecto, que quita las direcciones y la
/// pasarela (NM no carga una pasarela sin direcciones, P3-4a). Lo ajeno queda, el plan no dice que
/// el editor no reproduzca lo pedido, y solo lo bloquea `rollback_armed`, que en un árbol de pruebas
/// no tiene las unidades (P3-4b quitó el bloqueo de NetworkManager).
#[test]
fn network_manager_keyfiles_are_edited_both_ways() {
    let tree = nm("p34a-nm-method");
    let profile = "/etc/NetworkManager/system-connections/p3-ens3.nmconnection";
    let path = tree.0.join(profile.trim_start_matches('/'));
    let original = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{e}"));
    let only_these = |got: &Plan| {
        assert_eq!(
            causes(got),
            vec![(
                Some(ErrorCode::RollbackUnavailable),
                format!(
                    "the network change cannot be rolled back after a reboot: {RECOVERY} (see \
                     the debtune-recover units)"
                ),
            )]
        );
    };

    let got = plan(
        &tree,
        &captured("nm"),
        "  interfaces:\n    - id: wan\n      match: {name: ens3}\n      ipv4: {method: static, \
         addresses: [10.0.2.15/24]}\n      routes:\n        - {destination: 10.9.0.0/16, via: \
         10.0.2.254, metric: 50}\n",
    );
    only_these(&got);
    assert_eq!(got.effects[0].object, profile);
    assert_eq!(
        got.effects[0].after,
        Some(edited(
            &got.effects[0].before,
            &original.replace(
                "[ipv4]\nmethod=auto\n",
                "[ipv4]\nmethod=manual\naddress1=10.0.2.15/24\n\
                 route1=10.9.0.0/16,10.0.2.254,50\n"
            )
        ))
    );

    let manual = original.replace(
        "[ipv4]\nmethod=auto\n",
        "[ipv4]\nmethod=manual\naddress1=10.0.2.15/24,10.0.2.2\ngateway=10.0.2.2\n\
         route1=10.9.0.0/16,10.0.2.254,50\n",
    );
    std::fs::write(&path, &manual).unwrap_or_else(|e| panic!("{e}"));
    let got = plan(
        &tree,
        &captured("nm"),
        "  interfaces:\n    - id: wan\n      match: {name: ens3}\n      ipv4: {method: dhcp, dhcp: \
         {accept_default_route: false}}\n",
    );
    only_these(&got);
    assert_eq!(
        got.effects[0].after,
        Some(edited(
            &got.effects[0].before,
            &original.replace(
                "[ipv4]\nmethod=auto\n",
                "[ipv4]\nmethod=auto\nroute1=10.9.0.0/16,10.0.2.254,50\nnever-default=true\n"
            )
        ))
    );
}

/// Con NetworkManager en las dos NIC, la ruta por defecto pasa de `ens3`, estática con pasarela,
/// a `ens4`. `ens3` pasa a DHCP sin ruta por defecto: su editor quita la pasarela, así que ni su
/// configuración ni la ruta estática que corre por esa pasarela cuentan como una segunda fuente, y
/// el traslado no se bloquea.
#[test]
fn network_manager_moves_the_default_route() {
    let tree = vm("p34a-nm-move", &["ens3", "ens4"]);
    install(&tree, "nm");
    let dir = "/etc/NetworkManager/system-connections";
    let edit = |file: &str, from: &str, to: &str| {
        let path = tree
            .0
            .join(format!("{}/{file}", dir.trim_start_matches('/')));
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{e}"));
        assert!(text.contains(from), "{file}: {text}");
        std::fs::write(&path, text.replace(from, to)).unwrap_or_else(|e| panic!("{e}"));
    };
    edit(
        "p3-ens3.nmconnection",
        "[ipv4]\nmethod=auto\n",
        "[ipv4]\nmethod=manual\naddress1=10.0.2.15/24\ngateway=10.0.2.2\n",
    );
    edit(
        "p3-ens4.nmconnection",
        "[ipv4]\nmethod=auto\n",
        "[ipv4]\nmethod=auto\nnever-default=true\n",
    );
    let mut tools = captured("nm");
    let (_, connections) = tools.nm.take().unwrap_or_else(|| panic!("nm"));
    tools.nm = Some((
        Ok("ens3:connected:2ea1bcd4-9ecf-489a-87f3-d59bd178bb75\n\
            lo:connected (externally):bde24957-8d71-4ae8-9d64-3586203e868b\n\
            ens4:connected:72a98199-52df-478f-b8a9-ea80303e0dcb\n"
            .to_owned()),
        connections,
    ));
    tools.ip.1 = Ok(r#"[{"dst":"default","gateway":"10.0.2.2","dev":"ens3","protocol":"static","metric":100,"flags":[]},{"dst":"10.0.2.0/24","dev":"ens3","protocol":"kernel","scope":"link","prefsrc":"10.0.2.15","metric":100,"flags":[]},{"dst":"10.0.3.0/24","dev":"ens4","protocol":"kernel","scope":"link","prefsrc":"10.0.3.15","metric":101,"flags":[]}]"#.to_owned());
    let got = plan(
        &tree,
        &tools,
        "  interfaces:\n    - id: wan\n      match: {name: ens3}\n      ipv4: {method: dhcp, dhcp: \
         {accept_default_route: false}}\n    - id: lan\n      match: {name: ens4}\n      ipv4: \
         {method: dhcp, dhcp: {accept_default_route: true}}\n",
    );
    let got_causes = causes(&got);
    assert!(
        got_causes
            .iter()
            .all(|(code, _)| matches!(code, Some(ErrorCode::RollbackUnavailable))),
        "{got_causes:?}"
    );
    assert_eq!(got.effects.len(), 2, "{:?}", got.effects);

    // Con dos rutas estáticas por esa pasarela, una es ajena: cuenta, y el traslado se bloquea.
    //
    tools.ip.1 = Ok(r#"[{"dst":"default","gateway":"10.0.2.2","dev":"ens3","protocol":"static","metric":100,"flags":[]},{"dst":"default","gateway":"10.0.2.2","dev":"ens3","protocol":"static","metric":999,"flags":[]},{"dst":"10.0.2.0/24","dev":"ens3","protocol":"kernel","scope":"link","prefsrc":"10.0.2.15","metric":100,"flags":[]},{"dst":"10.0.3.0/24","dev":"ens4","protocol":"kernel","scope":"link","prefsrc":"10.0.3.15","metric":101,"flags":[]}]"#.to_owned());
    let got = plan(
        &tree,
        &tools,
        "  interfaces:\n    - id: wan\n      match: {name: ens3}\n      ipv4: {method: dhcp, dhcp: \
         {accept_default_route: false}}\n    - id: lan\n      match: {name: ens4}\n      ipv4: \
         {method: dhcp, dhcp: {accept_default_route: true}}\n",
    );
    assert!(
        causes(&got)
            .iter()
            .any(|(code, message)| *code == Some(ErrorCode::InvalidRecipe)
                && message.contains("ens3 already has a default route")),
        "{:?}",
        got.blocked
    );
}

/// Un perfil de NetworkManager con `never-default=true` no prueba lo que NetworkManager tiene
/// aplicado, que no se lee: cuenta como posible fuente de ruta por defecto, corra o no la de DHCP,
/// declarado o no y con cualquier método. Uno que acepta la ruta y que el plan cambia se reactiva
/// primero y comprueba que la deja: el traslado vale.
#[test]
fn a_never_default_profile_is_not_ruled_out_as_a_default_route() {
    let tree = vm("never-default-source", &["ens3", "ens4"]);
    install(&tree, "nm");
    let edit = |file: &str, from: &str, to: &str| {
        let path = tree
            .0
            .join(format!("etc/NetworkManager/system-connections/{file}"));
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{e}"));
        assert!(text.contains(from), "{file}: {text}");
        std::fs::write(&path, text.replace(from, to)).unwrap_or_else(|e| panic!("{e}"));
    };
    let (accepts, refuses, manual) = (
        "[ipv4]\nmethod=auto\n",
        "[ipv4]\nmethod=auto\nnever-default=true\n",
        "[ipv4]\nmethod=manual\naddress1=10.0.2.15/24\nnever-default=true\n",
    );
    edit("p3-ens3.nmconnection", accepts, refuses);
    edit("p3-ens4.nmconnection", accepts, refuses);
    let mut tools = captured("nm");
    let (_, connections) = tools.nm.take().unwrap_or_else(|| panic!("nm"));
    tools.nm = Some((
        Ok("ens3:connected:2ea1bcd4-9ecf-489a-87f3-d59bd178bb75\n\
            lo:connected (externally):bde24957-8d71-4ae8-9d64-3586203e868b\n\
            ens4:connected:72a98199-52df-478f-b8a9-ea80303e0dcb\n"
            .to_owned()),
        connections,
    ));
    let both = "  interfaces:\n    - id: wan\n      match: {name: ens3}\n      ipv4: \
                {method: dhcp, dhcp: {accept_default_route: false}}\n    - id: lan\n      \
                match: {name: ens4}\n      ipv4: {method: dhcp, dhcp: \
                {accept_default_route: true}}\n";
    let lan_only = "  interfaces:\n    - id: lan\n      match: {name: ens4}\n      ipv4: \
                    {method: dhcp, dhcp: {accept_default_route: true}}\n";
    let not_ruled_out = |got: &Plan| {
        assert!(
            second_default(got).iter().any(|m| m.contains(
                "ens3 already has a default route (a default route this build cannot rule out"
            )),
            "{:?}",
            got.blocked
        );
    };
    // Con la de DHCP de `ens3` corriendo, aunque su perfil ya diga `never-default=true`.
    tools.ip.1 = routes_of("nm", "ens4", None);
    not_ruled_out(&plan(&tree, &tools, both));
    // Sin ruta que corra por `ens3`: lo aplicado puede aceptar aún la de DHCP.
    tools.ip.1 = routes_of("nm", "ens3", None);
    not_ruled_out(&plan(&tree, &tools, both));
    // Con `method=manual` en el fichero y sin declarar.
    edit("p3-ens3.nmconnection", refuses, manual);
    not_ruled_out(&plan(&tree, &tools, lan_only));
    // `ens3` acepta la ruta y el plan se la quita: tanda `loses_default`.
    edit("p3-ens3.nmconnection", manual, accepts);
    tools.ip.1 = routes_of("nm", "ens4", None);
    let got = plan(&tree, &tools, both);
    assert!(second_default(&got).is_empty(), "{:?}", got.blocked);
}

/// NetworkManager no entrega a systemd-resolved ningún DNS de un perfil con `never-default=true`
/// y sin dominios, de búsqueda ni de encaminamiento, tampoco el de DHCP (VMs `rpi` y `nm`, 1.52.1,
/// y la `eth0` de la Pi, 3-12-2026). Un plan que deja así un perfil que no lo estaba lo avisa; con
/// un dominio de búsqueda, no.
#[test]
fn a_profile_left_without_dns_domains_warns_that_its_link_loses_the_dns() {
    let tree = vm("never-default-dns", &["ens3", "ens4"]);
    install(&tree, "nm");
    let mut tools = captured("nm");
    let (_, connections) = tools.nm.take().unwrap_or_else(|| panic!("nm"));
    tools.nm = Some((
        Ok("ens3:connected:2ea1bcd4-9ecf-489a-87f3-d59bd178bb75\n\
            lo:connected (externally):bde24957-8d71-4ae8-9d64-3586203e868b\n\
            ens4:connected:72a98199-52df-478f-b8a9-ea80303e0dcb\n"
            .to_owned()),
        connections,
    ));
    tools.ip.1 = routes_of("nm", "ens4", None);
    let warned = |got: &Plan| got.warnings.contains(&loses_dns("wan", "ens3"));
    let got = plan(&tree, &tools, NO_DEFAULT);
    assert!(warned(&got), "{:?} {:?}", got.warnings, got.blocked);
    // Si NetworkManager no entrega su DNS a resolved, el plan no le quita nada.
    let mut other = captured("nm");
    other.nm = tools.nm.clone();
    other.ip.1 = tools.ip.1.clone();
    other.dns_mode = Ok(r#"{"type":"s","data":"default"}"#.to_owned());
    let got = plan(&tree, &other, NO_DEFAULT);
    assert!(!warned(&got), "{:?}", got.warnings);
    replace_in(
        &tree,
        "/etc/NetworkManager/system-connections/p3-ens3.nmconnection",
        "[ipv4]\nmethod=auto\n",
        "[ipv4]\nmethod=auto\ndns-search=example.org;\n",
    );
    let got = plan(&tree, &tools, NO_DEFAULT);
    assert!(!warned(&got), "{:?}", got.warnings);
    assert_eq!(causes(&got), vec![rollback_unavailable()]);
}

/// En un Debian con NetworkManager, ifupdown se queda con `lo` (`lo=lo` en `/run/network/ifstate`,
/// sin estrofa): el loopback solo cuenta por la ruta por defecto que corre por él, no por esa
/// configuración, y pasar la ruta por defecto de `ens4` a `ens3` no se bloquea (P3-4b,
/// `p34b.lo-ifupdown`). Una interfaz que no es el loopback con esa configuración sí cuenta.
#[test]
fn the_loopback_of_ifupdown_is_not_a_default_route() {
    let tree = vm("p34b-lo", &["ens3", "ens4"]);
    install(&tree, "nm");
    tree.file("/sys/class/net/lo/address", "00:00:00:00:00:00\n")
        .file("/sys/class/net/lo/operstate", "unknown\n")
        .file("/sys/class/net/lo/type", "772\n")
        .file("/sys/class/net/lo/uevent", "INTERFACE=lo\nIFINDEX=1\n")
        .file(INTERFACES, "source /etc/network/interfaces.d/*\n")
        .file("/run/network/ifstate", "lo=lo\n")
        .file("/run/network/ifstate.lo", "lo\n");
    let path = tree
        .0
        .join("etc/NetworkManager/system-connections/p3-ens3.nmconnection");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{e}"));
    std::fs::write(
        &path,
        text.replace(
            "[ipv4]\nmethod=auto\n",
            "[ipv4]\nmethod=auto\nnever-default=true\n",
        ),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let mut tools = captured("nm");
    let (_, connections) = tools.nm.take().unwrap_or_else(|| panic!("nm"));
    tools.nm = Some((
        Ok("ens3:connected:2ea1bcd4-9ecf-489a-87f3-d59bd178bb75\n\
            lo:connected (externally):bde24957-8d71-4ae8-9d64-3586203e868b\n\
            ens4:connected:72a98199-52df-478f-b8a9-ea80303e0dcb\n"
            .to_owned()),
        connections,
    ));
    // `ens3` no acepta la ruta por defecto de DHCP: solo corre la de `ens4`.
    tools.ip.1 = routes_of("nm", "ens3", None);
    let recipe = "  interfaces:\n    - id: wan\n      match: {name: ens3}\n      ipv4: {method: dhcp, dhcp: \
                  {accept_default_route: true}}\n    - id: lan\n      match: {name: ens4}\n      ipv4: \
                  {method: dhcp, dhcp: {accept_default_route: false}}\n";
    let got = plan(&tree, &tools, recipe);
    assert!(second_default(&got).is_empty(), "{:?}", got.blocked);
    // Sin el tipo de loopback, la misma configuración de ifupdown sí bloquea.
    tree.file("/sys/class/net/lo/type", "1\n");
    let got = plan(&tree, &tools, recipe);
    assert!(
        second_default(&got)
            .iter()
            .any(|m| m.contains("lo already has a default route")),
        "{:?}",
        got.blocked
    );
}

/// NetworkManager: su keyfile, el DNS con resolved y su reactivación con `nmcli`. Con NM
/// entregando su DNS a otro sitio, el DNS queda en `read_only` (D8).
#[test]
fn network_manager_profiles_and_the_resolver() {
    let tree = nm("p32b-nm");
    let recipe = "  interfaces:\n    - id: wan\n      match: {name: ens3}\n      dns: {method: \
                  static, servers: [192.0.2.53]}\n";
    let got = plan(&tree, &captured("nm"), recipe);
    let got_changes = changes(&got);
    assert!(got_changes.contains(&(
        "network.interfaces.wan.dns.servers".to_owned(),
        ChangeKind::Set,
        Some(list(&[])),
        Some(list(&["10.0.2.3"])),
        Some(list(&["192.0.2.53"]))
    )));
    let profile = "/etc/NetworkManager/system-connections/p3-ens3.nmconnection";
    // `LoadConnections` dice si NM rechazó el fichero; `nmcli connection load` no (P3-4a).
    assert_eq!(
        got.activation[0].steps,
        [
            format!(
                "busctl call org.freedesktop.NetworkManager \
                 /org/freedesktop/NetworkManager/Settings org.freedesktop.NetworkManager.Settings \
                 LoadConnections as 1 {profile}"
            ),
            "nmcli -w 0 connection up uuid 2ea1bcd4-9ecf-489a-87f3-d59bd178bb75 ifname ens3"
                .to_owned()
        ]
    );
    assert_eq!(got.risk.reasons, [RiskReason::SystemDnsWillChange]);
    // El keyfile editado va en el plan con su `after`; solo lo bloquea `rollback_armed` (plan de
    // P3, §2.9).
    assert_eq!(
        causes(&got),
        vec![(
            Some(ErrorCode::RollbackUnavailable),
            format!(
                "the network change cannot be rolled back after a reboot: {RECOVERY} (see the \
                 debtune-recover units)"
            ),
        )]
    );
    assert_eq!(got.effects[0].object, profile);
    let text = std::fs::read_to_string(tree.0.join(profile.trim_start_matches('/')))
        .unwrap_or_else(|e| panic!("{e}"))
        .replace(
            "[ipv4]\nmethod=auto\n",
            "[ipv4]\nmethod=auto\ndns=192.0.2.53;\n",
        );
    assert_eq!(
        got.effects[0].after,
        Some(edited(&got.effects[0].before, &text))
    );
    assert_eq!(
        got.verification,
        [
            Verification::ConfiguredDns,
            Verification::ManagementConnection
        ]
    );

    let mut tools = captured("nm");
    tools.dns_mode = Ok(r#"{"type":"s","data":"default"}"#.to_owned());
    let got = plan(&tree, &tools, recipe);
    let read_only: Vec<_> = got
        .blocked
        .iter()
        .filter(|c| c.message.contains("is read_only here"))
        .collect();
    assert_eq!(
        read_only.len(),
        2,
        "dns.method y dns.servers: {:?}",
        got.blocked
    );
    assert!(
        read_only[0]
            .message
            .contains("NetworkManager hands its DNS to default")
    );
    assert_eq!(read_only[0].code, Some(ErrorCode::Unsupported));
}

/// Sin root, el keyfile (0600) no se lee: el plan pide root.
#[test]
fn an_unreadable_profile_needs_root() {
    use std::os::unix::fs::PermissionsExt;
    let tree = nm("p32b-nm-0600");
    let profile = tree.at("/etc/NetworkManager/system-connections/p3-ens3.nmconnection");
    std::fs::set_permissions(&profile, std::fs::Permissions::from_mode(0o000))
        .unwrap_or_else(|e| panic!("{e}"));
    let got = plan(
        &tree,
        &captured("nm"),
        "  interfaces:\n    - id: wan\n      match: {name: ens3}\n      ipv4: {method: dhcp}\n",
    );
    std::fs::set_permissions(&profile, std::fs::Permissions::from_mode(0o600))
        .unwrap_or_else(|e| panic!("{e}"));
    let got = causes(&got);
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0].0, Some(ErrorCode::PrivilegeRequired), "{got:?}");
    assert!(got[0].1.contains("can only be read as root"), "{got:?}");
}

/// D9: el perfil del instalador netinst no está ligado a la interfaz y no se adopta.
#[test]
fn the_netinst_profile_is_not_adopted() {
    let tree = vm("p32b-netinst-nm", &["ens3"]);
    install(&tree, "ni-nm");
    let got = plan(
        &tree,
        &captured("ni-nm"),
        "  interfaces:\n    - id: wan\n      match: {name: ens3}\n      ipv4: {method: dhcp}\n",
    );
    let got = causes(&got);
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0].0, Some(ErrorCode::Unsupported), "{got:?}");
    assert!(
        got[0]
            .1
            .contains("ipv4.method cannot be adopted: the profile is not bound to this interface"),
        "{got:?}"
    );
}

/// Un `.network` cuyo `[Match]` abarca más interfaces no se adopta, campo a campo.
#[test]
fn a_broad_match_is_not_adopted() {
    let tree = nd("p32b-broad-match");
    tree.file(
        "/etc/systemd/network/20-ens3.network",
        "[Match]\nName=ens*\n\n[Network]\nDHCP=ipv4\n",
    );
    let got = plan(
        &tree,
        &captured("nd"),
        "  interfaces:\n    - id: wan\n      match: {name: ens3}\n      ipv4: {method: dhcp}\n",
    );
    let got = causes(&got);
    assert_eq!(got.len(), 1, "{got:?}");
    assert!(
        got[0].1.contains("its [Match] is not just Name=ens3"),
        "{got:?}"
    );
}

/// Con lo aplicado igual a lo configurado: `no_changes`. Si lo configurado cambió fuera de
/// DebTune: deriva, que bloquea hasta resolverla con `--resolve-drift`.
#[test]
fn no_changes_and_drift_against_the_index() {
    let tree = nd("p32b-index");
    let recipe = "  interfaces:\n    - id: wan\n      match: {name: ens3}\n      ipv4: {method: \
                  dhcp}\n";
    applied(
        &tree,
        &[
            ("network.interfaces.wan.match.name", text("ens3")),
            ("network.interfaces.wan.ipv4.method", text("dhcp")),
        ],
    );
    let got = plan(&tree, &captured("nd"), recipe);
    assert_eq!(got.status, PlanStatus::NoChanges, "{got:?}");

    tree.file(
        "/etc/systemd/network/20-ens3.network",
        "[Match]\nName=ens3\n\n[Network]\nAddress=10.0.2.15/24\n",
    );
    let got = plan(&tree, &captured("nd"), recipe);
    let drift = got.drift.clone().unwrap_or_default();
    assert_eq!(drift.len(), 1, "{got:?}");
    assert_eq!(drift[0].current, Some(text("static")));
    assert!(
        got.blocked
            .iter()
            .any(|c| c.code == Some(ErrorCode::DriftConflict)),
        "{:?}",
        got.blocked
    );
    let root = Root::open(&tree.0, nix::unistd::geteuid()).unwrap_or_else(|e| panic!("{e}"));
    let request = PlanRequest {
        recipe: RecipeSource::Inline(format!("schema_version: 1\nnetwork:\n{recipe}")),
        resolve_drift: vec!["network.interfaces.wan.ipv4.method".to_owned()],
        keep_managed: false,
        confirm_within: None,
        network_edits: Vec::new(),
    };
    let resolved = app::plan_at(
        &root,
        &Observed {
            tree: &tree,
            tools: &captured("nd"),
        },
        &request,
    )
    .unwrap_or_else(|e| panic!("{e:?}"));
    assert!(
        !resolved
            .blocked
            .iter()
            .any(|c| c.code == Some(ErrorCode::DriftConflict)),
        "{:?}",
        resolved.blocked
    );
    assert!(
        changes(&resolved)
            .iter()
            .any(|c| c.0 == "network.interfaces.wan.ipv4.method" && c.1 == ChangeKind::Set)
    );
}

/// Un `id` aplicado a una interfaz no pasa a otra aunque los valores coincidan; un campo de red gestionado que la receta deja de declarar deja de gestionarse.
///
#[test]
fn the_identity_of_an_id_and_unmanaging() {
    let tree = nd("p32b-identity");
    applied(
        &tree,
        &[
            ("network.interfaces.wan.match.name", text("ens4")),
            ("network.interfaces.wan.ipv4.method", text("dhcp")),
            ("network.interfaces.old.ipv4.method", text("dhcp")),
        ],
    );
    let got = plan(
        &tree,
        &captured("nd"),
        "  interfaces:\n    - id: wan\n      match: {name: ens3}\n      ipv4: {method: dhcp}\n",
    );
    assert!(
        got.blocked.iter().any(|c| c
            .message
            .contains("the id wan was applied to ens4: another interface needs another id")),
        "{:?}",
        got.blocked
    );
    assert!(
        changes(&got)
            .iter()
            .any(|c| c.0 == "network.interfaces.old.ipv4.method" && c.1 == ChangeKind::Unmanage),
        "{got:?}"
    );
}

/// D15: `routes` va por destino; las rutas a otros destinos no cuentan, y dejar un destino lo
/// registra con un `adopt` sin tocar su ruta.
#[test]
fn routes_are_managed_by_destination() {
    let tree = nd("p32b-routes");
    tree.file(
        "/etc/systemd/network/20-ens3.network",
        "[Match]\nName=ens3\n\n[Network]\nAddress=10.0.2.15/24\n\n[Route]\nDestination=10.0.0.0/8\n\
         Gateway=10.0.2.254\nMetric=100\n\n[Route]\nDestination=172.16.0.0/12\nGateway=10.0.2.253\n",
    );
    let recipe = "  interfaces:\n    - id: wan\n      match: {name: ens3}\n      ipv4: {method: \
                  static, addresses: [10.0.2.15/24]}\n      routes: [{destination: 10.0.0.0/8, \
                  via: 10.0.2.254, metric: 100}]\n";
    let got = plan(&tree, &captured("nd"), recipe);
    let routes: Vec<_> = changes(&got)
        .into_iter()
        .filter(|c| c.0 == "network.interfaces.wan.routes")
        .collect();
    assert_eq!(
        routes,
        [(
            "network.interfaces.wan.routes".to_owned(),
            ChangeKind::Adopt,
            Some(list(&["10.0.0.0/8 via 10.0.2.254 metric 100"])),
            Some(list(&[])),
            Some(list(&["10.0.0.0/8 via 10.0.2.254 metric 100"]))
        )]
    );
    applied(
        &tree,
        &[
            ("network.interfaces.wan.match.name", text("ens3")),
            ("network.interfaces.wan.ipv4.method", text("static")),
            (
                "network.interfaces.wan.ipv4.addresses",
                list(&["10.0.2.15/24"]),
            ),
            (
                "network.interfaces.wan.routes",
                list(&[
                    "10.0.0.0/8 via 10.0.2.254 metric 100",
                    "172.16.0.0/12 via 10.0.2.253",
                ]),
            ),
        ],
    );
    let got = plan(&tree, &captured("nd"), recipe);
    assert_eq!(got.drift, Some(Vec::new()), "{got:?}");
    let routes: Vec<_> = changes(&got)
        .into_iter()
        .filter(|c| c.0 == "network.interfaces.wan.routes")
        .collect();
    assert_eq!(routes.len(), 1, "{got:?}");
    assert_eq!(
        routes[0].1,
        ChangeKind::Adopt,
        "dejar 172.16.0.0/12: {routes:?}"
    );
}

/// Un `[Route]` escrito con bits de host es la ruta a su red, como la instala networkd (VM `nd`,
/// 25-11-2026): se adopta y no se escribe otro al mismo prefijo; con opciones, bloquea.
#[test]
fn a_route_written_with_host_bits_is_the_route_to_its_network() {
    let tree = nd("host-bits-routes");
    let path = "/etc/systemd/network/20-ens3.network";
    let file = |more: &str| {
        format!(
            "[Match]\nName=ens3\n\n[Network]\nAddress=10.0.2.15/24\n\n[Route]\n\
             Destination=10.23.45.67/8\nGateway=10.0.2.254\nMetric=100\n{more}"
        )
    };
    tree.file(path, &file(""));
    let recipe = "  interfaces:\n    - id: wan\n      match: {name: ens3}\n      ipv4: {method: \
                  static, addresses: [10.0.2.15/24]}\n      routes: [{destination: 10.0.0.0/8, \
                  via: 10.0.2.254, metric: 100}]\n";
    let got = plan(&tree, &captured("nd"), recipe);
    let routes: Vec<_> = changes(&got)
        .into_iter()
        .filter(|c| c.0 == "network.interfaces.wan.routes")
        .collect();
    assert_eq!(
        routes,
        [(
            "network.interfaces.wan.routes".to_owned(),
            ChangeKind::Adopt,
            Some(list(&["10.0.0.0/8 via 10.0.2.254 metric 100"])),
            Some(list(&[])),
            Some(list(&["10.0.0.0/8 via 10.0.2.254 metric 100"]))
        )]
    );
    tree.file(path, &file("Table=10\n"));
    let got = plan(&tree, &captured("nd"), recipe);
    assert!(
        causes(&got).iter().any(|(_, why)| why
            .contains("the route to 10.0.0.0/8 has options the recipe does not manage")),
        "{:?}",
        causes(&got)
    );
    // `/010` es un /8 para networkd: no es la ruta a 10.0.0.0/10 y bloquea.
    tree.file(path, &file("").replace("10.23.45.67/8", "10.23.45.67/010"));
    let got = plan(
        &tree,
        &captured("nd"),
        &recipe.replace("10.0.0.0/8", "10.0.0.0/10"),
    );
    assert!(
        causes(&got)
            .iter()
            .any(|(_, why)| why.contains("is not an IPv4 network with a plain decimal prefix")),
        "{:?}",
        causes(&got)
    );
}

/// Con `dhcp`, `via` se comprueba contra las direcciones efectivas.
#[test]
fn routes_of_a_dhcp_interface_go_through_its_current_network() {
    let tree = nd("p32b-dhcp-routes");
    let route = |via: &str| {
        format!(
            "  interfaces:\n    - id: wan\n      match: {{name: ens3}}\n      ipv4: {{method: \
             dhcp}}\n      routes: [{{destination: 10.0.0.0/8, via: {via}}}]\n"
        )
    };
    let got = plan(&tree, &captured("nd"), &route("192.0.2.1"));
    assert!(
        got.blocked
            .iter()
            .any(|c| c.code == Some(ErrorCode::InvalidRecipe)
                && c.message
                    .contains("192.0.2.1 is not a neighbour in a network it has now")),
        "{:?}",
        got.blocked
    );
    let got = plan(&tree, &captured("nd"), &route("10.0.2.254"));
    assert!(
        !got.blocked
            .iter()
            .any(|c| c.code == Some(ErrorCode::InvalidRecipe)),
        "{:?}",
        got.blocked
    );
    assert!(
        got.warnings
            .iter()
            .any(|w| w.contains("another DHCP lease"))
    );
}

/// Lo observado entra en `observed_revision`: cambiar el `.network` lo cambia; volver a
/// planificar sin cambios, no. `plan` no escribe nada.
#[test]
fn the_observed_revision_follows_the_configuration_and_nothing_is_written() {
    let tree = nd("p32b-revision");
    let recipe = "  interfaces:\n    - id: wan\n      match: {name: ens3}\n      ipv4: {method: \
                  dhcp}\n";
    let snapshot = |tree: &Tree| {
        let mut out = Vec::new();
        let mut pending = vec![tree.0.clone()];
        while let Some(d) = pending.pop() {
            for e in std::fs::read_dir(&d)
                .unwrap_or_else(|e| panic!("{e}"))
                .flatten()
            {
                let p = e.path();
                if p.is_dir() && !p.is_symlink() {
                    pending.push(p);
                } else {
                    out.push((p.clone(), std::fs::read(&p).ok()));
                }
            }
        }
        out.sort();
        out
    };
    let before = snapshot(&tree);
    let first = plan(&tree, &captured("nd"), recipe);
    let again = plan(&tree, &captured("nd"), recipe);
    assert_eq!(first.observed_revision, again.observed_revision);
    assert_eq!(snapshot(&tree), before, "plan no escribe");
    tree.file(
        "/etc/systemd/network/20-ens3.network",
        "[Match]\nName=ens3\n\n[Network]\nDHCP=ipv4\nDNS=192.0.2.53\n",
    );
    let changed = plan(&tree, &captured("nd"), recipe);
    assert_ne!(first.observed_revision, changed.observed_revision);
}

/// Una interfaz que no es Ethernet queda fuera de P3.
#[test]
fn an_interface_that_is_not_ethernet_is_not_written() {
    let tree = nd("p32b-wlan");
    tree.file(
        "/sys/class/net/ens3/uevent",
        "DEVTYPE=wlan\nINTERFACE=ens3\n",
    );
    let got = plan(
        &tree,
        &captured("nd"),
        "  interfaces:\n    - id: wan\n      match: {name: ens3}\n      ipv4: {method: dhcp}\n",
    );
    let got = causes(&got);
    assert_eq!(got.len(), 1, "{got:?}");
    assert!(
        got[0].1.contains("it is not an Ethernet interface"),
        "{got:?}"
    );
}

/// `ip -j -4 route show table main` de la VM `vm` sin la ruta por defecto de `dev`, o con la suya
/// con otro `protocol`.
fn routes_of(vm: &str, dev: &str, protocol: Option<&str>) -> Result<String, String> {
    let tools = captured(vm);
    let text = tools.ip.1.unwrap_or_else(|e| panic!("{e}"));
    let mut routes: Vec<Value> = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{e}"));
    routes.retain_mut(|r| {
        let default_of_dev = r["dst"] == "default" && r["dev"] == dev;
        match (default_of_dev, protocol) {
            (true, None) => false,
            (true, Some(p)) => {
                r["protocol"] = json!(p);
                true
            }
            (false, _) => true,
        }
    });
    Ok(serde_json::to_string(&routes).unwrap_or_else(|e| panic!("{e}")))
}

/// La receta que pone una pasarela en ens3: crea una fuente de ruta por defecto.
const WAN_GATEWAY: &str = "    - id: wan\n      match: {name: ens3}\n      ipv4: {method: \
                           static, addresses: [10.0.2.15/24], gateway: 10.0.2.2}\n";

/// Los mensajes de las causas `INVALID_RECIPE` de la regla de la ruta por defecto.
fn second_default(got: &Plan) -> Vec<String> {
    got.blocked
        .iter()
        .filter(|c| c.message.contains("already has a default route"))
        .map(|c| c.message.clone())
        .collect()
}

/// Una ruta con opciones que la receta no gestiona no se adopta.
#[test]
fn routes_with_options_are_not_adopted() {
    let tree = nd("p32b-route-table");
    tree.file(
        "/etc/systemd/network/20-ens3.network",
        "[Match]\nName=ens3\n\n[Network]\nAddress=10.0.2.15/24\n\n[Route]\nDestination=10.0.0.0/8\n\
         Gateway=10.0.2.254\nTable=10\n",
    );
    let got = plan(
        &tree,
        &captured("nd"),
        "  interfaces:\n    - id: wan\n      match: {name: ens3}\n      ipv4: {method: static, \
         addresses: [10.0.2.15/24]}\n      routes: [{destination: 10.0.0.0/8, via: 10.0.2.254}]\n",
    );
    assert!(
        got.blocked.iter().any(|c| c
            .message
            .contains("the route to 10.0.0.0/8 has options the recipe does not manage")),
        "{:?}",
        got.blocked
    );
}

/// Un `.network` que networkd usa también para otra interfaz no se adopta (revisión de Rust,
/// hallazgo 5).
#[test]
fn a_shared_network_file_is_not_adopted() {
    let tree = nd("p32b-shared-file");
    let mut tools = captured("nd");
    let text = tools
        .networkd
        .take()
        .unwrap_or_else(|| panic!("nd sin networkctl"));
    let text = text.unwrap_or_else(|e| panic!("{e}")).replace(
        "/etc/systemd/network/20-ens4.network",
        "/etc/systemd/network/20-ens3.network",
    );
    tools.networkd = Some(Ok(text));
    let got = plan(
        &tree,
        &tools,
        "  interfaces:\n    - id: wan\n      match: {name: ens3}\n      ipv4: {method: dhcp}\n",
    );
    assert!(
        got.blocked.iter().any(|c| c
            .message
            .contains("20-ens3.network is also the .network of ens4")),
        "{:?}",
        got.blocked
    );
}

/// Un `.network` que networkd no carga (aquí, una cabecera sin cerrar: en la VM `nd`, «Failed to
/// parse file» y la interfaz sin gestionar) no se adopta ni se escribe: lo que se escribiera
/// tampoco lo cargaría, y la interfaz se quedaría sin configuración.
#[test]
fn a_network_file_networkd_does_not_load_is_not_adopted() {
    let tree = nd("p32b-not-loaded");
    tree.file(
        "/etc/systemd/network/20-ens3.network",
        "[Match]\nName=ens3\n\n[Network]\nDHCP=ipv4\n\n[Route\nDestination=10.0.0.0/8\n",
    );
    let got = plan(
        &tree,
        &captured("nd"),
        "  interfaces:\n    - id: wan\n      match: {name: ens3}\n      ipv4: {method: dhcp}\n",
    );
    assert!(
        got.blocked
            .iter()
            .any(|c| c.message.contains("invalid section header")),
        "{:?}",
        got.blocked
    );
}

/// Cada fuente de ruta por defecto de otra interfaz cuenta: la que corre aunque no venga de su
/// configuración, la configurada aunque no corra (declarada, sin campos o no declarada), la que no
/// se puede leer, la de ifupdown, y la incertidumbre si lo que corre no se puede leer (revisión de Rust, hallazgos 1 a 3).
///
#[test]
fn every_source_of_a_default_route_counts() {
    let tree = nd("p32b-sources");
    // ens4 estática sin pasarela, con una ruta por defecto que corre y no viene de ella.
    tree.file(
        "/etc/systemd/network/20-ens4.network",
        "[Match]\nName=ens4\n\n[Network]\nAddress=10.0.3.15/24\n",
    );
    let mut tools = captured("nd");
    tools.ip.1 = routes_of("nd", "ens4", Some("static"));
    let declared = format!(
        "  interfaces:\n{WAN_GATEWAY}    - id: lan\n      match: {{name: ens4}}\n      dns: \
         {{method: inherit}}\n"
    );
    let got = plan(&tree, &tools, &declared);
    assert_eq!(second_default(&got).len(), 1, "{:?}", got.blocked);
    assert!(second_default(&got)[0].contains("the running default route via 10.0.3.2"));
    // La misma, de DHCP, desaparece con ens4 estática: no cuenta.
    tools.ip.1 = routes_of("nd", "ens4", Some("dhcp"));
    let got = plan(&tree, &tools, &declared);
    assert!(second_default(&got).is_empty(), "{:?}", got.blocked);
    // Con otra estática detrás de la de DHCP, esa queda y cuenta.
    let with_dhcp = routes_of("nd", "ens4", Some("dhcp")).unwrap_or_else(|e| panic!("{e}"));
    let mut routes: Vec<Value> = serde_json::from_str(&with_dhcp).unwrap_or_else(|e| panic!("{e}"));
    routes.push(
        json!({"dst": "default", "gateway": "10.0.3.9", "dev": "ens4",
                       "protocol": "static", "metric": 2048, "flags": []}),
    );
    tools.ip.1 = Ok(serde_json::to_string(&routes).unwrap_or_else(|e| panic!("{e}")));
    let got = plan(&tree, &tools, &declared);
    assert!(
        second_default(&got)
            .iter()
            .any(|m| m.contains("the running default route via 10.0.3.9")),
        "{:?}",
        got.blocked
    );

    // ens4 con DHCP configurado y sin ruta que corra: no declarada, declarada sin campos.
    tree.file(
        "/etc/systemd/network/20-ens4.network",
        "[Match]\nName=ens4\n\n[Network]\nDHCP=ipv4\n",
    );
    tools.ip.1 = routes_of("nd", "ens4", None);
    for recipe in [
        format!("  interfaces:\n{WAN_GATEWAY}"),
        format!("  interfaces:\n{WAN_GATEWAY}    - id: lan\n      match: {{name: ens4}}\n"),
    ] {
        let got = plan(&tree, &tools, &recipe);
        assert_eq!(second_default(&got).len(), 1, "{recipe}: {:?}", got.blocked);
        assert!(second_default(&got)[0].contains("the default route of DHCP"));
    }

    // Dos `Gateway=`: no se sabe cuál, y cuenta.
    tree.file(
        "/etc/systemd/network/20-ens4.network",
        "[Match]\nName=ens4\n\n[Network]\nGateway=10.0.3.2\nGateway=10.0.3.3\n",
    );
    let got = plan(&tree, &tools, &format!("  interfaces:\n{WAN_GATEWAY}"));
    assert!(
        second_default(&got)
            .iter()
            .any(|m| m.contains("a default route this build cannot read")),
        "{:?}",
        got.blocked
    );

    // Sin `ip`, no se sabe: bloquea sin código.
    let mut failing = captured("nd");
    failing.ip.1 = Err("ip: timeout".to_owned());
    let got = plan(&tree, &failing, &format!("  interfaces:\n{WAN_GATEWAY}"));
    assert!(
        got.blocked.iter().any(|c| c.code.is_none()
            && c.message.contains(
                "whether another interface already has a default route \
                                   cannot be checked: ip: timeout"
            )),
        "{:?}",
        got.blocked
    );
    assert!(
        got.warnings.iter().any(|w| w.contains("what runs")),
        "{:?}",
        got.warnings
    );
}

/// Una interfaz de ifupdown, cuya configuración DebTune no lee, cuenta si no corre su ruta.
#[test]
fn an_ifupdown_interface_may_give_a_default_route() {
    let tree = nm("p32b-ifupdown-source");
    let mut tools = captured("nm");
    tools.ip.1 = routes_of("nm", "ens4", None);
    let got = plan(&tree, &tools, &format!("  interfaces:\n{WAN_GATEWAY}"));
    assert!(
        second_default(&got)
            .iter()
            .any(|m| m.contains("its ifupdown configuration, which DebTune does not read")),
        "{:?}",
        got.blocked
    );
}

/// La identidad se comprueba aunque la interfaz no declare campos (revisión de Rust,
/// hallazgo 11).
#[test]
fn the_identity_is_checked_without_fields() {
    let tree = nd("p32b-identity-bare");
    applied(
        &tree,
        &[("network.interfaces.wan.match.name", text("ens4"))],
    );
    let got = plan(
        &tree,
        &captured("nd"),
        "  interfaces:\n    - id: wan\n      match: {name: ens3}\n",
    );
    assert!(
        got.blocked
            .iter()
            .any(|c| c.message.contains("the id wan was applied to ens4")),
        "{:?}",
        got.blocked
    );
}

/// D8: sin resolved, con `/etc/resolv.conf` que no apunta a él o con NM en `none`, el DNS queda
/// en `read_only`. El resolver y el owner entran en `observed_revision`.
#[test]
fn the_resolver_evidence_and_the_revision() {
    let recipe = "  interfaces:\n    - id: wan\n      match: {name: ens3}\n      dns: {method: \
                  static, servers: [192.0.2.53]}\n";
    let read_only = |got: &Plan| -> Vec<String> {
        got.blocked
            .iter()
            .filter(|c| c.message.contains("is read_only here"))
            .map(|c| c.message.clone())
            .collect()
    };
    let tree = nd("p32b-resolver");
    let running = plan(&tree, &captured("nd"), recipe);
    assert!(read_only(&running).is_empty(), "{:?}", running.blocked);

    let mut stopped = captured("nd");
    stopped.resolved = None;
    let got = plan(&tree, &stopped, recipe);
    assert!(
        read_only(&got)[0].contains("systemd-resolved is not running"),
        "{:?}",
        got.blocked
    );
    assert_ne!(got.observed_revision, running.observed_revision);

    std::fs::remove_file(tree.at("/etc/resolv.conf")).unwrap_or_else(|e| panic!("{e}"));
    tree.file("/etc/resolv.conf", "nameserver 10.0.2.3\n");
    let got = plan(&tree, &captured("nd"), recipe);
    assert!(
        read_only(&got)[0].contains("/etc/resolv.conf is not a link to systemd-resolved"),
        "{:?}",
        got.blocked
    );

    let tree = nm("p32b-resolver-nm");
    let mut none = captured("nm");
    none.dns_mode = Ok(r#"{"type":"s","data":"none"}"#.to_owned());
    let got = plan(&tree, &none, recipe);
    assert!(
        read_only(&got)[0].contains("NetworkManager hands its DNS to none"),
        "{:?}",
        got.blocked
    );

    // Sin los DNS por enlace de resolved, el plan lo avisa.
    let mut failing = captured("nm");
    failing.resolved = Some((Err("busctl: timeout".to_owned()), Ok(String::new())));
    let got = plan(&tree, &failing, recipe);
    assert!(
        got.warnings
            .iter()
            .any(|w| w.contains("cannot be read, so it is not shown as running: busctl: timeout")),
        "{:?}",
        got.warnings
    );
}

/// La deriva de `routes` es por destino: otra ruta añadida a otro destino no es deriva; cambiar la
/// pasarela de uno gestionado, sí.
#[test]
fn routes_drift_by_destination() {
    let tree = nd("p32b-routes-drift");
    let file = |extra: &str| {
        format!(
            "[Match]\nName=ens3\n\n[Network]\nAddress=10.0.2.15/24\n\n[Route]\n\
             Destination=10.0.0.0/8\nGateway={extra}\n"
        )
    };
    let recipe = "  interfaces:\n    - id: wan\n      match: {name: ens3}\n      ipv4: {method: \
                  static, addresses: [10.0.2.15/24]}\n      routes: [{destination: 10.0.0.0/8, \
                  via: 10.0.2.254}]\n";
    applied(
        &tree,
        &[
            ("network.interfaces.wan.match.name", text("ens3")),
            ("network.interfaces.wan.ipv4.method", text("static")),
            (
                "network.interfaces.wan.ipv4.addresses",
                list(&["10.0.2.15/24"]),
            ),
            (
                "network.interfaces.wan.routes",
                list(&["10.0.0.0/8 via 10.0.2.254"]),
            ),
        ],
    );
    tree.file(
        "/etc/systemd/network/20-ens3.network",
        &format!(
            "{}\n[Route]\nDestination=172.16.0.0/12\nGateway=10.0.2.253\n",
            file("10.0.2.254")
        ),
    );
    let got = plan(&tree, &captured("nd"), recipe);
    assert_eq!(got.status, PlanStatus::NoChanges, "{got:?}");
    tree.file("/etc/systemd/network/20-ens3.network", &file("10.0.2.250"));
    let got = plan(&tree, &captured("nd"), recipe);
    let drift = got.drift.clone().unwrap_or_default();
    assert_eq!(drift.len(), 1, "{got:?}");
    assert_eq!(drift[0].current, Some(list(&["10.0.0.0/8 via 10.0.2.250"])));
}

/// El plazo para confirmar (`--confirm-within`) va en `recovery` y en `plan_id`; sin `set` de red,
/// `recovery` es `null`, y fuera de 60 a 600 segundos es un error (plan de P3, §2.8; D4).
#[test]
fn recovery_has_the_time_to_confirm_and_enters_the_plan_id() {
    let tree = nd("p33a-recovery");
    let with = |seconds: Option<u32>| {
        let mut r = request(TO_STATIC);
        r.confirm_within = seconds;
        plan_with(&tree, &captured("nd"), &r)
    };
    let default = with(None).unwrap_or_else(|e| panic!("{e:?}"));
    let longest = with(Some(600)).unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!(
        longest.recovery,
        Some(Recovery {
            apply_seconds: 60,
            confirm_seconds: 600
        })
    );
    assert_ne!(longest.plan_id, default.plan_id, "el plazo se autoriza");
    let same = with(Some(120)).unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!(same.plan_id, default.plan_id);
    for seconds in [59, 601] {
        let err = with(Some(seconds)).expect_err("fuera de rango");
        assert!(
            err.error
                .message
                .contains("out of range: use from 60 to 600"),
            "{err:?}"
        );
    }
    let adopt = plan(
        &tree,
        &captured("nd"),
        "  interfaces:\n    - id: wan\n      match: {name: ens3}\n      ipv4: {method: dhcp}\n",
    );
    assert!(!adopt.changes.is_empty(), "{adopt:?}");
    assert_eq!(adopt.recovery, None);
}

/// Solo las verificaciones de lo que cambia (plan de P3, §2.8): los
/// dominios de búsqueda solo tocan el DNS; y sin resolved, el cambio de método no tiene DNS por
/// enlace que verificar.
#[test]
fn the_verifications_are_those_of_what_changes() {
    let tree = nd("p33a-verification");
    let got = plan(
        &tree,
        &captured("nd"),
        "  interfaces:\n    - id: wan\n      match: {name: ens3}\n      dns: {method: inherit, \
         search: [example.org]}\n",
    );
    assert_eq!(
        got.verification,
        [
            Verification::ConfiguredDns,
            Verification::ManagementConnection
        ]
    );
    let mut tools = captured("nd");
    tools.resolved = None;
    let got = plan(
        &tree,
        &tools,
        "  interfaces:\n    - id: wan\n      match: {name: ens3}\n      ipv4: {method: static, \
         addresses: [10.0.2.15/24]}\n",
    );
    assert_eq!(
        got.verification,
        [
            Verification::ConfiguredAddress,
            Verification::ConfiguredRoutes,
            Verification::ManagementConnection
        ]
    );
}

/// Un `.network` de `/usr/lib` se escribe como copia editada con su nombre en
/// `/etc/systemd/network`, en 0644, que lo sustituye (plan de P3, §2.8 y §2.1).
#[test]
fn a_network_file_of_usr_lib_is_written_as_a_copy_in_etc() {
    let tree = nd("p33a-usr-lib");
    let etc = "/etc/systemd/network/20-ens3.network";
    let lib = "/usr/lib/systemd/network/20-ens3.network";
    let original = std::fs::read_to_string(tree.at(etc)).unwrap_or_else(|e| panic!("{e}"));
    std::fs::remove_file(tree.at(etc)).unwrap_or_else(|e| panic!("{e}"));
    tree.file(lib, &original);
    let mut tools = captured("nd");
    tools.networkd = tools
        .networkd
        .map(|out| out.map(|json| json.replace(etc, lib)));
    let got = plan(
        &tree,
        &tools,
        "  interfaces:\n    - id: wan\n      match: {name: ens3}\n      ipv4: {method: dhcp, dhcp: \
         {use_dns: false}}\n",
    );
    assert_eq!(got.effects.len(), 1, "{got:?}");
    assert_eq!(got.effects[0].object, etc);
    assert_eq!(got.effects[0].before, Description::Absent);
    let Some(Description::File { sha256, mode, .. }) = &got.effects[0].after else {
        panic!("{:?}", got.effects[0].after);
    };
    assert_eq!(*mode, 0o644);
    assert_eq!(
        *sha256,
        debtune::fsops::sha256_hex(format!("{original}\n[DHCPv4]\nUseDNS=no\n").as_bytes())
    );
    assert_eq!(
        changes(&got)
            .iter()
            .find(|c| c.0 == "network.interfaces.wan.ipv4.dhcp.use_dns")
            .map(|c| c.1),
        Some(ChangeKind::Set)
    );
}

/// El editor solo trabaja con el texto exacto: un `.network` que no es UTF-8 no se edita, y se
/// muestra sin `after`.
#[test]
fn a_network_file_that_is_not_utf8_is_not_edited() {
    let tree = nd("p33a-not-utf8");
    let path = "/etc/systemd/network/20-ens3.network";
    let mut bytes = b"# caf\xe9\n".to_vec();
    bytes.extend(std::fs::read(tree.at(path)).unwrap_or_else(|e| panic!("{e}")));
    std::fs::write(tree.at(path), bytes).unwrap_or_else(|e| panic!("{e}"));
    let got = plan(
        &tree,
        &captured("nd"),
        "  interfaces:\n    - id: wan\n      match: {name: ens3}\n      ipv4: {method: dhcp, dhcp: \
         {use_dns: false}}\n",
    );
    assert!(
        got.blocked.iter().any(|c| c.code.is_none()
            && c.message
                == "network interface wan (ens3): its .network is not UTF-8 text, so it cannot \
                    be edited keeping the rest as it is"),
        "{:?}",
        got.blocked
    );
    assert_eq!(got.effects.len(), 1, "{:?}", got.effects);
    assert_eq!(got.effects[0].after, None);
}

/// Con `keep_managed` (la receta completada de la TUI), la red gestionada que la receta no
/// declara sigue gestionada: la TUI no edita la red hasta P3-5 (plan de P3, §2.8). Sin él, deja de gestionarse.
///
#[test]
fn keep_managed_keeps_the_network_managed() {
    let tree = nd("p33a-keep");
    applied(
        &tree,
        &[
            ("network.interfaces.wan.match.name", text("ens3")),
            ("network.interfaces.wan.ipv4.method", text("dhcp")),
        ],
    );
    let unmanaged = |keep_managed: bool| {
        let r = PlanRequest {
            recipe: RecipeSource::Inline("schema_version: 1\n".to_owned()),
            resolve_drift: Vec::new(),
            keep_managed,
            confirm_within: None,
            network_edits: Vec::new(),
        };
        let got = plan_with(&tree, &captured("nd"), &r).unwrap_or_else(|e| panic!("{e:?}"));
        changes(&got)
            .into_iter()
            .filter(|c| c.1 == ChangeKind::Unmanage)
            .map(|c| c.0)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        unmanaged(false),
        [
            "network.interfaces.wan.ipv4.method",
            "network.interfaces.wan.match.name"
        ]
    );
    assert!(unmanaged(true).is_empty());
}

/// Una interfaz con alguna causa (aquí, la deriva de sus direcciones) muestra su fichero sin
/// `after`: editado sin ese campo no sería el pedido, y no es un error del editor (plan de P3,
/// §2.8).
#[test]
fn an_interface_with_a_cause_shows_its_file_without_after() {
    let tree = nd("p33a-blocked-interface");
    applied(
        &tree,
        &[
            ("network.interfaces.wan.match.name", text("ens3")),
            (
                "network.interfaces.wan.ipv4.addresses",
                list(&["10.0.2.20/24"]),
            ),
        ],
    );
    let got = plan(
        &tree,
        &captured("nd"),
        "  interfaces:\n    - id: wan\n      match: {name: ens3}\n      ipv4: {method: static, \
         addresses: [10.0.2.15/24]}\n",
    );
    assert!(
        got.blocked
            .iter()
            .any(|c| c.code == Some(ErrorCode::DriftConflict)),
        "{:?}",
        got.blocked
    );
    assert!(
        !got.blocked
            .iter()
            .any(|c| c.message.contains("does not reproduce")),
        "{:?}",
        got.blocked
    );
    assert!(
        changes(&got)
            .iter()
            .any(|c| c.0 == "network.interfaces.wan.ipv4.method" && c.1 == ChangeKind::Set),
        "{got:?}"
    );
    assert_eq!(got.effects.len(), 1, "{:?}", got.effects);
    assert_eq!(
        got.effects[0].object,
        "/etc/systemd/network/20-ens3.network"
    );
    assert_eq!(got.effects[0].after, None);
}

const RPI_RUN: &str = "/run/NetworkManager/system-connections/netplan-ens3.nmconnection";
const RPI_YAML: &str = "/etc/netplan/90-NM-88fe0a39-a16b-33aa-8f14-2252a9a3cd74.yaml";
const RPI_UUID: &str = "88fe0a39-a16b-33aa-8f14-2252a9a3cd74";
/// La MAC que `vm` da a sus interfaces.
const VM_MAC: &str = "52:54:00:00:01:01";
/// El aviso de un perfil de NetworkManager que el plan deja sin entregar su DNS a resolved.
fn loses_dns(id: &str, name: &str) -> String {
    format!(
        "network interface {id} ({name}): with never-default=true and no DNS domains, search or \
         routing, NetworkManager hands no DNS of this link to systemd-resolved, also none from \
         DHCP: the link is left without DNS; declare dns.search to keep it"
    )
}

/// `wan` (ens3) deja de dar la ruta por defecto de DHCP: `never-default=true` en su perfil.
const NO_DEFAULT: &str = "  interfaces:\n    - id: wan\n      match: {name: ens3}\n      ipv4: \
                          {method: dhcp, dhcp: {accept_default_route: false}}\n";

/// Sustituye `from` por `to`, una vez, en el fichero `path` del árbol.
fn replace_in(tree: &Tree, path: &str, from: &str, to: &str) {
    let at = tree.at(path);
    let text = std::fs::read_to_string(&at).unwrap_or_else(|e| panic!("{path}: {e}"));
    assert_eq!(text.matches(from).count(), 1, "{path}: {from:?}");
    std::fs::write(&at, text.replace(from, to)).unwrap_or_else(|e| panic!("{path}: {e}"));
}

/// La VM `rpi` con `interfaces`, sin el `end0` de la placa y con `lo` como loopback; con `bound`,
/// el perfil de `ens3` atado a su MAC en su `/run` y en su YAML, como lo dejaría `nmcli`.
fn rpi(name: &str, interfaces: &[&str], bound: bool) -> Tree {
    let tree = vm(name, interfaces);
    install(&tree, "rpi");
    std::fs::remove_dir_all(tree.at("/sys/class/net/end0")).unwrap_or_else(|e| panic!("{e}"));
    tree.file("/sys/class/net/lo/type", "772\n");
    if bound {
        replace_in(
            &tree,
            RPI_RUN,
            "[ethernet]\n",
            &format!("[ethernet]\nmac-address={VM_MAC}\n"),
        );
        replace_in(
            &tree,
            RPI_YAML,
            "match: {}",
            &format!("match:\n        macaddress: \"{VM_MAC}\""),
        );
    }
    tree
}

fn rollback_unavailable() -> (Option<ErrorCode>, String) {
    (
        Some(ErrorCode::RollbackUnavailable),
        format!(
            "the network change cannot be rolled back after a reboot: {RECOVERY} (see the \
             debtune-recover units)"
        ),
    )
}

/// Raspberry Pi OS (plan de P3, §2.10): el perfil de `/run` editado es la entrada y el YAML que
/// NetworkManager escribiría de él, predicho, el segundo efecto; se carga, se espera a la barrera y
/// se activa.
#[test]
fn a_raspberry_pi_os_profile_is_written_through_its_yaml() {
    let tree = rpi("plan-rpi", &["ens3", "ens4"], true);
    let original = std::fs::read_to_string(tree.at(RPI_RUN)).unwrap_or_else(|e| panic!("{e}"));
    let got = plan(&tree, &rpi_tools(&tree), NO_DEFAULT);
    assert_eq!(causes(&got), vec![rollback_unavailable()]);
    assert_eq!(got.warnings, [loses_dns("wan", "ens3")]);
    let new = original.replace(
        "[ipv4]\nmethod=auto\n",
        "[ipv4]\nmethod=auto\nnever-default=true\n",
    );
    let objects: Vec<&str> = got.effects.iter().map(|e| e.object.as_str()).collect();
    assert_eq!(objects, [RPI_RUN, RPI_YAML]);
    assert_eq!(
        got.effects[0].after,
        Some(edited(&got.effects[0].before, &new))
    );
    assert_eq!(
        got.effects[1].after,
        Some(edited(&got.effects[1].before, &fake_yaml(&new, "ens3")))
    );
    assert_eq!(got.activation.len(), 1);
    assert_eq!(
        got.activation[0].steps,
        [
            format!(
                "busctl call org.freedesktop.NetworkManager \
                 /org/freedesktop/NetworkManager/Settings \
                 org.freedesktop.NetworkManager.Settings LoadConnections as 1 {RPI_RUN}"
            ),
            "busctl get-property org.freedesktop.NetworkManager /org/freedesktop/NetworkManager \
             org.freedesktop.NetworkManager State"
                .to_owned(),
            format!("nmcli -w 0 connection up uuid {RPI_UUID} ifname ens3"),
        ]
    );
}

/// Regla 6: un perfil suelto (`match: {}`) se adopta, con un aviso, solo si su interfaz es la
/// única Ethernet; con otra, NetworkManager podría aplicarlo a las dos.
#[test]
fn an_unbound_profile_is_only_adopted_on_the_only_ethernet() {
    let tree = rpi("plan-rpi-alone", &["ens3"], false);
    let got = plan(&tree, &rpi_tools(&tree), NO_DEFAULT);
    assert_eq!(causes(&got), vec![rollback_unavailable()]);
    assert_eq!(
        got.warnings,
        [
            "the profile of ens3 is not bound to it (match: {}): it is adopted because ens3 is the \
          only Ethernet interface"
                .to_owned(),
            loses_dns("wan", "ens3"),
        ]
    );
    assert_eq!(got.effects.len(), 2);

    let tree = rpi("plan-rpi-loose", &["ens3", "ens4"], false);
    let got = plan(&tree, &rpi_tools(&tree), NO_DEFAULT);
    assert_eq!(
        causes(&got),
        vec![(
            Some(ErrorCode::Unsupported),
            "network interface wan (ens3): its profile is not bound to it (match: {}), so \
             NetworkManager may apply it to ens4 too: bind it to the MAC of ens3 first"
                .to_owned()
        )]
    );
    let shown: Vec<(&str, bool)> = got
        .effects
        .iter()
        .map(|e| (e.object.as_str(), e.after.is_some()))
        .collect();
    assert_eq!(shown, [(RPI_RUN, false), (RPI_YAML, false)]);
}

/// Las reglas 2 a 5 de §2.10, cada una en rojo, en el orden en que se miran: con cualquiera, la
/// interfaz no se escribe, la causa dice por qué y, sin nada planificado, es la única.
#[test]
fn each_raspberry_pi_os_rule_blocks_with_its_cause() {
    let etc = "/etc/NetworkManager/system-connections";
    let immutable = InodeFlags {
        immutable: true,
        append: false,
    };
    let append = InodeFlags {
        immutable: false,
        append: true,
    };
    type Setup = Box<dyn Fn(&Tree) -> FakeTools>;
    let with = |edit: Box<dyn Fn(&Tree)>| -> Setup {
        Box::new(move |tree: &Tree| {
            edit(tree);
            rpi_tools(tree)
        })
    };
    let cases: Vec<(&str, Setup, Option<ErrorCode>, String)> = vec![
        (
            "regla 3: el connection.id sin netplan-",
            with(Box::new(|t| {
                replace_in(t, RPI_RUN, "id=netplan-ens3\n", "id=mine-ens3\n");
            })),
            Some(ErrorCode::Unsupported),
            "its profile is named \"mine-ens3\": NetworkManager only writes a Netplan profile back \
             to its YAML when its connection.id starts with netplan-"
                .to_owned(),
        ),
        (
            "regla 4c: un YAML en /run/netplan",
            with(Box::new(|t| {
                t.file("/run/netplan/90-x.yaml", "network: {version: 2}\n");
            })),
            Some(ErrorCode::Unsupported),
            "/run/netplan/90-x.yaml takes precedence over /etc/netplan: what DebTune restores \
             would not be what runs"
                .to_owned(),
        ),
        (
            "regla 2: otro keyfile con el uuid en /etc",
            with(Box::new(move |t| {
                t.file(
                    &format!("{etc}/backup.nmconnection"),
                    &format!("[connection]\nid=old\nuuid={RPI_UUID}\n"),
                );
            })),
            Some(ErrorCode::Unsupported),
            format!(
                "{etc}/backup.nmconnection is also the profile {RPI_UUID}: NetworkManager would \
                 write it to {RPI_YAML} when it loads its profiles"
            ),
        ),
        (
            "regla 2: un keyfile con el prefijo de Netplan en /etc",
            with(Box::new(move |t| {
                t.file(
                    &format!("{etc}/netplan-old.nmconnection"),
                    "[connection]\nid=netplan-old\nuuid=0\n",
                );
            })),
            Some(ErrorCode::Unsupported),
            format!(
                "{etc}/netplan-old.nmconnection has the name of a Netplan profile: \
                 NetworkManager would write it to a YAML of /etc/netplan when it loads its \
                 profiles"
            ),
        ),
        (
            "regla 4d: dos perfiles con el mismo connection.id",
            with(Box::new(|t| {
                replace_in(
                    t,
                    "/run/NetworkManager/system-connections/netplan-ens4.nmconnection",
                    "id=netplan-ens4\n",
                    "id=netplan-ens3\n",
                );
            })),
            Some(ErrorCode::Unsupported),
            "2 Netplan profiles are named \"netplan-ens3\" in /run/NetworkManager/system-connections \
             (netplan-ens3.nmconnection, netplan-ens4.nmconnection): NetworkManager would write \
             one of them over the other"
                .to_owned(),
        ),
        (
            "regla 5: el YAML inmutable",
            Box::new(move |t: &Tree| {
                let mut tools = rpi_tools(t);
                if let Some(n) = tools.netplan.as_mut() {
                    n.flags = vec![(RPI_YAML.to_owned(), Ok(immutable))];
                }
                tools
            }),
            Some(ErrorCode::Unsupported),
            format!(
                "{RPI_YAML} is immutable (chattr +i): NetworkManager could not write {RPI_YAML} \
                 and would abort"
            ),
        ),
        (
            "regla 5: /etc/netplan de solo añadir",
            Box::new(move |t: &Tree| {
                let mut tools = rpi_tools(t);
                if let Some(n) = tools.netplan.as_mut() {
                    n.flags = vec![("/etc/netplan".to_owned(), Ok(append))];
                }
                tools
            }),
            Some(ErrorCode::Unsupported),
            format!(
                "/etc/netplan is append-only (chattr +a): DebTune could not restore {RPI_YAML} \
                 with rename"
            ),
        ),
        (
            "regla 5: lsattr falla",
            Box::new(move |t: &Tree| {
                let mut tools = rpi_tools(t);
                if let Some(n) = tools.netplan.as_mut() {
                    n.flags = vec![(RPI_YAML.to_owned(), Err("Operation not supported".to_owned()))];
                }
                tools
            }),
            None,
            format!("whether {RPI_YAML} can be written cannot be read: Operation not supported"),
        ),
        (
            "regla 4: el «antes» no es un punto fijo",
            Box::new(|t: &Tree| {
                let tools = rpi_tools(t);
                replace_in(t, RPI_YAML, "dhcp4: true\n", "dhcp4: true # mine\n");
                tools
            }),
            Some(ErrorCode::Unsupported),
            format!(
                "NetworkManager would rewrite {RPI_YAML} when it loads the profile: it is not what \
                 NetworkManager writes from {RPI_RUN} (an edit by hand?)"
            ),
        ),
        (
            "regla 4b: el /run no es lo que regenera netplan generate",
            Box::new(|t: &Tree| {
                let tools = rpi_tools(t);
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(t.at(RPI_RUN), std::fs::Permissions::from_mode(0o400))
                    .unwrap_or_else(|e| panic!("{e}"));
                tools
            }),
            Some(ErrorCode::Unsupported),
            "/run/NetworkManager/system-connections/netplan-ens3.nmconnection is not what netplan \
             generate gives from the YAML files"
                .to_owned(),
        ),
        (
            "la predicción falla",
            Box::new(|t: &Tree| {
                let mut tools = rpi_tools(t);
                if let Some(n) = tools.netplan.as_mut() {
                    n.normalize = Err("nmcli: cannot run".to_owned());
                }
                tools
            }),
            None,
            "its YAML cannot be predicted: nmcli: cannot run".to_owned(),
        ),
    ];
    for (n, (label, setup, code, why)) in cases.into_iter().enumerate() {
        let tree = rpi(&format!("plan-rpi-rule-{n}"), &["ens3", "ens4"], true);
        let tools = setup(&tree);
        let got = plan(&tree, &tools, NO_DEFAULT);
        assert_eq!(
            causes(&got),
            vec![(code, format!("network interface wan (ens3): {why}"))],
            "{label}"
        );
        assert!(
            got.effects.iter().all(|e| e.after.is_none()),
            "{label}: {:?}",
            got.effects
        );
    }
}

/// Dos perfiles de Raspberry Pi OS en una misma tanda: los dos se planifican
/// con sus dos efectos cada uno, y el registro más largo de la transacción cabe en la reserva.
#[test]
fn two_raspberry_pi_os_profiles_are_planned_together() {
    let tree = rpi("plan-rpi-two", &["ens3", "ens4"], true);
    let run4 = "/run/NetworkManager/system-connections/netplan-ens4.nmconnection";
    let yaml4 = "/etc/netplan/90-NM-43fe7dc4-4dc5-3d25-9997-ac8946a7f240.yaml";
    replace_in(
        &tree,
        run4,
        "[ethernet]\n",
        &format!("[ethernet]\nmac-address={VM_MAC}\n"),
    );
    replace_in(
        &tree,
        yaml4,
        "match: {}",
        &format!("match:\n        macaddress: \"{VM_MAC}\""),
    );
    let got = plan(
        &tree,
        &rpi_tools(&tree),
        "  interfaces:\n    - id: wan\n      match: {name: ens3}\n      ipv4: {method: dhcp, dhcp: \
         {accept_default_route: false}}\n    - id: lan\n      match: {name: ens4}\n      ipv4: \
         {method: dhcp, dhcp: {accept_default_route: false}}\n",
    );
    assert_eq!(causes(&got), vec![rollback_unavailable()]);
    let objects: Vec<&str> = got.effects.iter().map(|e| e.object.as_str()).collect();
    assert_eq!(objects, [RPI_RUN, RPI_YAML, run4, yaml4]);
}

// ---------------------------------------------------------------------------------------------
// P3-5a (plan de P3, §2.11): lo que muestra Networking de cada interfaz.

use debtune::app::{BackendNotice, FieldView, InterfaceView, Management, NetKey};
use debtune::model::Capability;

fn networking(tree: &Tree, tools: &FakeTools) -> Vec<InterfaceView> {
    let root = Root::open(&tree.0, nix::unistd::geteuid()).unwrap_or_else(|e| panic!("{e}"));
    app::networking_at(&root, &Observed { tree, tools })
        .unwrap_or_else(|e| panic!("networking: {e:?}"))
}

#[track_caller]
fn view_of<'a>(views: &'a [InterfaceView], name: &str) -> &'a InterfaceView {
    views
        .iter()
        .find(|v| v.name == name)
        .unwrap_or_else(|| panic!("sin {name}: {views:?}"))
}

#[track_caller]
fn net_field(v: &InterfaceView, key: NetKey) -> &FieldView {
    v.fields
        .iter()
        .find(|f| f.key == key)
        .unwrap_or_else(|| panic!("{}: sin {key}: {:?}", v.name, v.fields))
}

/// Con networkd: el aviso y la capacidad de `inventory`, con su motivo si es `read_only`, lo
/// configurado y lo que corre de cada campo, y las rutas que corren por cada interfaz. El loopback
/// no sale; una sin gestor sale con su motivo y con lo que corre, sin lo configurado.
#[test]
fn networking_shows_what_each_interface_has_configured_and_running() {
    let tree = nd("p35a-nd");
    tree.file("/sys/class/net/lo/type", "772\n");
    let views = networking(&tree, &captured("nd"));
    let names: Vec<&str> = views.iter().map(|v| v.name.as_str()).collect();
    assert_eq!(names, ["end0", "ens3", "ens4"]);

    let ens3 = view_of(&views, "ens3");
    assert_eq!(ens3.notice, BackendNotice::Owned);
    assert_eq!(ens3.capability, Capability::ReadOnly, "la de inventory");
    assert_eq!(ens3.management, Management::Unmanaged);
    assert!(ens3.configured_read && !ens3.netplan, "{ens3:?}");
    assert_eq!(
        ens3.cause.as_deref(),
        Some(
            "the network change cannot be rolled back after a reboot: debtune-recover.service is \
             not installed (see the debtune-recover units)"
        ),
        "read_only, con el motivo de plan"
    );
    let method = net_field(ens3, NetKey::Ipv4Method);
    assert_eq!(method.configured, Some(text("dhcp")));
    assert_eq!(method.running, Some(text("dhcp")));
    assert_eq!((&method.managed, &method.locked), (&None, &None));
    assert_eq!(
        net_field(ens3, NetKey::DnsMethod).configured,
        Some(text("inherit"))
    );
    assert!(ens3.routes.is_empty(), "{:?}", ens3.routes);
    let running = ens3.running_routes.clone().unwrap_or_default();
    assert!(
        running.contains(&"0.0.0.0/0 via 10.0.2.2 metric 1024".to_owned()),
        "{running:?}"
    );
    assert!(
        running.iter().all(|r| !r.contains("10.0.3.")),
        "solo las de ens3: {running:?}"
    );

    let end0 = view_of(&views, "end0");
    assert_eq!(end0.notice, BackendNotice::OtherManaged);
    assert!(
        end0.cause
            .as_deref()
            .is_some_and(|c| c.contains("no manager configures it")),
        "{end0:?}"
    );
    assert!(!end0.configured_read, "{end0:?}");
    assert_eq!(
        net_field(end0, NetKey::Ipv4Addresses).configured,
        None,
        "{end0:?}"
    );
}

/// Lo gestionado se ve con el `id` que lo ata a la interfaz; un `id` atado a otra no cuenta.
#[test]
fn networking_shows_what_debtune_manages_by_its_id() {
    let tree = nd("p35a-managed");
    applied(
        &tree,
        &[
            ("network.interfaces.wan.match.name", text("ens3")),
            ("network.interfaces.wan.ipv4.method", text("dhcp")),
            ("network.interfaces.ens4.match.name", text("ens9")),
            ("network.interfaces.ens4.ipv4.method", text("static")),
        ],
    );
    let views = networking(&tree, &captured("nd"));
    let ens3 = view_of(&views, "ens3");
    assert_eq!(ens3.management, Management::Managed("wan".to_owned()));
    assert_eq!(
        net_field(ens3, NetKey::Ipv4Method).managed,
        Some(Some(text("dhcp")))
    );
    assert_eq!(net_field(ens3, NetKey::DnsMethod).managed, None);
    let ens4 = view_of(&views, "ens4");
    assert_eq!(
        ens4.management,
        Management::Unmanaged,
        "el id ens4 está atado a ens9"
    );
    assert_eq!(net_field(ens4, NetKey::Ipv4Method).managed, None);
}

/// Todas las rutas configuradas, también las formas de ruta por defecto que la receta no
/// gestiona, con sus valores y por qué no se declaran; lo que no se puede leer de un campo, y el
/// DNS sin resolved (D8), quedan bloqueados con su motivo (plan de P3, §2.11; 92.4 y 93.2).
#[test]
fn networking_shows_every_route_and_why_a_field_is_locked() {
    let tree = nd("p35a-routes");
    tree.file(
        "/etc/systemd/network/20-ens4.network",
        "[Match]\nName=ens4\n\n[Network]\nAddress=10.0.3.15/24\nDefaultRouteOnDevice=yes\n\n\
         [Route]\nDestination=10.9.0.0/16\nGateway=10.0.3.1\n\n[Route]\nGateway=10.0.3.9\n\
         Metric=50\n",
    );
    let mut stopped = captured("nd");
    stopped.resolved = None;
    let views = networking(&tree, &stopped);
    let ens4 = view_of(&views, "ens4");
    let routes: Vec<(&str, bool)> = ens4
        .routes
        .iter()
        .map(|r| (r.text.as_str(), r.locked.is_some()))
        .collect();
    assert_eq!(
        routes,
        [
            ("10.9.0.0/16 via 10.0.3.1", false),
            ("0.0.0.0/0 (DefaultRouteOnDevice=)", true),
            ("0.0.0.0/0 via 10.0.3.9 metric 50 ([Route])", true),
        ]
    );
    assert!(
        net_field(ens4, NetKey::Ipv4Gateway)
            .locked
            .as_deref()
            .is_some_and(|l| l.contains("another form of the default route")),
        "{ens4:?}"
    );
    let dns = net_field(ens4, NetKey::DnsServers);
    assert!(
        dns.locked
            .as_deref()
            .is_some_and(|l| l.contains("systemd-resolved is not running") && l.ends_with("(D8)")),
        "{dns:?}"
    );
    assert_eq!(net_field(ens4, NetKey::Ipv4Addresses).locked, None);
}

/// Varios gestores: `ambiguous`, con el mismo predicado que la capacidad y el motivo del plan.
/// Raspberry Pi OS: sus reglas de Netplan se comprueban en Review, no aquí.
#[test]
fn networking_marks_ambiguous_interfaces_and_raspberry_pi_os_profiles() {
    let tree = vm("p35a-ambiguous", &["ens3", "ens4"]);
    tree.file(
        "/etc/netplan/50-cloud-init.yaml",
        "network:\n  version: 2\n  ethernets:\n    ens3:\n      dhcp4: true\n",
    );
    let views = networking(&tree, &captured("cl-nm"));
    let ens3 = view_of(&views, "ens3");
    assert_eq!(
        (ens3.notice, ens3.capability),
        (BackendNotice::Ambiguous, Capability::Ambiguous)
    );
    assert!(
        ens3.cause
            .as_deref()
            .is_some_and(|c| c.contains("several managers claim it")),
        "{ens3:?}"
    );

    let tree = rpi("p35a-rpi", &["ens3"], true);
    let views = networking(&tree, &rpi_tools(&tree));
    let ens3 = view_of(&views, "ens3");
    assert_eq!(ens3.notice, BackendNotice::Owned);
    assert!(ens3.netplan && ens3.configured_read, "{ens3:?}");
    assert_eq!(
        net_field(ens3, NetKey::Ipv4Method).configured,
        Some(text("dhcp"))
    );
}

/// Un keyfile que solo root puede leer: la interfaz sale con el motivo y con lo que corre, sin lo
/// configurado.
#[test]
fn networking_says_when_a_profile_needs_root() {
    use std::os::unix::fs::PermissionsExt;
    if nix::unistd::geteuid().is_root() {
        return; // root lo lee igual.
    }
    let tree = nm("p35a-root");
    let keyfile = tree.at("/etc/NetworkManager/system-connections/p3-ens3.nmconnection");
    std::fs::set_permissions(&keyfile, std::fs::Permissions::from_mode(0o000))
        .unwrap_or_else(|e| panic!("{e}"));
    let views = networking(&tree, &captured("nm"));
    let ens3 = view_of(&views, "ens3");
    assert!(
        ens3.cause
            .as_deref()
            .is_some_and(|c| c.contains("can only be read as root")),
        "{ens3:?}"
    );
    assert!(!ens3.configured_read, "{ens3:?}");
    let addresses = net_field(ens3, NetKey::Ipv4Addresses);
    assert_eq!(addresses.configured, None);
    assert!(addresses.running.is_some(), "{addresses:?}");
}

/// Un estado que existe y no se puede leer no es «nada gestionado».
#[test]
fn networking_says_when_the_state_cannot_be_read() {
    use std::os::unix::fs::PermissionsExt;
    if nix::unistd::geteuid().is_root() {
        return; // root lo lee igual.
    }
    let tree = nd("p35a-state");
    applied(
        &tree,
        &[("network.interfaces.wan.match.name", text("ens3"))],
    );
    let state = tree.at("/var/lib/debtune");
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o000))
        .unwrap_or_else(|e| panic!("{e}"));
    let views = networking(&tree, &captured("nd"));
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700))
        .unwrap_or_else(|e| panic!("{e}"));
    match &view_of(&views, "ens3").management {
        Management::Unknown(why) => assert!(why.contains("can only be read as root"), "{why}"),
        other => panic!("{other:?}"),
    }
}

/// Lo que impide declarar `routes` se dice aunque la lista no lo muestre (el drop-in con `[Route]` del hallazgo 1 deja un `Problem` de todos los campos, que el lector ya
///
/// prueba).
#[test]
fn networking_says_why_routes_cannot_be_written() {
    let tree = nd("p35a-routes-problem");
    tree.file(
        "/etc/systemd/network/20-ens4.network",
        "[Match]\nName=ens4\n\n[Network]\nDHCP=ipv4\n\n[Route]\nDestination=10.9.0.0/16\n\
         Gateway=10.0.3.1\n\n[Route]\nDestination=nowhere\nGateway=10.0.3.1\n",
    );
    let views = networking(&tree, &captured("nd"));
    let ens4 = view_of(&views, "ens4");
    assert_eq!(ens4.routes.len(), 1, "{ens4:?}");
    assert!(
        ens4.routes_locked
            .as_deref()
            .is_some_and(|l| l.contains("Destination=nowhere")),
        "{ens4:?}"
    );
}
