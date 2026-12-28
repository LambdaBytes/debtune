//! El owner de cada interfaz (plan de P3, §2.6) sobre árboles de fixtures y las salidas reales de
//! `networkctl` y `nmcli` de las VMs de P3-0 y P3-1 (`tests/fixtures/network/<vm>/`). Nada de aquí
//! ejecuta órdenes ni lee el sistema: `FakeTools` responde por los gestores.

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;

use common::board::*;
use common::network::*;
use debtune::app::{self, Sources};
use serde_json::{Value, json};

/// El owner de cada interfaz y los avisos del inventario.
fn observe(tree: &Tree, tools: &FakeTools) -> (BTreeMap<String, Value>, Vec<String>) {
    // Las VMs de las capturas tienen systemd como init: sin él, el inventario avisa de que no lee
    // los servicios (`NO_SYSTEMD`).
    tree.dir("/run/systemd/system");
    let kernel = board_kernel();
    let sources = Sources::new(&tree.0, &kernel).with_tools(tools);
    let response = app::inventory(&sources).unwrap_or_else(|e| panic!("inventory: {e:?}"));
    let value = serde_json::to_value(response).unwrap_or_else(|e| panic!("inventory: {e}"));
    let interfaces = value["network"]["interfaces"].as_array().cloned();
    let owners = interfaces
        .unwrap_or_else(|| panic!("sin interfaces: {value}"))
        .into_iter()
        .map(|i| {
            (
                i["name"].as_str().unwrap_or_default().to_owned(),
                i["owner"].clone(),
            )
        })
        .collect();
    (owners, warnings(&value))
}

fn signal(backend: &str, kind: &str, detail: &str) -> Value {
    json!({"backend": backend, "kind": kind, "detail": detail})
}

fn confirmed(backend: &str, config: &str, runtime: &str) -> Value {
    json!({
        "backend": backend,
        "confidence": "confirmed",
        "evidence": [signal(backend, "config", config), signal(backend, "runtime", runtime)]
    })
}

fn inferred(backend: &str, kind: &str, detail: &str) -> Value {
    json!({
        "backend": backend,
        "confidence": "inferred",
        "evidence": [signal(backend, kind, detail)]
    })
}

fn unknown() -> Value {
    json!({"backend": "unknown"})
}

const INTERFACES: &str = "/etc/network/interfaces";

/// La VM `nd` de P3-0: networkd puro con `/etc/systemd/network/20-ens{3,4}.network`.
#[test]
fn networkd_with_its_files_is_confirmed() {
    let tree = vm("owner-nd", &["ens3", "ens4"]);
    let (owners, warnings) = observe(&tree, &captured("nd"));
    let networkd = |file: &str| {
        let file = format!("/etc/systemd/network/{file}");
        confirmed("systemd-networkd", &file, "networkctl: configured")
    };
    assert_eq!(owners["ens3"], networkd("20-ens3.network"));
    assert_eq!(owners["ens4"], networkd("20-ens4.network"));
    assert_eq!(owners["lo"], unknown(), "lo es unmanaged en networkd");
    assert_eq!(owners["end0"], unknown(), "networkctl no la lista");
    assert!(warnings.is_empty(), "{warnings:?}");
}

/// La VM `nm` tras P3-0: NM con `p3-ens3`, `ens4` en ifupdown (NM la deja `unmanaged` por su plugin
/// ifupdown) y networkd activo sin nada que gestionar. `lo` la levanta ifupdown sin estrofa.
#[test]
fn network_manager_and_ifupdown_share_a_system() {
    let tree = vm("owner-nm", &["ens3", "ens4"]);
    tree.file(
        INTERFACES,
        "# interfaces(5) file used by ifup(8) and ifdown(8)\n\
         # Include files from /etc/network/interfaces.d:\n\
         source /etc/network/interfaces.d/*\n\nallow-hotplug ens4\niface ens4 inet dhcp\n",
    )
    .dir("/etc/network/interfaces.d")
    .file("/run/network/ifstate", "lo=lo\nens4=ens4\n")
    .file("/run/network/ifstate.ens4", "ens4\n")
    .file("/run/network/ifstate.lo", "lo\n");
    let (owners, warnings) = observe(&tree, &captured("nm"));
    assert_eq!(
        owners["ens3"],
        confirmed(
            "NetworkManager",
            "/etc/NetworkManager/system-connections/p3-ens3.nmconnection",
            "nmcli: connected"
        )
    );
    assert_eq!(
        owners["ens4"],
        confirmed("ifupdown", INTERFACES, "/run/network/ifstate.ens4: ens4")
    );
    // `connected (externally)` en NM no es una señal: queda la de ifupdown.
    assert_eq!(
        owners["lo"],
        inferred("ifupdown", "runtime", "/run/network/ifstate.lo: lo")
    );
    assert!(warnings.is_empty(), "{warnings:?}");
}

/// La instalación netinst de servidor (P3-0): ifupdown con dhcpcd, ningún servicio de red.
fn netinst_server(name: &str) -> Tree {
    let tree = vm(name, &["ens3"]);
    tree.file(
        INTERFACES,
        "# This file describes the network interfaces available on your system\n\
         # and how to activate them. For more information, see interfaces(5).\n\n\
         source /etc/network/interfaces.d/*\n\n# The loopback network interface\nauto lo\n\
         iface lo inet loopback\n\n# The primary network interface\nallow-hotplug ens3\n\
         iface ens3 inet dhcp\n",
    )
    .dir("/etc/network/interfaces.d")
    .file("/run/network/ifstate", "ens3=ens3\nlo=lo\n")
    .file("/run/network/ifstate.ens3", "ens3\n")
    .file("/run/network/ifstate.lo", "lo\n");
    tree
}

#[test]
fn a_netinst_server_is_ifupdown() {
    let tree = netinst_server("owner-ni-server");
    let (owners, warnings) = observe(&tree, &stopped());
    assert_eq!(
        owners["ens3"],
        confirmed("ifupdown", INTERFACES, "/run/network/ifstate.ens3: ens3")
    );
    assert_eq!(
        owners["lo"],
        confirmed("ifupdown", INTERFACES, "/run/network/ifstate.lo: lo")
    );
    assert!(warnings.is_empty(), "{warnings:?}");
}

/// Tras `ifdown`, `ifstate.<if>` sigue, vacío (P3-1, `report.txt`): no es una señal `runtime`.
#[test]
fn an_empty_ifstate_after_ifdown_is_not_running() {
    let tree = netinst_server("owner-ifdown");
    tree.file("/run/network/ifstate", "lo=lo\n")
        .file("/run/network/ifstate.ens3", "\n");
    let (owners, _) = observe(&tree, &stopped());
    assert_eq!(owners["ens3"], inferred("ifupdown", "config", INTERFACES));
}

/// La instalación netinst con `network-manager` (P3-0): su perfil no lleva extensión.
#[test]
fn a_netinst_with_network_manager_is_network_manager() {
    let tree = vm("owner-ni-nm", &["ens3"]);
    tree.file(
        INTERFACES,
        "source /etc/network/interfaces.d/*\n\n# The loopback network interface\nauto lo\n\
         iface lo inet loopback\n",
    )
    .dir("/etc/network/interfaces.d")
    .file("/run/network/ifstate", "lo=lo\n")
    .file("/run/network/ifstate.lo", "lo\n");
    let (owners, warnings) = observe(&tree, &captured("ni-nm"));
    assert_eq!(
        owners["ens3"],
        confirmed(
            "NetworkManager",
            "/etc/NetworkManager/system-connections/Wired connection 1",
            "nmcli: connected"
        )
    );
    assert_eq!(
        owners["lo"],
        confirmed("ifupdown", INTERFACES, "/run/network/ifstate.lo: lo")
    );
    assert!(warnings.is_empty(), "{warnings:?}");
}

const CLOUD_YAML: &str = "network:\n  version: 2\n  ethernets:\n    ens3:\n      match:\n        \
    macaddress: \"52:54:00:00:01:01\"\n      dhcp4: true\n      dhcp6: true\n      \
    set-name: \"ens3\"\n";
const NETPLAN_RUNTIME: &str =
    "networkctl: configured (/run/systemd/network/10-netplan-ens3.network)";

/// La imagen cloud sin tocar (VM `cl`, P3-1): Netplan genera para networkd; cuenta como Netplan.
#[test]
fn the_cloud_image_is_netplan_not_networkd() {
    let tree = vm("owner-cloud", &["ens3", "ens4"]);
    tree.file("/etc/netplan/50-cloud-init.yaml", CLOUD_YAML);
    let (owners, warnings) = observe(&tree, &captured("cl"));
    assert_eq!(
        owners["ens3"],
        confirmed(
            "netplan",
            "/etc/netplan/50-cloud-init.yaml",
            NETPLAN_RUNTIME
        )
    );
    assert_eq!(owners["ens4"], unknown());
    assert!(warnings.is_empty(), "{warnings:?}");
}

/// La imagen cloud con `network-manager` instalado encima (VM `cl`, P3-1): NM crea perfiles en
/// `/run` y reclama `ens3`, que Netplan ya da a networkd; `ens4` queda solo para NM.
#[test]
fn network_manager_over_the_cloud_image_is_a_conflict() {
    let tree = vm("owner-cloud-nm", &["ens3", "ens4"]);
    tree.file("/etc/netplan/50-cloud-init.yaml", CLOUD_YAML);
    let (owners, warnings) = observe(&tree, &captured("cl-nm"));
    assert_eq!(
        owners["ens3"],
        json!({
            "backend": "unknown",
            "evidence": [
                signal("NetworkManager", "runtime", "nmcli: connected"),
                signal("netplan", "config", "/etc/netplan/50-cloud-init.yaml"),
                signal("netplan", "runtime", NETPLAN_RUNTIME),
            ]
        })
    );
    assert_eq!(
        owners["ens4"],
        inferred("NetworkManager", "runtime", "nmcli: connected")
    );
    assert_eq!(owners["lo"], unknown());
    assert!(warnings.is_empty(), "{warnings:?}");
}

/// Sin root, el YAML de cloud-init (0600) no se puede leer: queda la señal `runtime`, con aviso.
#[test]
fn an_unreadable_netplan_file_leaves_netplan_inferred() {
    assert!(!nix::unistd::geteuid().is_root(), "esta prueba es sin root");
    let tree = vm("owner-cloud-0600", &["ens3", "ens4"]);
    tree.file("/etc/netplan/50-cloud-init.yaml", CLOUD_YAML);
    let yaml = tree.at("/etc/netplan/50-cloud-init.yaml");
    let mode = |m| {
        fs::set_permissions(&yaml, fs::Permissions::from_mode(m))
            .unwrap_or_else(|e| panic!("{}: {e}", yaml.display()));
    };
    mode(0o000);
    let (owners, warnings) = observe(&tree, &captured("cl"));
    mode(0o644);
    assert_eq!(
        owners["ens3"],
        inferred("netplan", "runtime", NETPLAN_RUNTIME)
    );
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(
        warnings[0].starts_with("cannot read /etc/netplan/50-cloud-init.yaml: "),
        "{warnings:?}"
    );
}

/// Un YAML de `/run/netplan` no es persistido, y sombrea al de `/etc` con su nombre (P3-1).
#[test]
fn netplan_in_run_is_not_config() {
    let tree = vm("owner-netplan-run", &["ens3", "ens4"]);
    tree.file("/run/netplan/50-cloud-init.yaml", CLOUD_YAML);
    let (owners, _) = observe(&tree, &captured("cl"));
    assert_eq!(
        owners["ens3"],
        inferred("netplan", "runtime", NETPLAN_RUNTIME)
    );
    tree.file("/etc/netplan/50-cloud-init.yaml", CLOUD_YAML);
    let (owners, _) = observe(&tree, &captured("cl"));
    assert_eq!(
        owners["ens3"],
        inferred("netplan", "runtime", NETPLAN_RUNTIME),
        "el de /run sombrea al de /etc"
    );
    // Con otro nombre, el de /etc cuenta.
    fs::rename(
        tree.at("/etc/netplan/50-cloud-init.yaml"),
        tree.at("/etc/netplan/60-other.yaml"),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let (owners, _) = observe(&tree, &captured("cl"));
    assert_eq!(
        owners["ens3"],
        confirmed("netplan", "/etc/netplan/60-other.yaml", NETPLAN_RUNTIME)
    );
}

/// Dos gestores sobre la misma interfaz: `unknown` sin `confidence`, con las señales de los dos.
/// NM cuenta aunque no tenga perfil activo (D11).
#[test]
fn two_managers_on_one_interface_are_unknown_with_both_signals() {
    let tree = vm("owner-two", &["ens3", "ens4"]);
    let mut tools = captured("nd");
    tools.nm = Some((
        Ok("ens3:disconnected:\nens4:unmanaged:\nlo:unmanaged:\n".to_owned()),
        Ok(String::new()),
    ));
    let (owners, warnings) = observe(&tree, &tools);
    assert_eq!(
        owners["ens3"],
        json!({
            "backend": "unknown",
            "evidence": [
                signal("systemd-networkd", "config", "/etc/systemd/network/20-ens3.network"),
                signal("systemd-networkd", "runtime", "networkctl: configured"),
                signal("NetworkManager", "runtime", "nmcli: disconnected"),
            ]
        })
    );
    assert_eq!(
        owners["ens4"],
        confirmed(
            "systemd-networkd",
            "/etc/systemd/network/20-ens4.network",
            "networkctl: configured"
        )
    );
    assert!(warnings.is_empty(), "{warnings:?}");
}

/// Un perfil solo en memoria (`/run`, como los «Wired connection» automáticos) no es `config`.
#[test]
fn a_profile_in_run_is_only_runtime() {
    let tree = vm("owner-nm-run", &["ens3"]);
    let tools = FakeTools {
        networkd: None,
        nm: Some((
            Ok("ens3:connected:88fa\\:d51d\n".to_owned()),
            Ok("88fa\\:d51d:/run/NetworkManager/system-connections/Wired connection 1.nmconnection\n"
                .to_owned()),
        )),
        ..stopped()
    };
    let (owners, _) = observe(&tree, &tools);
    assert_eq!(
        owners["ens3"],
        inferred("NetworkManager", "runtime", "nmcli: connected")
    );
}

/// `source` y `source-directory`, con rutas relativas al fichero que las nombra (interfaces(5)).
#[test]
fn ifupdown_reads_what_interfaces_includes() {
    let tree = vm("owner-ifupdown-sources", &["ens3", "ens4"]);
    tree.file(
        INTERFACES,
        "source interfaces.d/*\nsource-directory parts\n",
    )
    .file("/etc/network/interfaces.d/ens3", "iface ens3 inet dhcp\n")
    .file(
        "/etc/network/interfaces.d/.hidden",
        "iface end0 inet dhcp\n",
    )
    .file("/etc/network/parts/ens4", "iface ens4 inet \\\n  dhcp\n")
    // `source-directory` solo incluye nombres [a-zA-Z0-9_-]+.
    .file("/etc/network/parts/ens4.bak", "iface lo inet loopback\n");
    let (owners, warnings) = observe(&tree, &stopped());
    assert_eq!(
        owners["ens3"],
        inferred("ifupdown", "config", "/etc/network/interfaces.d/ens3")
    );
    assert_eq!(
        owners["ens4"],
        inferred("ifupdown", "config", "/etc/network/parts/ens4")
    );
    assert_eq!(owners["end0"], unknown(), "los ocultos no casan con *");
    assert_eq!(owners["lo"], unknown());
    assert!(warnings.is_empty(), "{warnings:?}");
}

/// `source` y `source-directory` leen todos sus argumentos (P3-1, `report.txt`).
#[test]
fn ifupdown_reads_every_argument_of_source() {
    let tree = vm("owner-ifupdown-arguments", &["ens3", "ens4"]);
    tree.file(INTERFACES, "source a b\nsource-directory x y\n")
        .file("/etc/network/a", "iface ens3 inet dhcp\n")
        .file("/etc/network/b", "iface ens4 inet dhcp\n")
        .file("/etc/network/x/one", "iface end0 inet dhcp\n")
        .file("/etc/network/y/two", "iface lo inet loopback\n");
    let (owners, warnings) = observe(&tree, &stopped());
    assert_eq!(
        owners["ens3"],
        inferred("ifupdown", "config", "/etc/network/a")
    );
    assert_eq!(
        owners["ens4"],
        inferred("ifupdown", "config", "/etc/network/b")
    );
    assert_eq!(
        owners["end0"],
        inferred("ifupdown", "config", "/etc/network/x/one")
    );
    assert_eq!(
        owners["lo"],
        inferred("ifupdown", "config", "/etc/network/y/two")
    );
    assert!(warnings.is_empty(), "{warnings:?}");
}

/// Sin poder listar un directorio de Netplan no se sabe qué YAML gana: ninguno cuenta.
#[test]
fn an_unlistable_netplan_directory_reads_no_netplan_file() {
    assert!(!nix::unistd::geteuid().is_root(), "esta prueba es sin root");
    let tree = vm("owner-netplan-unlistable", &["ens3", "ens4"]);
    tree.file("/etc/netplan/50-cloud-init.yaml", CLOUD_YAML)
        .dir("/run/netplan");
    let run = tree.at("/run/netplan");
    let mode = |m| {
        fs::set_permissions(&run, fs::Permissions::from_mode(m))
            .unwrap_or_else(|e| panic!("{}: {e}", run.display()));
    };
    mode(0o000);
    let (owners, warnings) = observe(&tree, &captured("cl"));
    mode(0o755);
    assert_eq!(
        owners["ens3"],
        inferred("netplan", "runtime", NETPLAN_RUNTIME)
    );
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(
        warnings[0].starts_with("cannot read /run/netplan: ")
            && warnings[0].ends_with("which Netplan file wins cannot be told, so none is read"),
        "{warnings:?}"
    );
}

/// Ficheros que se incluyen a sí mismos o entre sí se leen una vez (sin el coste de reabrirlos
/// hasta la cota); una cadena de inclusiones distintas más honda que la cota para con su aviso.
#[test]
fn source_loops_are_read_once_and_deep_chains_stop() {
    let tree = vm("owner-ifupdown-loop", &["ens3", "ens4"]);
    tree.file(INTERFACES, "source interfaces interfaces.d/*\n")
        .file(
            "/etc/network/interfaces.d/a",
            "source /etc/network/interfaces.d/*\niface ens3 inet dhcp\n",
        )
        .file(
            "/etc/network/interfaces.d/b",
            "source /etc/network/interfaces.d/*\niface ens4 inet dhcp\n",
        );
    let (owners, warnings) = observe(&tree, &stopped());
    assert_eq!(
        owners["ens3"],
        inferred("ifupdown", "config", "/etc/network/interfaces.d/a")
    );
    assert_eq!(
        owners["ens4"],
        inferred("ifupdown", "config", "/etc/network/interfaces.d/b")
    );
    assert!(warnings.is_empty(), "{warnings:?}");
    // Un ciclo de ocho inclusiones que vuelve a la raíz, ya leída: sin aviso de la cota (29.1).
    let tree = vm("owner-ifupdown-cycle", &["ens3"]);
    tree.file(INTERFACES, "iface ens3 inet dhcp\nsource l1\n");
    for i in 1..8 {
        tree.file(
            &format!("/etc/network/l{i}"),
            &format!("source l{}\n", i + 1),
        );
    }
    tree.file("/etc/network/l8", "source interfaces\n");
    let (owners, warnings) = observe(&tree, &stopped());
    assert_eq!(owners["ens3"], inferred("ifupdown", "config", INTERFACES));
    assert!(warnings.is_empty(), "{warnings:?}");
    let tree = vm("owner-ifupdown-chain", &["ens3"]);
    tree.file(INTERFACES, "source chain/0\n");
    for i in 0..12 {
        tree.file(
            &format!("/etc/network/chain/{i}"),
            &format!("source {}\n", i + 1),
        );
    }
    tree.file("/etc/network/chain/12", "iface ens3 inet dhcp\n");
    let (owners, warnings) = observe(&tree, &stopped());
    assert_eq!(owners["ens3"], unknown(), "más allá de la cota no se lee");
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].contains("nested source lines"), "{warnings:?}");
}

/// Un fichero que la cota corta por un camino largo se lee por uno corto, y uno leído hondo
/// se relee por uno corto para expandir lo que la cota le cortó (hallazgo 28.1).
#[test]
fn a_shorter_path_reads_what_the_bound_cut() {
    let tree = vm("owner-ifupdown-shorter", &["ens3", "ens4"]);
    // `target`: a profundidad 9 por la cadena f1..f8, y a 1 directamente.
    // `x`: a profundidad 8 por la cadena c1..c7 (su `y` quedaría a 9), y a 1 directamente.
    tree.file(INTERFACES, "source f1 target c1 x\n")
        .file("/etc/network/target", "iface ens3 inet dhcp\n")
        .file("/etc/network/x", "source y\n")
        .file("/etc/network/y", "iface ens4 inet dhcp\n");
    for i in 1..8 {
        tree.file(
            &format!("/etc/network/f{i}"),
            &format!("source f{}\n", i + 1),
        )
        .file(
            &format!("/etc/network/c{i}"),
            &format!("source c{}\n", i + 1),
        );
    }
    tree.file("/etc/network/f8", "source target\n")
        .file("/etc/network/c7", "source x\n");
    let (owners, _) = observe(&tree, &stopped());
    assert_eq!(
        owners["ens3"],
        inferred("ifupdown", "config", "/etc/network/target")
    );
    assert_eq!(
        owners["ens4"],
        inferred("ifupdown", "config", "/etc/network/y")
    );
}

/// Con `match`, el `id` de Netplan es una etiqueta (netplan(5)): no reclama la interfaz de su
/// nombre.
#[test]
fn a_netplan_id_with_match_does_not_name_the_interface() {
    let tree = vm("owner-netplan-match", &["ens3", "ens4"]);
    let yaml = format!(
        "{CLOUD_YAML}    ens4:\n      match:\n        macaddress: \"52:54:00:00:01:99\"\n      \
         dhcp4: true\n"
    );
    tree.file("/etc/netplan/50-cloud-init.yaml", &yaml);
    let (owners, _) = observe(&tree, &captured("cl"));
    assert_eq!(owners["ens4"], unknown());
    assert_eq!(
        owners["ens3"],
        confirmed(
            "netplan",
            "/etc/netplan/50-cloud-init.yaml",
            NETPLAN_RUNTIME
        )
    );
}

/// Lo que no se puede preguntar deja fuera esa señal, con su aviso: nada se inventa.
#[test]
fn failing_managers_leave_their_signals_out_with_a_warning() {
    let tree = vm("owner-failing", &["ens3", "ens4"]);
    // Sin poder saber si los servicios corren.
    let tools = FakeTools {
        units: Err("System has not been booted with systemd".to_owned()),
        ..captured("nd")
    };
    let (owners, warnings) = observe(&tree, &tools);
    assert_eq!(owners["ens3"], unknown());
    assert_eq!(warnings.len(), 2, "{warnings:?}");
    assert!(warnings[0].starts_with("cannot tell whether systemd-networkd.service is running"));
    assert!(warnings[1].starts_with("cannot tell whether NetworkManager.service is running"));
    // networkd activo cuya orden falla o no da JSON.
    for (answer, warning) in [
        (
            Err("networkctl did not answer in 5 s".to_owned()),
            "networkctl did not answer",
        ),
        (
            Ok("not json".to_owned()),
            "networkctl --json=short list printed invalid JSON",
        ),
        (
            Ok("{}".to_owned()),
            "networkctl --json=short list has no Interfaces list",
        ),
    ] {
        let tools = FakeTools {
            networkd: Some(answer),
            ..stopped()
        };
        let (owners, warnings) = observe(&tree, &tools);
        assert_eq!(owners["ens3"], unknown());
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].starts_with(warning), "{warnings:?}");
    }
    // Sin la lista de perfiles queda la señal `runtime` de NM.
    let mut tools = captured("ni-nm");
    tools.nm = tools
        .nm
        .map(|(devices, _)| (devices, Err("nmcli connection show failed".to_owned())));
    let (owners, warnings) = observe(&tree, &tools);
    assert_eq!(
        owners["ens3"],
        inferred("NetworkManager", "runtime", "nmcli: connected")
    );
    assert_eq!(warnings, ["nmcli connection show failed"]);
}

/// Raspberry Pi OS (VM `rpi`, P3-4c): su NetworkManager guarda cada perfil en
/// `/etc/netplan/90-NM-<uuid>.yaml` y activa el que Netplan genera en `/run`. Con solo YAML suyos en
/// `/etc/netplan` y uno por perfil, el owner es NetworkManager, con el YAML como `config` (plan de
/// P3, §2.10, reglas 1, 2 y 7).
const RPI_ENS3_UUID: &str = "88fe0a39-a16b-33aa-8f14-2252a9a3cd74";
const RPI_ENS4_UUID: &str = "43fe7dc4-4dc5-3d25-9997-ac8946a7f240";
const RPI_RUN: &str = "/run/NetworkManager/system-connections";

fn rpi_yaml(uuid: &str) -> String {
    format!("/etc/netplan/90-NM-{uuid}.yaml")
}

fn rpi_owner(name: &str, uuid: &str) -> Value {
    confirmed(
        "NetworkManager",
        &rpi_yaml(uuid),
        &format!("nmcli: connected ({RPI_RUN}/netplan-{name}.nmconnection)"),
    )
}

fn rpi_netplan(name: &str) -> Value {
    inferred(
        "netplan",
        "runtime",
        &format!("nmcli: connected ({RPI_RUN}/netplan-{name}.nmconnection)"),
    )
}

#[test]
fn the_raspberry_pi_os_profile_is_network_manager() {
    let tree = vm("owner-rpi", &["ens3", "ens4"]);
    install(&tree, "rpi");
    let (owners, warnings) = observe(&tree, &captured("rpi"));
    assert_eq!(owners["ens3"], rpi_owner("ens3", RPI_ENS3_UUID));
    assert_eq!(owners["ens4"], rpi_owner("ens4", RPI_ENS4_UUID));
    assert!(warnings.is_empty(), "{warnings:?}");
}

/// Regla 1: otro YAML en `/etc/netplan` (lo borraría el reparto de NetworkManager) deja todo como
/// Netplan, como hoy.
#[test]
fn a_foreign_yaml_in_etc_netplan_keeps_netplan() {
    for name in ["50-cloud-init.yaml", "60-mine.yml"] {
        let tree = vm("owner-rpi-foreign", &["ens3", "ens4"]);
        install(&tree, "rpi");
        tree.file(&format!("/etc/netplan/{name}"), "network:\n  version: 2\n");
        let (owners, _) = observe(&tree, &captured("rpi"));
        assert_eq!(owners["ens3"]["backend"], "netplan", "{name}: {owners:?}");
        assert_eq!(owners["ens4"]["backend"], "netplan", "{name}: {owners:?}");
    }
}

/// Reglas 1 y 2: el YAML del perfil tiene que llamarse por su uuid, con una sola definición
/// `ethernets.<id>` del `netplan-<id>` activo y su `networkmanager.uuid`.
#[test]
fn the_yaml_has_to_match_the_active_profile() {
    let ens3 = rpi_yaml(RPI_ENS3_UUID);
    let base = "network:\n  version: 2\n  ethernets:\n    ens3:\n      renderer: NetworkManager\n      \
        match: {}\n      dhcp4: true\n      networkmanager:\n        uuid: \"UUID\"\n        \
        name: \"netplan-ens3\"\n";
    let other = "43fe7dc4-0000-0000-0000-000000000000";
    let cases: [(&str, String); 5] = [
        ("otro uuid dentro", base.replace("UUID", other)),
        (
            "otro id",
            base.replace("UUID", RPI_ENS3_UUID)
                .replace("    ens3:", "    eth0:"),
        ),
        (
            "dos definiciones",
            format!(
                "{}    ens9:\n      dhcp4: true\n",
                base.replace("UUID", RPI_ENS3_UUID)
            ),
        ),
        (
            "no es ethernets",
            base.replace("UUID", RPI_ENS3_UUID)
                .replace("ethernets:", "wifis:"),
        ),
        ("sin uuid", base.replace("        uuid: \"UUID\"\n", "")),
    ];
    for (case, yaml) in cases {
        let tree = vm("owner-rpi-yaml", &["ens3", "ens4"]);
        install(&tree, "rpi");
        tree.file(&ens3, &yaml);
        let (owners, _) = observe(&tree, &captured("rpi"));
        assert_eq!(owners["ens3"]["backend"], "netplan", "{case}: {owners:?}");
    }
    // Sin su YAML.
    let tree = vm("owner-rpi-noyaml", &["ens3", "ens4"]);
    install(&tree, "rpi");
    fs::remove_file(tree.at(&ens3)).unwrap_or_else(|e| panic!("{e}"));
    let (owners, _) = observe(&tree, &captured("rpi"));
    assert_eq!(owners["ens3"], rpi_netplan("ens3"));
    assert_eq!(owners["ens4"], rpi_owner("ens4", RPI_ENS4_UUID));
}

/// Sin root, el YAML (0600 en la Pi) no se puede leer: Netplan `inferred`, como hoy.
#[test]
fn an_unreadable_raspberry_pi_os_yaml_keeps_netplan_inferred() {
    assert!(!nix::unistd::geteuid().is_root(), "esta prueba es sin root");
    let tree = vm("owner-rpi-0600", &["ens3", "ens4"]);
    install(&tree, "rpi");
    let yaml = tree.at(&rpi_yaml(RPI_ENS3_UUID));
    let mode = |m| {
        fs::set_permissions(&yaml, fs::Permissions::from_mode(m))
            .unwrap_or_else(|e| panic!("{}: {e}", yaml.display()));
    };
    mode(0o000);
    let (owners, warnings) = observe(&tree, &captured("rpi"));
    mode(0o600);
    assert_eq!(owners["ens3"], rpi_netplan("ens3"));
    assert_eq!(owners["ens4"]["backend"], "netplan", "{owners:?}");
    assert!(
        warnings
            .iter()
            .any(|w| w.starts_with(&format!("cannot read {}: ", rpi_yaml(RPI_ENS3_UUID)))),
        "{warnings:?}"
    );
}
