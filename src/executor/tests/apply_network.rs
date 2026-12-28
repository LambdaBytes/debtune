//! `ARM`, `APPLY`, `VERIFY` y `awaiting_confirmation` con red (plan de P3, §2.8), de principio a
//! fin: el planner real sobre un árbol con dos `.network` de networkd y una red simulada que, como
//! networkd, sigue a lo que dice cada fichero al reconfigurar su interfaz.

use super::network::{
    LAN, LAN_BEFORE, LAN_UUID, Reconfigured, SimNet, WAN, WAN_BEFORE, default_via, file, ip, link,
};
use super::{LOCALES, Sys, locale_system};
use crate::adapters::hostname::tests::no_mounts;
use crate::executor::cut::{self, Cut, Point};
use crate::executor::{ArmError, Ctx, Progress, Run, arm, execute, recover, rollback};
use crate::fsops::Mounts;
use crate::fsops::tests::TempRoot;
use crate::inventory::{Configs, Effective, EffectiveLink, Link, NetworkdFiles, NmProfile, Owner};
use crate::model::recipe;
use crate::model::{
    ErrorCode, NetworkBackend, OwnerConfidence, PlanStatus, TransactionState, Verification,
};
use crate::planner::{Input, Planned, plan};
use crate::state::{Batch, CheckResult, EffectStatus, Operation, Reactivate, Store, Transaction};

/// `wan0` deja DHCP por una estática sin pasarela y `lan0` pasa a dar la ruta por defecto: la
/// receta la mueve de una interfaz a otra.
pub(crate) const MOVE: &str = "schema_version: 1
network:
  interfaces:
    - id: wan
      match: { name: wan0 }
      ipv4:
        method: static
        addresses: [\"192.0.2.10/24\"]
    - id: lan
      match: { name: lan0 }
      ipv4:
        method: static
        addresses: [\"198.51.100.5/24\"]
        gateway: 198.51.100.1
";

/// Lo mismo que ya hay: `wan0` por DHCP. Solo se adopta.
pub(crate) const ADOPT: &str = "schema_version: 1
network:
  interfaces:
    - id: wan
      match: { name: wan0 }
      ipv4:
        method: dhcp
";

fn resolved(mut l: EffectiveLink, dns: &[&str]) -> EffectiveLink {
    l.dns = Some(dns.iter().map(|d| ip(d)).collect());
    l.domains = Some(Vec::new());
    l
}

fn state(link: EffectiveLink, routes: Vec<crate::inventory::EffectiveRoute>) -> Reconfigured {
    Reconfigured {
        link,
        routes,
        delay_ms: 0,
    }
}

/// `wan0` por DHCP, con la ruta por defecto y el DNS de su servidor.
fn wan_dhcp() -> Reconfigured {
    state(
        resolved(link(2, "192.0.2.10", true), &["192.0.2.53"]),
        vec![default_via("wan0", "192.0.2.1", "dhcp")],
    )
}

fn wan_static() -> Reconfigured {
    state(resolved(link(2, "192.0.2.10", false), &[]), Vec::new())
}

fn lan_plain() -> Reconfigured {
    state(resolved(link(3, "198.51.100.5", false), &[]), Vec::new())
}

fn lan_gateway() -> Reconfigured {
    state(
        resolved(link(3, "198.51.100.5", false), &[]),
        vec![default_via("lan0", "198.51.100.1", "static")],
    )
}

/// Un sistema con `wan0` y `lan0` de networkd (confirmados) y sus `.network`; la red simulada da
/// a cada interfaz, al reconfigurarla, el estado de lo que dice su fichero.
pub(crate) fn system(name: &str) -> (TempRoot, Sys) {
    system_with(name, false)
}

/// El keyfile de `lan0` cuando la gestiona NetworkManager: lo mismo que `LAN_BEFORE`.
pub(crate) const LAN_KEYFILE: &str = "/etc/NetworkManager/system-connections/lan.nmconnection";
pub(crate) const LAN_KEYFILE_BEFORE: &str = "[connection]\nid=lan\n\
    uuid=72a98199-52df-478f-b8a9-ea80303e0dcb\ntype=ethernet\ninterface-name=lan0\n\n[ipv4]\n\
    method=manual\naddress1=198.51.100.5/24\n";

/// `system`, con `lan0` de NetworkManager si `lan_nm` (plan de P3, §2.9): su keyfile, su perfil
/// activo y la red simulada siguiendo lo que dice el keyfile al levantarlo.
pub(crate) fn system_with(name: &str, lan_nm: bool) -> (TempRoot, Sys) {
    network_in(TempRoot::new(name), lan_nm)
}

/// `system_with` sobre el árbol `t`, que puede traer ya otras cosas (los locales).
fn network_in(t: TempRoot, lan_nm: bool) -> (TempRoot, Sys) {
    t.mkdir_mode("etc/systemd/network", 0o755);
    t.write(WAN.trim_start_matches('/'), WAN_BEFORE.as_bytes(), 0o644);
    t.write(LAN.trim_start_matches('/'), LAN_BEFORE.as_bytes(), 0o644);
    if lan_nm {
        t.mkdir_mode("etc/NetworkManager/system-connections", 0o755);
        t.write(
            LAN_KEYFILE.trim_start_matches('/'),
            LAN_KEYFILE_BEFORE.as_bytes(),
            0o600,
        );
    }
    let (w, l) = (wan_dhcp(), lan_plain());
    let mut net = SimNet::new(Effective {
        links: [("wan0".to_owned(), w.link), ("lan0".to_owned(), l.link)].into(),
        routes: w.routes,
        dns_problem: None,
    });
    for (i, (name, object)) in [("wan0", WAN), ("lan0", LAN)].into_iter().enumerate() {
        let nm = lan_nm && name == "lan0";
        net.owners.interfaces.insert(
            name.to_owned(),
            Owner {
                backend: if nm {
                    NetworkBackend::NetworkManager
                } else {
                    NetworkBackend::SystemdNetworkd
                },
                confidence: Some(OwnerConfidence::Confirmed),
                evidence: Vec::new(),
            },
        );
        net.links.insert(
            name.to_owned(),
            Link {
                mac: Ok(format!("52:54:00:00:00:0{i}")),
                ethernet: Ok(true),
                loopback: false,
                configs: if nm {
                    Configs {
                        networkd: None,
                        nm: Some(NmProfile {
                            uuid: LAN_UUID.to_owned(),
                            file: Some(LAN_KEYFILE.to_owned()),
                            netplan: None,
                        }),
                    }
                } else {
                    Configs {
                        networkd: Some(NetworkdFiles {
                            network_file: Some(object.to_owned()),
                            dropins: Vec::new(),
                        }),
                        nm: None,
                    }
                },
            },
        );
    }
    net.by_file.insert(
        "wan0".to_owned(),
        (
            t.abs(WAN.trim_start_matches('/')),
            vec![
                ("DHCP=yes", wan_dhcp()),
                ("Address=192.0.2.10/24", wan_static()),
            ],
        ),
    );
    net.by_file.insert(
        "lan0".to_owned(),
        if lan_nm {
            (
                t.abs(LAN_KEYFILE.trim_start_matches('/')),
                vec![
                    ("gateway=198.51.100.1", lan_gateway()),
                    ("address1=", lan_plain()),
                ],
            )
        } else {
            (
                t.abs(LAN.trim_start_matches('/')),
                vec![
                    ("Gateway=198.51.100.1", lan_gateway()),
                    ("Address=", lan_plain()),
                ],
            )
        },
    );
    let sys = Sys::new(&t, "old");
    *sys.net.borrow_mut() = Some(net);
    (t, sys)
}

fn planned_with(t: &TempRoot, sys: &Sys, text: &str, mounts: &Mounts) -> Planned {
    let recipe = recipe::parse(text.as_bytes()).unwrap();
    plan(&Input {
        root: &t.root(),
        effects: sys,
        mounts,
        recipe: &recipe,
        recipe_bytes: text.as_bytes(),
        resolve_drift: &[],
        keep_managed: false,
        confirm_within: crate::planner::CONFIRM_DEFAULT,
        completed: &std::collections::BTreeMap::new(),
        state: None,
    })
}

/// `ARM` y `execute` de `text`, con las escrituras anotadas entre las órdenes del doble, y un
/// corte en `point`.
fn apply(
    t: &TempRoot,
    sys: &Sys,
    text: &str,
    point: Option<Point>,
) -> (Planned, Result<Result<Run, Cut>, ArmError>) {
    let root = t.root();
    let store = Store::open(&root).unwrap();
    let planned = planned_with(t, sys, text, &no_mounts());
    assert_eq!(
        planned.plan.status,
        PlanStatus::Planned,
        "{:#?}",
        planned.plan.blocked
    );
    let mounts = no_mounts();
    let progress = |p: Progress<'_>| match p {
        Progress::Effect { object, .. } => sys.log(format!("write {object}")),
        Progress::Restore { object } => sys.log(format!("restore {object}")),
        _ => {}
    };
    let ctx = Ctx {
        root: &root,
        store: &store,
        actions: sys,
        mounts: &mounts,
        progress: &progress,
        lock: None,
    };
    let id = store.next_id().unwrap();
    let run = arm(&ctx, id, &planned).map(|tx| {
        cut::arm_at(point);
        let run = execute(&ctx, tx, &planned);
        cut::arm_at(None);
        run
    });
    (planned, run)
}

fn saved(t: &TempRoot) -> Transaction {
    let store = Store::open(&t.root()).unwrap();
    let id = store.transactions().unwrap().pop().unwrap();
    store.load(&id).unwrap()
}

fn net_calls(sys: &Sys) -> Vec<String> {
    sys.calls()
        .into_iter()
        .filter(|c| !c.starts_with("systemd-run") && !c.starts_with("systemctl"))
        .collect()
}

#[test]
fn a_moved_default_route_is_applied_in_batches_verified_and_awaits_confirmation() {
    let (t, sys) = system("net-apply");
    let (planned, run) = apply(&t, &sys, MOVE, None);
    let run = run.unwrap().unwrap();
    let tx = &run.transaction;
    assert_eq!(tx.state(), Some(TransactionState::AwaitingConfirmation));
    let id = tx.transaction_id.clone();
    // El temporizador antes de escribir nada, a la hora límite: 60 s + 120 s.
    assert_eq!(
        sys.calls()[0],
        format!("systemd-run debtune-recover-{id} 180000 {id}")
    );
    // Primero la que pierde la ruta por defecto, hasta que la deja; después la que la recibe.
    assert_eq!(
        net_calls(&sys),
        [
            format!("write {WAN}"),
            "networkctl reload".to_owned(),
            "networkctl reconfigure wan0".to_owned(),
            format!("write {LAN}"),
            "networkctl reload".to_owned(),
            "networkctl reconfigure lan0".to_owned(),
        ]
    );
    // Los campos dicen lo escrito y verificado, a falta de confirmar (las adopciones, escritas,
    // como en P2).
    for f in &tx.fields {
        let want = match f.change {
            crate::state::Change::Set => crate::state::FieldResult::Verified,
            _ => crate::state::FieldResult::Written,
        };
        assert_eq!(f.result, Some(want), "{}", f.field);
    }
    let net = tx.network.as_ref().unwrap();
    assert_eq!(net.timer, Some(format!("debtune-recover-{id}")));
    assert_eq!(net.deadline_mono, 1_000_000 + 180_000);
    assert!(net.remote);
    assert!(net.applied_boot.is_some());
    assert_eq!(
        net.holder.as_ref().map(|h| h.operation),
        Some(Operation::Apply)
    );
    let order: Vec<(&str, Batch)> = net
        .interfaces
        .iter()
        .map(|i| (i.name.as_str(), i.batch))
        .collect();
    assert_eq!(
        order,
        [("wan0", Batch::LosesDefault), ("lan0", Batch::Other)]
    );
    // Las verificaciones de lo que cambió, todas bien, en el `outcome` provisional.
    let checks: Vec<(String, Verification, CheckResult)> = tx
        .outcome
        .as_ref()
        .unwrap()
        .checks
        .iter()
        .map(|c| (c.field.clone(), c.check, c.result))
        .collect();
    assert!(
        checks.iter().all(|c| c.2 == CheckResult::Passed),
        "{checks:?}"
    );
    assert!(checks.contains(&(
        "network.interfaces.lan.match.name".to_owned(),
        Verification::ConfiguredRoutes,
        CheckResult::Passed
    )));
    // Sin estado final: la reserva, la marca y el target siguen tomados.
    let store = Store::open(&t.root()).unwrap();
    assert!(store.network_pending().unwrap());
    assert_eq!(store.unfinished().unwrap().len(), 1);
    assert!(t.exists(&format!("var/lib/debtune/transactions/{id}/reserve")));
    // Lo que se guardó cabe en lo que el plan estimó para el espacio (P3-3a, `record_size`).
    let size = t
        .read(&format!(
            "var/lib/debtune/transactions/{id}/transaction.json"
        ))
        .len() as u64;
    let estimate = crate::planner::record_estimate(&planned);
    assert!(size <= estimate, "{size} > {estimate}");
}

/// Con `lan0` de NetworkManager: la ruta por defecto pasa de `wan0` (networkd) a `lan0` por
/// tandas, `lan0` con su keyfile editado, cargado y levantado, el registro dice con qué se
/// reactiva cada una, y `rollback` lo deshace al revés con las mismas órdenes (plan de P3, §2.9).
#[test]
fn a_network_manager_interface_is_applied_and_rolled_back_with_its_profile() {
    let (t, sys) = system_with("net-apply-nm", true);
    let (_, run) = apply(&t, &sys, MOVE, None);
    let tx = run.unwrap().unwrap().transaction;
    assert_eq!(tx.state(), Some(TransactionState::AwaitingConfirmation));
    assert_eq!(
        net_calls(&sys),
        [
            format!("write {WAN}"),
            "networkctl reload".to_owned(),
            "networkctl reconfigure wan0".to_owned(),
            format!("write {LAN_KEYFILE}"),
            format!("LoadConnections {LAN_KEYFILE} {LAN_UUID}"),
            format!("nmcli up {LAN_UUID} ifname lan0"),
        ]
    );
    assert_eq!(
        file(&t, LAN_KEYFILE),
        LAN_KEYFILE_BEFORE.replace(
            "address1=198.51.100.5/24\n",
            "address1=198.51.100.5/24\ngateway=198.51.100.1\n"
        )
    );
    assert_eq!(file(&t, LAN), LAN_BEFORE, "el .network de lan0 no se toca");
    let reactivate: Vec<(&str, Option<Reactivate>)> = tx
        .network
        .as_ref()
        .unwrap()
        .interfaces
        .iter()
        .map(|i| (i.name.as_str(), i.reactivate.clone()))
        .collect();
    assert_eq!(
        reactivate,
        [
            ("wan0", Some(Reactivate::Networkd)),
            (
                "lan0",
                Some(Reactivate::NetworkManager {
                    file: LAN_KEYFILE.to_owned(),
                    uuid: LAN_UUID.to_owned(),
                    netplan: None,
                })
            ),
        ]
    );

    sys.calls.borrow_mut().clear();
    let root = t.root();
    let store = Store::open(&root).unwrap();
    let mounts = no_mounts();
    let progress = |p: Progress<'_>| {
        if let Progress::Restore { object } = p {
            sys.log(format!("restore {object}"));
        }
    };
    let ctx = Ctx {
        root: &root,
        store: &store,
        actions: &sys,
        mounts: &mounts,
        progress: &progress,
        lock: None,
    };
    let tx = store.unfinished().unwrap().remove(0);
    let run = rollback(&ctx, tx).unwrap().unwrap();
    assert_eq!(run.transaction.state(), Some(TransactionState::RolledBack));
    assert_eq!(
        net_calls(&sys),
        [
            format!("restore {LAN_KEYFILE}"),
            format!("LoadConnections {LAN_KEYFILE} {LAN_UUID}"),
            format!("nmcli up {LAN_UUID} ifname lan0"),
            format!("restore {WAN}"),
            "networkctl reload".to_owned(),
            "networkctl reconfigure wan0".to_owned(),
        ]
    );
    assert_eq!(file(&t, LAN_KEYFILE), LAN_KEYFILE_BEFORE);
    assert_eq!(file(&t, WAN), WAN_BEFORE);
}

/// Con NetworkManager, un enlace sin servidores DNS propios no recibe en resolved los dominios de
/// búsqueda de su keyfile (`p34b.dns-search-without-servers`): `VERIFY` no los espera. Con
/// networkd sí (P3-4b, plan de P3, §2.9).
#[test]
fn without_dns_servers_network_manager_search_domains_are_not_expected() {
    let (t, sys) = system_with("net-nm-domains", true);
    t.write(
        LAN_KEYFILE.trim_start_matches('/'),
        format!("{LAN_KEYFILE_BEFORE}dns-search=example.org;\n").as_bytes(),
        0o600,
    );
    let planned = planned_with(&t, &sys, MOVE, &no_mounts());
    let lan = planned
        .network
        .iter()
        .find(|n| n.record.name == "lan0")
        .unwrap();
    assert!(lan.expected.dns.is_empty());
    assert_eq!(lan.expected.domains, Vec::<String>::new());

    let (t, sys) = system_with("net-nd-domains", false);
    t.write(
        LAN.trim_start_matches('/'),
        format!("{LAN_BEFORE}Domains=example.org\n").as_bytes(),
        0o644,
    );
    let planned = planned_with(&t, &sys, MOVE, &no_mounts());
    let lan = planned
        .network
        .iter()
        .find(|n| n.record.name == "lan0")
        .unwrap();
    assert_eq!(lan.expected.domains, ["example.org"]);
}

/// `VERIFY` encuentra en resolved los dominios de búsqueda que networkd deja de `Domains=`: sin los
/// de localhost, una vez cada uno con la grafía del primero, y sin los que también son de
/// encaminamiento (networkd y resolved 257, VM `nd`, 4-12-2026; el inventario no lee los de
/// encaminamiento). Esperarlos tal cual revertía el cambio de los servidores DNS.
#[test]
fn a_dns_change_verifies_the_search_domains_networkd_keeps() {
    for (i, (domains, search)) in [
        (
            "Domains=Lab.Example. lab.example example.org localhost\n",
            &["Lab.Example", "example.org"][..],
        ),
        (
            "Domains=~lab.example Lab.example ok.example\n",
            &["ok.example"],
        ),
        (
            "Domains=\\~lab.example\nDomains=lab.example ok.example\n",
            &["ok.example"],
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let (t, sys) = system(&format!("net-nd-domains-verify-{i}"));
        t.write(
            LAN.trim_start_matches('/'),
            format!("{LAN_BEFORE}{domains}").as_bytes(),
            0o644,
        );
        let mut lan = resolved(link(3, "198.51.100.5", false), &["192.0.2.53"]);
        lan.domains = Some(search.iter().map(|d| (*d).to_owned()).collect());
        sys.net
            .borrow_mut()
            .as_mut()
            .unwrap()
            .by_file
            .get_mut("lan0")
            .unwrap()
            .1 = vec![("DNS=192.0.2.53", state(lan, Vec::new()))];
        let (_, run) = apply(&t, &sys, LAN_DNS, None);
        let tx = run.unwrap().unwrap().transaction;
        assert_eq!(
            tx.state(),
            Some(TransactionState::AwaitingConfirmation),
            "{domains}: {:?}",
            tx.outcome
        );
    }
}

/// Lo mismo con NetworkManager 1.52.1, que entrega a resolved otros dominios que networkd (VM
/// `nm`, 8-12-2026): sin el `.` final, los que empiezan por `.` ni los repetidos exactos, con el
/// `~` del último de los iguales, escapados como los enseña, y ninguno si rechaza un nombre o
/// GKeyFile un escape. Con `c.example.` o `bad\q.example`, `VERIFY` revertía. Con
/// `never-default=true`, `x_y.example` es un dominio.
#[test]
fn a_dns_change_verifies_the_search_domains_network_manager_hands_to_resolved() {
    for (i, (lines, kept)) in [
        ("dns-search=c.example.;\n", &["c.example"][..]),
        (
            "dns-search=a.example;A.Example;a.example.;b.example;\n",
            &["a.example", "b.example"],
        ),
        ("dns-search=.;..g;f.example;\n", &["f.example"]),
        (
            "dns-search=a.example;~a.example;a.example.;ok.example;\n",
            &["ok.example"],
        ),
        (
            "dns-search=ñ.example;l.example;\n",
            &["\\195\\177.example", "l.example"],
        ),
        ("dns-search=~.x;y.example;\n", &[]),
        ("dns-search=~lab.example;bad\\q.example;ok.example;\n", &[]),
        ("never-default=true\ndns-search=~lab.example;\0\\q;\n", &[]),
        (
            "never-default=true\ndns-search=x_y.example;\n",
            &["x_y.example"],
        ),
        (
            "never-default=true\ndns-search=x~y.example;\n",
            &["x\\126y.example"],
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let (t, sys) = system_with(&format!("net-nm-domains-verify-{i}"), true);
        t.write(
            LAN_KEYFILE.trim_start_matches('/'),
            format!("{LAN_KEYFILE_BEFORE}{lines}").as_bytes(),
            0o600,
        );
        let mut lan = resolved(link(3, "198.51.100.5", false), &["192.0.2.53"]);
        lan.domains = Some(kept.iter().map(|d| (*d).to_owned()).collect());
        {
            let mut net = sys.net.borrow_mut();
            let net = net.as_mut().unwrap();
            net.nm_mode = Some(Ok("systemd-resolved".to_owned()));
            net.by_file.get_mut("lan0").unwrap().1 =
                vec![("dns=192.0.2.53", state(lan, Vec::new()))];
        }
        let (_, run) = apply(&t, &sys, LAN_DNS, None);
        let tx = run.unwrap().unwrap().transaction;
        assert_eq!(
            tx.state(),
            Some(TransactionState::AwaitingConfirmation),
            "{lines}: {:?}",
            tx.outcome
        );
    }
}

/// `lan0` con la misma dirección y servidores DNS propios.
const LAN_DNS: &str = "schema_version: 1
network:
  interfaces:
    - id: lan
      match: { name: lan0 }
      ipv4:
        method: static
        addresses: [\"198.51.100.5/24\"]
      dns:
        method: static
        servers: [\"192.0.2.53\"]
";

/// Un keyfile que NetworkManager no carga en `APPLY` es un fallo de activación: se revierte, y la
/// reversión vuelve a cargar el de antes (plan de P3, §2.9).
#[test]
fn a_keyfile_network_manager_does_not_load_is_rolled_back_in_apply() {
    let (t, sys) = system_with("net-apply-nm-load", true);
    sys.net.borrow_mut().as_mut().unwrap().fail = Some("load".to_owned());
    let (_, run) = apply(&t, &sys, MOVE, None);
    let tx = run.unwrap().unwrap().transaction;
    assert_eq!(tx.state(), Some(TransactionState::RolledBack));
    let error = tx.outcome.as_ref().unwrap().error.clone().unwrap();
    assert!(
        error.contains("reactivating lan0") && error.contains("did not load"),
        "{error}"
    );
    assert_eq!(file(&t, LAN_KEYFILE), LAN_KEYFILE_BEFORE);
    assert_eq!(file(&t, WAN), WAN_BEFORE);
}

#[test]
fn without_its_timer_nothing_is_written() {
    let (t, sys) = system("net-no-timer");
    sys.no_timer.set(true);
    let (_, run) = apply(&t, &sys, MOVE, None);
    let Err(ArmError::NoSpace(why)) = run else {
        panic!("se armó sin temporizador: {run:?}");
    };
    assert!(why.contains("cannot arm the network recovery"), "{why}");
    assert_eq!(file(&t, WAN), WAN_BEFORE);
    assert_eq!(file(&t, LAN), LAN_BEFORE);
    let store = Store::open(&t.root()).unwrap();
    assert!(store.transactions().unwrap().is_empty());
    assert!(!store.network_pending().unwrap(), "la marca queda");
    assert!(!net_calls(&sys).iter().any(|c| c.starts_with("networkctl")));
}

/// Compilar los locales de la receta es parte de `ARM`, no de los 60 s de `APPLY` y `VERIFY`: en
/// la Raspberry Pi 3B+ de pruebas, 18 locales tardaron unos 212 s, más que el plazo entero, y
/// `apply` paraba con `ROLLBACK_UNAVAILABLE` sin aplicar nada. La hora límite se fija al armar el
/// temporizador, ya preparado el archivo, y la red tiene sus 60 s y la espera de confirmar enteros.
#[test]
fn a_network_change_after_slow_locales_keeps_its_whole_deadline() {
    let (t, sys) = network_in(locale_system("net-slow-locales"), false);
    sys.localedef_ms.set(200_000);
    let (_, run) = apply(&t, &sys, &format!("{MOVE}system:\n{LOCALES}"), None);
    let run = run.unwrap().unwrap();
    let tx = &run.transaction;
    assert_eq!(tx.state(), Some(TransactionState::AwaitingConfirmation));
    assert_ne!(file(&t, WAN), WAN_BEFORE);
    assert_ne!(file(&t, LAN), LAN_BEFORE);
    // Primero se compila; después se arma el temporizador, con el plazo entero (60 s + 120 s).
    let id = tx.transaction_id.clone();
    let calls = sys.calls();
    let compiled = calls.iter().position(|c| c.starts_with("localedef "));
    let armed = calls
        .iter()
        .position(|c| *c == format!("systemd-run debtune-recover-{id} 180000 {id}"));
    assert!(
        compiled.is_some() && armed.is_some() && compiled < armed,
        "{calls:?}"
    );
    let net = tx.network.as_ref().unwrap();
    assert_eq!(net.deadline_mono, 1_000_000 + 200_000 + 180_000);
}

#[test]
fn a_failed_activation_is_rolled_back_in_reverse() {
    let (t, sys) = system("net-activation-fails");
    sys.net.borrow_mut().as_mut().unwrap().fail = Some("lan0".to_owned());
    let (_, run) = apply(&t, &sys, MOVE, None);
    let run = run.unwrap().unwrap();
    assert_eq!(run.transaction.state(), Some(TransactionState::RolledBack));
    let error = run
        .transaction
        .outcome
        .as_ref()
        .unwrap()
        .error
        .clone()
        .unwrap();
    assert!(error.contains("reactivating lan0"), "{error}");
    assert_eq!(
        net_calls(&sys)[6..],
        [
            format!("restore {LAN}"),
            "networkctl reload".to_owned(),
            "networkctl reconfigure lan0".to_owned(),
            format!("restore {WAN}"),
            "networkctl reload".to_owned(),
            "networkctl reconfigure wan0".to_owned(),
        ]
    );
    assert_eq!(file(&t, WAN), WAN_BEFORE);
    assert_eq!(file(&t, LAN), LAN_BEFORE);
    let store = Store::open(&t.root()).unwrap();
    assert!(!store.network_pending().unwrap());
}

#[test]
fn an_interface_that_keeps_its_default_route_stops_apply_before_the_other_gets_one() {
    let (t, sys) = system("net-keeps-default");
    // `wan0` sigue con la ruta de DHCP aunque su fichero ya no la da.
    sys.net
        .borrow_mut()
        .as_mut()
        .unwrap()
        .by_file
        .get_mut("wan0")
        .unwrap()
        .1 = vec![("", wan_dhcp())];
    let (_, run) = apply(&t, &sys, MOVE, None);
    let run = run.unwrap().unwrap();
    let error = run
        .transaction
        .outcome
        .as_ref()
        .unwrap()
        .error
        .clone()
        .unwrap();
    assert!(error.contains("wan0 still has a default route"), "{error}");
    // `lan0` nunca se escribió ni se reactivó: nunca dos rutas por defecto.
    assert!(!net_calls(&sys).contains(&format!("write {LAN}")));
    assert_eq!(file(&t, LAN), LAN_BEFORE);
    // Esperó hasta `ARM` + 60 s.
    assert!(sys.clock.get() >= 1_000_000 + 60_000);
}

/// `ip -j route` no da `metric` cuando es 0 (VM `nd`; revisión): una ruta con la métrica 0
/// declarada se verifica igual.
#[test]
fn a_route_with_metric_zero_is_verified() {
    let (t, sys) = system("net-metric-zero");
    let route = crate::inventory::EffectiveRoute {
        destination: Some((ip("10.0.0.0"), 8)),
        gateway: Some(ip("198.51.100.254")),
        device: "lan0".to_owned(),
        protocol: "static".to_owned(),
        metric: None,
    };
    sys.net
        .borrow_mut()
        .as_mut()
        .unwrap()
        .by_file
        .get_mut("lan0")
        .unwrap()
        .1 = vec![(
        "Destination=10.0.0.0/8",
        state(resolved(link(3, "198.51.100.5", false), &[]), vec![route]),
    )];
    let recipe = "schema_version: 1
network:
  interfaces:
    - id: lan
      match: { name: lan0 }
      routes: [{destination: 10.0.0.0/8, via: 198.51.100.254, metric: 0}]
";
    let (_, run) = apply(&t, &sys, recipe, None);
    let tx = run.unwrap().unwrap().transaction;
    assert_eq!(
        tx.state(),
        Some(TransactionState::AwaitingConfirmation),
        "{:?}",
        tx.outcome
    );
}

#[test]
fn what_is_not_verified_by_the_deadline_is_rolled_back() {
    let (t, sys) = system("net-verify-times-out");
    // `lan0` no llega a tener su ruta por defecto.
    sys.net
        .borrow_mut()
        .as_mut()
        .unwrap()
        .by_file
        .get_mut("lan0")
        .unwrap()
        .1 = vec![("", lan_plain())];
    let (_, run) = apply(&t, &sys, MOVE, None);
    let run = run.unwrap().unwrap();
    assert_eq!(run.transaction.state(), Some(TransactionState::RolledBack));
    let error = run
        .transaction
        .outcome
        .as_ref()
        .unwrap()
        .error
        .clone()
        .unwrap();
    assert!(
        error.starts_with("VERIFY_FAILED: network.interfaces.lan.match.name configured_routes"),
        "{error}"
    );
    assert!(sys.clock.get() >= 1_000_000 + 60_000);
    assert_eq!(file(&t, LAN), LAN_BEFORE);
}

#[test]
fn a_rollback_in_apply_while_the_system_shuts_down_is_finished_by_the_boot_units() {
    // Un `apply` sin orden respecto a la red al apagar (un TTY de `systemd-run --pty`, fuera de
    // una sesión) sigue mientras D-Bus se para en mitad de VERIFY. Desde ahí la red no se puede
    // leer; la reversión en línea no se cierra y la termina `--verify` al arrancar (plan de P3,
    // §2.8).
    let (t, sys) = system("net-apply-stopping");
    sys.stopping.set(true);
    let root = t.root();
    let store = Store::open(&root).unwrap();
    let planned = planned_with(&t, &sys, MOVE, &no_mounts());
    let mounts = no_mounts();
    let progress = |p: Progress<'_>| {
        if let Progress::Verifying = p {
            sys.net.borrow_mut().as_mut().unwrap().unreadable = Some("D-Bus stopped".to_owned());
        }
    };
    let ctx = Ctx {
        root: &root,
        store: &store,
        actions: &sys,
        mounts: &mounts,
        progress: &progress,
        lock: None,
    };
    let tx = arm(&ctx, store.next_id().unwrap(), &planned).unwrap();
    let run = execute(&ctx, tx, &planned).unwrap();
    assert_eq!(run.transaction.state(), Some(TransactionState::RollingBack));
    assert!(store.network_pending().unwrap());

    // El siguiente arranque, con la red legible.
    sys.stopping.set(false);
    sys.net.borrow_mut().as_mut().unwrap().unreadable = None;
    let tx = store.load(&run.transaction.transaction_id).unwrap();
    let run = recover(&ctx, tx, "the system restarted before it was confirmed").unwrap();
    assert_eq!(run.transaction.state(), Some(TransactionState::RolledBack));
    assert!(!store.network_pending().unwrap());
    assert_eq!(file(&t, WAN), WAN_BEFORE);
    assert_eq!(file(&t, LAN), LAN_BEFORE);
}

#[test]
fn what_finishes_after_the_60_seconds_of_apply_is_rolled_back() {
    let (t, sys) = system("net-late");
    // Cada reactivación tarda 30,5 s: la segunda acaba después de `ARM` + 60 s, y lo que se lea
    // entonces, aunque esté bien, ya no deja la espera de confirmar que se autorizó.
    sys.reconfigure_ms.set(30_500);
    let (_, run) = apply(&t, &sys, MOVE, None);
    let run = run.unwrap().unwrap();
    assert_eq!(run.transaction.state(), Some(TransactionState::RolledBack));
    let error = run
        .transaction
        .outcome
        .as_ref()
        .unwrap()
        .error
        .clone()
        .unwrap();
    assert!(error.contains("ran out"), "{error}");
}

/// 90.1: si `apply` se para entre armar el temporizador
/// y publicar más de lo que falta para la hora límite, el temporizador vence sin encontrar la
/// transacción y no vuelve. Al seguir, `execute` no escribe nada de red pasados los 60 s de
/// `APPLY`: lo escrito ya no tendría recuperación en caliente.
#[test]
fn nothing_of_the_network_is_written_after_the_60_seconds_of_apply() {
    let (t, sys) = system("net-paused-after-arm");
    let root = t.root();
    let store = Store::open(&root).unwrap();
    let planned = planned_with(&t, &sys, MOVE, &no_mounts());
    let mounts = no_mounts();
    let progress = |p: Progress<'_>| {
        if let Progress::Effect { object, .. } = p {
            sys.log(format!("write {object}"));
        }
    };
    let ctx = Ctx {
        root: &root,
        store: &store,
        actions: &sys,
        mounts: &mounts,
        progress: &progress,
        lock: None,
    };
    let tx = arm(&ctx, store.next_id().unwrap(), &planned).unwrap();
    // La pausa entre armar y publicar: pasada la hora límite (`ARM` + 60 s + 120 s), el
    // temporizador ya venció.
    sys.clock.set(sys.clock.get() + 180_001);
    let run = execute(&ctx, tx, &planned).unwrap();
    assert_eq!(run.transaction.state(), Some(TransactionState::RolledBack));
    let error = run
        .transaction
        .outcome
        .as_ref()
        .unwrap()
        .error
        .clone()
        .unwrap();
    assert!(
        error.contains("ran out") && error.contains("was written"),
        "{error}"
    );
    // Ninguno se escribió: siguen `pending`. Sin el arreglo, el primero se escribía y acababa
    // `restored` (se mira justo antes de escribir).
    assert!(
        run.transaction
            .effects
            .iter()
            .all(|e| e.status == EffectStatus::Pending),
        "{:?}",
        run.transaction.effects
    );
    assert_eq!(file(&t, WAN), WAN_BEFORE);
    assert_eq!(file(&t, LAN), LAN_BEFORE);
    // El aviso del primer efecto, que no llegó a escribirse; y la reversión: ya en `applying`,
    // reactiva lo que no cambió y comprueba que corre como antes, como cualquier reversión de
    // `apply` (`restore_all`).
    assert_eq!(
        net_calls(&sys),
        [
            "write /etc/systemd/network/10-wan.network",
            "networkctl reload",
            "networkctl reconfigure lan0",
            "networkctl reload",
            "networkctl reconfigure wan0",
        ]
    );
}

#[test]
fn a_network_plan_that_only_adopts_writes_and_arms_nothing() {
    let (t, sys) = system("net-adopt");
    let (planned, run) = apply(&t, &sys, ADOPT, None);
    assert!(planned.network.is_empty());
    let run = run.unwrap().unwrap();
    assert_eq!(run.transaction.state(), Some(TransactionState::Committed));
    assert_eq!(run.transaction.network, None);
    assert!(sys.calls().is_empty(), "{:?}", sys.calls());
    let store = Store::open(&t.root()).unwrap();
    assert!(!store.network_pending().unwrap());
    assert_eq!(
        store.index_view().unwrap().fields["network.interfaces.wan.ipv4.method"].value,
        Some(crate::state::Value::Text("dhcp".to_owned()))
    );
}

#[test]
fn a_cut_before_the_second_activation_is_rolled_back_by_rollback() {
    let (t, sys) = system("net-cut-activation");
    let (_, run) = apply(&t, &sys, MOVE, Some(Point::BeforeActivate(1)));
    assert!(matches!(run, Ok(Err(Cut(Point::BeforeActivate(1))))));
    assert_ne!(file(&t, LAN), LAN_BEFORE, "lan0 ya se escribió");
    let tx = saved(&t);
    assert_eq!(tx.state(), Some(TransactionState::Applying));
    let root = t.root();
    let store = Store::open(&root).unwrap();
    let mounts = no_mounts();
    let ctx = Ctx {
        root: &root,
        store: &store,
        actions: &sys,
        mounts: &mounts,
        progress: &super::no_progress,
        lock: None,
    };
    let run = rollback(&ctx, tx).unwrap().unwrap();
    assert_eq!(run.transaction.state(), Some(TransactionState::RolledBack));
    assert_eq!(file(&t, WAN), WAN_BEFORE);
    assert_eq!(file(&t, LAN), LAN_BEFORE);
}

#[test]
fn a_network_file_on_a_mount_point_is_not_replaced() {
    let (t, sys) = system("net-mounted");
    let mounts = Mounts::given(Ok(vec![t.abs(LAN.trim_start_matches('/'))]));
    let planned = planned_with(&t, &sys, MOVE, &mounts);
    assert_eq!(planned.plan.status, PlanStatus::Blocked);
    assert!(
        planned
            .plan
            .blocked
            .iter()
            .any(|c| c.code == Some(ErrorCode::Unsupported)
                && c.message.contains("is a mount point")),
        "{:#?}",
        planned.plan.blocked
    );
    assert!(planned.network.iter().all(|n| n.record.name != "lan0"));
}

#[test]
fn without_the_boot_recovery_armed_a_network_change_is_blocked() {
    let (t, sys) = system("net-not-armed");
    *sys.recovery.borrow_mut() =
        Some("debtune-recover.service is not enabled (disabled)".to_owned());
    let planned = planned_with(&t, &sys, MOVE, &no_mounts());
    assert_eq!(planned.plan.status, PlanStatus::Blocked);
    assert!(
        planned
            .plan
            .blocked
            .iter()
            .any(|c| c.code == Some(ErrorCode::RollbackUnavailable)
                && c.message.contains("is not enabled")),
        "{:#?}",
        planned.plan.blocked
    );
    // Solo adoptar no lo necesita.
    let planned = planned_with(&t, &sys, ADOPT, &no_mounts());
    assert_eq!(planned.plan.status, PlanStatus::Planned);
}
