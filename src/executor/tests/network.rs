//! La reversión de red por tandas (plan de P3, §2.8), sobre una transacción de red montada como
//! la deja `APPLY` y una red simulada en el doble de `Actions`: lo efectivo, lo que deja cada
//! `networkctl reconfigure` y cuándo, y el reloj que avanzan las esperas.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::Path;

use super::Sys;
use crate::adapters::hostname::tests::no_mounts;
use crate::executor::cut::{self, Point};
use crate::executor::{Ctx, Progress, Run, recover, rollback};
use crate::fsops::tests::TempRoot;
use crate::inventory::{
    Effective, EffectiveAddress, EffectiveLink, EffectiveRoute, NetworkState, Owners, Resolver,
};
use crate::model::{TargetKind, TransactionState, Verification};
use crate::state::{
    AddressRecord, Batch, Change, CheckResult, DefaultRoute, Description, EffectRecord,
    EffectStatus, FieldRecord, FieldResult, InterfaceRecord, LinkRecord, MAX_DETAIL, NetworkRecord,
    Previous, Reactivate, Store, TransactionId, Value, Which,
};

/// La red que ve el doble de `Actions`.
pub(crate) struct SimNet {
    pub(crate) effective: Effective,
    /// Lo efectivo no se puede leer, con el motivo.
    pub(crate) unreadable: Option<String>,
    /// Lo que deja `networkctl reconfigure <interfaz>`.
    pub(crate) on_reconfigure: BTreeMap<String, Reconfigured>,
    /// Lo que llegará, con su hora.
    pending: Vec<(u64, String, Reconfigured)>,
    /// La orden que falla una vez: `reload`, o el nombre de una interfaz.
    pub(crate) fail: Option<String>,
    /// Como networkd: lo que deja `reconfigure <interfaz>` según el texto de su `.network` en
    /// disco, el primero de los pares (texto que contiene, resultado) que casa. Manda sobre
    /// `on_reconfigure`.
    pub(crate) by_file: BTreeMap<String, FileRules>,
    /// Las interfaces que ve el planner: su owner y su `.network`.
    pub(crate) owners: Owners,
    pub(crate) links: BTreeMap<String, crate::inventory::Link>,
    /// `DnsManager.Mode` de NetworkManager; `None` sin él.
    pub(crate) nm_mode: Option<Result<String, String>>,
}

/// El `.network` de una interfaz y lo que deja reconfigurarla según lo que contiene.
pub(crate) type FileRules = (std::path::PathBuf, Vec<(&'static str, Reconfigured)>);

/// Lo que queda en una interfaz al reconfigurarla, `delay_ms` después (DHCP).
#[derive(Clone)]
pub(crate) struct Reconfigured {
    pub(crate) link: EffectiveLink,
    pub(crate) routes: Vec<EffectiveRoute>,
    pub(crate) delay_ms: u64,
}

impl SimNet {
    pub(crate) fn new(effective: Effective) -> SimNet {
        SimNet {
            effective,
            unreadable: None,
            on_reconfigure: BTreeMap::new(),
            pending: Vec::new(),
            fail: None,
            by_file: BTreeMap::new(),
            owners: Owners::default(),
            links: BTreeMap::new(),
            nm_mode: None,
        }
    }

    pub(crate) fn state(&mut self, now: u64) -> NetworkState {
        let (due, later): (Vec<_>, Vec<_>) =
            self.pending.drain(..).partition(|(at, _, _)| *at <= now);
        self.pending = later;
        for (_, name, r) in due {
            self.effective.links.insert(name.clone(), r.link);
            self.effective.routes.retain(|route| route.device != name);
            self.effective.routes.extend(r.routes);
        }
        NetworkState {
            owners: self.owners.clone(),
            links: self.links.clone(),
            effective: match &self.unreadable {
                Some(why) => Err(why.clone()),
                None => Ok(self.effective.clone()),
            },
            resolver: Resolver {
                resolved: Ok(true),
                resolv_conf: Ok(Some("../run/systemd/resolve/stub-resolv.conf".to_owned())),
                nm_mode: self.nm_mode.clone(),
            },
        }
    }

    /// La carga de un keyfile: falla una vez si `fail` es `load`, como un `LoadConnections` que lo
    /// rechaza.
    pub(crate) fn load(&mut self, file: &str) -> Result<(), String> {
        if self.fail.as_deref() == Some("load") {
            self.fail = None;
            return Err(format!(
                "NetworkManager did not load {file}: LoadConnections answered \
                 {{\"type\":\"bas\",\"data\":[false,[\"{file}\"]]}}"
            ));
        }
        Ok(())
    }

    pub(crate) fn reload(&mut self, _now: u64) -> Result<(), String> {
        if self.fail.as_deref() == Some("reload") {
            self.fail = None;
            return Err("networkctl reload failed (exit status: 1): Failed to reload".to_owned());
        }
        Ok(())
    }

    pub(crate) fn reconfigure(&mut self, name: &str, now: u64) -> Result<(), String> {
        if self.fail.as_deref() == Some(name) {
            self.fail = None;
            return Err(format!(
                "networkctl reconfigure {name} did not answer in 10 s"
            ));
        }
        if let Some((path, rules)) = self.by_file.get(name) {
            let text = std::fs::read_to_string(path).unwrap_or_default();
            if let Some((_, r)) = rules.iter().find(|(has, _)| text.contains(has)) {
                self.pending
                    .push((now + r.delay_ms, name.to_owned(), r.clone()));
            }
            return Ok(());
        }
        if let Some(r) = self.on_reconfigure.get(name) {
            self.pending
                .push((now + r.delay_ms, name.to_owned(), r.clone()));
        }
        Ok(())
    }
}

pub(crate) const WAN: &str = "/etc/systemd/network/10-wan.network";
pub(crate) const LAN: &str = "/etc/systemd/network/20-lan.network";
pub(crate) const WAN_BEFORE: &str = "[Match]\nName=wan0\n\n[Network]\nDHCP=yes\n";
pub(crate) const WAN_AFTER: &str =
    "[Match]\nName=wan0\n\n[Network]\nDHCP=no\nAddress=192.0.2.10/24\n";
pub(crate) const LAN_BEFORE: &str = "[Match]\nName=lan0\n\n[Network]\nAddress=198.51.100.5/24\n";
pub(crate) const LAN_AFTER: &str =
    "[Match]\nName=lan0\n\n[Network]\nAddress=198.51.100.5/24\nGateway=198.51.100.1\n";

pub(crate) fn ip(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

pub(crate) fn link(index: u32, address: &str, dynamic: bool) -> EffectiveLink {
    EffectiveLink {
        index,
        addresses: vec![EffectiveAddress {
            address: ip(address),
            prefix: 24,
            dynamic,
        }],
        dns: None,
        domains: None,
    }
}

pub(crate) fn default_via(device: &str, gateway: &str, protocol: &str) -> EffectiveRoute {
    EffectiveRoute {
        destination: None,
        gateway: Some(ip(gateway)),
        device: device.to_owned(),
        protocol: protocol.to_owned(),
        metric: Some(1024),
    }
}

/// `wan0` y `lan0` reconfigurados como estaban: el estado de antes.
fn wan_before() -> Reconfigured {
    Reconfigured {
        link: link(2, "192.0.2.10", true),
        routes: vec![default_via("wan0", "192.0.2.1", "dhcp")],
        delay_ms: 0,
    }
}

fn lan_before() -> Reconfigured {
    Reconfigured {
        link: link(3, "198.51.100.5", false),
        routes: Vec::new(),
        delay_ms: 0,
    }
}

/// Antes: `wan0` por DHCP con la ruta por defecto, `lan0` estática sin ella.
pub(crate) fn before() -> Effective {
    let (w, l) = (wan_before(), lan_before());
    Effective {
        links: [("wan0".to_owned(), w.link), ("lan0".to_owned(), l.link)].into(),
        routes: w.routes,
        dns_problem: None,
    }
}

/// Aplicada: la receta movió la ruta por defecto de `wan0` (estática, sin pasarela) a `lan0`.
pub(crate) fn applied() -> Effective {
    Effective {
        links: [
            ("wan0".to_owned(), link(2, "192.0.2.10", false)),
            ("lan0".to_owned(), link(3, "198.51.100.5", false)),
        ]
        .into(),
        routes: vec![default_via("lan0", "198.51.100.1", "static")],
        dns_problem: None,
    }
}

/// La red simulada de una transacción aplicada: cada `reconfigure` la devuelve a lo de antes.
pub(crate) fn sim_applied() -> SimNet {
    let mut net = SimNet::new(applied());
    net.on_reconfigure.insert("wan0".to_owned(), wan_before());
    net.on_reconfigure.insert("lan0".to_owned(), lan_before());
    net
}

fn record(effective: &Effective, name: &str) -> LinkRecord {
    crate::adapters::network::link_record(effective, name, &[])
}

/// El perfil de NetworkManager de `lan0` en los tests en que la gestiona NM: su keyfile es `LAN`
/// (a la red simulada le da igual el nombre del fichero).
pub(crate) const LAN_UUID: &str = "72a98199-52df-478f-b8a9-ea80303e0dcb";

pub(crate) fn lan_nm() -> Reactivate {
    Reactivate::NetworkManager {
        file: LAN.to_owned(),
        uuid: LAN_UUID.to_owned(),
        netplan: None,
    }
}

/// Lo mismo para `wan0`, la interfaz de DHCP.
pub(crate) const WAN_UUID: &str = "2ea1bcd4-9ecf-489a-87f3-d59bd178bb75";

pub(crate) fn wan_nm() -> Reactivate {
    Reactivate::NetworkManager {
        file: WAN.to_owned(),
        uuid: WAN_UUID.to_owned(),
        netplan: None,
    }
}

/// Una transacción de red publicada con la marca y el registro de red, en `states` (tras
/// `armed`). Con `applied`, sus dos `.network` tienen lo escrito (`done`); si no, lo de antes.
pub(crate) fn network_tx(
    name: &str,
    states: &[TransactionState],
    applied_files: bool,
) -> (TempRoot, TransactionId) {
    network_tx_with(
        name,
        states,
        applied_files,
        (Reactivate::Networkd, Reactivate::Networkd),
    )
}

/// `network_tx` con `wan0` y `lan0` reactivadas con `wan` y `lan` (plan de P3, §2.9).
pub(crate) fn network_tx_with(
    name: &str,
    states: &[TransactionState],
    applied_files: bool,
    (wan, lan): (Reactivate, Reactivate),
) -> (TempRoot, TransactionId) {
    let t = TempRoot::new(name);
    t.mkdir_mode("etc/systemd/network", 0o755);
    let dir = t.root().dir(Path::new("etc/systemd/network")).unwrap();
    let files = [
        ("wan", WAN, WAN_BEFORE, WAN_AFTER),
        ("lan", LAN, LAN_BEFORE, LAN_AFTER),
    ];
    let mut effects = Vec::new();
    for (id, object, before, after) in files {
        let rel = object.trim_start_matches('/');
        let entry = Path::new(object).file_name().unwrap();
        t.write(rel, after.as_bytes(), 0o644);
        let after = Description::from(dir.describe(entry).unwrap());
        t.write(rel, before.as_bytes(), 0o644);
        let before = Description::from(dir.describe(entry).unwrap());
        effects.push(EffectRecord {
            field: format!("network.interfaces.{id}.match.name"),
            object: object.to_owned(),
            before,
            after,
            status: EffectStatus::Pending,
            restore_copy: None,
            prep: None,
            role: None,
        });
    }
    let field = |path: &str, before: &str, after: &str| FieldRecord {
        field: path.to_owned(),
        change: Change::Set,
        previous: Previous {
            persisted: Some(Value::Text(before.to_owned())),
            effective: None,
            resolvable: None,
        },
        written: Some(Value::Text(after.to_owned())),
        result: None,
    };
    let fields = vec![
        field("network.interfaces.wan.ipv4.method", "dhcp", "static"),
        field("network.interfaces.lan.ipv4.gateway", "", "198.51.100.1"),
    ];
    let store = Store::open(&t.root()).unwrap();
    let id = store.next_id().unwrap();
    let mut partial = store
        .arm_with(id.clone(), TargetKind::Live, "plan", fields, effects)
        .unwrap();
    for (i, (_, _, before, _)) in files.iter().enumerate() {
        partial
            .snapshot(i, Which::Before, before.as_bytes())
            .unwrap();
    }
    let effective = before();
    let net = NetworkRecord {
        boot_id: "boot-a".to_owned(),
        deadline_mono: 1_000_000 + 180_000,
        deadline: "2026-11-17T18:03:00Z".to_owned(),
        timer: Some(format!("debtune-recover-{id}")),
        applied_boot: Some(5_000),
        remote: true,
        holder: None,
        interfaces: vec![
            InterfaceRecord {
                id: "wan".to_owned(),
                name: "wan0".to_owned(),
                batch: Batch::LosesDefault,
                destinations: Vec::new(),
                before: record(&effective, "wan0"),
                reactivate: Some(wan),
            },
            InterfaceRecord {
                id: "lan".to_owned(),
                name: "lan0".to_owned(),
                batch: Batch::Other,
                destinations: Vec::new(),
                before: record(&effective, "lan0"),
                reactivate: Some(lan),
            },
        ],
    };
    partial.update(|tx| tx.network = Some(net)).unwrap();
    store.mark_network_pending().unwrap();
    let mut tx = partial.publish().unwrap();
    if applied_files {
        for (_, object, _, after) in files {
            t.write(object.trim_start_matches('/'), after.as_bytes(), 0o644);
        }
        for e in &mut tx.effects {
            e.status = EffectStatus::Done;
        }
    }
    for s in states {
        store.transition(&mut tx, *s).unwrap();
    }
    (t, id)
}

/// Lo que llega a `awaiting_confirmation`.
pub(crate) const AWAITING: [TransactionState; 3] = [
    TransactionState::Applying,
    TransactionState::Verifying,
    TransactionState::AwaitingConfirmation,
];

/// `debtune rollback` (`recover` con `as_recover`) de la transacción, con las restauraciones
/// anotadas entre las órdenes del doble, y un corte en `point`.
fn revert(t: &TempRoot, sys: &Sys, point: Option<Point>, as_recover: bool) -> Option<Run> {
    let root = t.root();
    let store = Store::open(&root).unwrap();
    let tx = store.unfinished().unwrap().remove(0);
    let mounts = no_mounts();
    let progress = |p: Progress<'_>| {
        if let Progress::Restore { object } = p {
            sys.log(format!("restore {object}"));
        }
    };
    let ctx = Ctx {
        root: &root,
        store: &store,
        actions: sys,
        mounts: &mounts,
        progress: &progress,
        lock: None,
    };
    cut::arm_at(point);
    let run = if as_recover {
        recover(&ctx, tx, "its deadline passed without debtune confirm")
    } else {
        rollback(&ctx, tx).map(|r| r.unwrap_or_else(|b| panic!("bloqueado: {:?}", b.conflicts)))
    };
    cut::arm_at(None);
    run.ok()
}

fn with_net(t: &TempRoot, net: SimNet) -> Sys {
    let sys = Sys::new(t, "old");
    *sys.net.borrow_mut() = Some(net);
    sys
}

pub(crate) fn file(t: &TempRoot, object: &str) -> String {
    String::from_utf8(t.read(object.trim_start_matches('/'))).unwrap()
}

fn failed_checks(run: &Run) -> Vec<(String, Verification)> {
    run.transaction
        .outcome
        .as_ref()
        .unwrap()
        .checks
        .iter()
        .filter(|c| c.result != CheckResult::Passed)
        .map(|c| (c.field.clone(), c.check))
        .collect()
}

#[test]
fn the_batches_are_rolled_back_in_reverse_and_the_moved_default_route_never_doubles() {
    let (t, id) = network_tx("net-rollback", &AWAITING, true);
    let sys = with_net(&t, sim_applied());
    let run = revert(&t, &sys, None, false).unwrap();
    assert_eq!(run.transaction.state(), Some(TransactionState::RolledBack));
    // Primero la tanda `other` (`lan0`, que recibió la ruta por defecto) y su reactivación;
    // solo después la de la que la perdió.
    assert_eq!(
        sys.calls(),
        [
            format!("restore {LAN}"),
            "networkctl reload".to_owned(),
            "networkctl reconfigure lan0".to_owned(),
            format!("restore {WAN}"),
            "networkctl reload".to_owned(),
            "networkctl reconfigure wan0".to_owned(),
            format!("systemctl stop debtune-recover-{id}.timer"),
        ]
    );
    assert_eq!(file(&t, WAN), WAN_BEFORE);
    assert_eq!(file(&t, LAN), LAN_BEFORE);
    assert_eq!(failed_checks(&run), []);
    let checks = &run.transaction.outcome.as_ref().unwrap().checks;
    assert_eq!(checks.len(), 4, "{checks:?}");
    // Los campos de red toman el resultado del fichero de su interfaz.
    let results: Vec<Option<FieldResult>> =
        run.transaction.fields.iter().map(|f| f.result).collect();
    assert_eq!(results, [Some(FieldResult::Restored); 2]);
    let store = Store::open(&t.root()).unwrap();
    assert!(!store.network_pending().unwrap(), "la marca sigue");
}

/// Con `lan0` de NetworkManager, cada tanda reactiva cada interfaz con su gestor: la de NM con la
/// carga de su keyfile y `up` de su perfil en ella, en el orden de las tandas (plan de P3, §2.9).
#[test]
fn each_interface_is_reactivated_with_its_manager() {
    let (t, id) = network_tx_with(
        "net-rollback-nm",
        &AWAITING,
        true,
        (Reactivate::Networkd, lan_nm()),
    );
    let sys = with_net(&t, sim_applied());
    let run = revert(&t, &sys, None, true).unwrap();
    assert_eq!(run.transaction.state(), Some(TransactionState::RolledBack));
    assert_eq!(
        sys.calls(),
        [
            format!("restore {LAN}"),
            format!("LoadConnections {LAN} {LAN_UUID}"),
            format!("nmcli up {LAN_UUID} ifname lan0"),
            format!("restore {WAN}"),
            "networkctl reload".to_owned(),
            "networkctl reconfigure wan0".to_owned(),
            format!("systemctl stop debtune-recover-{id}.timer"),
        ]
    );
    assert_eq!(file(&t, LAN), LAN_BEFORE);
    assert_eq!(failed_checks(&run), []);
}

/// Un keyfile que NetworkManager no carga, o un `up` que falla, es un fallo de activación: la
/// reversión acaba en `failed` sin tocar la otra tanda; con el sistema apagándose, queda para las
/// unidades de arranque (plan de P3, §2.8 y §2.9).
#[test]
fn a_profile_network_manager_does_not_take_fails_the_rollback() {
    for (fail, says) in [("load", "did not load"), ("lan0", "did not answer")] {
        let (t, _) = network_tx_with(
            "net-rollback-nm-fail",
            &AWAITING,
            true,
            (Reactivate::Networkd, lan_nm()),
        );
        let mut net = sim_applied();
        net.fail = Some(fail.to_owned());
        let sys = with_net(&t, net);
        let run = revert(&t, &sys, None, true).unwrap();
        assert_eq!(
            run.transaction.state(),
            Some(TransactionState::Failed),
            "{fail}"
        );
        let error = run.transaction.outcome.unwrap().error.unwrap();
        assert!(
            error.contains("reactivating lan0") && error.contains(says),
            "{error}"
        );
        assert_eq!(file(&t, WAN), WAN_AFTER, "la otra tanda queda sin tocar");

        let (t, _) = network_tx_with(
            "net-rollback-nm-stop",
            &AWAITING,
            true,
            (Reactivate::Networkd, lan_nm()),
        );
        let mut net = sim_applied();
        net.fail = Some(fail.to_owned());
        let sys = with_net(&t, net);
        sys.stopping.set(true);
        let run = revert(&t, &sys, None, true).unwrap();
        assert_eq!(
            run.transaction.state(),
            Some(TransactionState::RollingBack),
            "{fail}"
        );
    }
}

#[test]
fn a_default_route_that_stays_stops_before_the_other_batch() {
    let (t, _) = network_tx("net-route-stays", &AWAITING, true);
    let mut net = sim_applied();
    // `lan0` sigue con la ruta por defecto que recibió.
    net.on_reconfigure.insert(
        "lan0".to_owned(),
        Reconfigured {
            routes: vec![default_via("lan0", "198.51.100.1", "static")],
            ..lan_before()
        },
    );
    let sys = with_net(&t, net);
    let run = revert(&t, &sys, None, false).unwrap();
    assert_eq!(run.transaction.state(), Some(TransactionState::Failed));
    let error = run
        .transaction
        .outcome
        .as_ref()
        .unwrap()
        .error
        .clone()
        .unwrap();
    assert!(error.contains("lan0 still has a default route"), "{error}");
    // `wan0` no se restaura ni se reactiva: habría dos rutas por defecto.
    assert_eq!(file(&t, WAN), WAN_AFTER);
    assert_eq!(
        sys.calls()
            .iter()
            .filter(|c| c.starts_with("networkctl"))
            .count(),
        2,
        "{:?}",
        sys.calls()
    );
    // Esperó lo que se espera a que la deje.
    assert!(sys.clock.get() >= 1_000_000 + 10_000);
}

#[test]
fn a_slow_lease_is_waited_for_and_one_that_never_comes_fails() {
    let (t, _) = network_tx("net-slow-dhcp", &AWAITING, true);
    let mut net = sim_applied();
    net.on_reconfigure.get_mut("wan0").unwrap().delay_ms = 20_000;
    let sys = with_net(&t, net);
    let run = revert(&t, &sys, None, false).unwrap();
    assert_eq!(run.transaction.state(), Some(TransactionState::RolledBack));
    assert!(sys.clock.get() >= 1_000_000 + 20_000);

    let (t, _) = network_tx("net-no-dhcp", &AWAITING, true);
    let mut net = sim_applied();
    net.on_reconfigure.remove("wan0");
    let sys = with_net(&t, net);
    let run = revert(&t, &sys, None, false).unwrap();
    assert_eq!(run.transaction.state(), Some(TransactionState::Failed));
    let wan = "network.interfaces.wan.match.name".to_owned();
    assert_eq!(
        failed_checks(&run),
        [
            (wan.clone(), Verification::ConfiguredAddress),
            (wan, Verification::ConfiguredRoutes)
        ]
    );
    assert!(sys.clock.get() >= 1_000_000 + 60_000);
}

/// Con NetworkManager, `up` no espera a la concesión de DHCP: la espera la verificación, como con
/// networkd, hasta 60 s (plan de P3, §2.9).
#[test]
fn with_network_manager_a_slow_lease_is_waited_for_by_the_verification() {
    let (t, _) = network_tx_with(
        "net-slow-dhcp-nm",
        &AWAITING,
        true,
        (wan_nm(), Reactivate::Networkd),
    );
    let mut net = sim_applied();
    net.on_reconfigure.get_mut("wan0").unwrap().delay_ms = 20_000;
    let sys = with_net(&t, net);
    let run = revert(&t, &sys, None, true).unwrap();
    assert_eq!(run.transaction.state(), Some(TransactionState::RolledBack));
    assert!(sys.clock.get() >= 1_000_000 + 20_000);
    assert!(
        sys.calls()
            .contains(&format!("nmcli up {WAN_UUID} ifname wan0")),
        "{:?}",
        sys.calls()
    );
}

#[test]
fn what_cannot_be_read_ends_unknown_and_a_failed_activation_failed() {
    let (t, _) = network_tx("net-unreadable", &AWAITING, true);
    let mut net = sim_applied();
    net.unreadable = Some("ip -j -4 route show table main failed".to_owned());
    let sys = with_net(&t, net);
    let run = revert(&t, &sys, None, false).unwrap();
    assert_eq!(run.transaction.state(), Some(TransactionState::Unknown));
    // Sin saber si `lan0` dejó la ruta, `wan0` no se toca.
    assert_eq!(file(&t, WAN), WAN_AFTER);

    let (t, _) = network_tx("net-reload-fails", &AWAITING, true);
    let mut net = sim_applied();
    net.fail = Some("reload".to_owned());
    let sys = with_net(&t, net);
    let run = revert(&t, &sys, None, false).unwrap();
    assert_eq!(run.transaction.state(), Some(TransactionState::Failed));
    assert_eq!(file(&t, LAN), LAN_BEFORE);
    assert_eq!(file(&t, WAN), WAN_AFTER);
}

#[test]
fn while_the_system_shuts_down_a_rollback_that_is_not_verified_is_left_to_the_boot_units() {
    // Lo que no se puede leer (D-Bus, resolved o networkd parándose) no cierra la reversión: queda
    // en `rolling_back` con la marca, sin parar el temporizador, para `--boot` y `--verify`.
    for as_recover in [true, false] {
        let (t, id) = network_tx("net-stopping-unreadable", &AWAITING, true);
        let mut net = sim_applied();
        net.unreadable = Some("D-Bus is stopping".to_owned());
        let sys = with_net(&t, net);
        sys.stopping.set(true);
        let run = revert(&t, &sys, None, as_recover).unwrap();
        assert_eq!(run.transaction.state(), Some(TransactionState::RollingBack));
        let error = run.transaction.outcome.as_ref().unwrap().error.clone();
        assert!(error.unwrap().contains("the system is shutting down"));
        assert!(
            !sys.calls().iter().any(|c| c.starts_with("systemctl stop")),
            "{:?}",
            sys.calls()
        );
        let store = Store::open(&t.root()).unwrap();
        assert!(
            store.network_pending().unwrap(),
            "sin la marca no la terminan"
        );
        let saved = store.load(&id).unwrap();
        assert_eq!(saved.state(), Some(TransactionState::RollingBack));
    }

    // Una reactivación que falla, lo mismo.
    let (t, _) = network_tx("net-stopping-reload", &AWAITING, true);
    let mut net = sim_applied();
    net.fail = Some("reload".to_owned());
    let sys = with_net(&t, net);
    sys.stopping.set(true);
    let run = revert(&t, &sys, None, true).unwrap();
    assert_eq!(run.transaction.state(), Some(TransactionState::RollingBack));
    assert!(Store::open(&t.root()).unwrap().network_pending().unwrap());

    // Verificada, se cierra aunque el sistema se apague.
    let (t, _) = network_tx("net-stopping-verified", &AWAITING, true);
    let sys = with_net(&t, sim_applied());
    sys.stopping.set(true);
    let run = revert(&t, &sys, None, true).unwrap();
    assert_eq!(run.transaction.state(), Some(TransactionState::RolledBack));
    assert!(!Store::open(&t.root()).unwrap().network_pending().unwrap());
}

#[test]
fn a_rollback_closed_while_the_system_shuts_down_leaves_its_timer_to_the_shutdown() {
    // El `recover` del temporizador que cierra en un reinicio ordenado no lo para: el apagado ya
    // lo para, y desde su propio servicio `systemctl stop` esperaba hasta el límite, porque el timer
    // va `Before=` su servicio (VM `nd`, 20-11-2026).
    let (t, _) = network_tx("net-stopping-timer", &AWAITING, true);
    let sys = with_net(&t, sim_applied());
    sys.stopping.set(true);
    let run = revert(&t, &sys, None, true).unwrap();
    assert_eq!(run.transaction.state(), Some(TransactionState::RolledBack));
    assert!(
        !sys.calls().iter().any(|c| c.starts_with("systemctl stop")),
        "{:?}",
        sys.calls()
    );
    assert_eq!(run.warnings, Vec::<String>::new());
    assert!(!Store::open(&t.root()).unwrap().network_pending().unwrap());
}

#[test]
fn without_knowing_whether_the_system_shuts_down_the_timer_is_stopped_as_before() {
    let (t, id) = network_tx("net-stopping-unknown-timer", &AWAITING, true);
    let sys = with_net(&t, sim_applied());
    sys.stopping_unknown.set(true);
    let run = revert(&t, &sys, None, true).unwrap();
    assert_eq!(run.transaction.state(), Some(TransactionState::RolledBack));
    assert_eq!(
        sys.calls().last(),
        Some(&format!("systemctl stop debtune-recover-{id}.timer"))
    );
    assert_eq!(run.warnings, Vec::<String>::new());
}

#[test]
fn the_shutdown_note_survives_a_reason_that_fills_the_error() {
    // La nota va delante del motivo: `bounded` corta por el final. Sin DHCP
    // en `wan0`, la reactivación pasa y la verificación falla, así que el motivo de `recover`, de
    // `MAX_DETAIL` bytes, llega entero a la nota.
    let (t, _) = network_tx("net-stopping-long", &AWAITING, true);
    let mut net = sim_applied();
    net.on_reconfigure.remove("wan0");
    let sys = with_net(&t, net);
    sys.stopping.set(true);
    let root = t.root();
    let store = Store::open(&root).unwrap();
    let tx = store.unfinished().unwrap().remove(0);
    let mounts = no_mounts();
    let ctx = Ctx {
        root: &root,
        store: &store,
        actions: &sys,
        mounts: &mounts,
        progress: &|_: Progress<'_>| {},
        lock: None,
    };
    let run = recover(&ctx, tx, &"x".repeat(MAX_DETAIL)).unwrap();
    assert_eq!(run.transaction.state(), Some(TransactionState::RollingBack));
    let error = run.transaction.outcome.unwrap().error.unwrap();
    assert!(error.starts_with("the system is shutting down"), "{error}");
    assert!(
        error.ends_with("xxx") && error.len() == MAX_DETAIL,
        "{error}"
    );
}

#[test]
fn nothing_is_reactivated_before_apply_wrote_anything() {
    let (t, _) = network_tx("net-armed-only", &[], false);
    let sys = with_net(&t, SimNet::new(before()));
    let run = revert(&t, &sys, None, true).unwrap();
    assert_eq!(run.transaction.state(), Some(TransactionState::RolledBack));
    assert!(
        !sys.calls().iter().any(|c| c.starts_with("networkctl")),
        "{:?}",
        sys.calls()
    );
}

#[test]
fn a_cut_before_reactivating_is_finished_by_the_next_run() {
    let (t, id) = network_tx("net-cut", &AWAITING, true);
    let sys = with_net(&t, sim_applied());
    assert!(revert(&t, &sys, Some(Point::BeforeReactivate(0)), false).is_none());
    assert_eq!(file(&t, LAN), LAN_BEFORE);
    assert_eq!(sys.calls(), [format!("restore {LAN}")]);
    let run = revert(&t, &sys, None, false).unwrap();
    assert_eq!(run.transaction.state(), Some(TransactionState::RolledBack));
    // `lan0` ya estaba restaurado: no se vuelve a escribir, pero se reactiva.
    assert_eq!(
        sys.calls()[1..],
        [
            "networkctl reload".to_owned(),
            "networkctl reconfigure lan0".to_owned(),
            format!("restore {WAN}"),
            "networkctl reload".to_owned(),
            "networkctl reconfigure wan0".to_owned(),
            format!("systemctl stop debtune-recover-{id}.timer"),
        ]
    );
}

#[test]
fn recover_ends_a_conflict_in_failed_without_touching_anything() {
    let (t, _) = network_tx("net-conflict", &AWAITING, true);
    t.write(LAN.trim_start_matches('/'), b"# otro actor\n", 0o644);
    let sys = with_net(&t, sim_applied());
    let run = revert(&t, &sys, None, true).unwrap();
    assert_eq!(run.transaction.state(), Some(TransactionState::Failed));
    assert_eq!(file(&t, WAN), WAN_AFTER);
    assert_eq!(file(&t, LAN), "# otro actor\n");
    assert!(!sys.calls().iter().any(|c| c.starts_with("networkctl")));
    let outcome = run.transaction.outcome.as_ref().unwrap();
    assert_eq!(outcome.conflicts.len(), 1);
    assert_eq!(
        outcome.error.as_deref(),
        Some("its deadline passed without debtune confirm")
    );
}

#[test]
fn the_record_of_a_link_is_what_runs_on_it() {
    let r = record(&before(), "wan0");
    assert_eq!(
        r,
        LinkRecord {
            addresses: vec![AddressRecord {
                address: ip("192.0.2.10"),
                prefix: 24,
                dynamic: true
            }],
            default_routes: vec![DefaultRoute {
                gateway: Some(ip("192.0.2.1")),
                protocol: "dhcp".to_owned()
            }],
            routes: Vec::new(),
            dns: None,
            domains: None,
        }
    );
    // Una interfaz que no está no tiene nada.
    assert_eq!(record(&before(), "eth9"), LinkRecord::default());
}

#[test]
fn a_mark_left_by_a_cut_after_the_final_state_is_removed_by_the_next_cleanup() {
    let (t, _) = network_tx("net-mark-cut", &AWAITING, true);
    let sys = with_net(&t, sim_applied());
    assert!(revert(&t, &sys, Some(Point::AfterFinal), false).is_none());
    let store = Store::open(&t.root()).unwrap();
    assert!(store.unfinished().unwrap().is_empty());
    assert!(store.network_pending().unwrap(), "el corte la deja");
    let warnings = crate::executor::clean(&t.root(), &store).unwrap();
    assert!(!store.network_pending().unwrap());
    assert!(
        warnings.iter().any(|w| w.contains("network-pending")),
        "{warnings:?}"
    );
}

/// `recover --boot` de la transacción, con las restauraciones anotadas y un corte en `point`.
fn at_boot(t: &TempRoot, sys: &Sys, point: Option<Point>) -> Option<Result<(), String>> {
    let root = t.root();
    let store = Store::open(&root).unwrap();
    let tx = store.unfinished().unwrap().remove(0);
    let mounts = no_mounts();
    let progress = |p: Progress<'_>| {
        if let Progress::Restore { object } = p {
            sys.log(format!("restore {object}"));
        }
    };
    let ctx = Ctx {
        root: &root,
        store: &store,
        actions: sys,
        mounts: &mounts,
        progress: &progress,
        lock: None,
    };
    cut::arm_at(point);
    let r = crate::executor::restore_at_boot(&ctx, tx);
    cut::arm_at(None);
    r.ok()
}

/// Con NetworkManager, `--boot` también solo restaura, sin cargar ni levantar nada (NM aún no
/// corre), y `--verify`, la reversión entera, levanta el perfil restaurado aunque NM haya activado
/// otro al arrancar o no lo activara (D21; plan de P3, §2.9).
#[test]
fn at_boot_a_network_manager_profile_is_restored_and_verify_brings_it_up() {
    let (t, id) = network_tx_with(
        "net-boot-nm",
        &AWAITING,
        true,
        (Reactivate::Networkd, lan_nm()),
    );
    let sys = with_net(&t, sim_applied());
    assert_eq!(at_boot(&t, &sys, None), Some(Ok(())));
    assert_eq!(
        sys.calls(),
        [format!("restore {LAN}"), format!("restore {WAN}")]
    );
    assert_eq!(file(&t, LAN), LAN_BEFORE);
    let sys = with_net(&t, sim_applied());
    let run = revert(&t, &sys, None, true).unwrap();
    assert_eq!(run.transaction.state(), Some(TransactionState::RolledBack));
    assert_eq!(
        sys.calls(),
        [
            format!("LoadConnections {LAN} {LAN_UUID}"),
            format!("nmcli up {LAN_UUID} ifname lan0"),
            "networkctl reload".to_owned(),
            "networkctl reconfigure wan0".to_owned(),
            format!("systemctl stop debtune-recover-{id}.timer"),
        ]
    );
}

#[test]
fn at_boot_the_files_are_restored_in_the_order_of_the_batches_without_reactivating() {
    let (t, _) = network_tx("net-boot", &AWAITING, true);
    let sys = with_net(&t, sim_applied());
    assert_eq!(at_boot(&t, &sys, None), Some(Ok(())));
    // Primero la que recibió la ruta por defecto: un gestor que arranque a mitad lee como mucho
    // cero fuentes, nunca dos.
    assert_eq!(
        sys.calls(),
        [format!("restore {LAN}"), format!("restore {WAN}")]
    );
    assert_eq!(file(&t, WAN), WAN_BEFORE);
    assert_eq!(file(&t, LAN), LAN_BEFORE);
    let tx = Store::open(&t.root())
        .unwrap()
        .unfinished()
        .unwrap()
        .remove(0);
    assert_eq!(tx.state(), Some(TransactionState::RollingBack));
    assert!(
        tx.outcome
            .unwrap()
            .error
            .unwrap()
            .contains("recover --boot")
    );
    // Otra vez: ya no queda nada.
    assert_eq!(at_boot(&t, &sys, None), Some(Ok(())));
    assert_eq!(sys.calls().len(), 2);
}

#[test]
fn a_boot_restore_cut_in_the_middle_is_finished_by_the_full_rollback() {
    let (t, _) = network_tx("net-boot-cut", &AWAITING, true);
    let sys = with_net(&t, sim_applied());
    // Muere tras restaurar `lan0` y antes de `wan0`.
    assert_eq!(at_boot(&t, &sys, Some(Point::AfterRestored(1))), None);
    assert_eq!(file(&t, LAN), LAN_BEFORE);
    assert_eq!(file(&t, WAN), WAN_AFTER);
    let run = revert(&t, &sys, None, true).unwrap();
    assert_eq!(run.transaction.state(), Some(TransactionState::RolledBack));
    assert_eq!(file(&t, WAN), WAN_BEFORE);
    // `lan0` no se vuelve a escribir; las dos se reactivan por tandas.
    assert_eq!(
        sys.calls()[1..],
        [
            "networkctl reload".to_owned(),
            "networkctl reconfigure lan0".to_owned(),
            format!("restore {WAN}"),
            "networkctl reload".to_owned(),
            "networkctl reconfigure wan0".to_owned(),
            format!(
                "systemctl stop {}.timer",
                run.transaction
                    .network
                    .as_ref()
                    .unwrap()
                    .timer
                    .clone()
                    .unwrap()
            ),
        ]
    );
}

#[test]
fn at_boot_a_batch_with_something_left_stops_before_the_next() {
    let (t, _) = network_tx("net-boot-conflict", &AWAITING, true);
    // Otro actor cambió el `.network` de `lan0`, que recibió la ruta por defecto: no se sabe si
    // la sigue dando, así que `wan0` no recupera la suya.
    t.write(LAN.trim_start_matches('/'), b"# otro actor\n", 0o644);
    let sys = with_net(&t, sim_applied());
    let left = at_boot(&t, &sys, None).unwrap().unwrap_err();
    assert!(left.contains(LAN), "{left}");
    assert_eq!(file(&t, WAN), WAN_AFTER);
    assert!(sys.calls().is_empty(), "{:?}", sys.calls());
}
