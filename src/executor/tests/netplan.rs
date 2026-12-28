//! Los perfiles del NetworkManager de Raspberry Pi OS (plan de P3, §2.10), de principio a fin: el
//! planner real sobre un árbol con un YAML de `/etc/netplan` y su perfil de `/run`, y un
//! NetworkManager simulado que, como el de `+rpt4`, escribe el YAML en sitio al cargar el perfil,
//! regenera `/run` y, si aborta, deja sus keyfiles temporales en
//! `/etc/NetworkManager/system-connections` (`p34c.residues`).

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use super::Sys;
use super::network::{Reconfigured, SimNet, default_via, link};
use crate::adapters::hostname::tests::no_mounts;
use crate::adapters::network::keyfile;
use crate::executor::cut::{self, Cut, Point};
use crate::executor::{Ctx, Progress, Run, arm, execute, recover, restore_at_boot, rollback};
use crate::fsops::sha256_hex;
use crate::fsops::tests::TempRoot;
use crate::inventory::{
    BusProperty, Configs, Effective, Generated, InodeFlags, Link, NetplanProfile, NetplanSource,
    NmProfile, Owner, Tools,
};
use crate::model::recipe;
use crate::model::{NetworkBackend, OwnerConfidence, PlanStatus, TransactionState};
use crate::planner::{Input, Planned, plan};
use crate::state::{EffectStatus, MarkKind, Role, Store, Transaction};

const UUID: &str = "88fe0a39-a16b-33aa-8f14-2252a9a3cd74";
const MAC: &str = "52:54:00:00:00:01";
pub(crate) const RUN: &str = "run/NetworkManager/system-connections/netplan-eth0.nmconnection";
pub(crate) const YAML: &str = "etc/netplan/90-NM-88fe0a39-a16b-33aa-8f14-2252a9a3cd74.yaml";
const ETC_NM: &str = "etc/NetworkManager/system-connections";
const NM: &str = "NetworkManager.service";

/// El perfil de `/run` de partida, atado a la MAC de `eth0`.
const BEFORE: &str = "[connection]\nid=netplan-eth0\ntype=ethernet\n\
    uuid=88fe0a39-a16b-33aa-8f14-2252a9a3cd74\n\n[ethernet]\nmac-address=52:54:00:00:00:01\n\n\
    [ipv4]\nmethod=auto\n";

/// `eth0` deja de dar la ruta por defecto de DHCP: `never-default=true`.
const NO_DEFAULT: &str = "schema_version: 1
network:
  interfaces:
    - id: wan
      match: { name: eth0 }
      ipv4:
        method: dhcp
        dhcp: { accept_default_route: false }
";

/// El YAML que escribe el NetworkManager simulado de `keyfile` con el id `id`: con la forma de los
/// de libnetplan, su `match` de `mac-address` y el keyfile como comentario, que es de donde
/// `netplan generate` lo regenera.
pub(crate) fn yaml_of(keyfile: &str, id: &str) -> String {
    let get = |g: &str, k: &str| keyfile::value(keyfile, g, k).unwrap_or_default();
    let matching = keyfile::value(keyfile, "ethernet", "mac-address").map_or_else(
        || " {}".to_owned(),
        |m| format!("\n        macaddress: \"{m}\""),
    );
    format!(
        "network:\n  version: 2\n  ethernets:\n    {id}:\n      renderer: NetworkManager\n      \
         match:{matching}\n      networkmanager:\n        uuid: \"{}\"\n        name: \"{}\"\n\
         # {}\n",
        get("connection", "uuid"),
        get("connection", "id"),
        keyfile.replace('\n', "|")
    )
}

/// El id y el keyfile de un YAML de `yaml_of`.
fn keyfile_of(yaml: &str) -> Option<(String, String)> {
    let id = yaml.lines().nth(3)?.trim().trim_end_matches(':').to_owned();
    let keyfile = yaml.lines().last()?.strip_prefix("# ")?.replace('|', "\n");
    Some((id, keyfile))
}

/// Lo que hace la carga siguiente.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OnLoad {
    /// Escribe el YAML del perfil en sitio y regenera `/run`.
    Write,
    /// Aborta sin poder escribirlo (el YAML inmutable de E9): deja los dos residuos y queda en el
    /// bucle de reinicios.
    Abort,
    /// Muere a mitad de la escritura: deja los primeros bytes del YAML, en sitio.
    Truncate(usize),
    /// Escribe otro YAML.
    Other,
}

/// El NetworkManager de Raspberry Pi OS sobre el árbol `root`, y sus órdenes de Netplan.
pub(crate) struct SimNetplan {
    root: PathBuf,
    pub(crate) flags: RefCell<Vec<(String, InodeFlags)>>,
    pub(crate) on_load: Cell<OnLoad>,
}

impl SimNetplan {
    pub(crate) fn new(t: &TempRoot) -> SimNetplan {
        SimNetplan {
            root: t.path().to_owned(),
            flags: RefCell::new(Vec::new()),
            on_load: Cell::new(OnLoad::Write),
        }
    }

    fn at(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    fn yamls(&self) -> Vec<PathBuf> {
        let mut out: Vec<PathBuf> = fs::read_dir(self.at("etc/netplan"))
            .map(|d| d.flatten().map(|e| e.path()).collect())
            .unwrap_or_default();
        out.retain(|p| p.extension().is_some_and(|e| e == "yaml"));
        out.sort();
        out
    }

    /// Lo que daría `netplan generate`: cada YAML, su perfil de `/run`.
    fn generated(&self) -> Vec<(String, String)> {
        self.yamls()
            .iter()
            .filter_map(|p| fs::read_to_string(p).ok())
            .filter_map(|y| keyfile_of(&y))
            .map(|(id, k)| (format!("netplan-{id}.nmconnection"), k))
            .collect()
    }

    pub(crate) fn generate(&self) -> Result<(), String> {
        let run = self.at("run/NetworkManager/system-connections");
        for e in fs::read_dir(&run).map_err(|e| e.to_string())?.flatten() {
            if e.file_name().to_string_lossy().starts_with("netplan-") {
                fs::remove_file(e.path()).map_err(|e| e.to_string())?;
            }
        }
        for (name, keyfile) in self.generated() {
            write_file(&run.join(name), keyfile.as_bytes());
        }
        Ok(())
    }

    fn immutable(&self) -> bool {
        self.flags
            .borrow()
            .iter()
            .any(|(_, f)| f.blocking().is_some())
    }

    /// Los keyfiles de `/etc` que la carga propaga (`p34c.residues`).
    fn residues(&self, uuid: &str) -> Vec<String> {
        let mut out: Vec<String> = fs::read_dir(self.at(ETC_NM))
            .map(|d| {
                d.flatten()
                    .map(|e| fs::read_to_string(e.path()).unwrap_or_default())
                    .filter(|k| keyfile::value(k, "connection", "uuid").as_deref() == Some(uuid))
                    .collect()
            })
            .unwrap_or_default();
        out.sort();
        out
    }

    pub(crate) fn load(
        &self,
        file: &str,
        units: &RefCell<BTreeMap<String, String>>,
    ) -> Result<(), String> {
        let action = self.on_load.replace(OnLoad::Write);
        let path = self.at(file.trim_start_matches('/'));
        let keyfile = fs::read_to_string(&path).map_err(|e| format!("{file}: {e}"))?;
        let uuid = keyfile::value(&keyfile, "connection", "uuid").unwrap_or_default();
        let id = Path::new(file)
            .file_stem()
            .and_then(|s| s.to_str())
            .and_then(|s| s.strip_prefix("netplan-"))
            .unwrap_or_default()
            .to_owned();
        let yaml = self.at(&format!("etc/netplan/90-NM-{uuid}.yaml"));
        let disconnected =
            "Call failed: Remote peer disconnected (Message recipient disconnected)".to_owned();
        if self.immutable() && action == OnLoad::Write {
            return self.abort(&keyfile, &yaml, units, disconnected);
        }
        match action {
            OnLoad::Write => {
                let propagated = self.residues(&uuid);
                let text = match propagated.first() {
                    Some(residue) => yaml_of(residue, &format!("NM-{uuid}")),
                    None => yaml_of(&keyfile, &id),
                };
                in_place(&yaml, text.as_bytes());
                self.generate()
            }
            OnLoad::Abort => self.abort(&keyfile, &yaml, units, disconnected),
            OnLoad::Truncate(n) => {
                let text = yaml_of(&keyfile, &id);
                in_place(&yaml, &text.as_bytes()[..n]);
                units
                    .borrow_mut()
                    .insert(NM.to_owned(), "activating".to_owned());
                Err(disconnected)
            }
            OnLoad::Other => {
                in_place(&yaml, b"network: {version: 2}\n");
                self.generate()
            }
        }
    }

    /// Lo que deja un aborto: el keyfile temporal de la carga, con el cambio, y el de un arranque
    /// abortado, con el de partida; el YAML no cambia y el gestor queda reiniciándose.
    fn abort(
        &self,
        keyfile: &str,
        yaml: &Path,
        units: &RefCell<BTreeMap<String, String>>,
        why: String,
    ) -> Result<(), String> {
        let name = keyfile::value(keyfile, "connection", "id").unwrap_or_default();
        let uuid = keyfile::value(keyfile, "connection", "uuid").unwrap_or_default();
        let before = fs::read_to_string(yaml)
            .ok()
            .and_then(|y| keyfile_of(&y))
            .map(|(_, k)| k)
            .unwrap_or_default();
        let etc = self.at(ETC_NM);
        write_file(
            &etc.join(format!("{name}.nmconnection")),
            keyfile.as_bytes(),
        );
        write_file(
            &etc.join(format!("{name}-{uuid}.nmconnection")),
            before.as_bytes(),
        );
        units
            .borrow_mut()
            .insert(NM.to_owned(), "activating".to_owned());
        Err(why)
    }

    /// El arranque: borra y reescribe cada YAML desde su perfil (`0012-fix-netplan`), en otro
    /// inodo; con el YAML inmutable, aborta otra vez.
    pub(crate) fn start(&self, units: &RefCell<BTreeMap<String, String>>) -> Result<(), String> {
        if self.immutable() {
            units
                .borrow_mut()
                .insert(NM.to_owned(), "activating".to_owned());
            return Ok(());
        }
        self.generate()?;
        for path in self.yamls() {
            let text = fs::read(&path).map_err(|e| e.to_string())?;
            fs::remove_file(&path).map_err(|e| e.to_string())?;
            write_file(&path, &text);
        }
        units
            .borrow_mut()
            .insert(NM.to_owned(), "active".to_owned());
        Ok(())
    }
}

/// Un fichero nuevo, 0600, como los de NetworkManager.
fn write_file(path: &Path, bytes: &[u8]) {
    let _ = fs::remove_file(path);
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    f.write_all(bytes).unwrap();
}

/// Como libnetplan: `fopen("wb")` del YAML existente, en el mismo inodo.
fn in_place(path: &Path, bytes: &[u8]) {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(path)
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    f.write_all(bytes).unwrap();
}

impl Tools for SimNetplan {
    fn unit_active(&self, _unit: &str) -> Result<bool, String> {
        Err("not observed here".to_owned())
    }
    fn networkctl_list(&self) -> Result<String, String> {
        Err("not observed here".to_owned())
    }
    fn nmcli_devices(&self) -> Result<String, String> {
        Err("not observed here".to_owned())
    }
    fn nmcli_connections(&self) -> Result<String, String> {
        Err("not observed here".to_owned())
    }
    fn ip_addresses(&self) -> Result<String, String> {
        Err("not observed here".to_owned())
    }
    fn ip_routes(&self) -> Result<String, String> {
        Err("not observed here".to_owned())
    }
    fn bus_property(&self, _property: BusProperty) -> Result<String, String> {
        Err("not observed here".to_owned())
    }
    fn recovery_problem(&self) -> Option<String> {
        None
    }
    fn nm_normalize(&self, keyfile: &str, _id: &str) -> Result<String, String> {
        Ok(keyfile.to_owned())
    }
    fn netplan_yaml(
        &self,
        keyfile: &str,
        source: NetplanSource<'_>,
    ) -> Result<(String, String), String> {
        let uuid = keyfile::value(keyfile, "connection", "uuid").ok_or("no uuid")?;
        let id = match source {
            NetplanSource::Run { id } => id.to_owned(),
            NetplanSource::Etc { .. } => format!("NM-{uuid}"),
        };
        Ok((format!("90-NM-{uuid}.yaml"), yaml_of(keyfile, &id)))
    }
    fn netplan_regenerated(&self) -> Result<Vec<Generated>, String> {
        let (uid, gid) = (
            nix::unistd::geteuid().as_raw(),
            nix::unistd::getegid().as_raw(),
        );
        Ok(self
            .generated()
            .into_iter()
            .map(|(name, keyfile)| Generated {
                name,
                sha256: sha256_hex(keyfile.as_bytes()),
                size: keyfile.len() as u64,
                mode: 0o600,
                uid,
                gid,
            })
            .collect())
    }
    fn inode_flags(&self, path: &str) -> Result<InodeFlags, String> {
        Ok(self
            .flags
            .borrow()
            .iter()
            .find(|(p, _)| p == path)
            .map(|(_, f)| *f)
            .unwrap_or_default())
    }
}

/// `eth0` por DHCP con su ruta por defecto, y sin ella con `never-default`.
fn dhcp() -> Reconfigured {
    Reconfigured {
        link: link(2, "10.0.2.15", true),
        routes: vec![default_via("eth0", "10.0.2.2", "dhcp")],
        delay_ms: 0,
    }
}

fn no_default() -> Reconfigured {
    Reconfigured {
        link: link(2, "10.0.2.15", true),
        routes: Vec::new(),
        delay_ms: 0,
    }
}

/// Una Raspberry Pi OS con `eth0`: su YAML (un punto fijo de su perfil), su perfil de `/run`,
/// NetworkManager en marcha y la red simulada siguiendo lo que dice el perfil al levantarlo.
pub(crate) fn rpi(name: &str) -> (TempRoot, Sys) {
    let t = TempRoot::new(name);
    t.mkdir_mode("etc/netplan", 0o755);
    t.mkdir_mode("run/NetworkManager/system-connections", 0o755);
    t.mkdir_mode(ETC_NM, 0o700);
    t.write(YAML, yaml_of(BEFORE, "eth0").as_bytes(), 0o600);
    t.write(RUN, BEFORE.as_bytes(), 0o600);
    let d = dhcp();
    let mut net = SimNet::new(Effective {
        links: [("eth0".to_owned(), d.link.clone())].into(),
        routes: d.routes.clone(),
        dns_problem: None,
    });
    net.owners.interfaces.insert(
        "eth0".to_owned(),
        Owner {
            backend: NetworkBackend::NetworkManager,
            confidence: Some(OwnerConfidence::Confirmed),
            evidence: Vec::new(),
        },
    );
    net.links.insert(
        "eth0".to_owned(),
        Link {
            mac: Ok(MAC.to_owned()),
            ethernet: Ok(true),
            loopback: false,
            configs: Configs {
                networkd: None,
                nm: Some(NmProfile {
                    uuid: UUID.to_owned(),
                    file: Some(format!("/{RUN}")),
                    netplan: Some(NetplanProfile {
                        yaml: format!("/{YAML}"),
                        id: "eth0".to_owned(),
                    }),
                }),
            },
        },
    );
    net.by_file.insert(
        "eth0".to_owned(),
        (
            t.abs(RUN),
            vec![
                ("never-default=true", no_default()),
                ("method=auto", dhcp()),
            ],
        ),
    );
    let mut sys = Sys::new(&t, "pi");
    *sys.net.borrow_mut() = Some(net);
    sys.units
        .borrow_mut()
        .insert(NM.to_owned(), "active".to_owned());
    sys.netplan = Some(SimNetplan::new(&t));
    (t, sys)
}

fn planned(t: &TempRoot, sys: &Sys, text: &str) -> Planned {
    let recipe = recipe::parse(text.as_bytes()).unwrap();
    plan(&Input {
        root: &t.root(),
        effects: sys,
        mounts: &no_mounts(),
        recipe: &recipe,
        recipe_bytes: text.as_bytes(),
        resolve_drift: &[],
        keep_managed: false,
        confirm_within: crate::planner::CONFIRM_DEFAULT,
        completed: &std::collections::BTreeMap::new(),
        state: None,
    })
}

fn ctx<'a>(
    root: &'a crate::fsops::Root,
    store: &'a Store,
    sys: &'a Sys,
    mounts: &'a crate::fsops::Mounts,
    progress: &'a dyn Fn(Progress<'_>),
) -> Ctx<'a> {
    Ctx {
        root,
        store,
        actions: sys,
        mounts,
        progress,
        lock: None,
    }
}

/// `ARM` y `execute` de `NO_DEFAULT`, con un corte en `point`.
fn apply(t: &TempRoot, sys: &Sys, point: Option<Point>) -> Result<Run, Cut> {
    let root = t.root();
    let store = Store::open(&root).unwrap();
    let planned = planned(t, sys, NO_DEFAULT);
    assert_eq!(
        planned.plan.status,
        PlanStatus::Planned,
        "{:#?}",
        planned.plan.blocked
    );
    let mounts = no_mounts();
    let progress = |p: Progress<'_>| {
        if let Progress::Effect { object, .. } = p {
            sys.log(format!("write {object}"));
        }
    };
    let ctx = ctx(&root, &store, sys, &mounts, &progress);
    let tx = arm(&ctx, store.next_id().unwrap(), &planned).unwrap();
    cut::arm_at(point);
    let run = execute(&ctx, tx, &planned);
    cut::arm_at(None);
    run
}

fn saved(t: &TempRoot) -> Transaction {
    let store = Store::open(&t.root()).unwrap();
    let id = store.transactions().unwrap().pop().unwrap();
    store.load(&id).unwrap()
}

/// `debtune rollback` de la transacción guardada.
fn roll_back(t: &TempRoot, sys: &Sys) -> Run {
    let root = t.root();
    let store = Store::open(&root).unwrap();
    let mounts = no_mounts();
    let progress = |_: Progress<'_>| {};
    let ctx = ctx(&root, &store, sys, &mounts, &progress);
    match rollback(&ctx, saved(t)).unwrap() {
        Ok(run) => run,
        Err(blocked) => panic!("blocked: {:?}", blocked.conflicts),
    }
}

/// El dispositivo y el inodo de `name` en `dir`.
fn stamp_inode(dir: &crate::fsops::Dir, name: &std::ffi::OsStr) -> Option<crate::state::Inode> {
    dir.stamp(name).unwrap().map(|s| crate::state::Inode {
        dev: s.dev,
        ino: s.ino,
    })
}

fn net_calls(sys: &Sys) -> Vec<String> {
    sys.calls()
        .into_iter()
        .filter(|c| !c.starts_with("systemd-run") && !c.ends_with(".timer"))
        .collect()
}

fn text(t: &TempRoot, rel: &str) -> String {
    String::from_utf8(t.read(rel)).unwrap()
}

fn after() -> String {
    BEFORE.replace("method=auto\n", "method=auto\nnever-default=true\n")
}

/// Un perfil de Netplan se aplica entero: su perfil de `/run`, la marca, la carga desde el emisor,
/// la barrera y las comprobaciones; NetworkManager deja el YAML predicho y `up` lo activa.
#[test]
fn a_netplan_profile_is_loaded_and_its_yaml_is_the_predicted_one() {
    let (t, sys) = rpi("netplan-apply");
    let inode = fs::metadata(t.abs(YAML)).unwrap().ino();
    let run = apply(&t, &sys, None).unwrap();
    let tx = &run.transaction;
    assert_eq!(
        tx.state(),
        Some(TransactionState::AwaitingConfirmation),
        "{:?}",
        tx.outcome
    );
    assert_eq!(
        net_calls(&sys),
        [
            format!("write /{RUN}"),
            format!("LoadConnections /{RUN} {UUID}"),
            "barrier".to_owned(),
            format!("nmcli up {UUID} ifname eth0"),
        ]
    );
    assert_eq!(text(&t, RUN), after());
    assert_eq!(text(&t, YAML), yaml_of(&after(), "eth0"));
    // En sitio, como libnetplan.
    assert_eq!(fs::metadata(t.abs(YAML)).unwrap().ino(), inode);
    let roles: Vec<(bool, EffectStatus)> = tx
        .effects
        .iter()
        .map(|e| (e.role == Some(Role::Input), e.status))
        .collect();
    assert_eq!(
        roles,
        [(true, EffectStatus::Done), (false, EffectStatus::Done)]
    );
    let Some(Role::ManagerWritten(m)) = &tx.effects[1].role else {
        panic!("{:?}", tx.effects[1].role);
    };
    assert_eq!(m.marks.len(), 1);
    assert_eq!(m.marks[0].kind, MarkKind::ApplyLoad);
    assert!(m.inode.is_some_and(|i| i.ino == inode));
    assert_eq!(m.snapshot, Some(Vec::new()));
    assert_eq!(m.predicted.len(), 4);
}

/// El progreso numera lo que escribe DebTune: el YAML lo escribe NetworkManager al cargar el
/// perfil y no cuenta, así que `apply` no se queda en `Apply 1/2`.
#[test]
fn the_progress_counts_only_what_debtune_writes() {
    let (t, sys) = rpi("netplan-progress");
    let root = t.root();
    let store = Store::open(&root).unwrap();
    let planned = planned(&t, &sys, NO_DEFAULT);
    let mounts = no_mounts();
    let seen = RefCell::new(Vec::new());
    let progress = |p: Progress<'_>| {
        if let Progress::Effect {
            index,
            total,
            object,
        } = p
        {
            seen.borrow_mut()
                .push(format!("{}/{total} {object}", index + 1));
        }
    };
    let ctx = ctx(&root, &store, &sys, &mounts, &progress);
    let tx = arm(&ctx, store.next_id().unwrap(), &planned).unwrap();
    let run = execute(&ctx, tx, &planned).unwrap();
    assert_eq!(
        run.transaction.state(),
        Some(TransactionState::AwaitingConfirmation),
        "{:?}",
        run.transaction.outcome
    );
    assert_eq!(seen.into_inner(), [format!("1/1 /{RUN}")]);
}

/// La reversión con el gestor en marcha: el YAML de antes, `netplan generate`, la marca, la carga
/// y `up`; el perfil de `/run` vuelve por regeneración, no por bytes.
#[test]
fn a_rollback_with_networkmanager_running_restores_the_yaml_and_reloads() {
    let (t, sys) = rpi("netplan-rollback");
    apply(&t, &sys, None).unwrap();
    let calls = net_calls(&sys).len() + 1;
    let run = roll_back(&t, &sys);
    let tx = &run.transaction;
    assert_eq!(
        tx.state(),
        Some(TransactionState::RolledBack),
        "{:?}",
        tx.outcome
    );
    assert_eq!(text(&t, YAML), yaml_of(BEFORE, "eth0"));
    assert_eq!(text(&t, RUN), BEFORE);
    assert_eq!(
        net_calls(&sys)[calls - 1..],
        [
            "barrier".to_owned(),
            "netplan generate".to_owned(),
            format!("LoadConnections /{RUN} {UUID}"),
            "barrier".to_owned(),
            format!("nmcli up {UUID} ifname eth0"),
        ]
    );
    assert!(
        tx.effects
            .iter()
            .all(|e| e.status == EffectStatus::Restored)
    );
    // Lo desplazado se quitó al llegar al estado final, porque seguía como se anotó.
    let left: Vec<String> = t
        .names("etc/netplan")
        .into_iter()
        .filter(|n| n.contains(".debtune-"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

/// E9: un NetworkManager que aborta en la carga (el YAML no se pudo escribir) deja dos residuos y
/// queda reiniciándose; la reversión lo para, aparta los residuos con su inventario, restaura,
/// regenera y lo arranca.
#[test]
fn an_aborted_load_is_rolled_back_with_networkmanager_stopped() {
    let (t, sys) = rpi("netplan-abort");
    if let Some(n) = &sys.netplan {
        n.on_load.set(OnLoad::Abort);
    }
    let run = apply(&t, &sys, None).unwrap();
    let tx = &run.transaction;
    assert_eq!(
        tx.state(),
        Some(TransactionState::RolledBack),
        "{:?}",
        tx.outcome
    );
    assert_eq!(text(&t, YAML), yaml_of(BEFORE, "eth0"));
    assert_eq!(text(&t, RUN), BEFORE);
    assert!(t.names(ETC_NM).is_empty(), "{:?}", t.names(ETC_NM));
    let calls = net_calls(&sys);
    let stop = calls
        .iter()
        .position(|c| c == "systemctl stop NetworkManager");
    let start = calls
        .iter()
        .position(|c| c == "systemctl start NetworkManager");
    assert!(stop.is_some() && start > stop, "{calls:?}");
    let Some(Role::ManagerWritten(m)) = &tx.effects[1].role else {
        panic!();
    };
    let residues: Vec<(&str, bool)> = m
        .residues
        .iter()
        .map(|r| (r.name.as_str(), r.moved))
        .collect();
    // En el orden del directorio.
    assert_eq!(
        residues,
        [
            (&*format!("netplan-eth0-{UUID}.nmconnection"), true),
            ("netplan-eth0.nmconnection", true),
        ]
    );
    let kept = t.names(&format!(
        "var/lib/debtune/transactions/{}/residue",
        tx.transaction_id
    ));
    assert_eq!(kept.len(), 2, "{kept:?}");
    assert_eq!(
        m.marks.iter().map(|m| m.kind).collect::<Vec<_>>(),
        [MarkKind::ApplyLoad, MarkKind::Start]
    );
}

/// La regla de la ventana: un YAML que NetworkManager dejó a medias en su inodo tras la marca de la
/// carga se le atribuye y se restaura; en otro inodo es de otro, y es conflicto.
#[test]
fn a_truncated_yaml_is_restored_only_in_the_inode_of_the_mark() {
    let (t, sys) = rpi("netplan-truncated");
    if let Some(n) = &sys.netplan {
        n.on_load.set(OnLoad::Truncate(40));
    }
    let run = apply(&t, &sys, None).unwrap();
    let tx = &run.transaction;
    assert_eq!(
        tx.state(),
        Some(TransactionState::RolledBack),
        "{:?}",
        tx.outcome
    );
    assert_eq!(text(&t, YAML), yaml_of(BEFORE, "eth0"));
    let Some(Role::ManagerWritten(m)) = &tx.effects[1].role else {
        panic!();
    };
    assert_eq!(
        m.attribution.as_ref().map(|a| &a.description),
        Some(&crate::state::Description::File {
            sha256: sha256_hex(&yaml_of(&after(), "eth0").as_bytes()[..40]),
            size: 40,
            mode: 0o600,
            uid: nix::unistd::geteuid().as_raw(),
            gid: nix::unistd::getegid().as_raw(),
        })
    );

    // Lo mismo, pero el prefijo está en otro inodo: un editor que sustituyó el fichero.
    let (t, sys) = rpi("netplan-truncated-other");
    apply(&t, &sys, Some(Point::AfterLoad(1))).unwrap_err();
    let prefix = yaml_of(&after(), "eth0").as_bytes()[..40].to_vec();
    // Sustituido con `rename`, como un editor: el inodo de la marca no puede reutilizarse.
    t.write("etc/netplan/.edit", &prefix, 0o600);
    fs::rename(t.abs("etc/netplan/.edit"), t.abs(YAML)).unwrap();
    let root = t.root();
    let store = Store::open(&root).unwrap();
    let mounts = no_mounts();
    let progress = |_: Progress<'_>| {};
    let ctx = ctx(&root, &store, &sys, &mounts, &progress);
    let run = recover(&ctx, saved(&t), "test").unwrap();
    assert_eq!(
        run.transaction.state(),
        Some(TransactionState::Failed),
        "{:?}",
        run.transaction.outcome
    );
    assert_eq!(t.read(YAML), prefix, "el contenido ajeno se conserva");
}

/// Regla 5 al revertir: con el YAML inmutable, la transacción queda pendiente con la causa, nunca
/// `failed`; quitada la marca, `debtune rollback` la termina.
#[test]
fn an_unwritable_yaml_leaves_the_rollback_pending_until_it_is_fixed() {
    let (t, sys) = rpi("netplan-intervention");
    apply(&t, &sys, None).unwrap();
    let flags = InodeFlags {
        immutable: true,
        append: false,
    };
    if let Some(n) = &sys.netplan {
        n.flags.borrow_mut().push((format!("/{YAML}"), flags));
    }
    let run = roll_back(&t, &sys);
    assert_eq!(
        run.transaction.state(),
        Some(TransactionState::RollingBack),
        "{:?}",
        run.transaction.outcome
    );
    let error = run
        .transaction
        .outcome
        .as_ref()
        .and_then(|o| o.error.clone());
    assert!(
        error
            .as_deref()
            .is_some_and(|e| e.starts_with("INTERVENTION_REQUIRED: ") && e.contains("immutable")),
        "{error:?}"
    );
    assert_eq!(text(&t, YAML), yaml_of(&after(), "eth0"));
    if let Some(n) = &sys.netplan {
        n.flags.borrow_mut().clear();
    }
    let run = roll_back(&t, &sys);
    assert_eq!(
        run.transaction.state(),
        Some(TransactionState::RolledBack),
        "{:?}",
        run.transaction.outcome
    );
    assert_eq!(text(&t, YAML), yaml_of(BEFORE, "eth0"));
}

/// Regla 4c después de `ARM`: un YAML en `/run/netplan` bloquea la carga antes de escribir nada.
#[test]
fn a_yaml_in_run_netplan_after_arm_stops_before_writing() {
    let (t, sys) = rpi("netplan-run-yaml");
    let root = t.root();
    let store = Store::open(&root).unwrap();
    let planned = planned(&t, &sys, NO_DEFAULT);
    let mounts = no_mounts();
    let progress = |_: Progress<'_>| {};
    let ctx = ctx(&root, &store, &sys, &mounts, &progress);
    let tx = arm(&ctx, store.next_id().unwrap(), &planned).unwrap();
    t.mkdir_mode("run/netplan", 0o755);
    t.write("run/netplan/90-x.yaml", b"network: {version: 2}\n", 0o644);
    let run = execute(&ctx, tx, &planned).unwrap();
    assert_eq!(
        run.transaction.state(),
        Some(TransactionState::RolledBack),
        "{:?}",
        run.transaction.outcome
    );
    assert!(
        !sys.calls().iter().any(|c| c.starts_with("LoadConnections")),
        "{:?}",
        sys.calls()
    );
    assert_eq!(text(&t, RUN), BEFORE);
    assert!(
        run.transaction
            .outcome
            .as_ref()
            .and_then(|o| o.error.as_deref())
            .is_some_and(|e| e.contains("/run/netplan/90-x.yaml")),
        "{:?}",
        run.transaction.outcome
    );
}

/// Un keyfile de `/etc` con el uuid que no cumple los criterios de un residuo (otro nombre) no se
/// toca: la reversión pide intervención.
#[test]
fn a_foreign_keyfile_with_the_uuid_is_never_taken_for_a_residue() {
    let (t, sys) = rpi("netplan-foreign");
    apply(&t, &sys, None).unwrap();
    t.write(
        &format!("{ETC_NM}/respaldo.nmconnection"),
        BEFORE.as_bytes(),
        0o600,
    );
    let run = roll_back(&t, &sys);
    assert_eq!(
        run.transaction.state(),
        Some(TransactionState::RollingBack),
        "{:?}",
        run.transaction.outcome
    );
    assert!(t.exists(&format!("{ETC_NM}/respaldo.nmconnection")));
}

/// `--boot`, antes de NetworkManager: restaura el YAML y guarda la marca del arranque que sigue;
/// `--verify` cierra la reversión.
#[test]
fn boot_restores_the_yaml_and_marks_the_start_that_follows() {
    let (t, sys) = rpi("netplan-boot");
    apply(&t, &sys, None).unwrap();
    sys.units
        .borrow_mut()
        .insert(NM.to_owned(), "inactive".to_owned());
    let root = t.root();
    let store = Store::open(&root).unwrap();
    let mounts = no_mounts();
    let progress = |_: Progress<'_>| {};
    let ctx = ctx(&root, &store, &sys, &mounts, &progress);
    restore_at_boot(&ctx, saved(&t)).unwrap().unwrap();
    assert_eq!(text(&t, YAML), yaml_of(BEFORE, "eth0"));
    let tx = saved(&t);
    let Some(Role::ManagerWritten(m)) = &tx.effects[1].role else {
        panic!();
    };
    assert_eq!(m.marks.last().map(|m| m.kind), Some(MarkKind::Start));
    // El arranque de NetworkManager reescribe el YAML (otro inodo, los mismos bytes) y regenera
    // `/run`.
    if let Some(n) = &sys.netplan {
        n.start(&sys.units).unwrap();
    }
    let run = recover(&ctx, saved(&t), "the system restarted").unwrap();
    assert_eq!(
        run.transaction.state(),
        Some(TransactionState::RolledBack),
        "{:?}",
        run.transaction.outcome
    );
    assert_eq!(text(&t, RUN), BEFORE);
}

/// NetworkManager escribe otro YAML que el predicho: `APPLY` falla, y lo que escribió no es de
/// DebTune ni atribuible, así que es un conflicto y se conserva.
#[test]
fn another_yaml_than_the_predicted_one_fails_and_is_kept() {
    let (t, sys) = rpi("netplan-other");
    if let Some(n) = &sys.netplan {
        n.on_load.set(OnLoad::Other);
    }
    let run = apply(&t, &sys, None).unwrap();
    let tx = &run.transaction;
    assert_eq!(
        tx.state(),
        Some(TransactionState::Failed),
        "{:?}",
        tx.outcome
    );
    assert_eq!(text(&t, YAML), "network: {version: 2}\n");
    let outcome = tx.outcome.as_ref().unwrap();
    assert!(
        outcome
            .error
            .as_deref()
            .is_some_and(|e| e.contains("not what the plan predicted")),
        "{outcome:?}"
    );
    assert_eq!(outcome.conflicts.len(), 1, "{outcome:?}");
    assert_eq!(outcome.conflicts[0].object, format!("/{YAML}"));
}

/// 78.9: NetworkManager en el bucle de reinicios tras una carga abortada, con el YAML aún
/// inmutable. La reversión lo para, aparta sus residuos y queda pendiente; quitada la marca, la
/// siguiente pasada la termina con el mismo inventario.
#[test]
fn a_looping_manager_with_an_unwritable_yaml_is_stopped_and_the_rollback_waits() {
    let (t, sys) = rpi("netplan-looping");
    if let Some(n) = &sys.netplan {
        n.on_load.set(OnLoad::Abort);
    }
    apply(&t, &sys, Some(Point::AfterLoad(1))).unwrap_err();
    assert_eq!(t.names(ETC_NM).len(), 2);
    let flags = InodeFlags {
        immutable: true,
        append: false,
    };
    if let Some(n) = &sys.netplan {
        n.flags.borrow_mut().push((format!("/{YAML}"), flags));
    }
    let root = t.root();
    let store = Store::open(&root).unwrap();
    let mounts = no_mounts();
    let progress = |_: Progress<'_>| {};
    let ctx = ctx(&root, &store, &sys, &mounts, &progress);
    let run = recover(&ctx, saved(&t), "test").unwrap();
    assert_eq!(
        run.transaction.state(),
        Some(TransactionState::RollingBack),
        "{:?}",
        run.transaction.outcome
    );
    assert_eq!(
        sys.units.borrow().get(NM).map(String::as_str),
        Some("inactive")
    );
    assert!(t.names(ETC_NM).is_empty(), "{:?}", t.names(ETC_NM));
    if let Some(n) = &sys.netplan {
        n.flags.borrow_mut().clear();
    }
    let run = roll_back(&t, &sys);
    assert_eq!(
        run.transaction.state(),
        Some(TransactionState::RolledBack),
        "{:?}",
        run.transaction.outcome
    );
    let Some(Role::ManagerWritten(m)) = &run.transaction.effects[1].role else {
        panic!();
    };
    assert_eq!(m.residues.len(), 2);
    assert!(m.residues.iter().all(|r| r.moved));
    assert_eq!(text(&t, YAML), yaml_of(BEFORE, "eth0"));
    assert_eq!(
        sys.units.borrow().get(NM).map(String::as_str),
        Some("active")
    );
}

/// Regla 4c al revertir (77.5): un YAML en `/run/netplan` taparía el restaurado; la reversión
/// queda pendiente sin tocar nada.
#[test]
fn a_yaml_in_run_netplan_leaves_the_rollback_pending() {
    let (t, sys) = rpi("netplan-run-yaml-rollback");
    apply(&t, &sys, None).unwrap();
    t.mkdir_mode("run/netplan", 0o755);
    t.write("run/netplan/90-x.yaml", b"network: {version: 2}\n", 0o644);
    let run = roll_back(&t, &sys);
    assert_eq!(
        run.transaction.state(),
        Some(TransactionState::RollingBack),
        "{:?}",
        run.transaction.outcome
    );
    assert!(
        run.transaction
            .outcome
            .as_ref()
            .and_then(|o| o.error.as_deref())
            .is_some_and(|e| e.contains("/run/netplan/90-x.yaml")),
        "{:?}",
        run.transaction.outcome
    );
    assert_eq!(text(&t, YAML), yaml_of(&after(), "eth0"));
}

/// 80.9: un corte tras `ARM` y el «después» exacto puesto a mano: sin la marca de la carga no es
/// de NetworkManager, así que no se deshace.
#[test]
fn the_predicted_yaml_without_a_load_mark_is_not_taken_for_networkmanager_s() {
    let (t, sys) = rpi("netplan-after-by-hand");
    apply(&t, &sys, Some(Point::AfterPublish)).unwrap_err();
    t.write(YAML, yaml_of(&after(), "eth0").as_bytes(), 0o600);
    let root = t.root();
    let store = Store::open(&root).unwrap();
    let mounts = no_mounts();
    let progress = |_: Progress<'_>| {};
    let ctx = ctx(&root, &store, &sys, &mounts, &progress);
    let blocked = rollback(&ctx, saved(&t)).unwrap().unwrap_err();
    assert_eq!(blocked.conflicts.len(), 1, "{:?}", blocked.conflicts);
    assert_eq!(blocked.conflicts[0].object, format!("/{YAML}"));
    assert_eq!(text(&t, YAML), yaml_of(&after(), "eth0"));
}

/// 80.3: otro actor sustituye el YAML entre su `started` y la carga: no se envía, y lo suyo se
/// conserva.
#[test]
fn a_yaml_replaced_just_before_the_load_is_not_loaded_over() {
    let (t, sys) = rpi("netplan-replaced-before-load");
    let path = t.abs(YAML);
    let edit = t.abs("etc/netplan/.edit");
    *sys.on_mark.borrow_mut() = Some(Box::new(move || {
        fs::write(&edit, b"network: {version: 2} # mine\n").unwrap();
        fs::rename(&edit, &path).unwrap();
    }));
    let run = apply(&t, &sys, None).unwrap();
    assert!(
        !sys.calls().iter().any(|c| c.starts_with("LoadConnections")),
        "{:?}",
        sys.calls()
    );
    assert_eq!(text(&t, YAML), "network: {version: 2} # mine\n");
    let outcome = run.transaction.outcome.as_ref().unwrap();
    assert!(
        outcome
            .conflicts
            .iter()
            .any(|c| c.object == format!("/{YAML}")),
        "{outcome:?}"
    );
}

/// 80.5: un keyfile ajeno con el nombre, el uuid y los bytes de un residuo aparece antes del
/// listado de la carga, que por eso no se envía: no es un residuo y no se toca.
#[test]
fn a_file_like_a_residue_before_the_load_listing_is_never_moved() {
    let (t, sys) = rpi("netplan-early-residue");
    let fake = t.abs(&format!("{ETC_NM}/netplan-eth0.nmconnection"));
    let bytes = after();
    *sys.on_mark.borrow_mut() = Some(Box::new(move || {
        fs::write(&fake, bytes.as_bytes()).unwrap();
    }));
    let run = apply(&t, &sys, None).unwrap();
    assert!(
        !sys.calls().iter().any(|c| c.starts_with("LoadConnections")),
        "{:?}",
        sys.calls()
    );
    assert_ne!(
        run.transaction.state(),
        Some(TransactionState::RolledBack),
        "{:?}",
        run.transaction.outcome
    );
    assert_eq!(
        text(&t, &format!("{ETC_NM}/netplan-eth0.nmconnection")),
        after()
    );
}

/// 80.6: la reversión con el gestor en marcha carga el perfil de antes aunque el YAML y `/run` ya
/// lo sean (un corte tras `netplan generate`): NetworkManager puede tener el editado en memoria.
#[test]
fn a_rollback_reloads_even_when_the_files_are_already_restored() {
    let (t, sys) = rpi("netplan-reload-again");
    apply(&t, &sys, None).unwrap();
    t.write(YAML, yaml_of(BEFORE, "eth0").as_bytes(), 0o600);
    t.write(RUN, BEFORE.as_bytes(), 0o600);
    let calls = sys.calls().len();
    let run = roll_back(&t, &sys);
    assert_eq!(
        run.transaction.state(),
        Some(TransactionState::RolledBack),
        "{:?}",
        run.transaction.outcome
    );
    assert!(
        sys.calls()[calls..]
            .iter()
            .any(|c| c.starts_with("LoadConnections")),
        "{:?}",
        &sys.calls()[calls..]
    );
}

/// 80.7: con NetworkManager parándose (o arrancando, o en su bucle), la reversión lo para antes de
/// leer nada, y termina por la rama con el gestor parado.
#[test]
fn a_manager_in_transition_is_stopped_before_reading() {
    let (t, sys) = rpi("netplan-deactivating");
    apply(&t, &sys, None).unwrap();
    sys.units
        .borrow_mut()
        .insert(NM.to_owned(), "deactivating".to_owned());
    let calls = net_calls(&sys).len();
    let run = roll_back(&t, &sys);
    assert_eq!(
        run.transaction.state(),
        Some(TransactionState::RolledBack),
        "{:?}",
        run.transaction.outcome
    );
    assert_eq!(
        net_calls(&sys)[calls..].first().map(String::as_str),
        Some("systemctl stop NetworkManager")
    );
}

/// Una reversión antes de tocar el perfil no espera ni
/// para a un NetworkManager que está arrancando: no hay carga de DebTune en curso, y `revert` no
/// volvería a arrancar el gestor de un perfil sin tocar.
#[test]
fn a_rollback_before_touching_the_profile_leaves_the_manager_alone() {
    let (t, sys) = rpi("netplan-untouched");
    assert!(matches!(
        apply(&t, &sys, Some(Point::AfterPublish)),
        Err(Cut(Point::AfterPublish))
    ));
    sys.units
        .borrow_mut()
        .insert(NM.to_owned(), "activating".to_owned());
    let yaml = text(&t, YAML);
    let calls = net_calls(&sys).len();
    let run = roll_back(&t, &sys);
    assert_eq!(
        run.transaction.state(),
        Some(TransactionState::RolledBack),
        "{:?}",
        run.transaction.outcome
    );
    let after = &net_calls(&sys)[calls..];
    assert!(
        after.iter().all(|c| !c.contains("NetworkManager")),
        "{after:?}"
    );
    assert_eq!(text(&t, YAML), yaml, "no se toca");
}

/// 80.11: un arranque abortado vuelve a dejar el mismo residuo (nombre y bytes) que ya se apartó:
/// se vuelve a apartar, y la reversión termina.
#[test]
fn a_residue_that_reappears_is_moved_again() {
    let (t, sys) = rpi("netplan-residue-again");
    if let Some(n) = &sys.netplan {
        n.on_load.set(OnLoad::Abort);
    }
    apply(&t, &sys, Some(Point::AfterLoad(1))).unwrap_err();
    let again = format!("{ETC_NM}/netplan-eth0-{UUID}.nmconnection");
    let bytes = t.read(&again);
    let flags = InodeFlags {
        immutable: true,
        append: false,
    };
    if let Some(n) = &sys.netplan {
        n.flags.borrow_mut().push((format!("/{YAML}"), flags));
    }
    let root = t.root();
    let store = Store::open(&root).unwrap();
    let mounts = no_mounts();
    let progress = |_: Progress<'_>| {};
    let ctx = ctx(&root, &store, &sys, &mounts, &progress);
    let run = recover(&ctx, saved(&t), "test").unwrap();
    assert_eq!(run.transaction.state(), Some(TransactionState::RollingBack));
    assert!(t.names(ETC_NM).is_empty());
    t.write(&again, &bytes, 0o600);
    if let Some(n) = &sys.netplan {
        n.flags.borrow_mut().clear();
    }
    let run = roll_back(&t, &sys);
    assert_eq!(
        run.transaction.state(),
        Some(TransactionState::RolledBack),
        "{:?}",
        run.transaction.outcome
    );
    assert!(t.names(ETC_NM).is_empty(), "{:?}", t.names(ETC_NM));
}

/// 80.1: un corte tras el intercambio de la publicación deja lo desplazado con el nombre de la
/// copia; al reanudar se guarda y, si era de otro (no lo atribuido ni el «después»), es conflicto
/// con sus bytes conservados.
#[test]
fn what_a_publication_displaced_is_kept_when_resuming() {
    let (t, sys) = rpi("netplan-displaced");
    apply(&t, &sys, None).unwrap();
    let mut tx = saved(&t);
    let id = tx.transaction_id.clone();
    // Como un `publish` cortado: alguien escribió el YAML y después el intercambio con la copia.
    t.write(YAML, b"network: {version: 2} # mine\n", 0o600);
    let copy = format!(
        "etc/netplan/.90-NM-{UUID}.yaml.debtune-{}-restore",
        id.as_str()
    );
    let dir = t.root().dir(Path::new("etc/netplan")).unwrap();
    let copy_inode = stamp_inode(&dir, Path::new(&copy).file_name().unwrap());
    dir.exchange(
        Path::new(&copy).file_name().unwrap(),
        Path::new(YAML).file_name().unwrap(),
    )
    .unwrap();
    tx.effects[1].status = EffectStatus::Restoring;
    // Como lo deja `publish`: la entrada se anota antes del intercambio, con su fuente.
    let expected = tx.effects[1].after.clone();
    let Some(Role::ManagerWritten(m)) = &mut tx.effects[1].role else {
        panic!();
    };
    m.displaced.push(crate::state::Displaced {
        source: crate::state::Source::Copy,
        source_inode: copy_inode,
        expected,
        description: None,
    });
    let root = t.root();
    let store = Store::open(&root).unwrap();
    store.save(&tx).unwrap();
    let mounts = no_mounts();
    let progress = |_: Progress<'_>| {};
    let ctx = ctx(&root, &store, &sys, &mounts, &progress);
    let blocked = rollback(&ctx, saved(&t)).unwrap().unwrap_err();
    assert_eq!(blocked.conflicts.len(), 1, "{:?}", blocked.conflicts);
    let kept = store
        .snapshot(&id, 1, crate::state::Which::Displaced(0))
        .unwrap();
    assert_eq!(
        kept.as_deref(),
        Some(&b"network: {version: 2} # mine\n"[..])
    );
    assert!(!t.exists(&copy));
    // Y el inodo desplazado sigue en disco con su nombre propio.
    let displaced = format!(
        "etc/netplan/.90-NM-{UUID}.yaml.debtune-{}-displaced-0",
        id.as_str()
    );
    assert_eq!(t.read(&displaced), b"network: {version: 2} # mine\n");
}

/// 81.4: otro actor pone el «después» exacto, en otro inodo, justo antes de la carga: no se envía,
/// la marca se quita, y la reversión no se atribuye ese YAML.
#[test]
fn the_predicted_yaml_put_by_another_actor_before_the_load_is_kept() {
    let (t, sys) = rpi("netplan-after-before-load");
    let path = t.abs(YAML);
    let edit = t.abs("etc/netplan/.edit");
    let theirs = yaml_of(&after(), "eth0");
    let written = theirs.clone();
    *sys.on_mark.borrow_mut() = Some(Box::new(move || {
        fs::write(&edit, written.as_bytes()).unwrap();
        fs::rename(&edit, &path).unwrap();
    }));
    let run = apply(&t, &sys, None).unwrap();
    assert!(
        !sys.calls().iter().any(|c| c.starts_with("LoadConnections")),
        "{:?}",
        sys.calls()
    );
    assert_eq!(
        run.transaction.state(),
        Some(TransactionState::Failed),
        "{:?}",
        run.transaction.outcome
    );
    assert_eq!(text(&t, YAML), theirs);
    let Some(Role::ManagerWritten(m)) = &run.transaction.effects[1].role else {
        panic!();
    };
    assert!(m.marks.is_empty(), "{:?}", m.marks);
}

/// 82.1 y 82.3: la carga de la reversión deja el YAML recién restaurado truncado (pendiente), y la
/// siguiente pasada lo atribuye y lo publica otra vez. Lo desplazado por la primera se queda en
/// disco hasta el estado final, se coteja con lo que se esperaba entonces (sin falso conflicto) y
/// se quita al terminar.
#[test]
fn every_displaced_yaml_stays_until_the_final_state() {
    let (t, sys) = rpi("netplan-two-publications");
    apply(&t, &sys, None).unwrap();
    if let Some(n) = &sys.netplan {
        n.on_load.set(OnLoad::Truncate(30));
    }
    let run = roll_back(&t, &sys);
    assert_eq!(
        run.transaction.state(),
        Some(TransactionState::RollingBack),
        "{:?}",
        run.transaction.outcome
    );
    let id = run.transaction.transaction_id.clone();
    let first = format!(
        "etc/netplan/.90-NM-{UUID}.yaml.debtune-{}-displaced-0",
        id.as_str()
    );
    assert!(t.exists(&first), "{:?}", t.names("etc/netplan"));
    // La pasada siguiente, con NetworkManager reiniciándose tras la carga cortada: se para antes
    // de leer, el prefijo se atribuye a la carga de la reversión (su inodo) y se publica otra vez.
    let run = roll_back(&t, &sys);
    assert_eq!(
        run.transaction.state(),
        Some(TransactionState::RolledBack),
        "{:?}",
        run.transaction.outcome
    );
    assert_eq!(text(&t, YAML), yaml_of(BEFORE, "eth0"));
    let left: Vec<String> = t
        .names("etc/netplan")
        .into_iter()
        .filter(|n| n.contains(".debtune-"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

/// 82.2: un corte justo después de apartar lo desplazado y antes de anotarlo: al reanudar se lee,
/// se anota y, si era de otro, es conflicto.
#[test]
fn a_displaced_yaml_cut_before_it_was_recorded_is_still_checked() {
    let (t, sys) = rpi("netplan-displaced-unrecorded");
    apply(&t, &sys, None).unwrap();
    let mut tx = saved(&t);
    let id = tx.transaction_id.clone();
    t.write(YAML, b"network: {version: 2} # mine\n", 0o600);
    let dir = t.root().dir(Path::new("etc/netplan")).unwrap();
    let copy = format!(".90-NM-{UUID}.yaml.debtune-{}-restore", id.as_str());
    let kept = format!(".90-NM-{UUID}.yaml.debtune-{}-displaced-0", id.as_str());
    let copy_inode = stamp_inode(&dir, std::ffi::OsStr::new(&copy));
    dir.exchange(&copy, Path::new(YAML).file_name().unwrap())
        .unwrap();
    dir.rename(&copy, &kept, false).unwrap();
    tx.effects[1].status = EffectStatus::Restoring;
    let expected = tx.effects[1].after.clone();
    let Some(Role::ManagerWritten(m)) = &mut tx.effects[1].role else {
        panic!();
    };
    m.displaced.push(crate::state::Displaced {
        source: crate::state::Source::Copy,
        source_inode: copy_inode,
        expected,
        description: None,
    });
    let root = t.root();
    let store = Store::open(&root).unwrap();
    store.save(&tx).unwrap();
    let mounts = no_mounts();
    let progress = |_: Progress<'_>| {};
    let ctx = ctx(&root, &store, &sys, &mounts, &progress);
    let blocked = rollback(&ctx, saved(&t)).unwrap().unwrap_err();
    assert_eq!(blocked.conflicts.len(), 1, "{:?}", blocked.conflicts);
    assert_eq!(
        store
            .snapshot(&id, 1, crate::state::Which::Displaced(0))
            .unwrap()
            .as_deref(),
        Some(&b"network: {version: 2} # mine\n"[..])
    );
    assert!(t.exists(&format!("etc/netplan/{kept}")));
}

/// 82.6: el listado de `/etc` falla tras guardar la marca (más entradas de las que DebTune anota) y
/// otro actor ha puesto el «después» exacto: la carga no se envía, la marca se quita y la reversión
/// no se lo atribuye.
#[test]
fn a_failing_listing_before_the_load_drops_its_mark() {
    let (t, sys) = rpi("netplan-listing-veto");
    let path = t.abs(YAML);
    let edit = t.abs("etc/netplan/.edit");
    let etc = t.abs(ETC_NM);
    let theirs = yaml_of(&after(), "eth0");
    let written = theirs.clone();
    *sys.on_mark.borrow_mut() = Some(Box::new(move || {
        fs::write(&edit, written.as_bytes()).unwrap();
        fs::rename(&edit, &path).unwrap();
        for n in 0..=crate::state::MAX_LISTED {
            fs::write(
                etc.join(format!("wifi-{n}.nmconnection")),
                b"[connection]\n",
            )
            .unwrap();
        }
    }));
    let run = apply(&t, &sys, None).unwrap();
    assert!(
        !sys.calls().iter().any(|c| c.starts_with("LoadConnections")),
        "{:?}",
        sys.calls()
    );
    assert_ne!(
        run.transaction.state(),
        Some(TransactionState::RolledBack),
        "{:?}",
        run.transaction.outcome
    );
    assert_eq!(text(&t, YAML), theirs);
}

/// 83.3: un corte en una publicación después de anotar su entrada y antes del intercambio: la
/// fuente (aquí un temporal desde el snapshot) sigue siendo la suya, en su inodo, así que no
/// desplazó nada y no es un conflicto.
#[test]
fn a_publication_cut_before_its_exchange_displaced_nothing() {
    let (t, sys) = rpi("netplan-cut-before-exchange");
    apply(&t, &sys, None).unwrap();
    let mut tx = saved(&t);
    let id = tx.transaction_id.clone();
    let temp = format!(".90-NM-{UUID}.yaml.debtune-{}-undo", id.as_str());
    t.write(
        &format!("etc/netplan/{temp}"),
        yaml_of(BEFORE, "eth0").as_bytes(),
        0o600,
    );
    let dir = t.root().dir(Path::new("etc/netplan")).unwrap();
    let source_inode = stamp_inode(&dir, std::ffi::OsStr::new(&temp));
    tx.effects[1].status = EffectStatus::Restoring;
    let expected = tx.effects[1].after.clone();
    let Some(Role::ManagerWritten(m)) = &mut tx.effects[1].role else {
        panic!();
    };
    m.displaced.push(crate::state::Displaced {
        source: crate::state::Source::Undo,
        source_inode,
        expected,
        description: None,
    });
    let root = t.root();
    let store = Store::open(&root).unwrap();
    store.save(&tx).unwrap();
    let run = roll_back(&t, &sys);
    assert_eq!(
        run.transaction.state(),
        Some(TransactionState::RolledBack),
        "{:?}",
        run.transaction.outcome
    );
    assert_eq!(text(&t, YAML), yaml_of(BEFORE, "eth0"));
}

/// 83.4: un corte dejó el temporal de un snapshot de la transacción: la pasada siguiente lo quita
/// y guarda el suyo, en vez de chocar con él cada vez.
#[test]
fn a_temporary_left_by_a_cut_does_not_block_the_next_pass() {
    let (t, sys) = rpi("netplan-stale-keep");
    apply(&t, &sys, None).unwrap();
    let id = saved(&t).transaction_id.clone();
    t.write(
        &format!(
            "var/lib/debtune/transactions/{}/snapshots/.1.displaced-0.debtune-keep",
            id.as_str()
        ),
        b"half",
        0o600,
    );
    let run = roll_back(&t, &sys);
    assert_eq!(
        run.transaction.state(),
        Some(TransactionState::RolledBack),
        "{:?}",
        run.transaction.outcome
    );
}

/// Con `never-default=true` y sin pasarela, la pasarela no está configurada y se lee así: la TUI
/// completa el paso de `eth0` a `static` (Raspberry Pi OS, 3-12-2026: «ipv4.gateway cannot be
/// read from its configuration»). Una pasarela declarada sigue sin escribirse: NetworkManager no
/// la usaría.
#[test]
fn never_default_without_a_gateway_is_read_and_a_gateway_is_not_written() {
    use crate::adapters::NetKey;
    use crate::model::recipe::Ipv4Method;
    use crate::planner::{NetworkEdit, network_section};
    use crate::state::Value;

    let (t, sys) = rpi("netplan-never-default");
    t.write(RUN, after().as_bytes(), 0o600);
    t.write(YAML, yaml_of(&after(), "eth0").as_bytes(), 0o600);
    let edit = NetworkEdit {
        interface: "eth0".to_owned(),
        set: vec![
            (NetKey::Ipv4Method, Value::Text("static".to_owned())),
            (
                NetKey::Ipv4Addresses,
                Value::List(vec!["10.0.2.15/24".to_owned()]),
            ),
        ],
        ..NetworkEdit::default()
    };
    let section = match network_section(&t.root(), &sys, None, &[edit]) {
        Ok(s) => s,
        Err(why) => panic!("{why}"),
    };
    let interfaces = section.network.interfaces.unwrap_or_default();
    let v4 = interfaces[0].ipv4.as_ref().unwrap();
    assert_eq!((v4.method, v4.gateway), (Ipv4Method::Static, None));

    let recipe = |gateway: &str| {
        format!(
            "schema_version: 1\nnetwork:\n  interfaces:\n    - id: wan\n      \
             match: {{ name: eth0 }}\n      ipv4:\n        method: static\n        \
             addresses: [\"10.0.2.15/24\"]\n{gateway}"
        )
    };
    let without = planned(&t, &sys, &recipe(""));
    assert_eq!(
        without.plan.status,
        PlanStatus::Planned,
        "{:#?}",
        without.plan.blocked
    );
    let with = planned(&t, &sys, &recipe("        gateway: 10.0.2.2\n"));
    assert_eq!(with.plan.status, PlanStatus::Blocked);
    assert!(
        format!("{:?}", with.plan.blocked)
            .contains("never-default=true makes NetworkManager ignore gateway="),
        "{:#?}",
        with.plan.blocked
    );
}

/// NetworkManager no entrega a systemd-resolved los servidores DNS de un perfil con
/// `never-default=true` y sin dominios de búsqueda (VMs `rpi` y `nm`, 1.52.1, 3-12-2026): el DNS
/// de `dns-eth0.yaml` no se aplica para revertirse en `VERIFY`, se bloquea. Con un dominio, sí los
/// entrega, para ese dominio.
#[test]
fn dns_servers_on_a_never_default_profile_without_domains_are_not_planned() {
    let recipe = |search: &str| {
        format!(
            "schema_version: 1\nnetwork:\n  interfaces:\n    - id: wan\n      \
             match: {{ name: eth0 }}\n      ipv4:\n        method: dhcp\n        \
             dhcp: {{ accept_default_route: false }}\n      dns:\n        method: static\n        \
             servers: [\"9.9.9.9\"]\n{search}"
        )
    };
    // Con `never-default=true` ya en el perfil, como la `eth0` de la Raspberry Pi, y puesto por el
    // mismo plan.
    for already in [true, false] {
        let (t, sys) = rpi("netplan-never-default-dns");
        if let Some(net) = sys.net.borrow_mut().as_mut() {
            net.nm_mode = Some(Ok("systemd-resolved".to_owned()));
        }
        if already {
            t.write(RUN, after().as_bytes(), 0o600);
            t.write(YAML, yaml_of(&after(), "eth0").as_bytes(), 0o600);
        }
        let without = planned(&t, &sys, &recipe(""));
        assert_eq!(without.plan.status, PlanStatus::Blocked, "{already}");
        assert!(
            format!("{:?}", without.plan.blocked).contains(
                "NetworkManager does not hand the DNS servers of a profile with never-default=true"
            ),
            "{already}: {:#?}",
            without.plan.blocked
        );
        let with = planned(&t, &sys, &recipe("        search: [\"lab.example\"]\n"));
        assert_eq!(
            with.plan.status,
            PlanStatus::Planned,
            "{already}: {:#?}",
            with.plan.blocked
        );
    }
    // Un dominio solo de encaminamiento, que la receta no declara y el perfil conserva, también.
    let (t, sys) = rpi("netplan-never-default-routing");
    if let Some(net) = sys.net.borrow_mut().as_mut() {
        net.nm_mode = Some(Ok("systemd-resolved".to_owned()));
    }
    let routing = after().replace(
        "never-default=true\n",
        "never-default=true\ndns-search=~lab.example;\n",
    );
    t.write(RUN, routing.as_bytes(), 0o600);
    t.write(YAML, yaml_of(&routing, "eth0").as_bytes(), 0o600);
    let got = planned(&t, &sys, &recipe(""));
    assert_eq!(
        got.plan.status,
        PlanStatus::Planned,
        "{:#?}",
        got.plan.blocked
    );
}
