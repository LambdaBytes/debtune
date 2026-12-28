use std::cell::RefCell;

use super::{UpgradeMode, updates_plan};
use crate::executor::packages::ActionKind;
use crate::fsops::tests::TempRoot;
use crate::inventory::{AptMode, AptOutput, BusProperty, LiveKernel, Sources, Tools};
use crate::model::{CollectionStatus, PlanStatus, Reversibility, RiskLevel, RiskReason};

const SHA_A: &str = "8c0b662b8db73b29689cf870facadad8c1d2836dbd86f13153aa3dbf87b3b8dd";
const SHA_B: &str = "3dd1224b1c0870c3387373e1c1831de310342dd5176c013a3d7666231239593d";
const SHA_N: &str = "c509a5ddcb67949c2c5cb2bb6b6570300a1e6c0f724be9904854bbdfdda0c1a8";

/// `apt-get -s dist-upgrade` y `upgrade` del banco de P4-3 (VM `nd`), solo con sus líneas de acción.
const DIST_UPGRADE: &str = "Remv dt-old [1.0]\n\
                            Inst dt-a [1.0] (1.1 DebTuneBench:bench [amd64])\n\
                            Inst dt-new (1.0 DebTuneBench:bench [all])\n\
                            Conf dt-a (1.1 DebTuneBench:bench [amd64])\n\
                            Conf dt-new (1.0 DebTuneBench:bench [all])\n";
const UPGRADE: &str = "Inst dt-a [1.0] (1.1 DebTuneBench:bench [amd64])\n\
                       Conf dt-a (1.1 DebTuneBench:bench [amd64])\n";

fn index(sha_a: &str) -> String {
    format!(
        "Package: dt-a\nArchitecture: amd64\nVersion: 1.1\nFilename: ./a.deb\nSize: 780\n\
         Installed-Size: 9\nSHA256: {sha_a}\n\nPackage: dt-new\nArchitecture: all\nVersion: 1.0\n\
         Filename: ./n.deb\nSize: 700\nInstalled-Size: 4\nSHA256: {SHA_N}\n"
    )
}

/// Lo que dirían APT y dpkg; el resto no se pregunta.
struct Apt {
    simulation: Result<&'static str, &'static str>,
    /// Líneas `W:`/`E:` de la simulación y de `apt-cache show`.
    problems: (usize, usize),
    audit: Result<&'static str, &'static str>,
    installed: Result<&'static str, &'static str>,
    index: Result<String, String>,
    /// Lo que se pidió a `apt-cache show`, y en qué modo se simuló.
    asked: RefCell<Vec<String>>,
    /// Si se da, ese `status` se reescribe al simular (`true`) o al leer el índice (`false`): otro
    /// proceso cambió paquetes mientras.
    rewrites: Option<(std::path::PathBuf, bool)>,
}

impl Apt {
    fn new() -> Self {
        Apt {
            simulation: Ok(DIST_UPGRADE),
            problems: (0, 0),
            audit: Ok(""),
            installed: Ok("dt-a\tamd64\t1.0\tno\tno\t8\tii\ndt-old\tall\t1.0\tno\tno\t7\tii\n"),
            index: Ok(index(SHA_A)),
            asked: RefCell::new(Vec::new()),
            rewrites: None,
        }
    }
}

impl Tools for Apt {
    fn unit_active(&self, unit: &str) -> Result<bool, String> {
        panic!("unexpected systemctl is-active {unit}")
    }
    fn networkctl_list(&self) -> Result<String, String> {
        panic!("unexpected networkctl")
    }
    fn nmcli_devices(&self) -> Result<String, String> {
        panic!("unexpected nmcli")
    }
    fn nmcli_connections(&self) -> Result<String, String> {
        panic!("unexpected nmcli")
    }
    fn ip_addresses(&self) -> Result<String, String> {
        panic!("unexpected ip")
    }
    fn ip_routes(&self) -> Result<String, String> {
        panic!("unexpected ip")
    }
    fn bus_property(&self, _property: BusProperty) -> Result<String, String> {
        panic!("unexpected busctl")
    }
    fn recovery_problem(&self) -> Option<String> {
        None
    }
    fn apt_simulate(&self, mode: AptMode) -> Result<AptOutput, String> {
        self.asked
            .borrow_mut()
            .push(format!("-s {}", mode.command()));
        if let Some((path, true)) = &self.rewrites {
            std::fs::write(path, "Package: changed\n").unwrap();
        }
        let stdout = match mode {
            AptMode::Upgrade => Ok(UPGRADE),
            AptMode::DistUpgrade => self.simulation,
        };
        stdout
            .map(|s| AptOutput {
                stdout: s.to_owned(),
                warnings: self.problems.0,
                problems: self.problems.0,
            })
            .map_err(str::to_owned)
    }
    fn package_wants(&self) -> Result<String, String> {
        Ok("install\tdt-a\nhold\tdt-hold\n".to_owned())
    }
    fn dpkg_audit(&self) -> Result<String, String> {
        self.audit.map(str::to_owned).map_err(str::to_owned)
    }
    fn installed_packages(&self) -> Result<String, String> {
        self.installed.map(str::to_owned).map_err(str::to_owned)
    }
    fn apt_cache_show(&self, specs: &[String]) -> Result<AptOutput, String> {
        self.asked.borrow_mut().extend(specs.iter().cloned());
        if let Some((path, false)) = &self.rewrites {
            std::fs::write(path, "Package: changed\n").unwrap();
        }
        self.index.clone().map(|stdout| AptOutput {
            stdout,
            warnings: self.problems.1,
            problems: self.problems.1,
        })
    }
}

fn tree(name: &str, status: &str) -> TempRoot {
    let t = TempRoot::new(name);
    std::fs::create_dir_all(t.abs("var/lib/dpkg")).unwrap();
    std::fs::write(t.abs("var/lib/dpkg/status"), status).unwrap();
    t
}

#[test]
fn a_full_upgrade_is_planned_with_its_identity_risk_and_space() {
    let t = tree("updates-plan", "Package: dt-a\n");
    let apt = Apt::new();
    let sources = Sources::new(t.path(), &LiveKernel).with_tools(&apt);
    let plan = updates_plan(&sources, UpgradeMode::FullUpgrade).unwrap();
    assert_eq!(plan.status, PlanStatus::Planned, "{:?}", plan.blocked);
    assert_eq!(
        *apt.asked.borrow(),
        ["-s dist-upgrade", "dt-a:amd64", "dt-new:all"]
    );
    let kinds: Vec<(ActionKind, &str, Option<&str>)> = plan
        .actions
        .iter()
        .map(|a| (a.action, a.package.as_str(), a.sha256.as_deref()))
        .collect();
    assert_eq!(
        kinds,
        [
            (ActionKind::Upgrade, "dt-a", Some(SHA_A)),
            (ActionKind::Install, "dt-new", Some(SHA_N)),
            (ActionKind::Remove, "dt-old", None),
        ]
    );
    // Sin `Release` leído, ningún origen se muestra.
    assert!(plan.actions.iter().all(|a| a.origins.is_empty()));
    assert_eq!(plan.held.as_deref(), Some(&["dt-hold".to_owned()][..]));
    assert_eq!(plan.risk.level, RiskLevel::High);
    assert_eq!(plan.risk.reasons, [RiskReason::PackagesWillBeRemoved]);
    assert_eq!(plan.reversibility, Reversibility::Irreversible);
    // 780 + 700 bytes; 9 + 4 KiB nuevos menos 8 + 7 de antes.
    assert_eq!(plan.space.download_bytes, Some(1480));
    assert_eq!(plan.space.installed_change_kib, Some(-2));
    // `indextargets` no está en este falso: las fuentes faltan, con su aviso.
    assert_eq!(plan.collection.status, CollectionStatus::Partial);
    assert!(plan.plan_id.starts_with("sha256:"));
}

#[test]
fn the_plan_id_follows_what_is_authorized_and_what_dpkg_saw() {
    // Un solo árbol: su ruta es la raíz del target, que también entra en el `plan_id`.
    let t = tree("updates-plan-id", "Package: dt-a\n");
    let id = |status: &str, sha_a: &str| {
        std::fs::write(t.abs("var/lib/dpkg/status"), status).unwrap();
        let mut apt = Apt::new();
        apt.index = Ok(index(sha_a));
        let sources = Sources::new(t.path(), &LiveKernel).with_tools(&apt);
        updates_plan(&sources, UpgradeMode::FullUpgrade)
            .unwrap()
            .plan_id
    };
    let first = id("Package: dt-a\n", SHA_A);
    assert_eq!(first, id("Package: dt-a\n", SHA_A));
    // Otro `.deb` con la misma versión, u otro estado de dpkg, es otro plan.
    assert_ne!(first, id("Package: dt-a\n", SHA_B));
    assert_ne!(first, id("Package: dt-a\nStatus: x\n", SHA_A));
}

#[test]
fn upgrade_simulates_upgrade_and_removes_nothing() {
    let t = tree("updates-plan-upgrade", "x");
    let apt = Apt::new();
    let sources = Sources::new(t.path(), &LiveKernel).with_tools(&apt);
    let plan = updates_plan(&sources, UpgradeMode::Upgrade).unwrap();
    assert_eq!(*apt.asked.borrow(), ["-s upgrade", "dt-a:amd64"]);
    assert_eq!(plan.actions.len(), 1);
    assert_eq!(plan.risk.level, RiskLevel::Low);
    let json = serde_json::to_value(&plan).unwrap();
    assert_eq!(json["mode"], "upgrade");
    assert_eq!(json["status"], "planned");
    assert_eq!(json["actions"][0]["action"], "upgrade");
    assert_eq!(json["reversibility"], "irreversible");
}

#[test]
fn nothing_to_do_is_no_changes_without_asking_the_index() {
    let t = tree("updates-plan-none", "x");
    let mut apt = Apt::new();
    apt.simulation = Ok("Reading package lists...\n0 upgraded, 0 newly installed\n");
    let sources = Sources::new(t.path(), &LiveKernel).with_tools(&apt);
    let plan = updates_plan(&sources, UpgradeMode::FullUpgrade).unwrap();
    assert_eq!(plan.status, PlanStatus::NoChanges);
    assert_eq!(*apt.asked.borrow(), ["-s dist-upgrade"]);
    assert_eq!(plan.space.download_bytes, Some(0));
}

#[test]
fn pending_dpkg_work_an_unread_index_or_status_block_the_plan() {
    let blocked = |apt: &Apt, status: Option<&str>| {
        let t = tree("updates-plan-blocked", "x");
        if status.is_none() {
            std::fs::remove_file(t.abs("var/lib/dpkg/status")).unwrap();
        }
        let sources = Sources::new(t.path(), &LiveKernel).with_tools(apt);
        let plan = updates_plan(&sources, UpgradeMode::FullUpgrade).unwrap();
        assert_eq!(plan.status, PlanStatus::Blocked);
        plan.blocked
            .into_iter()
            .map(|c| c.message)
            .collect::<Vec<_>>()
    };
    let mut apt = Apt::new();
    apt.audit = Ok("The following packages are only half configured:\n dt-fail\n");
    assert_eq!(
        blocked(&apt, Some("x")),
        ["dpkg --audit reports unfinished or pending work: run sudo dpkg --configure -a"]
    );
    let mut apt = Apt::new();
    apt.index = Err("apt-cache show failed (exit status: 100)".to_owned());
    let messages = blocked(&apt, Some("x"));
    assert!(messages[0].starts_with("the package index could not be read: "));
    // Sin el índice, cada alta queda también sin su registro.
    assert_eq!(messages.len(), 3, "{messages:?}");
    assert!(messages[1].starts_with("the package index has no record of "));
    assert_eq!(
        blocked(&Apt::new(), None),
        ["the state of dpkg could not be read"]
    );
    // Otro proceso cambia `status` durante la lectura.
    // Durante la simulación, o después, mientras se lee el índice.
    for at_simulation in [true, false] {
        let t = tree("updates-plan-changed", "x");
        let mut apt = Apt::new();
        apt.rewrites = Some((t.abs("var/lib/dpkg/status"), at_simulation));
        let sources = Sources::new(t.path(), &LiveKernel).with_tools(&apt);
        let plan = updates_plan(&sources, UpgradeMode::FullUpgrade).unwrap();
        assert_eq!(plan.status, PlanStatus::Blocked);
        assert!(
            plan.blocked[0]
                .message
                .starts_with("the state of dpkg changed while the plan was read"),
            "{at_simulation}: {:?}",
            plan.blocked
        );
    }
    let mut apt = Apt::new();
    apt.audit = Err("dpkg --audit failed (exit status: 2)");
    assert_eq!(blocked(&apt, Some("x")), ["dpkg --audit could not be run"]);
    // Sin saber qué hay instalado, la baja no se liga a ningún paquete.
    let mut apt = Apt::new();
    apt.installed = Err("dpkg-query failed");
    assert_eq!(
        blocked(&apt, Some("x")),
        [
            "dpkg-query could not list the packages dpkg knows",
            "the plan removes dt-old, which dpkg does not list as installed",
        ]
    );
    // Sin root, APT se salta con un aviso lo que no puede leer: su resultado puede no ser el de root.
    let mut apt = Apt::new();
    apt.problems = (1, 0);
    let messages = blocked(&apt, Some("x"));
    assert!(messages[0].starts_with("apt-get -s dist-upgrade printed 1 errors or warnings"));
    let mut apt = Apt::new();
    apt.problems = (0, 2);
    assert_eq!(
        blocked(&apt, Some("x")),
        ["apt-cache show printed 2 errors or warnings: run it to see them"]
    );
    // La misma versión con dos `.deb` en dos fuentes: no se sabría cuál descarga APT.
    let mut apt = Apt::new();
    apt.index = Ok(format!(
        "{}\nPackage: dt-a\nArchitecture: amd64\nVersion: 1.1\nFilename: ./b.deb\n\
         SHA256: {SHA_B}\n",
        index(SHA_A)
    ));
    assert_eq!(
        blocked(&apt, Some("x")),
        ["the package index gives 2 different files for dt-a:amd64 1.1"]
    );
}

#[test]
fn without_a_simulation_there_is_no_plan() {
    let t = tree("updates-plan-nosim", "x");
    let mut apt = Apt::new();
    apt.simulation = Err("apt-get -s dist-upgrade failed (exit status: 100)");
    let sources = Sources::new(t.path(), &LiveKernel).with_tools(&apt);
    let e = updates_plan(&sources, UpgradeMode::FullUpgrade).unwrap_err();
    assert_eq!(e.error.code, None);
    assert!(
        e.error.message.starts_with("there is no plan: "),
        "{}",
        e.error.message
    );
}
