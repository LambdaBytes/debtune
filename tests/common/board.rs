//! Fixtures del inventario compartidos por los crates de test: árboles de ficheros como los de
//! Debian y un kernel de test cuyas consultas fija cada prueba. Nada de aquí lee el sistema.

use std::fs;
use std::io;
use std::net::Ipv4Addr;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use debtune::app::{self, FsStats, Ipv4Entry, Kernel, Sources};
use serde_json::Value;

/// Kernel de test: cada consulta devuelve lo fijado, o un error si es `None`.
#[derive(Clone)]
pub struct FakeKernel {
    pub machine: Option<&'static str>,
    pub root_fs: Option<FsStats>,
    pub addresses: Option<Vec<Ipv4Entry>>,
}

pub fn denied() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "denied by the test")
}

impl Kernel for FakeKernel {
    fn machine(&self) -> io::Result<String> {
        self.machine.map(str::to_owned).ok_or_else(denied)
    }

    fn root_fs(&self) -> io::Result<FsStats> {
        self.root_fs.ok_or_else(denied)
    }

    fn ipv4_addresses(&self) -> io::Result<Vec<Ipv4Entry>> {
        self.addresses.clone().ok_or_else(denied)
    }
}

pub fn entry(interface: &str, address: [u8; 4], netmask: Option<[u8; 4]>) -> Ipv4Entry {
    Ipv4Entry {
        interface: interface.to_owned(),
        address: Ipv4Addr::from(address),
        netmask: netmask.map(Ipv4Addr::from),
    }
}

pub fn board_kernel() -> FakeKernel {
    FakeKernel {
        machine: Some("aarch64"),
        root_fs: Some(FsStats {
            fragment_size: 4096,
            blocks: 7_602_176,
            blocks_available: 6_103_515,
        }),
        addresses: Some(vec![
            entry("lo", [127, 0, 0, 1], Some([255, 0, 0, 0])),
            entry("end0", [192, 0, 2, 50], Some([255, 255, 255, 0])),
            entry("end0", [198, 51, 100, 7], Some([255, 255, 255, 255])),
        ]),
    }
}

pub fn failing_kernel() -> FakeKernel {
    FakeKernel {
        machine: None,
        root_fs: None,
        addresses: None,
    }
}

/// Crea `dir` y los antecesores que falten en 0755, sin depender de la umask del proceso: con 002
/// saldrían escribibles por el grupo y `Root` los rechaza.
pub fn mkdirs(dir: &Path) {
    let mut missing = Vec::new();
    let mut at = dir;
    while fs::symlink_metadata(at).is_err() {
        missing.push(at.to_path_buf());
        let Some(parent) = at.parent() else { break };
        at = parent;
    }
    for d in missing.iter().rev() {
        // Otro test en paralelo puede crear el mismo antecesor entre medias: no es un error, y el
        // modo se fija igual.
        match fs::create_dir(d) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => panic!("{}: {e}", d.display()),
        }
        fs::set_permissions(d, fs::Permissions::from_mode(0o755))
            .unwrap_or_else(|e| panic!("{}: {e}", d.display()));
    }
}

/// Raíz de fixtures propia de cada test, vacía al empezar.
pub struct Tree(pub PathBuf);

impl Tree {
    pub fn new(name: &str) -> Tree {
        let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join("inventory")
            .join(name);
        let _ = fs::remove_dir_all(&root);
        mkdirs(&root);
        Tree(root)
    }

    pub fn at(&self, path: &str) -> PathBuf {
        let path = self.0.join(path.trim_start_matches('/'));
        if let Some(parent) = path.parent() {
            mkdirs(parent);
        }
        path
    }

    /// Un fichero en 0644, como con la umask 022, sea cual sea la del proceso.
    pub fn file(&self, path: &str, content: &str) -> &Tree {
        let path = self.at(path);
        fs::write(&path, content).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        self
    }

    pub fn link(&self, path: &str, target: &str) -> &Tree {
        let path = self.at(path);
        symlink(target, &path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        self
    }

    pub fn dir(&self, path: &str) -> &Tree {
        mkdirs(&self.0.join(path.trim_start_matches('/')));
        self
    }

    pub fn root(&self) -> String {
        let root = self.0.to_str();
        root.unwrap_or_else(|| panic!("{}: no es UTF-8", self.0.display()))
            .to_owned()
    }
}

/// Comienzo de un fichero de zona (tzfile(5)): basta la marca.
pub const TZIF: &str = "TZif2\0\0\0";

/// Una placa Debian 13 completa, como la de 03 B1, con los ficheros tal como los escribe Debian.
pub fn debian_board(name: &str) -> Tree {
    let tree = Tree::new(name);
    tree.file(
        "/usr/lib/os-release",
        "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nNAME=\"Debian GNU/Linux\"\n\
         VERSION_ID=\"13\"\nVERSION=\"13 (trixie)\"\nVERSION_CODENAME=trixie\n\
         DEBIAN_VERSION_FULL=13.1\nID=debian\nHOME_URL=\"https://www.debian.org/\"\n",
    )
    .link("/etc/os-release", "../usr/lib/os-release")
    .file("/proc/sys/kernel/hostname", "bd-gateway\n")
    .file("/proc/sys/kernel/osrelease", "6.12.48+deb13-arm64\n")
    .file("/proc/uptime", "310200.57 1234567.89\n")
    .file(
        "/proc/meminfo",
        "MemTotal:        4027580 kB\nMemFree:          812344 kB\n\
         MemAvailable:    2929876 kB\nBuffers:           53000 kB\n",
    )
    .file("/proc/device-tree/model", "Radxa CM3 IO\0")
    .link("/etc/localtime", "/usr/share/zoneinfo/Europe/Madrid")
    .file("/usr/share/zoneinfo/Europe/Madrid", TZIF)
    .file(
        "/etc/default/locale",
        "#  File generated by update-locale\nLANG=en_US.UTF-8\n",
    )
    .file(
        "/etc/locale.gen",
        "# This file lists locales that you wish to have built.\n#\n# es_ES ISO-8859-1\n\
         en_US.UTF-8 UTF-8\n\n  es_ES.UTF-8 UTF-8\n",
    )
    .file("/sys/class/net/end0/address", "02:11:22:33:44:55\n")
    .file("/sys/class/net/end0/operstate", "up\n")
    .file("/sys/class/net/lo/address", "00:00:00:00:00:00\n")
    .file("/sys/class/net/lo/operstate", "unknown\n")
    // Un fichero de /sys/class/net que no es una interfaz.
    .file("/sys/class/net/bonding_masters", "\n");
    tree
}

pub fn inventory(tree: &Tree, kernel: &FakeKernel) -> Value {
    let response = app::inventory(&Sources::new(&tree.0, kernel))
        .unwrap_or_else(|e| panic!("inventory: {e:?}"));
    serde_json::to_value(response).unwrap_or_else(|e| panic!("inventory: {e}"))
}

pub fn status(tree: &Tree, kernel: &FakeKernel) -> Value {
    let response =
        app::status(&Sources::new(&tree.0, kernel)).unwrap_or_else(|e| panic!("status: {e:?}"));
    serde_json::to_value(response).unwrap_or_else(|e| panic!("status: {e}"))
}

/// El aviso de un inventario de `debian_board`, que no tiene systemd como init.
pub const NO_SYSTEMD: &str = "systemd is not running, so the services are not read";

pub fn warnings(value: &Value) -> Vec<String> {
    serde_json::from_value(value["collection"]["warnings"].clone())
        .unwrap_or_else(|e| panic!("collection.warnings: {e}"))
}

/// Las capacidades de `debian_board`: sin systemd como init (`read_only`), sin el paquete
/// `locales` (`unavailable`; plan de P2, §2.10) y sin gestor de red en `end0` ni en `lo`
/// (`unsupported`; plan de P3, §2.7).
pub fn board_capabilities() -> Value {
    serde_json::json!({
        "hostname": "read_only",
        "timezone": "read_only",
        "locale": "unavailable",
        "network": board_network(),
    })
}

/// La capacidad de red de `end0` y `lo` en `debian_board`: sin gestor, `unsupported`.
pub fn board_network() -> Value {
    serde_json::json!([
        {"interface": "end0", "capability": "unsupported"},
        {"interface": "lo", "capability": "unsupported"},
    ])
}
