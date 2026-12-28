//! Detectores de solo lectura (02 §3.1 y §4.1): observan el sistema sin escribir en él. Leen de
//! tres fuentes separadas:
//!
//! - ficheros bajo una raíz: `/` en `live`; en los tests, un árbol de fixtures. `image` (P5) no
//!   entra aún: confinar las rutas dentro de un rootfs ajeno (enlaces simbólicos absolutos, `..`)
//!   llegará con él;
//! - consultas al kernel en ejecución, que una raíz no redirige (`Kernel`);
//! - órdenes de solo lectura a los gestores de red en ejecución (`Tools`: `systemctl is-active`,
//!   `networkctl` y `nmcli`; plan de P3, §2.6; y para el plan de red, `ip` y `busctl`, §2.7), y
//!   las del servidor SSH (`dpkg-query`, `systemctl show` y `sshd -G`; plan de P4, P4-1) y las de
//!   los servicios (`systemctl list-units`, `list-unit-files` y `show`; P4-2). Son las únicas que
//!   ejecuta el inventario. `updates.check` ejecuta además las de APT y dpkg, sin lock
//!   ni escrituras (`apt`).
//!
//! Lo que no se puede observar no se inventa: el campo falta y un aviso explica por qué. Un campo
//! ausente siempre tiene su aviso, así que la respuesta es `partial` exactamente cuando falta algo
//! (glosario §13, `collection.status`).

mod apt;
mod effective;
mod kernel;
mod network;
mod nm_netplan;
mod owner;
mod services;
mod ssh;
mod system;
mod tools;

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::model::{EvidenceKind, LinkState, NetworkBackend, OwnerConfidence};

pub use apt::PlanReading;
pub use apt::{
    AptIndex, AptMode, AptOutput, AptSource, Candidate, Expiry, IndexState, Reboot, Removal,
    Simulation, Updates,
};
pub(crate) use apt::{AptLock, UPDATE_LOCKS, apt_lock_holder, dpkg_status, inst, remv};
pub use kernel::{FsStats, Ipv4Entry, Kernel, LiveKernel};
pub use nm_netplan::{Generated, InodeFlags, NetplanSource};
pub(crate) use owner::profile_files;
pub use services::{ServiceUnit, Services};
pub use ssh::{CONFIG_SCOPE as SSH_CONFIG_SCOPE, Ssh, SshConfig, SshUnit};
/// La lectura de `LANG` de M3, que también usa el adaptador de locales (plan de P2, §2.2).
pub(crate) use system::last_value;
pub(crate) use tools::STOP_APT;
pub use tools::{BusProperty, LiveTools, NoServices, Tools};
pub(crate) use tools::{
    run_checked, stdout as command_output, stdout_holding as command_output_holding,
    stdout_within as command_output_within,
};

/// De dónde se observa: la raíz de los ficheros, el kernel al que se consulta y las órdenes a los
/// gestores de red.
#[derive(Clone, Copy)]
pub struct Sources<'a> {
    root: &'a Path,
    kernel: &'a dyn Kernel,
    tools: &'a dyn Tools,
}

impl Sources<'static> {
    /// El sistema en ejecución: raíz `/`, su kernel y sus órdenes.
    pub fn live() -> Self {
        Sources {
            root: Path::new("/"),
            kernel: &LiveKernel,
            tools: &LiveTools,
        }
    }
}

impl<'a> Sources<'a> {
    /// Sus órdenes: lo que dice de los gestores y de la reversión de red al arrancar.
    pub(crate) fn tools(&self) -> &dyn Tools {
        self.tools
    }

    /// Otra raíz y otro kernel, sin gestores de red en ejecución (`NoServices`). Solo la usan los
    /// tests, con fixtures (02 §8).
    pub fn new(root: &'a Path, kernel: &'a dyn Kernel) -> Self {
        Sources {
            root,
            kernel,
            tools: &NoServices,
        }
    }

    /// Las mismas fuentes con otras órdenes a los gestores de red.
    pub fn with_tools(self, tools: &'a dyn Tools) -> Self {
        Sources { tools, ..self }
    }

    pub fn root(&self) -> &'a Path {
        self.root
    }

    /// `path` (absoluta, tal como se muestra en los avisos) dentro de la raíz.
    fn path(&self, path: &str) -> PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }
}

/// Valores del sistema (03 B1, `system`). Cada campo falta si no se pudo observar.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct System {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<Os>,
    /// Nombre del kernel en ejecución (`observed`), no el de `/etc/hostname`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// Máquina del kernel (`uname -m`): `x86_64`, `aarch64`... No es la arquitectura Debian del
    /// userland (`dpkg`), que puede ser otra (p. ej. kernel de 64 bits con userland de 32).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    /// Versión del kernel en ejecución.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uptime_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardware: Option<Hardware>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory: Option<Memory>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rootfs: Option<Space>,
    /// Zona configurada (`configured`): el destino de `/etc/localtime` dentro de
    /// `/usr/share/zoneinfo`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locale: Option<Locale>,
}

/// Campos de os-release(5) que se muestran.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Os {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codename: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pretty_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hardware {
    /// Modelo del Device Tree o, si no hay, fabricante y producto de DMI.
    pub model: String,
}

/// `MemTotal` y `MemAvailable` de `/proc/meminfo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Memory {
    pub total_bytes: u64,
    pub available_bytes: u64,
}

/// Tamaño y espacio libre de un sistema de ficheros; `available_bytes` es lo que puede usar un
/// usuario sin privilegios.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Space {
    pub total_bytes: u64,
    pub available_bytes: u64,
}

/// Locales configurados (`configured`), no los compilados.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Locale {
    /// `LANG` de `/etc/default/locale`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
    /// Locales activos en `/etc/locale.gen`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generate: Option<Vec<String>>,
}

/// 03 B1, `network`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Network {
    /// Por nombre.
    pub interfaces: Vec<Interface>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Interface {
    pub name: String,
    /// Dirección de hardware actual (sysfs `address`); puede no ser la permanente.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac_current: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<LinkState>,
    /// `dirección/prefijo`; falta si no se pudieron consultar las direcciones.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4: Option<Vec<String>>,
    pub owner: Owner,
}

/// Gestor de la interfaz y las señales que lo sostienen (plan de P3, §2.6; glosario §13).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Owner {
    /// El gestor de las señales si todas son de uno; `unknown` sin ninguna o con varios.
    pub backend: NetworkBackend,
    /// `confirmed` con `config` y `runtime` del gestor, `inferred` con una sola; falta con
    /// `unknown`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<OwnerConfidence>,
    /// Cada señal de cada gestor, por gestor y clase.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<Evidence>,
}

impl Owner {
    /// Sin señales: `unknown`, sin `confidence` ni `evidence`.
    pub fn unknown() -> Self {
        Owner {
            backend: NetworkBackend::Unknown,
            confidence: None,
            evidence: Vec::new(),
        }
    }

    /// En una línea: `systemd-networkd (confirmed)`; con señales de varios gestores,
    /// `unknown: NetworkManager, netplan`; sin ninguna, `unknown`.
    pub fn summary(&self) -> String {
        if let Some(confidence) = self.confidence {
            return format!("{} ({confidence})", self.backend);
        }
        let mut backends: Vec<&str> = self.evidence.iter().map(|e| e.backend.as_str()).collect();
        backends.dedup();
        if backends.is_empty() {
            self.backend.to_string()
        } else {
            format!("{}: {}", self.backend, backends.join(", "))
        }
    }
}

/// Una señal de un gestor sobre una interfaz. `detail` es para personas: un fichero o lo que dice
/// el gestor, no algo que otro componente interprete.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    pub backend: NetworkBackend,
    pub kind: EvidenceKind,
    pub detail: String,
}

/// Inventario observado y sus avisos.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    pub system: System,
    pub network: Option<Network>,
    /// El servidor SSH (DA-01, en solo lectura); falta, con su aviso, si no se sabe si está.
    pub ssh: Option<Ssh>,
    /// Los servicios que systemd tiene en memoria; faltan, con su aviso, sin systemd o si no se
    /// pudieron listar.
    pub services: Option<Services>,
    /// El marcador de reinicio, como en `updates.check`; falta, con su aviso, si no se pudo mirar.
    pub reboot: Option<Reboot>,
    /// Los avisos de los detectores de owner, que también están en `warnings`: con alguno, ningún
    /// owner se da por bueno para escribir (plan de P3, §2.7).
    pub owner_problems: Vec<String>,
    pub warnings: Vec<String>,
}

/// Las interfaces de red con su owner, para el plan de red y la capacidad de cada una (plan de
/// P3, §2.7).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Owners {
    /// Por nombre de interfaz.
    pub interfaces: std::collections::BTreeMap<String, Owner>,
    /// Los avisos de los detectores de owner (un servicio cuyo estado no se sabe, una orden que
    /// falla, un fichero ilegible): con alguno, un owner puede ser incompleto.
    pub problems: Vec<String>,
    /// Los demás avisos de la lista (una interfaz cuyo nombre no es UTF-8, que falta en
    /// `interfaces`).
    pub warnings: Vec<String>,
}

/// Las interfaces con su owner. Error si no se puede listar `/sys/class/net`.
pub fn owners(sources: &Sources<'_>) -> Result<Owners, String> {
    network::owners(sources)
}

/// Dónde está la configuración de una interfaz según el gestor que la configura ahora.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Configs {
    pub networkd: Option<NetworkdFiles>,
    pub nm: Option<NmProfile>,
}

/// El `.network` que networkd usa para una interfaz y sus drop-ins (`networkctl`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkdFiles {
    pub network_file: Option<String>,
    pub dropins: Vec<String>,
}

/// El perfil activo de NetworkManager en un dispositivo (`nmcli`): su UUID y su fichero, si
/// `nmcli connection show` lo dio.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NmProfile {
    pub uuid: String,
    pub file: Option<String>,
    /// Si es un perfil del NetworkManager de Raspberry Pi OS, que lo guarda en un YAML de Netplan
    /// (plan de P3, §2.10).
    pub netplan: Option<NetplanProfile>,
}

/// Un perfil que NetworkManager guarda en `/etc/netplan/90-NM-<uuid>.yaml` y que activa desde el
/// `/run/NetworkManager/system-connections/netplan-<id>.nmconnection` que Netplan genera de él.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetplanProfile {
    /// La ruta absoluta del YAML.
    pub yaml: String,
    /// El `id` de su definición `ethernets.<id>`.
    pub id: String,
}

/// Lo que el plan de red observa del sistema en ejecución (plan de P3, §2.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkState {
    pub owners: Owners,
    /// Por nombre, las de `owners.interfaces`.
    pub links: BTreeMap<String, Link>,
    pub effective: Result<Effective, String>,
    pub resolver: Resolver,
}

/// Una interfaz del sistema, para el plan de red.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    /// Su dirección de hardware actual.
    pub mac: Result<String, String>,
    /// Si es Ethernet: tipo ARP 1, sin `wireless` ni `DEVTYPE` en `uevent` (Wi-Fi, VLAN, bridge,
    /// bond… lo tienen).
    pub ethernet: Result<bool, String>,
    /// Si es el loopback: tipo ARP 772 (`ARPHRD_LOOPBACK`). `false` si no se puede leer.
    pub loopback: bool,
    pub configs: Configs,
}

/// Las direcciones y rutas IPv4 del kernel y, con systemd-resolved, los DNS de cada enlace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Effective {
    /// Por nombre.
    pub links: BTreeMap<String, EffectiveLink>,
    /// Las de la tabla `main`.
    pub routes: Vec<EffectiveRoute>,
    /// Por qué faltan los DNS por enlace con resolved activo.
    pub dns_problem: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveLink {
    pub index: u32,
    pub addresses: Vec<EffectiveAddress>,
    /// Los DNS IPv4 de resolved para el enlace; `None` sin resolved activo o si no se leyeron.
    pub dns: Option<Vec<std::net::Ipv4Addr>>,
    /// Sus dominios de búsqueda en resolved, sin los de enrutado.
    pub domains: Option<Vec<String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectiveAddress {
    pub address: std::net::Ipv4Addr,
    pub prefix: u8,
    /// Con tiempo de vida: la dio DHCP (P3-2, VMs).
    pub dynamic: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveRoute {
    /// `None`: la ruta por defecto.
    pub destination: Option<(std::net::Ipv4Addr, u8)>,
    pub gateway: Option<std::net::Ipv4Addr>,
    pub device: String,
    pub protocol: String,
    pub metric: Option<u32>,
}

/// Las evidencias del resolver (D8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolver {
    /// Si `systemd-resolved.service` está activo.
    pub resolved: Result<bool, String>,
    /// El destino de `/etc/resolv.conf` si es un enlace; `None` si no lo es o no existe.
    pub resolv_conf: Result<Option<String>, String>,
    /// `DnsManager.Mode` de NetworkManager, si está activo.
    pub nm_mode: Option<Result<String, String>>,
}

/// Lo que el plan de red observa. Error si no se puede listar `/sys/class/net`.
pub fn network_state(sources: &Sources<'_>) -> Result<NetworkState, String> {
    network::state(sources)
}

impl Observation {
    /// No se observó nada: ni un campo del sistema ni la lista de interfaces. El servidor SSH solo
    /// no hace un inventario.
    pub fn is_empty(&self) -> bool {
        self.system == System::default() && self.network.is_none()
    }
}

/// Lo que identifica al sistema (`config.status`): sistema operativo, nombre y máquina.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    pub os: Option<Os>,
    pub hostname: Option<String>,
    pub architecture: Option<String>,
    pub warnings: Vec<String>,
}

impl Summary {
    pub fn is_empty(&self) -> bool {
        self.os.is_none() && self.hostname.is_none() && self.architecture.is_none()
    }
}

/// Texto de `path` dentro de la raíz.
fn read(sources: &Sources<'_>, path: &str) -> io::Result<String> {
    fs::read_to_string(sources.path(path))
}

/// Como `read`, pero que el fichero no exista no es un error: `Ok(None)`.
fn optional(sources: &Sources<'_>, path: &str) -> Result<Option<String>, String> {
    match read(sources, path) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(cannot_read(path, &e)),
    }
}

fn cannot_read(path: &str, e: &io::Error) -> String {
    format!("cannot read {path}: {e}")
}

/// Avisos acumulados: cada detector que falla deja el suyo y su campo queda en `None`.
#[derive(Default)]
struct Warnings(Vec<String>);

impl Warnings {
    fn keep<T>(&mut self, result: Result<T, String>) -> Option<T> {
        result.map_err(|w| self.0.push(w)).ok()
    }

    fn push(&mut self, warning: String) {
        self.0.push(warning);
    }
}

/// os-release(5) de la raíz, como lo lee el inventario; sin ningún campo, sus avisos.
pub(crate) fn os_release(sources: &Sources<'_>) -> Result<Os, String> {
    let mut w = Warnings::default();
    system::os(sources, &mut w).ok_or_else(|| w.0.join("; "))
}

/// Inventario completo (`system.inventory`).
pub fn collect(sources: &Sources<'_>) -> Observation {
    let mut w = Warnings::default();
    let system = System {
        os: system::os(sources, &mut w),
        hostname: w.keep(system::hostname(sources)),
        architecture: w.keep(system::architecture(sources)),
        kernel: w.keep(system::kernel(sources)),
        uptime_seconds: w.keep(system::uptime_seconds(sources)),
        hardware: w.keep(system::hardware(sources)),
        memory: w.keep(system::memory(sources)),
        rootfs: w.keep(system::rootfs(sources)),
        timezone: w.keep(system::timezone(sources)),
        locale: system::locale(sources, &mut w),
    };
    let (network, owner_problems) = match network::network(sources, &mut w) {
        Some((network, problems)) => (Some(network), problems),
        None => (None, Vec::new()),
    };
    let ssh = ssh::ssh(sources, &mut w);
    let services = services::services(sources, &mut w);
    let reboot = apt::reboot(sources, &mut w);
    let reboot = w.keep(reboot);
    Observation {
        system,
        network,
        ssh,
        services,
        reboot,
        owner_problems,
        warnings: w.0,
    }
}

/// Lo que ve APT (`updates.check`, plan de P4, P4-1), con sus avisos; `now` en segundos UTC.
pub fn updates(sources: &Sources<'_>, now: i64) -> (Updates, Vec<String>) {
    let mut w = Warnings::default();
    let updates = apt::updates(sources, now, &mut w);
    (updates, w.0)
}

/// Lo que lee `updates.plan` de `mode` (plan de P4, P4-3), con sus avisos; `now` en segundos UTC.
pub fn plan_reading(sources: &Sources<'_>, mode: AptMode, now: i64) -> (PlanReading, Vec<String>) {
    let mut w = Warnings::default();
    let reading = apt::plan_reading(sources, mode, now, &mut w);
    (reading, w.0)
}

/// Solo lo que necesita `config.status`, con los mismos detectores.
pub fn summarize(sources: &Sources<'_>) -> Summary {
    let mut w = Warnings::default();
    Summary {
        os: system::os(sources, &mut w),
        hostname: w.keep(system::hostname(sources)),
        architecture: w.keep(system::architecture(sources)),
        warnings: w.0,
    }
}
