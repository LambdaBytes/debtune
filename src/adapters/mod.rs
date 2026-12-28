//! Adaptadores de la v1 (plan de P2, §2.2 y §2.8): observan cada dominio y calculan lo que haría
//! falta para llegar a lo deseado. Solo leen: las escrituras van por `fsops` en `apply` (P2-3).
//!
//! Cada adaptador separa `observe` (el valor actual de sus campos y la descripción de sus
//! objetos, que `status` también usa) de `propose` (lo que habría que escribir para un valor
//! deseado). Lo que no es un fichero (el nombre del kernel) va detrás de `Effects`, que las
//! pruebas sustituyen.

pub mod hostname;
pub mod hosts;
pub mod locale;
pub mod network;
pub(crate) mod nm;
pub mod recovery;
pub mod timezone;

use std::fmt;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::fsops::FsError;
use crate::inventory::{self, LiveTools, NetworkState, NoServices, Sources, Tools};
use crate::model::{ErrorCode, Verification};
use crate::state::{Description, Prediction, Value};

pub use network::NetKey;

/// Campo gestionado (plan de P2, §2.3 y §2.8): las rutas de la receta que acepta
/// `--resolve-drift`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Field {
    #[serde(rename = "system.hostname")]
    Hostname,
    #[serde(rename = "system.timezone")]
    Timezone,
    #[serde(rename = "system.locale.default")]
    LocaleDefault,
    #[serde(rename = "system.locale.generate")]
    LocaleGenerate,
}

impl Field {
    pub const ALL: [Field; 4] = [
        Field::Hostname,
        Field::Timezone,
        Field::LocaleDefault,
        Field::LocaleGenerate,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Field::Hostname => "system.hostname",
            Field::Timezone => "system.timezone",
            Field::LocaleDefault => "system.locale.default",
            Field::LocaleGenerate => "system.locale.generate",
        }
    }

    pub fn parse(s: &str) -> Option<Field> {
        Field::ALL.into_iter().find(|f| f.as_str() == s)
    }

    /// Las verificaciones de un cambio `set` de este campo (glosario §13).
    pub const fn verifications(self) -> &'static [Verification] {
        match self {
            Field::Hostname => &[
                Verification::HostnamePersisted,
                Verification::HostnameEffective,
                Verification::HostnameResolvable,
            ],
            Field::Timezone => &[
                Verification::TimezonePersisted,
                Verification::TimezoneEffective,
            ],
            Field::LocaleDefault => &[Verification::DefaultLocalePersisted],
            Field::LocaleGenerate => &[Verification::LocalesGenerated],
        }
    }
}

impl fmt::Display for Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Un campo de la receta (plan de P3, §2.7): uno de sistema, o una hoja de una interfaz de red,
/// por su `id`. En JSON es su ruta (`system.hostname`, `network.interfaces.uplink.ipv4.method`):
/// la de `changes[].id`, `blocked[].field`, `drift[].field`, el índice y `--resolve-drift`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FieldId {
    System(Field),
    Network { id: String, key: NetKey },
}

/// El principio de la ruta de un campo de red.
pub const NETWORK_PREFIX: &str = "network.interfaces.";

impl FieldId {
    pub fn network(id: &str, key: NetKey) -> FieldId {
        FieldId::Network {
            id: id.to_owned(),
            key,
        }
    }

    pub fn path(&self) -> String {
        match self {
            FieldId::System(f) => f.as_str().to_owned(),
            FieldId::Network { id, key } => format!("{NETWORK_PREFIX}{id}.{}", key.path()),
        }
    }

    /// La ruta de un campo; `None` si no es de sistema ni de red con un `id` válido.
    pub fn parse(path: &str) -> Option<FieldId> {
        if let Some(f) = Field::parse(path) {
            return Some(FieldId::System(f));
        }
        let (id, key) = path.strip_prefix(NETWORK_PREFIX)?.split_once('.')?;
        let key = NetKey::parse(key)?;
        crate::model::recipe::is_interface_id(id).then(|| FieldId::network(id, key))
    }

    /// El campo de sistema, si lo es.
    pub fn system(&self) -> Option<Field> {
        match self {
            FieldId::System(f) => Some(*f),
            FieldId::Network { .. } => None,
        }
    }
}

impl From<Field> for FieldId {
    fn from(f: Field) -> Self {
        FieldId::System(f)
    }
}

impl PartialEq<Field> for FieldId {
    fn eq(&self, other: &Field) -> bool {
        self.system() == Some(*other)
    }
}

impl fmt::Display for FieldId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.path())
    }
}

impl Serialize for FieldId {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.path())
    }
}

impl<'de> Deserialize<'de> for FieldId {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let path = String::deserialize(d)?;
        FieldId::parse(&path)
            .ok_or_else(|| serde::de::Error::custom(format!("{path:?} is not a field")))
    }
}

/// Causa de que el plan quede `blocked` (glosario §7): un código de §9 cuando existe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cause {
    pub code: Option<ErrorCode>,
    pub field: Option<FieldId>,
    pub message: String,
}

impl Cause {
    pub fn new(code: Option<ErrorCode>, field: Option<Field>, message: impl Into<String>) -> Self {
        Cause::at(code, field.map(FieldId::System), message)
    }

    /// La causa de un campo cualquiera, también de red.
    pub fn at(code: Option<ErrorCode>, field: Option<FieldId>, message: impl Into<String>) -> Self {
        Cause {
            code,
            field,
            message: message.into(),
        }
    }

    /// Una causa por lo que `fsops` encontró en el sistema: `UNSUPPORTED` si es un tipo,
    /// propietario o permiso no admitido; sin código si es una llamada al sistema que falló.
    pub fn from_fs(field: Field, e: &FsError) -> Self {
        let code = match e {
            FsError::Unsupported { .. } | FsError::Escapes { .. } | FsError::BadName(_) => {
                Some(ErrorCode::Unsupported)
            }
            FsError::Sys { .. } => None,
        };
        Cause::new(code, Some(field), e.to_string())
    }
}

/// Un efecto que haría falta (plan de P2, §2.5): el objeto, su descripción ahora y la que tendrá.
/// `content` son los bytes que se escribirían en un fichero; no forma parte del JSON del plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedEffect {
    pub object: String,
    pub before: Description,
    pub after: Option<Description>,
    pub content: Option<Vec<u8>>,
    /// Bytes que el efecto necesita en el directorio del objeto además de su copia de
    /// restauración y su temporal (el archivo de locales: la preparación y el archivo anterior,
    /// que sigue ocupando sitio mientras un proceso lo tenga mapeado). Es una estimación.
    pub extra: u64,
    /// En el archivo de locales, los que se compilan en su preparación (plan de P2, §2.2); vacío en
    /// los demás efectos.
    pub builds: Vec<LocaleBuild>,
    /// En un perfil del NetworkManager de Raspberry Pi OS (plan de P3, §2.10), su papel; `None` en
    /// los demás efectos.
    pub netplan: Option<NetplanPlanned>,
}

/// El papel de un efecto de un perfil de Netplan en el plan (plan de P3, §2.10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetplanPlanned {
    /// El perfil de `/run`, que escribe DebTune.
    Input,
    /// El YAML, que escribe NetworkManager al cargar el perfil: `content` es el «después» predicho,
    /// que DebTune nunca escribe. Lleva las otras predicciones del plan, que `ARM` guarda como
    /// snapshots (las dos normalizaciones y los dos YAML de una propagación de residuos), y el
    /// `connection.id`, que da el largo de los nombres de los residuos.
    ManagerWritten {
        predictions: Vec<(Prediction, Vec<u8>)>,
        connection_id: String,
    },
}

/// Un locale que compilar en la preparación del archivo (plan de P2, §2.2 y §2.7): su nombre, su
/// charset (`-f`) y su fuente (`-i`), resuelta dentro de `/usr/share/i18n/locales` como la que
/// entra en la huella del plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocaleBuild {
    pub name: String,
    pub charset: String,
    /// Ruta relativa a `/usr/share/i18n/locales`.
    pub source: String,
}

/// Una compilación de `localedef` en una preparación (plan de P2, §2.2 y §2.7), con rutas del
/// sistema en el que se ejecuta.
#[derive(Debug, Clone, Copy)]
pub struct Compile<'a> {
    /// `--prefix`: el directorio de preparación del intento.
    pub prefix: &'a Path,
    /// El directorio de trabajo, vacío (hecho 16).
    pub cwd: &'a Path,
    /// `-i`, absoluta.
    pub source: &'a Path,
    /// `-f`, por nombre.
    pub charset: &'a str,
    /// `-A`, absoluta.
    pub alias: &'a Path,
    pub name: &'a str,
}

/// Lo que un adaptador propone para un campo con un valor deseado.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Proposal {
    /// Efectos para llegar al deseado; vacío si ya está.
    pub effects: Vec<PlannedEffect>,
    /// Ficheros que escribirían esos efectos (`changes[].owned_files`).
    pub owned_files: Vec<String>,
    pub verification: Vec<Verification>,
    pub causes: Vec<Cause>,
    pub warnings: Vec<String>,
    /// Fuentes de lectura que determinan el resultado (§2.8, «Fuentes en las huellas»).
    pub sources: Vec<(String, Description)>,
}

/// El valor actual de un campo: el persistido y, en el hostname, el efectivo (el del kernel).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Current {
    pub value: Option<Value>,
    pub effective: Option<Value>,
}

/// Lo que no es un fichero.
pub trait Effects {
    /// El nombre del sistema en ejecución.
    fn kernel_hostname(&self) -> Result<String, String>;

    /// Los locales de un archivo, como los lista `localedef --list-archive` (nombres
    /// normalizados, `en_US.utf8`).
    fn list_archive(&self, archive: &std::path::Path) -> Result<Vec<String>, String>;

    /// Lo que el plan de red observa del sistema (plan de P3, §2.7): las interfaces con su owner
    /// (§2.6), dónde está su configuración, lo efectivo y el resolver.
    fn network(&self) -> Result<NetworkState, String>;

    /// Por qué no está armada la reversión de arranque de un cambio de red (`rollback_armed`,
    /// plan de P3, §2.8; `recovery::live_problem`); `None` si lo está.
    fn recovery_problem(&self) -> Option<String>;

    /// Las órdenes con las que el plan de red predice lo que escribe el NetworkManager de
    /// Raspberry Pi OS y mira si puede escribirlo (plan de P3, §2.10). Las de `NoServices`
    /// fallan: sin ellas, un perfil de Netplan no se planifica.
    fn tools(&self) -> &dyn Tools {
        &NoServices
    }
}

/// Lo que `apply` y `rollback` hacen o comprueban fuera de los ficheros (plan de P2, §2.9). Las
/// pruebas lo sustituyen solo aquí: el planner, `fsops` y `state` son siempre los reales.
pub trait Actions: Effects {
    /// `self` como `Effects` (Rust 1.85 aún no convierte `&dyn Actions` en `&dyn Effects`).
    fn effects(&self) -> &dyn Effects;

    /// `sethostname(2)`.
    fn set_hostname(&self, name: &str) -> Result<(), String>;

    /// Si `name` resuelve con `getaddrinfo` (`AF_UNSPEC`, sin `AI_ADDRCONFIG`, hecho 15). El error
    /// (p. ej. `EAI_AGAIN` sin red) es el motivo de que no resuelva.
    fn resolves(&self, name: &str) -> Result<(), String>;

    /// La salida de `/usr/bin/date -d @T +%z%Z` en un instante de enero y otro de julio, con el
    /// entorno vacío (`None`: la zona del sistema) o con `TZ=:<zona>`.
    fn zone_offsets(&self, zone: Option<&str>) -> Result<String, String>;

    /// `localedef --prefix=<preparación> -i <fuente> -c -f <charset> -A <alias> <nombre>` desde
    /// el directorio de trabajo vacío de la preparación (§2.2, §2.7). No prueba el resultado: lo
    /// prueba `--list-archive` de la preparación.
    fn compile_locale(&self, compile: &Compile<'_>) -> Result<(), String>;

    /// Lo que lista `/usr/bin/locale -a` (nombres normalizados, `en_US.utf8`).
    fn locale_a(&self) -> Result<Vec<String>, String>;

    /// Milisegundos de `CLOCK_MONOTONIC`, el reloj del plazo de la red (plan de P3, §2.8).
    fn now_mono(&self) -> Result<u64, String>;

    /// El `boot_id` de este arranque.
    fn boot_id(&self) -> Result<String, String>;

    /// Milisegundos de `CLOCK_BOOTTIME`, el reloj del `starttime` de los procesos.
    fn now_boot(&self) -> Result<u64, String>;

    /// La sesión desde la que se ejecuta DebTune (`procfs::session`): de ella salen las
    /// condiciones de acceso de `confirm` (plan de P3, §2.8).
    fn session(&self) -> Result<crate::procfs::Session, String>;

    /// Espera `d` sin hacer nada (las esperas de la red; el doble de los tests avanza su reloj).
    fn sleep(&self, d: Duration);

    /// `networkctl reload`, que se mata si no acaba en `limit`.
    fn networkd_reload(&self, limit: Duration) -> Result<(), String>;

    /// `networkctl reconfigure <interface>`, que se mata si no acaba en `limit`.
    fn networkd_reconfigure(&self, interface: &str, limit: Duration) -> Result<(), String>;

    /// Carga en NetworkManager el keyfile `file` con `LoadConnections` y comprueba que el perfil
    /// `uuid` viene de él, todo en `limit` (plan de P3, §2.9). Falla si NM lo rechaza, o si el perfil
    /// no está o viene de otro fichero: `LoadConnections` también acepta un fichero que no existe.
    fn nm_load(&self, file: &str, uuid: &str, limit: Duration) -> Result<(), String>;

    /// Raspberry Pi OS (plan de P3, §2.10, §3, paso 5): `nm_load` del perfil de `/run` `file`, con
    /// `busctl --timeout` y sin activar el servicio, desde un hijo que retiene `lock` (su stdin)
    /// mientras vive y que muere con este proceso (`setpriv --pdeathsig KILL`): `recover` no puede
    /// empezar mientras la carga está por enviar o por responder.
    fn nm_load_holding(
        &self,
        file: &str,
        uuid: &str,
        limit: Duration,
        lock: Option<&crate::lock::LiveLock>,
    ) -> Result<(), String>;

    /// La barrera (`p34c.dbus-barrier`): una llamada barata a NetworkManager, que atiende en orden,
    /// así que responde cuando acaba lo que tenía pendiente, también una carga vencida.
    fn nm_barrier(&self, limit: Duration) -> Result<(), String>;

    /// `CLOCK_REALTIME_COARSE` (`procfs::real_coarse`): la hora de las marcas de un YAML de Netplan.
    fn now_real(&self) -> Result<(i64, u32), String>;

    /// `netplan generate`: los perfiles de `/run` desde los YAML.
    fn netplan_generate(&self, limit: Duration) -> Result<(), String>;

    /// `systemctl stop` y `reset-failed` de NetworkManager: también corta su bucle de reinicios
    /// (`p34c.residues`).
    fn nm_stop(&self, limit: Duration) -> Result<(), String>;

    /// `systemctl start` de NetworkManager.
    fn nm_start(&self, limit: Duration) -> Result<(), String>;

    /// `nmcli connection up` del perfil `uuid` en `interface`, sin esperar a la configuración IP,
    /// y la espera, en `limit`, a que `interface` muestre una activación nueva de `uuid`: con otra
    /// ruta de D-Bus que la de antes (plan de P3, §2.9). La configuración IP
    /// la esperan quien la llama y la verificación.
    fn nm_up(&self, uuid: &str, interface: &str, limit: Duration) -> Result<(), String>;

    /// Arma la unidad transitoria `unit`, que ejecuta `/usr/bin/debtune recover <id>` dentro de
    /// `after_ms` (plan de P3, §2.8, paso 1).
    fn arm_timer(&self, unit: &str, after_ms: u64, id: &str) -> Result<(), String>;

    /// Para el temporizador de la unidad transitoria `unit` (no su servicio, en el que puede
    /// correr quien lo pide).
    fn stop_timer(&self, unit: &str) -> Result<(), String>;

    /// El `ActiveState` de una unidad (`active`, `activating`, `inactive`…), de `systemctl show`:
    /// `recover --boot` no restaura nada si un gestor de red ya arranca (plan de P3, §2.8).
    fn unit_state(&self, unit: &str) -> Result<String, String>;

    /// Si el gestor de servicios se apaga (`SystemState` es `stopping` desde que se encola el
    /// apagado): una reversión de red que no termina verificada no se cierra entonces, porque la
    /// pila de red que usa puede estar parándose debajo (plan de P3, §2.8).
    fn system_stopping(&self) -> Result<bool, String>;

    /// `SIGKILL` al proceso `pid` solo si sigue siendo el que empezó en `starttime` y, con él
    /// parado, `still` lo confirma (`procfs::kill_if_still`); `Ok(true)` si se mandó.
    fn kill_holder(
        &self,
        pid: i32,
        starttime: u64,
        still: &dyn Fn() -> Result<bool, String>,
    ) -> Result<bool, String>;
}

/// Las del sistema vivo.
pub struct LiveEffects;

/// Los instantes de `zone_offsets`: 15 de enero y 15 de julio de 2026 a las 12:00 UTC, uno en cada
/// régimen de horario de verano.
const ZONE_INSTANTS: [i64; 2] = [1_768_478_400, 1_784_116_800];

/// El nombre del kernel, como lo lee el inventario de M3.
const KERNEL_HOSTNAME: &str = "/proc/sys/kernel/hostname";

/// El `PATH` fijo de las órdenes externas (plan de P2, §2.7).
pub const FIXED_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

const NETWORKCTL: &str = "/usr/bin/networkctl";
const NMCLI: &str = "/usr/bin/nmcli";
const BUSCTL: &str = "/usr/bin/busctl";
const SYSTEMD_RUN: &str = "/usr/bin/systemd-run";
const SYSTEMCTL: &str = "/usr/bin/systemctl";
/// `--pdeathsig`: el emisor de la carga de un perfil de Netplan muere con DebTune (util-linux).
const SETPRIV: &str = "/usr/bin/setpriv";
const NETPLAN: &str = "/usr/sbin/netplan";
pub(crate) const NM_UNIT: &str = "NetworkManager.service";
/// El binario que ejecutan el temporizador y las unidades de arranque (plan de P3, §2.8).
pub const DEBTUNE_BIN: &str = "/usr/bin/debtune";
/// Lo que pueden tardar `systemd-run` y `systemctl stop`: esperan a systemd por D-Bus.
const SYSTEMD_LIMIT: Duration = Duration::from_secs(10);

impl Effects for LiveEffects {
    fn kernel_hostname(&self) -> Result<String, String> {
        let text = std::fs::read_to_string(KERNEL_HOSTNAME)
            .map_err(|e| format!("cannot read {KERNEL_HOSTNAME}: {e}"))?;
        Ok(text.trim_end_matches('\n').to_owned())
    }

    /// `/usr/bin/localedef --list-archive <archivo>` con el entorno vacío salvo `PATH` fijo y
    /// `LC_ALL=C`, desde `/` y sin shell (§2.7); el exit code y la salida se comprueban.
    fn list_archive(&self, archive: &std::path::Path) -> Result<Vec<String>, String> {
        let out = std::process::Command::new("/usr/bin/localedef")
            .arg("--list-archive")
            .arg(archive)
            .env_clear()
            .env("PATH", FIXED_PATH)
            .env("LC_ALL", "C")
            .current_dir("/")
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|e| format!("cannot run /usr/bin/localedef: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "/usr/bin/localedef --list-archive {} failed ({}): {}",
                archive.display(),
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        let text = String::from_utf8(out.stdout)
            .map_err(|_| "localedef --list-archive printed non-UTF-8 names".to_owned())?;
        Ok(text.lines().map(str::to_owned).collect())
    }

    fn network(&self) -> Result<NetworkState, String> {
        inventory::network_state(&Sources::live())
    }

    fn recovery_problem(&self) -> Option<String> {
        recovery::live_problem()
    }

    fn tools(&self) -> &dyn Tools {
        &LiveTools
    }
}

impl Actions for LiveEffects {
    fn effects(&self) -> &dyn Effects {
        self
    }

    fn set_hostname(&self, name: &str) -> Result<(), String> {
        nix::unistd::sethostname(name).map_err(|e| format!("sethostname {name:?}: {}", e.desc()))
    }

    /// `std::net::ToSocketAddrs` llama a `getaddrinfo` de glibc. Que lo haga con `AF_UNSPEC` y sin
    /// `AI_ADDRCONFIG` es NOT PROVEN por lectura (las fuentes de `std` no están en la imagen); lo
    /// comprueba su efecto en la prueba como root sin red (plan de P2, §2.9).
    fn resolves(&self, name: &str) -> Result<(), String> {
        use std::net::ToSocketAddrs;
        match (name, 0).to_socket_addrs() {
            Ok(addrs) if addrs.len() > 0 => Ok(()),
            Ok(_) => Err(format!("{name} resolves to no address")),
            Err(e) => Err(format!("{name} does not resolve: {e}")),
        }
    }

    /// Desde `/`, sin shell, con el entorno vacío salvo `PATH` fijo, `LC_ALL=C` y, si hay zona,
    /// `TZ=:<zona>` (§2.7); el exit code y la salida se comprueban.
    fn zone_offsets(&self, zone: Option<&str>) -> Result<String, String> {
        let mut out = Vec::new();
        for instant in ZONE_INSTANTS {
            let mut date = std::process::Command::new("/usr/bin/date");
            date.arg("-d")
                .arg(format!("@{instant}"))
                .arg("+%z%Z")
                .env_clear()
                .env("PATH", FIXED_PATH)
                .env("LC_ALL", "C")
                .current_dir("/")
                .stdin(std::process::Stdio::null());
            if let Some(zone) = zone {
                date.env("TZ", format!(":{zone}"));
            }
            let run = date
                .output()
                .map_err(|e| format!("cannot run /usr/bin/date: {e}"))?;
            if !run.status.success() {
                return Err(format!(
                    "/usr/bin/date failed ({}): {}",
                    run.status,
                    String::from_utf8_lossy(&run.stderr).trim()
                ));
            }
            let text = String::from_utf8(run.stdout)
                .map_err(|_| "/usr/bin/date printed non-UTF-8 text".to_owned())?;
            out.push(text.trim().to_owned());
        }
        Ok(out.join(" "))
    }

    /// Sin shell, con el entorno vacío salvo `PATH` fijo (como se comprobó en P2-0 y en el hecho 16:
    /// el archivo es idéntico al de referencia). Acepta el exit 0 y el 1, que con `-c` es «avisos,
    /// salida escrita» (localedef(1)); cualquier otro código o una señal es un fallo. Lo compilado
    /// lo prueba `--list-archive` de la preparación (§2.9), no el exit code.
    fn compile_locale(&self, c: &Compile<'_>) -> Result<(), String> {
        let mut prefix = std::ffi::OsString::from("--prefix=");
        prefix.push(c.prefix);
        let out = std::process::Command::new("/usr/bin/localedef")
            .arg(prefix)
            .arg("-i")
            .arg(c.source)
            .arg("-c")
            .arg("-f")
            .arg(c.charset)
            .arg("-A")
            .arg(c.alias)
            .arg(c.name)
            .env_clear()
            .env("PATH", FIXED_PATH)
            .current_dir(c.cwd)
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|e| format!("cannot run /usr/bin/localedef: {e}"))?;
        match out.status.code() {
            Some(0 | 1) => Ok(()),
            _ => Err(format!(
                "/usr/bin/localedef for {} failed ({}): {}",
                c.name,
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            )),
        }
    }

    /// `/usr/bin/locale -a` desde `/`, sin shell, con el entorno vacío salvo `PATH` fijo y
    /// `LC_ALL=C` (§2.7); el exit code y la salida se comprueban.
    fn locale_a(&self) -> Result<Vec<String>, String> {
        let out = std::process::Command::new("/usr/bin/locale")
            .arg("-a")
            .env_clear()
            .env("PATH", FIXED_PATH)
            .env("LC_ALL", "C")
            .current_dir("/")
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|e| format!("cannot run /usr/bin/locale: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "/usr/bin/locale -a failed ({}): {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        let text = String::from_utf8(out.stdout)
            .map_err(|_| "locale -a printed non-UTF-8 names".to_owned())?;
        Ok(text.lines().map(str::to_owned).collect())
    }

    fn now_mono(&self) -> Result<u64, String> {
        crate::procfs::monotonic_ms()
    }

    fn boot_id(&self) -> Result<String, String> {
        crate::procfs::boot_id()
    }

    fn now_boot(&self) -> Result<u64, String> {
        crate::procfs::boottime_ms()
    }

    fn session(&self) -> Result<crate::procfs::Session, String> {
        crate::procfs::session()
    }

    fn sleep(&self, d: Duration) {
        std::thread::sleep(d);
    }

    fn networkd_reload(&self, limit: Duration) -> Result<(), String> {
        inventory::run_checked(NETWORKCTL, &["reload"], limit)
    }

    fn networkd_reconfigure(&self, interface: &str, limit: Duration) -> Result<(), String> {
        inventory::run_checked(NETWORKCTL, &["reconfigure", interface], limit)
    }

    /// `LoadConnections` y no `nmcli connection load`, que sale con 0 aunque NM rechace el fichero
    /// (P3-4a, `p34.f4-invalid-keeps-old`); y después, el fichero del perfil (`nm::profile_is`).
    fn nm_load(&self, file: &str, uuid: &str, limit: Duration) -> Result<(), String> {
        let start = std::time::Instant::now();
        let reply = inventory::command_output_within(
            BUSCTL,
            &[
                "--json=short",
                "call",
                "org.freedesktop.NetworkManager",
                "/org/freedesktop/NetworkManager/Settings",
                "org.freedesktop.NetworkManager.Settings",
                "LoadConnections",
                "as",
                "1",
                file,
            ],
            limit,
        )?;
        nm::loaded(&reply, file)?;
        let listed = inventory::command_output_within(
            NMCLI,
            &["-t", "-f", "UUID,FILENAME", "connection", "show"],
            limit.saturating_sub(start.elapsed()),
        )?;
        nm::profile_is(&listed, file, uuid)
    }

    /// `-w 0` no espera a la configuración IP, que con DHCP puede tardar más que el límite de la
    /// orden (`p34b.up-nowait`). La activación de antes se lee primero, para
    /// reconocer la nueva por su ruta de D-Bus (`nm::wait_new_activation`).
    fn nm_up(&self, uuid: &str, interface: &str, limit: Duration) -> Result<(), String> {
        let start = std::time::Instant::now();
        let read = |left: Duration| {
            inventory::command_output_within(
                NMCLI,
                &[
                    "-g",
                    "GENERAL.CON-UUID,GENERAL.CON-PATH",
                    "device",
                    "show",
                    interface,
                ],
                left,
            )
            .map(|text| nm::activation(&text))
        };
        let before = read(limit)?;
        inventory::run_checked(
            NMCLI,
            &[
                "-w",
                "0",
                "connection",
                "up",
                "uuid",
                uuid,
                "ifname",
                interface,
            ],
            limit.saturating_sub(start.elapsed()),
        )?;
        nm::wait_new_activation(uuid, interface, &before, limit, start, &mut |left| {
            read(left)
        })
    }

    /// Con las propiedades de §2.8: `AccuracySec=1s` (por omisión es 1 min, P3-0 §1.4), y
    /// `Restart=on-failure` sin límite de arranques, porque `recover` sale con error mientras la
    /// transacción no llegue a un estado final. `After=network.target
    /// dbus.service`: al apagar, systemd espera a que `recover` termine antes de parar networkd,
    /// resolved y D-Bus, que su reversión y su verificación usan; sin ese orden, un reinicio a
    /// mitad dejaba la verificación sin DNS y la transacción en `unknown` (P3-3c, batería).
    fn arm_timer(&self, unit: &str, after_ms: u64, id: &str) -> Result<(), String> {
        let unit_arg = format!("--unit={unit}");
        let on_active = format!("--on-active={after_ms}ms");
        inventory::run_checked(
            SYSTEMD_RUN,
            &[
                &unit_arg,
                &on_active,
                "--timer-property=AccuracySec=1s",
                "--property=Restart=on-failure",
                "--property=RestartSec=10",
                "--property=StartLimitIntervalSec=0",
                "--property=RuntimeMaxSec=300",
                "--property=After=network.target dbus.service",
                DEBTUNE_BIN,
                "recover",
                id,
            ],
            SYSTEMD_LIMIT,
        )
    }

    fn unit_state(&self, unit: &str) -> Result<String, String> {
        let out =
            inventory::command_output(SYSTEMCTL, &["show", "-p", "ActiveState", "--value", unit])?;
        Ok(out.trim().to_owned())
    }

    fn system_stopping(&self) -> Result<bool, String> {
        let out = inventory::command_output(SYSTEMCTL, &["show", "-p", "SystemState", "--value"])?;
        Ok(out.trim() == "stopping")
    }

    fn stop_timer(&self, unit: &str) -> Result<(), String> {
        inventory::run_checked(
            SYSTEMCTL,
            &["stop", &format!("{unit}.timer")],
            SYSTEMD_LIMIT,
        )
    }

    fn nm_load_holding(
        &self,
        file: &str,
        uuid: &str,
        limit: Duration,
        lock: Option<&crate::lock::LiveLock>,
    ) -> Result<(), String> {
        let start = std::time::Instant::now();
        let timeout = format!("--timeout={}ms", limit.as_millis().max(1));
        let args = [
            "--pdeathsig",
            "KILL",
            "--",
            BUSCTL,
            &timeout,
            "--auto-start=no",
            "--json=short",
            "call",
            "org.freedesktop.NetworkManager",
            "/org/freedesktop/NetworkManager/Settings",
            "org.freedesktop.NetworkManager.Settings",
            "LoadConnections",
            "as",
            "1",
            file,
        ];
        let reply = match lock {
            Some(lock) => {
                let fd = lock
                    .for_child()
                    .map_err(|e| format!("cannot pass the lock to {SETPRIV}: {e}"))?;
                inventory::command_output_holding(SETPRIV, &args, limit, fd)?
            }
            None => inventory::command_output_within(SETPRIV, &args, limit)?,
        };
        nm::loaded(&reply, file)?;
        let listed = inventory::command_output_within(
            NMCLI,
            &["-t", "-f", "UUID,FILENAME", "connection", "show"],
            limit.saturating_sub(start.elapsed()),
        )?;
        nm::profile_is(&listed, file, uuid)
    }

    fn nm_barrier(&self, limit: Duration) -> Result<(), String> {
        let timeout = format!("--timeout={}ms", limit.as_millis().max(1));
        let [service, object, interface, property] = nm::NM_BARRIER;
        inventory::command_output_within(
            BUSCTL,
            &[
                &timeout,
                "--auto-start=no",
                "get-property",
                service,
                object,
                interface,
                property,
            ],
            limit,
        )
        .map(drop)
    }

    fn now_real(&self) -> Result<(i64, u32), String> {
        crate::procfs::real_coarse()
    }

    fn netplan_generate(&self, limit: Duration) -> Result<(), String> {
        inventory::run_checked(NETPLAN, &["generate"], limit)
    }

    fn nm_stop(&self, limit: Duration) -> Result<(), String> {
        inventory::run_checked(SYSTEMCTL, &["stop", NM_UNIT], limit)?;
        inventory::run_checked(SYSTEMCTL, &["reset-failed", NM_UNIT], limit)
    }

    fn nm_start(&self, limit: Duration) -> Result<(), String> {
        inventory::run_checked(SYSTEMCTL, &["start", NM_UNIT], limit)
    }

    fn kill_holder(
        &self,
        pid: i32,
        starttime: u64,
        still: &dyn Fn() -> Result<bool, String>,
    ) -> Result<bool, String> {
        crate::procfs::kill_if_still(pid, starttime, still)
    }
}
