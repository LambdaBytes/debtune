//! Consultas sin efectos (glosario §5): `system.inventory` y `config.status`.

use serde::{Deserialize, Serialize};

use super::{ErrorDetail, ErrorResponse};
use crate::inventory::{self, Network, Os, Owner, Reboot, Services, Sources, Ssh, System, Updates};
use std::path::Path;

use crate::adapters::{Effects, LiveEffects, hostname, locale, timezone};
use crate::fsops::{FsError, Mounts, Root};
use crate::model::recipe;
use crate::model::{
    API_VERSION, Capability, CollectionStatus, NetworkBackend, OwnerConfidence, Target, TargetKind,
};
use crate::planner::{
    self, DriftEntry, InterfaceView, ManagedEntry, StateStatus, StateView, TransactionRef,
};

#[cfg(test)]
mod tests;

/// Capacidad de cada función de la v1 (DA-01) en este contexto (glosario §4), y la de escribir la
/// red de cada interfaz (plan de P3, §2.7, D12), que falta si no se pudieron listar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capabilities {
    pub hostname: Capability,
    pub timezone: Capability,
    pub locale: Capability,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<Vec<InterfaceCapability>>,
}

/// La capacidad de escribir la red de una interfaz, por nombre.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceCapability {
    pub interface: String,
    pub capability: Capability,
}

/// 03 B1, `collection`: `partial` exactamente cuando hay avisos, es decir, cuando falta algún campo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Collection {
    pub status: CollectionStatus,
    pub warnings: Vec<String>,
}

/// `system.inventory` (03 B1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryResponse {
    pub api_version: u32,
    pub target: Target,
    pub system: System,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<Network>,
    /// El servidor SSH, en solo lectura (DA-01): sin capacidad, DebTune no lo escribe.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh: Option<Ssh>,
    /// Los servicios que systemd tiene en memoria, en solo lectura (DA-01).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub services: Option<Services>,
    /// El marcador de reinicio, con la forma de `updates.check`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reboot: Option<Reboot>,
    pub capabilities: Capabilities,
    pub collection: Collection,
}

/// `updates.check` (glosario §5; plan de P4, P4-1): lo que APT haría con los índices que ya
/// tiene, sin refrescarlos ni escribir nada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdatesResponse {
    pub api_version: u32,
    pub target: Target,
    /// Cuándo se leyó (UTC): los índices no se refrescan, y su fecha es la de cada `Release`.
    pub checked_at: String,
    #[serde(flatten)]
    pub updates: Updates,
    /// Con `--refresh` (plan de P4, P4-3): cómo acabó el `apt-get update` previo a la lectura.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh: Option<Refresh>,
    pub collection: Collection,
}

/// El refresco de las listas de `updates check --refresh`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Refresh {
    pub status: RefreshStatus,
    /// Por qué falló; nunca el texto de APT, que lleva las URI de las fuentes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefreshStatus {
    /// `apt-get update --error-on=any` acabó con 0.
    Done,
    /// Falló o no acabó: las listas son las que ya había, o una parte refrescada.
    Failed,
}

/// Lo que identifica al sistema en `config.status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusSystem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<Os>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
}

/// `config.status` (02 §7; plan de P2, §2.8) sin escrituras: objetivo, identificación del
/// sistema, capacidades y el estado de DebTune: lo que gestiona, la deriva y la transacción que
/// reserva el target. Las tres últimas son `null` si el estado existe pero no se puede leer (sin
/// root) o está dañado, con el motivo en `collection.warnings`; una lista vacía dice que se leyó.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusResponse {
    pub api_version: u32,
    pub target: Target,
    pub system: StatusSystem,
    pub capabilities: Capabilities,
    pub collection: Collection,
    pub managed: Option<Vec<ManagedEntry>>,
    pub drift: Option<Vec<DriftEntry>>,
    pub transaction: Option<TransactionRef>,
    /// La última transacción con estado final, o `null`.
    pub last_transaction: Option<TransactionRef>,
}

pub fn inventory(sources: &Sources<'_>) -> Result<InventoryResponse, ErrorResponse> {
    let observation = inventory::collect(sources);
    if observation.is_empty() {
        return Err(nothing_collected(&observation.warnings));
    }
    let mut capabilities = capabilities(sources, &Mounts::read());
    capabilities.network = observation.network.as_ref().map(|n| {
        network_capabilities(
            n.interfaces.iter().map(|i| (i.name.as_str(), &i.owner)),
            &observation.owner_problems,
            sources.tools().recovery_problem().is_none(),
        )
    });
    restrict(
        &mut capabilities,
        &Platform::of(observation.system.os.as_ref()),
    );
    Ok(InventoryResponse {
        api_version: API_VERSION,
        target: target(sources),
        system: observation.system,
        network: observation.network,
        ssh: observation.ssh,
        services: observation.services,
        reboot: observation.reboot,
        capabilities,
        collection: collection(observation.warnings),
    })
}

pub fn status(sources: &Sources<'_>) -> Result<StatusResponse, ErrorResponse> {
    let summary = inventory::summarize(sources);
    if summary.is_empty() {
        return Err(nothing_collected(&summary.warnings));
    }
    let state = state_of(sources, summary.hostname.as_deref());
    let mut warnings = summary.warnings;
    let mut capabilities = capabilities(sources, &Mounts::read());
    match inventory::owners(sources) {
        Ok(owners) => {
            capabilities.network = Some(network_capabilities(
                owners.interfaces.iter().map(|(n, o)| (n.as_str(), o)),
                &owners.problems,
                sources.tools().recovery_problem().is_none(),
            ));
            warnings.extend(owners.warnings);
            warnings.extend(owners.problems);
        }
        Err(e) => warnings.push(e),
    }
    restrict(&mut capabilities, &Platform::of(summary.os.as_ref()));
    warnings.extend(state.warnings);
    Ok(StatusResponse {
        api_version: API_VERSION,
        target: target(sources),
        system: StatusSystem {
            os: summary.os,
            hostname: summary.hostname,
            architecture: summary.architecture,
        },
        capabilities,
        collection: collection(warnings),
        managed: state.managed,
        drift: state.drift,
        transaction: state.transaction,
        last_transaction: state.last_transaction,
    })
}

/// Lo que no es un fichero, para `status`: el nombre del kernel que ya leyó el inventario,
/// `localedef --list-archive` y la red de `sources`, la raíz que se mira.
struct StatusEffects<'a, 's> {
    hostname: Option<&'a str>,
    sources: &'a Sources<'s>,
}

impl Effects for StatusEffects<'_, '_> {
    fn kernel_hostname(&self) -> Result<String, String> {
        self.hostname
            .map(str::to_owned)
            .ok_or_else(|| "the kernel hostname could not be read".to_owned())
    }

    fn list_archive(&self, archive: &Path) -> Result<Vec<String>, String> {
        LiveEffects.list_archive(archive)
    }

    fn network(&self) -> Result<inventory::NetworkState, String> {
        inventory::network_state(self.sources)
    }

    fn recovery_problem(&self) -> Option<String> {
        LiveEffects.recovery_problem()
    }

    fn tools(&self) -> &dyn crate::inventory::Tools {
        LiveEffects.tools()
    }
}

/// El estado de DebTune en la raíz de `sources`, con el deseado de `/etc/debtune/config.yaml`
/// si existe y es una receta válida (plan de P2, §2.8).
fn state_of(sources: &Sources<'_>, hostname: Option<&str>) -> StateStatus {
    let root = match open_root(sources) {
        Ok(r) => r,
        Err(e) => {
            return StateStatus {
                warnings: vec![format!("cannot open the root of the target: {e}")],
                ..StateStatus::default()
            };
        }
    };
    let mut warnings = Vec::new();
    let config = root
        .dir(Path::new("etc/debtune"))
        .and_then(|d| d.read("config.yaml"));
    let desired = match config {
        Ok(Some((bytes, _))) => match recipe::parse(&bytes) {
            Ok(r) => Some(r),
            Err(e) => {
                warnings.push(format!(
                    "/etc/debtune/config.yaml is not a valid recipe ({e}): drift is shown \
                     without the desired values"
                ));
                None
            }
        },
        Ok(None) => None,
        Err(e) if e.errno() == Some(nix::errno::Errno::ENOENT) => None,
        Err(e) => {
            warnings.push(format!("/etc/debtune/config.yaml cannot be read: {e}"));
            None
        }
    };
    let mut state = planner::status_state(
        &root,
        &StatusEffects { hostname, sources },
        &Mounts::read(),
        desired.as_ref(),
    );
    warnings.append(&mut state.warnings);
    state.warnings = warnings;
    state
}

/// Un locale que se puede elegir en la TUI (plan de P2, §2.11, D12 y D13): su nombre y, si su
/// fuente los dice, el idioma y el territorio legibles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocaleChoice {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub territory: Option<String>,
}

fn unreadable(what: &str, e: &FsError) -> ErrorResponse {
    ErrorResponse::new(ErrorDetail {
        code: None,
        message: format!("{what} cannot be read: {e}"),
        path: None,
        line: None,
        column: None,
    })
}

/// Los locales de `SUPPORTED` de la raíz de `sources`, con su nombre legible. `None` sin
/// `SUPPORTED`: la TUI pide entonces el nombre como texto.
pub fn locale_catalog(sources: &Sources<'_>) -> Result<Option<Vec<LocaleChoice>>, ErrorResponse> {
    let root = open_root(sources).map_err(|e| unreadable("the root", &e))?;
    let named = locale::catalog(&root).map_err(|e| unreadable("the supported locales", &e))?;
    Ok(named.map(|all| {
        all.into_iter()
            .map(|n| LocaleChoice {
                name: n.name,
                language: n.language,
                territory: n.territory,
            })
            .collect()
    }))
}

/// Las zonas instaladas en la raíz de `sources`. `None` sin la base de zonas: la TUI pide entonces
/// la zona como texto.
pub fn zone_catalog(sources: &Sources<'_>) -> Result<Option<Vec<String>>, ErrorResponse> {
    let root = open_root(sources).map_err(|e| unreadable("the root", &e))?;
    timezone::catalog(&root).map_err(|e| unreadable("the installed time zones", &e))
}

/// La raíz de `sources`: la del sistema vivo (de root), o un árbol del usuario que ejecuta.
fn open_root(sources: &Sources<'_>) -> Result<Root, FsError> {
    if sources.root() == Path::new("/") {
        Root::live()
    } else {
        Root::open(sources.root(), nix::unistd::geteuid())
    }
}

pub(super) fn target(sources: &Sources<'_>) -> Target {
    Target {
        kind: TargetKind::Live,
        root: sources.root().to_path_buf(),
    }
}

/// Si el directorio `rel` existe en `root`: `ENOENT` en él o en un antecesor es que no.
fn dir_exists(root: &Root, rel: &str) -> Result<bool, FsError> {
    match root.dir(Path::new(rel)) {
        Ok(_) => Ok(true),
        Err(e) if e.errno() == Some(nix::errno::Errno::ENOENT) => Ok(false),
        Err(e) => Err(e),
    }
}

/// systemd es el init si existe el directorio `/run/systemd/system` en la raíz (sd_booted(3)). Es
/// lo único que se mira: un chroot con el `/run` del anfitrión montado lo ve y pasa por un
/// sistema con systemd, el mismo límite que sd_booted(3), documentado y no detectado (plan de P2,
/// §2.10). `apply` solo está probado con systemd (P2-4).
pub(super) fn systemd_running(root: &Root) -> Result<bool, FsError> {
    dir_exists(root, "run/systemd/system")
}

/// Dónde cambia DebTune el sistema en esta versión (glosario, DA-01): Debian 13 según os-release(5),
/// `ID=debian` y `VERSION_ID=13`, también Raspberry Pi OS trixie. `ID_LIKE` no cuenta.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Platform {
    Debian13,
    /// Otro sistema: `ID=…, VERSION_ID=…` tal como los dice os-release.
    Other(String),
    /// os-release no se pudo leer o no tiene ningún campo.
    Unknown(String),
}

impl Platform {
    /// La de `os`, o `Unknown` sin él: el mismo `Os` que da la consulta, para no contradecirlo.
    fn of(os: Option<&Os>) -> Platform {
        let Some(os) = os else {
            return Platform::Unknown("os-release cannot be read".to_owned());
        };
        if os.id.as_deref() == Some("debian") && os.version_id.as_deref() == Some("13") {
            return Platform::Debian13;
        }
        // `{:?}` escapa lo que el terminal interpretaría.
        let shown =
            |v: &Option<String>| v.as_ref().map_or("unset".to_owned(), |v| format!("{v:?}"));
        Platform::Other(format!(
            "ID={}, VERSION_ID={}",
            shown(&os.id),
            shown(&os.version_id)
        ))
    }

    /// Por qué no se cambia el sistema aquí, o `None` en Debian 13.
    fn refusal(&self) -> Option<String> {
        let found = match self {
            Platform::Debian13 => return None,
            Platform::Other(values) => format!("os-release says {values}"),
            Platform::Unknown(why) => format!("the release cannot be read ({why})"),
        };
        Some(format!(
            "DebTune changes the system only on Debian 13 for now, and {found}"
        ))
    }
}

pub(super) fn platform(sources: &Sources<'_>) -> Platform {
    match inventory::os_release(sources) {
        Ok(os) => Platform::of(Some(&os)),
        Err(why) => Platform::Unknown(why),
    }
}

/// Por qué no se cambia el sistema en `sources`, o `None` en Debian 13.
pub(super) fn off_platform(sources: &Sources<'_>) -> Option<String> {
    platform(sources).refusal()
}

/// Fuera de Debian 13, lo que sería `supported` es `read_only`, y `unknown` si no se sabe la
/// plataforma: las escrituras se rechazan allí (DA-01). Lo demás ya es más concreto.
fn on(platform: &Platform, capability: Capability) -> Capability {
    match (capability, platform) {
        (Capability::Supported, Platform::Other(_)) => Capability::ReadOnly,
        (Capability::Supported, Platform::Unknown(_)) => Capability::Unknown,
        (capability, _) => capability,
    }
}

/// `on` en cada campo y en cada interfaz.
fn restrict(capabilities: &mut Capabilities, platform: &Platform) {
    for field in [
        &mut capabilities.hostname,
        &mut capabilities.timezone,
        &mut capabilities.locale,
    ] {
        *field = on(platform, *field);
    }
    for interface in capabilities.network.iter_mut().flatten() {
        interface.capability = on(platform, interface.capability);
    }
}

/// Networking fuera de Debian 13: la capacidad, como en `inventory`, y, si nada más lo impide, la
/// plataforma como motivo, que deja la interfaz sin editar en la TUI.
fn restrict_views(views: &mut [InterfaceView], platform: &Platform) {
    let refusal = platform.refusal();
    for v in views {
        v.capability = on(platform, v.capability);
        if v.cause.is_none() {
            v.cause.clone_from(&refusal);
        }
    }
}

/// La capacidad de cada campo en la raíz de `sources` (plan de P2, §2.10, decisión D10), para
/// que `status` e `inventory` no contradigan a `plan`. Sin raíz que abrir no se puede comprobar
/// nada: `unknown` en los tres. Un fichero que `apply` sustituye y que es raíz de un montaje en
/// `mounts` deja su campo en `read_only`. Es conservador: `plan` solo bloquea el cambio que lo
/// sustituiría, y no lo hace si el fichero ya tiene lo pedido.
fn capabilities(sources: &Sources<'_>, mounts: &Mounts) -> Capabilities {
    let Ok(root) = open_root(sources) else {
        return Capabilities {
            hostname: Capability::Unknown,
            timezone: Capability::Unknown,
            locale: Capability::Unknown,
            network: None,
        };
    };
    let systemd = systemd_running(&root);
    let zoneinfo = dir_exists(&root, timezone::ZONEINFO.trim_start_matches('/'));
    // Como `plan`: `localedef` basta con que exista; `SUPPORTED` tiene que poder leerse.
    let locales = match (
        locale::exists(&root, locale::LOCALEDEF),
        locale::read(&root, locale::SUPPORTED).map(|found| found.is_some()),
    ) {
        (Ok(localedef), Ok(supported)) => Ok(!(localedef && supported)),
        (Err(e), _) | (_, Err(e)) => Err(e),
    };
    let mounted = |replaced: &[(&str, &'static str)]| {
        hostname::mounted(&root, mounts, replaced).map(|found| !found.is_empty())
    };
    Capabilities {
        hostname: capability(
            Ok(false),
            hostname::cloud_init(&root),
            mounted(&hostname::REPLACED),
            &systemd,
        ),
        timezone: capability(
            zoneinfo.map(|found| !found),
            Ok(false),
            mounted(&timezone::REPLACED),
            &systemd,
        ),
        locale: capability(locales, Ok(false), mounted(&locale::REPLACED), &systemd),
        network: None,
    }
}

/// Lo que muestra Networking de cada interfaz salvo el loopback (plan de P3, §2.11, P3-5a). No es
/// una operación del glosario (§5) ni una respuesta de 03: es lo que lee la pantalla de la TUI, y
/// no se serializa.
pub fn networking() -> Result<Vec<InterfaceView>, ErrorResponse> {
    let root =
        Root::live().map_err(|e| failed(format!("cannot open the root of the target: {e}")))?;
    let mut views = networking_at(&root, &LiveEffects)?;
    restrict_views(&mut views, &platform(&Sources::live()));
    Ok(views)
}

/// `networking` de `root` con `effects` (las pruebas usan un árbol de fixtures). La capacidad de
/// cada interfaz es la de `inventory` salvo la plataforma, que aplica `networking`; lo gestionado,
/// el índice si el estado se puede leer.
pub fn networking_at(
    root: &Root,
    effects: &dyn Effects,
) -> Result<Vec<InterfaceView>, ErrorResponse> {
    let state = effects
        .network()
        .map_err(|e| failed(format!("the network interfaces cannot be listed: {e}")))?;
    let unarmed = effects.recovery_problem();
    let capabilities = network_capabilities(
        state.owners.interfaces.iter().map(|(n, o)| (n.as_str(), o)),
        &state.owners.problems,
        unarmed.is_none(),
    )
    .into_iter()
    .map(|c| (c.interface, c.capability))
    .collect();
    // Un estado que existe y no se lee no es «nada gestionado».
    let index = match planner::read_state(root) {
        StateView::Ready { index, .. } => Ok(Some(index)),
        StateView::Absent => Ok(None),
        StateView::Unreadable(e) => Err(format!(
            "the state in /var/lib/debtune can only be read as root: {e}"
        )),
        StateView::Damaged(e) => Err(format!("the state in /var/lib/debtune is damaged: {e}")),
    };
    let mut views = planner::network_view(
        root,
        &state,
        index.as_ref().map(Option::as_ref).map_err(String::as_str),
        &capabilities,
    );
    // `read_only` sin otro motivo es la reversión de arranque sin armar: el de `plan`.
    //
    if let Some(why) = &unarmed {
        for v in views
            .iter_mut()
            .filter(|v| v.cause.is_none() && v.capability == Capability::ReadOnly)
        {
            v.cause = Some(planner::rollback_unavailable(why));
        }
    }
    Ok(views)
}

fn failed(message: String) -> ErrorResponse {
    ErrorResponse::new(ErrorDetail {
        code: None,
        message,
        path: None,
        line: None,
        column: None,
    })
}

/// La capacidad de cada interfaz según su owner (plan de P3, §2.7): `ambiguous` con señales de
/// varios gestores; `unsupported` con Netplan, ifupdown o sin gestor; con networkd o
/// NetworkManager `confirmed`, `supported` si la reversión de red al arrancar está armada (`armed`,
/// `rollback_armed`) y si no `read_only` (§2.9); `unknown` si es `inferred`. Con un aviso de los detectores de owner (`problems`), lo que no es `ambiguous`,
/// Netplan ni ifupdown es `unknown`: otro gestor podría reclamarla.
fn network_capabilities<'a>(
    interfaces: impl Iterator<Item = (&'a str, &'a Owner)>,
    problems: &[String],
    armed: bool,
) -> Vec<InterfaceCapability> {
    interfaces
        .map(|(name, owner)| {
            let capability = match owner.backend {
                _ if planner::ambiguous(owner) => Capability::Ambiguous,
                NetworkBackend::Netplan | NetworkBackend::Ifupdown => Capability::Unsupported,
                _ if !problems.is_empty() => Capability::Unknown,
                NetworkBackend::Unknown => Capability::Unsupported,
                NetworkBackend::SystemdNetworkd | NetworkBackend::NetworkManager => {
                    match owner.confidence {
                        Some(OwnerConfidence::Confirmed) if armed => Capability::Supported,
                        Some(OwnerConfidence::Confirmed) => Capability::ReadOnly,
                        _ => Capability::Unknown,
                    }
                }
            };
            InterfaceCapability {
                interface: name.to_owned(),
                capability,
            }
        })
        .collect()
}

/// La capacidad de un campo según sus comprobaciones, en el orden de §2.10: cualquiera ilegible
/// da `unknown`; si falta la dependencia (`missing`), `unavailable`; si otro gestor fija el valor
/// (`ambiguous`, cloud-init para el hostname), `ambiguous`; con un fichero del campo montado
/// (`mounted`) o sin systemd como init, `read_only`; si no, `supported`.
fn capability(
    missing: Result<bool, FsError>,
    ambiguous: Result<bool, FsError>,
    mounted: Result<bool, FsError>,
    systemd: &Result<bool, FsError>,
) -> Capability {
    match (missing, ambiguous, mounted, systemd) {
        (Err(_), _, _, _) | (_, Err(_), _, _) | (_, _, Err(_), _) | (_, _, _, Err(_)) => {
            Capability::Unknown
        }
        (Ok(true), _, _, _) => Capability::Unavailable,
        (Ok(false), Ok(true), _, _) => Capability::Ambiguous,
        (Ok(false), Ok(false), Ok(true), _) | (Ok(false), Ok(false), _, Ok(false)) => {
            Capability::ReadOnly
        }
        (Ok(false), Ok(false), Ok(false), Ok(true)) => Capability::Supported,
    }
}

pub(super) fn collection(warnings: Vec<String>) -> Collection {
    let status = if warnings.is_empty() {
        CollectionStatus::Complete
    } else {
        CollectionStatus::Partial
    };
    Collection { status, warnings }
}

/// `updates.check`: un error sin código si no se pudo leer nada (DA-10: exit 4).
pub fn updates_check(sources: &Sources<'_>) -> Result<UpdatesResponse, ErrorResponse> {
    updates_response(sources, None)
}

/// La lectura de `updates.check`, tras el refresco de `--refresh` si lo hubo. Un refresco fallido
/// deja la lectura `partial`: sus listas no son las que se pidieron.
pub(super) fn updates_response(
    sources: &Sources<'_>,
    refresh: Option<Refresh>,
) -> Result<UpdatesResponse, ErrorResponse> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    let (updates, mut warnings) = inventory::updates(sources, now);
    if let Some(Refresh {
        status: RefreshStatus::Failed,
        detail,
    }) = &refresh
    {
        let why = detail.as_deref().unwrap_or("apt-get update failed");
        warnings.insert(0, format!("the package lists were not refreshed: {why}"));
    }
    if updates == Updates::default() {
        return Err(nothing_collected(&warnings));
    }
    Ok(UpdatesResponse {
        api_version: API_VERSION,
        target: target(sources),
        checked_at: crate::state::time::rfc3339(now),
        updates,
        refresh,
        collection: collection(warnings),
    })
}

/// Sin ningún dato no hay inventario parcial, sino un error de la operación (glosario §13): un
/// bloqueo previo sin código de §9 (DA-10).
fn nothing_collected(warnings: &[String]) -> ErrorResponse {
    ErrorResponse::new(ErrorDetail {
        code: None,
        message: format!("nothing could be collected: {}", warnings.join("; ")),
        path: None,
        line: None,
        column: None,
    })
}
