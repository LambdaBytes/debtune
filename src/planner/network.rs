//! El plan de red (plan de P3, §2.7): el contexto de cada interfaz que declara la receta, lo
//! configurado y lo efectivo, lo que impide adoptarlo, los cambios por campo con su deriva, la
//! reactivación, el riesgo, la regla de una sola ruta por defecto, el `.network` editado (§2.8),
//! sus verificaciones y los plazos de la reversión. Solo lee: ficheros con `fsops` y lo que
//! observa `Effects::network`. Hasta que llegue la aplicación (P3-3b y P3-3c), un plan con algún
//! cambio de red queda bloqueado con `UNSUPPORTED`, con sus cambios a la vista.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::ops::RangeInclusive;
use std::path::Path;

use nix::errno::Errno;
use serde::Serialize;

use super::{ChangeEntry, ChangeKind, DriftEntry, EffectEntry, ManagedEntry};
use crate::adapters::hostname::file_after;
use crate::adapters::network::{
    Configured, NetKey, Problem, edit, ipv4_prefix, keyfile, keyfile_edit, link_record, networkd,
    route_text,
};
use crate::adapters::{Cause, Effects, FieldId, PlannedEffect};
use crate::fsops::{FsError, Meta, Mounts, Root};
use crate::inventory::{NetworkState, Owner, Owners, Tools};
use crate::model::recipe::{
    DnsMethod, Expectation, HostAddress, Interface, Ipv4Method, Match, Network, Recipe,
};
use crate::model::{
    ErrorCode, NetworkBackend, OwnerConfidence, Reversibility, RiskReason, Verification,
};
use crate::state::{
    Batch, Description, Destination, InterfaceRecord, Managed, ManagedField, Reactivate,
    RouteRecord, Value,
};

pub(super) mod complete;
mod netplan;
pub(super) mod view;

/// Cómo se reactiva una interfaz tras escribir su configuración (§1.3): entra en `plan_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Activation {
    pub interface: String,
    pub backend: NetworkBackend,
    pub steps: Vec<String>,
}

/// Lo que tiene `APPLY` desde `ARM`, en segundos (D4; plan de P3, §2.8).
pub const APPLY_SECONDS: u32 = 60;
/// Los plazos para confirmar que admite `--confirm-within`, en segundos (D4).
pub const CONFIRM_SECONDS: RangeInclusive<u32> = 60..=600;
/// El plazo para confirmar sin `--confirm-within` (D4).
pub const CONFIRM_DEFAULT: u32 = 120;

/// Los plazos de la reversión automática de un plan con algún `set` de red (plan de P3, §2.8):
/// entran en `plan_id`, porque se autorizan (DA-08).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Recovery {
    pub apply_seconds: u32,
    pub confirm_seconds: u32,
}

/// Lo que `VERIFY` espera de las direcciones de una interfaz.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExpectedAddresses {
    /// Estas, sin tiempo de vida.
    Static(Vec<(Ipv4Addr, u8)>),
    /// Una de DHCP (`dynamic`).
    Dynamic,
}

/// Lo que `VERIFY` espera de la ruta por defecto por una interfaz.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpectedDefault {
    Via(Ipv4Addr),
    /// La de DHCP: con cualquier pasarela y protocolo `dhcp`.
    Dhcp,
    Absent,
    /// Otra forma de ruta por defecto, que la receta no gestiona: no se comprueba.
    Unchecked,
}

/// Lo que `VERIFY` comprueba en una interfaz tras `APPLY` (§2.8, paso 3), de lo que deja su
/// `.network` editado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expected {
    /// Sus verificaciones, sin `management_connection`, que comprueba `confirm`.
    pub checks: Vec<Verification>,
    pub addresses: ExpectedAddresses,
    pub default_route: ExpectedDefault,
    /// Las rutas a los destinos que declara la receta.
    pub routes: Vec<RouteRecord>,
    /// Los DNS y dominios estáticos que deja el fichero, que tienen que estar en el enlace.
    pub dns: Vec<Ipv4Addr>,
    pub domains: Vec<String>,
    /// Sin DNS de DHCP (`dhcp` con `use_dns`): el enlace tiene exactamente `dns`.
    pub exact_dns: bool,
}

/// Una interfaz que `APPLY` cambia (§2.8): su registro para el estado y lo que `VERIFY` espera.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkTarget {
    pub record: InterfaceRecord,
    pub expected: Expected,
    /// Algún `set` puede afectar al acceso remoto (`active_management_interface_will_change`).
    pub remote: bool,
}

/// Lo que el plan de red pone en el plan.
#[derive(Debug, Default)]
pub(super) struct NetworkPlan {
    pub causes: Vec<Cause>,
    pub warnings: Vec<String>,
    pub changes: Vec<ChangeEntry>,
    /// Los `.network` y keyfiles editados, con su contenido, para que `apply` los prepare (§2.8,
    /// §2.9).
    pub planned: Vec<PlannedEffect>,
    /// El campo de cada uno de `planned`: el de identidad de su interfaz (`match.name`), porque
    /// todos sus `set` comparten el fichero.
    pub owners: Vec<FieldId>,
    /// Las interfaces de `planned`, para `ARM`, `APPLY` y `VERIFY`.
    pub targets: Vec<NetworkTarget>,
    /// Los ficheros que solo se muestran, sin `after`: los de una interfaz con alguna causa.
    pub effects: Vec<EffectEntry>,
    pub verification: Vec<Verification>,
    pub drift: Vec<DriftEntry>,
    pub activation: Vec<Activation>,
    pub reasons: Vec<RiskReason>,
    /// Lo observado que entra en `observed_revision`, si la receta declara interfaces.
    pub observed: Option<String>,
}

/// Lo que recibe el plan de red.
pub(super) struct Context<'a> {
    pub recipe: &'a Recipe,
    pub effects: &'a dyn Effects,
    pub root: &'a Root,
    /// `None`: el estado existe y no se puede leer (sin root); no se adopta nada.
    pub index: Option<&'a Managed>,
    pub resolve_drift: &'a [FieldId],
    /// La receta completada de la TUI (plan de P2, §2.11): lo gestionado de la red que no declara
    /// sigue gestionado. En una interfaz declarada deja de gestionarse lo que su método prohíbe, la
    /// deriva de `routes` se decide por destino y el editor solo escribe los destinos que cambian
    /// (plan de P3, §2.11).
    pub keep_managed: bool,
    /// Por `id`, lo que la sección de la TUI tomó de lo configurado y los destinos decididos
    /// (`complete`).
    pub completed: &'a BTreeMap<String, complete::Completed>,
    pub mounts: &'a Mounts,
}

/// Si las señales son de varios gestores (glosario §13): `unknown` con señales.
pub(crate) fn ambiguous(owner: &Owner) -> bool {
    owner.backend == NetworkBackend::Unknown && !owner.evidence.is_empty()
}

/// Los ficheros de systemd-resolved a los que puede apuntar `/etc/resolv.conf` (D8).
const RESOLVED_FILES: [&str; 4] = [
    "/run/systemd/resolve/stub-resolv.conf",
    "../run/systemd/resolve/stub-resolv.conf",
    "/run/systemd/resolve/resolv.conf",
    "../run/systemd/resolve/resolv.conf",
];

const NETWORKD_ETC: &str = "/etc/systemd/network";
const NM_ETC: &str = "/etc/NetworkManager/system-connections/";
/// El método de D-Bus que carga un keyfile en NetworkManager y dice si lo rechazó.
const NM_LOAD: &str = "org.freedesktop.NetworkManager /org/freedesktop/NetworkManager/Settings \
                       org.freedesktop.NetworkManager.Settings LoadConnections";

pub(super) fn plan(cx: &Context<'_>) -> NetworkPlan {
    let mut out = NetworkPlan::default();
    let network = cx.recipe.network.as_ref();
    let interfaces = network
        .and_then(|n| n.interfaces.as_deref())
        .unwrap_or_default();
    unmanaged(cx, interfaces, &mut out);
    if let (Some(network), false) = (network, interfaces.is_empty()) {
        match cx.effects.network() {
            Ok(state) => interfaces_plan(cx, network, interfaces, &state, &mut out),
            Err(e) => out.causes.push(Cause::new(
                None,
                None,
                format!("the network interfaces cannot be listed: {e}"),
            )),
        }
    }
    out
}

/// Por qué un fichero no se puede escribir, con el código de la causa.
type Refused = (Option<ErrorCode>, String);

/// Lo que se leyó de una interfaz que pasa el contexto.
struct Found<'a> {
    interface: &'a Interface,
    backend: NetworkBackend,
    configured: Configured,
    /// El texto exacto del `.network` o del keyfile que se edita; `None` si no es UTF-8.
    text: Option<String>,
    /// La MAC actual de la interfaz, con la que un perfil de NetworkManager sin `interface-name`
    /// está ligado a ella (D9); `None` con networkd.
    mac: Option<String>,
    /// El fichero que se escribiría, y su descripción.
    object: String,
    before: Description,
    activation: Activation,
    /// Con qué la reactivan `APPLY` y la reversión, de lo mismo que `activation` (§2.9).
    reactivate: Reactivate,
    /// Los campos con `set`.
    set: Vec<NetKey>,
    /// Un perfil del NetworkManager de Raspberry Pi OS (plan de P3, §2.10): `object` es su perfil
    /// de `/run`, y su YAML, el segundo efecto.
    netplan: Option<netplan::Netplan>,
}

fn interfaces_plan(
    cx: &Context<'_>,
    network: &Network,
    interfaces: &[Interface],
    state: &NetworkState,
    out: &mut NetworkPlan,
) {
    let mut described: Vec<(String, Description)> = Vec::new();
    let mut found: Vec<Found<'_>> = Vec::new();
    match &state.effective {
        Ok(effective) => {
            if let Some(problem) = &effective.dns_problem {
                out.warnings.push(format!(
                    "the DNS of each interface in systemd-resolved cannot be read, so it is not \
                     shown as running: {problem}"
                ));
            }
        }
        Err(e) => out.warnings.push(format!(
            "what runs (addresses and routes) cannot be read, so it is not shown: {e}"
        )),
    }
    for interface in interfaces {
        if let Some(cause) = context(network, interface, state) {
            out.causes.push(cause);
            continue;
        }
        if let Some(cause) = identity(cx, interface) {
            out.causes.push(cause);
            continue;
        }
        // Sin campos declarados no hay nada que leer ni que planificar.
        if interface.ipv4.is_none() && interface.dns.is_none() && interface.routes.is_none() {
            continue;
        }
        match configured(
            cx.root,
            Some(cx.effects.tools()),
            interface,
            state,
            &mut described,
        ) {
            Ok(f) => found.push(f),
            Err(cause) => out.causes.push(cause),
        }
    }
    for f in &mut found {
        changes_of(cx, f, state, out);
    }
    default_routes(cx, &found, state, &mut described, out);
    // Con todas las comprobaciones hechas: una interfaz con alguna causa no se edita (§2.8).
    for f in &found {
        effect_of(cx, f, state, out);
    }
    out.observed = Some(format!("{state:?} {described:?}"));
}

/// La primera comprobación de §2.7 que falla, en su orden; `None` si pasa todas.
fn context(network: &Network, interface: &Interface, state: &NetworkState) -> Option<Cause> {
    let owners: &Owners = &state.owners;
    let name = &interface.matches.name;
    let cause = |code: Option<ErrorCode>, why: String| {
        Some(Cause::new(
            code,
            None,
            format!("network interface {} ({name}): {why}", interface.id),
        ))
    };
    let Some(owner) = owners.interfaces.get(name) else {
        return cause(
            Some(ErrorCode::InvalidRecipe),
            "there is no such interface in /sys/class/net".to_owned(),
        );
    };
    let summary = owner.summary();
    if ambiguous(owner) {
        return cause(
            Some(ErrorCode::AmbiguousBackend),
            format!("several managers claim it ({summary})"),
        );
    }
    // Con un detector caído, las señales que faltan pueden cambiar el owner: ni la expectativa ni
    // «sin gestor» ni `inferred` se pueden decir de él. Netplan e ifupdown no se
    // escriben, falte lo que falte.
    let unwritable = matches!(
        owner.backend,
        NetworkBackend::Netplan | NetworkBackend::Ifupdown
    );
    if !owners.problems.is_empty() && !unwritable {
        return cause(
            None,
            format!(
                "its owner ({summary}) cannot be known, because a manager could not be checked: \
                 {}",
                owners.problems.join("; ")
            ),
        );
    }
    if let Some(Expectation::Backend(expected)) = Expectation::of(network, interface) {
        if owner.backend != expected {
            return cause(
                Some(ErrorCode::Unsupported),
                format!(
                    "the recipe expects {expected} and its owner is {summary}: DebTune does not \
                     change the manager of an interface"
                ),
            );
        }
    }
    match owner.backend {
        NetworkBackend::Netplan | NetworkBackend::Ifupdown => {
            return cause(
                Some(ErrorCode::Unsupported),
                format!(
                    "its owner is {summary}: only systemd-networkd and NetworkManager can be \
                     written"
                ),
            );
        }
        NetworkBackend::Unknown => {
            return cause(
                Some(ErrorCode::Unsupported),
                "no manager configures it, and DebTune does not create a configuration of its \
                 own"
                .to_owned(),
            );
        }
        NetworkBackend::SystemdNetworkd | NetworkBackend::NetworkManager => {}
    }
    if owner.confidence != Some(OwnerConfidence::Confirmed) {
        return cause(
            Some(ErrorCode::Unsupported),
            format!(
                "its owner is {summary}: writing needs both its persisted configuration and the \
                 manager running"
            ),
        );
    }
    match state.links.get(name).map(|l| &l.ethernet) {
        Some(Ok(true)) => None,
        Some(Ok(false)) => cause(
            Some(ErrorCode::Unsupported),
            "it is not an Ethernet interface (Wi-Fi, VLAN, bridge, bond and others are outside \
             P3)"
            .to_owned(),
        ),
        Some(Err(e)) => cause(None, format!("its kind cannot be read: {e}")),
        None => cause(None, "it has no link information".to_owned()),
    }
}

/// Un `id` ya gestionado sigue en su interfaz: si el índice registra otra,
/// la causa, aunque la receta no declare más campos.
fn identity(cx: &Context<'_>, interface: &Interface) -> Option<Cause> {
    let (id, name) = (&interface.id, &interface.matches.name);
    let field = FieldId::network(id, NetKey::MatchName);
    let recorded = last_applied(cx, &field)?;
    if recorded.as_ref() == Some(&Value::Text(name.clone())) {
        return None;
    }
    let was = match recorded {
        Some(Value::Text(old)) => old,
        _ => "an unknown interface".to_owned(),
    };
    Some(Cause::at(
        Some(ErrorCode::Unsupported),
        Some(field),
        format!(
            "network interface {id} ({name}): the id {id} was applied to {was}: another interface \
             needs another id, and this one stops being managed"
        ),
    ))
}

/// Un fichero de configuración y su descripción; `None` si no existe.
fn read_bytes(root: &Root, path: &str) -> Result<Option<(Vec<u8>, Description)>, FsError> {
    let path = Path::new(path);
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Ok(None);
    };
    let dir = root.dir(parent.strip_prefix("/").unwrap_or(parent))?;
    Ok(dir
        .read(name)?
        .map(|(bytes, object)| (bytes, Description::from(object))))
}

/// Un fichero de configuración como texto para leerlo, y su descripción; `None` si no existe.
fn read_file(root: &Root, path: &str) -> Result<Option<(String, Description)>, FsError> {
    Ok(read_bytes(root, path)?
        .map(|(bytes, desc)| (String::from_utf8_lossy(&bytes).into_owned(), desc)))
}

fn describe(root: &Root, path: &str) -> Result<Description, FsError> {
    let path = Path::new(path);
    let parent = path.parent().unwrap_or(Path::new("/"));
    let name = path.file_name().unwrap_or_default();
    Ok(root
        .dir(parent.strip_prefix("/").unwrap_or(parent))?
        .describe(name)?
        .into())
}

/// Lo configurado de una interfaz que pasa el contexto, con su fichero (§2.7, adopción). Sin
/// `tools`, de un perfil de Netplan solo se lee lo configurado, sin las reglas que deciden si se
/// puede escribir (`other_source`).
fn configured<'a>(
    root: &Root,
    tools: Option<&dyn Tools>,
    interface: &'a Interface,
    state: &NetworkState,
    described: &mut Vec<(String, Description)>,
) -> Result<Found<'a>, Cause> {
    let name = &interface.matches.name;
    let cause = |code: Option<ErrorCode>, why: String| {
        Cause::new(
            code,
            None,
            format!("network interface {} ({name}): {why}", interface.id),
        )
    };
    let cannot_read = |path: &str, e: &FsError| {
        let denied = matches!(e.errno(), Some(Errno::EACCES | Errno::EPERM));
        if denied {
            cause(
                Some(ErrorCode::PrivilegeRequired),
                format!("{path} can only be read as root: run the plan as root"),
            )
        } else {
            cause(None, format!("{path} cannot be read: {e}"))
        }
    };
    let link = state
        .links
        .get(name)
        .ok_or_else(|| cause(None, "it has no link information".to_owned()))?;
    let backend = state
        .owners
        .interfaces
        .get(name)
        .map_or(NetworkBackend::Unknown, |o| o.backend);
    match backend {
        NetworkBackend::SystemdNetworkd => {
            let files = link.configs.networkd.as_ref();
            let Some(main_path) = files.and_then(|f| f.network_file.as_deref()) else {
                return Err(cause(
                    None,
                    "networkctl gives no .network for it".to_owned(),
                ));
            };
            let Some((bytes, main_desc)) =
                read_bytes(root, main_path).map_err(|e| cannot_read(main_path, &e))?
            else {
                return Err(cause(None, format!("{main_path} does not exist")));
            };
            let main = String::from_utf8_lossy(&bytes).into_owned();
            // El editor deja lo ajeno byte a byte: solo edita el texto exacto.
            let text = String::from_utf8(bytes).ok();
            described.push((main_path.to_owned(), main_desc.clone()));
            let mut dropins = Vec::new();
            for path in files.map(|f| f.dropins.as_slice()).unwrap_or_default() {
                let Some((text, desc)) =
                    read_file(root, path).map_err(|e| cannot_read(path, &e))?
                else {
                    return Err(cause(None, format!("its drop-in {path} does not exist")));
                };
                described.push((path.clone(), desc));
                dropins.push((path.clone(), text));
            }
            let mut configured = networkd::read(&main, &dropins, name);
            // Un `.network` que networkd usa para otra interfaz también: editarlo la cambiaría.
            let shared = state.links.iter().find(|(other, l)| {
                *other != name
                    && l.configs
                        .networkd
                        .as_ref()
                        .and_then(|f| f.network_file.as_deref())
                        == Some(main_path)
            });
            if let Some((other, _)) = shared {
                configured.problems.push(Problem::all(format!(
                    "{main_path} is also the .network of {other}"
                )));
            }
            // Uno de `/usr/lib` o `/lib` se escribe como copia con su nombre en `/etc`, que lo
            // sustituye (§2.1).
            let file_name = Path::new(main_path)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let object = format!("{NETWORKD_ETC}/{file_name}");
            let before = if object == main_path {
                main_desc
            } else {
                describe(root, &object).map_err(|e| cannot_read(&object, &e))?
            };
            Ok(Found {
                interface,
                backend,
                configured,
                text,
                mac: None,
                object,
                before,
                activation: Activation {
                    interface: name.clone(),
                    backend,
                    steps: vec![
                        "networkctl reload".to_owned(),
                        format!("networkctl reconfigure {name}"),
                    ],
                },
                reactivate: Reactivate::Networkd,
                set: Vec::new(),
                netplan: None,
            })
        }
        NetworkBackend::NetworkManager => {
            let Some(profile) = link.configs.nm.as_ref() else {
                return Err(cause(
                    None,
                    "nmcli gives no active profile for it".to_owned(),
                ));
            };
            if let Some(np) = &profile.netplan {
                return match tools {
                    Some(tools) => {
                        netplan::configured(root, tools, interface, link, profile, np, described)
                    }
                    None => netplan::read_only(root, interface, link, profile, described),
                };
            }
            let Some(path) = profile.file.as_deref() else {
                return Err(cause(
                    None,
                    "nmcli gives no file for its active profile".to_owned(),
                ));
            };
            if !path.starts_with(NM_ETC) {
                return Err(cause(
                    Some(ErrorCode::Unsupported),
                    format!(
                        "its profile is {path}: only a profile in {NM_ETC} is adopted (one in \
                         /run does not survive a reboot)"
                    ),
                ));
            }
            let Some((bytes, desc)) = read_bytes(root, path).map_err(|e| cannot_read(path, &e))?
            else {
                return Err(cause(None, format!("{path} does not exist")));
            };
            described.push((path.to_owned(), desc.clone()));
            let mac = link.mac.as_ref().ok().cloned();
            let configured = keyfile::read(&String::from_utf8_lossy(&bytes), name, mac.as_deref());
            Ok(Found {
                interface,
                backend,
                configured,
                // El editor deja lo ajeno byte a byte: solo edita el texto exacto.
                text: String::from_utf8(bytes).ok(),
                mac,
                object: path.to_owned(),
                before: desc,
                activation: Activation {
                    interface: name.clone(),
                    backend,
                    // `LoadConnections` y no `nmcli connection load`, que sale con 0 aunque NM
                    // rechace el fichero y se quede con el perfil anterior en memoria (P3-4a,
                    // `p34.f4-invalid-keeps-old` y `p34.f4-loadconnections`).
                    steps: vec![
                        format!("busctl call {NM_LOAD} as 1 {path}"),
                        // La orden que ejecuta la reactivación.
                        format!(
                            "nmcli -w 0 connection up uuid {} ifname {name}",
                            profile.uuid
                        ),
                    ],
                },
                reactivate: Reactivate::NetworkManager {
                    file: path.to_owned(),
                    uuid: profile.uuid.clone(),
                    netplan: None,
                },
                set: Vec::new(),
                netplan: None,
            })
        }
        _ => Err(cause(
            None,
            format!("internal error: {backend} passed the context"),
        )),
    }
}

fn method_text(method: Ipv4Method) -> &'static str {
    match method {
        Ipv4Method::Dhcp => "dhcp",
        Ipv4Method::Static => "static",
    }
}

fn dns_method_text(method: DnsMethod) -> &'static str {
    match method {
        DnsMethod::Inherit => "inherit",
        DnsMethod::Static => "static",
    }
}

fn prefixed(addresses: &[(Ipv4Addr, u8)]) -> Value {
    Value::List(addresses.iter().map(|(a, p)| format!("{a}/{p}")).collect())
}

/// Lo que pide la receta para cada campo declarado de una interfaz, en el orden de `NetKey`.
fn desired(interface: &Interface) -> Vec<(NetKey, Value)> {
    let mut out = vec![(
        NetKey::MatchName,
        Value::Text(interface.matches.name.clone()),
    )];
    if let Some(v4) = &interface.ipv4 {
        out.push((
            NetKey::Ipv4Method,
            Value::Text(method_text(v4.method).to_owned()),
        ));
        if let Some(a) = &v4.addresses {
            out.push((
                NetKey::Ipv4Addresses,
                Value::List(a.iter().map(ToString::to_string).collect()),
            ));
        }
        if let Some(g) = v4.gateway {
            out.push((NetKey::Ipv4Gateway, Value::Text(g.to_string())));
        }
        if let Some(d) = &v4.dhcp {
            if let Some(accept) = d.accept_default_route {
                out.push((NetKey::AcceptDefaultRoute, Value::Bool(accept)));
            }
            if let Some(use_dns) = d.use_dns {
                out.push((NetKey::UseDns, Value::Bool(use_dns)));
            }
        }
    }
    if let Some(dns) = &interface.dns {
        out.push((
            NetKey::DnsMethod,
            Value::Text(dns_method_text(dns.method).to_owned()),
        ));
        if let Some(servers) = &dns.servers {
            out.push((
                NetKey::DnsServers,
                Value::List(servers.iter().map(ToString::to_string).collect()),
            ));
        }
        if let Some(search) = &dns.search {
            out.push((
                NetKey::DnsSearch,
                Value::List(search.iter().map(|d| d.0.clone()).collect()),
            ));
        }
    }
    if let Some(routes) = &interface.routes {
        out.push((
            NetKey::Routes,
            Value::List(
                routes
                    .iter()
                    .map(|r| {
                        route_text(
                            (r.destination.network, r.destination.prefix),
                            Some(r.via.0),
                            r.metric,
                        )
                    })
                    .collect(),
            ),
        ));
    }
    out
}

/// Los destinos de un valor de `routes` (`DESTINO via …`).
fn destinations(value: &Value) -> Vec<(Ipv4Addr, u8)> {
    match value {
        Value::List(texts) => texts
            .iter()
            .filter_map(|t| t.split_whitespace().next().and_then(ipv4_prefix))
            .collect(),
        _ => Vec::new(),
    }
}

/// Lo configurado de un campo en los términos de su valor; `routes`, proyectado sobre los
/// destinos de `reference` (D15).
fn configured_value(c: &Configured, key: NetKey, reference: &Value) -> Option<Value> {
    Some(match key {
        NetKey::MatchName => return None,
        NetKey::Ipv4Method => Value::Text(method_text(c.method?).to_owned()),
        NetKey::Ipv4Addresses => prefixed(&c.addresses),
        NetKey::Ipv4Gateway => Value::Text(c.gateway?.to_string()),
        NetKey::AcceptDefaultRoute => Value::Bool(c.accept_default_route),
        NetKey::UseDns => Value::Bool(c.use_dns),
        NetKey::DnsMethod => Value::Text(
            if c.dns_servers.is_empty() {
                "inherit"
            } else {
                "static"
            }
            .to_owned(),
        ),
        NetKey::DnsServers => Value::List(c.dns_servers.iter().map(ToString::to_string).collect()),
        NetKey::DnsSearch => Value::List(c.search.clone()),
        NetKey::Routes => Value::List(c.routes_to(&destinations(reference))),
    })
}

/// Lo efectivo de un campo, si se puede leer (§2.7, «Lo efectivo»).
fn effective_value(
    state: &NetworkState,
    name: &str,
    key: NetKey,
    reference: &Value,
) -> Option<Value> {
    let effective = state.effective.as_ref().ok()?;
    let link = effective.links.get(name)?;
    let here = || effective.routes.iter().filter(move |r| r.device == name);
    Some(match key {
        NetKey::Ipv4Method => {
            let first = link.addresses.first()?;
            let dhcp = link.addresses.iter().any(|a| a.dynamic) || first.dynamic;
            Value::Text(if dhcp { "dhcp" } else { "static" }.to_owned())
        }
        NetKey::Ipv4Addresses => prefixed(
            &link
                .addresses
                .iter()
                .map(|a| (a.address, a.prefix))
                .collect::<Vec<_>>(),
        ),
        NetKey::Ipv4Gateway => Value::Text(
            here()
                .find(|r| r.destination.is_none())
                .and_then(|r| r.gateway)?
                .to_string(),
        ),
        NetKey::DnsServers => {
            Value::List(link.dns.as_ref()?.iter().map(ToString::to_string).collect())
        }
        NetKey::DnsSearch => Value::List(link.domains.clone()?),
        NetKey::Routes => {
            let wanted = destinations(reference);
            Value::List(
                wanted
                    .iter()
                    .flat_map(|d| {
                        here()
                            .filter(move |r| r.destination == Some(*d))
                            .map(|r| route_text(*d, r.gateway, r.metric))
                    })
                    .collect(),
            )
        }
        NetKey::MatchName | NetKey::AcceptDefaultRoute | NetKey::UseDns | NetKey::DnsMethod => {
            return None;
        }
    })
}

/// Por qué el DNS no se puede escribir en este sistema (D8), o `None` si se puede.
fn resolver_problem(state: &NetworkState, backend: NetworkBackend) -> Option<String> {
    let r = &state.resolver;
    match &r.resolved {
        Ok(true) => {}
        Ok(false) => return Some("systemd-resolved is not running".to_owned()),
        Err(e) => return Some(format!("whether systemd-resolved runs is unknown: {e}")),
    }
    match &r.resolv_conf {
        Ok(Some(target)) if RESOLVED_FILES.contains(&target.as_str()) => {}
        Ok(Some(target)) => {
            return Some(format!(
                "/etc/resolv.conf points to {target}, not to systemd-resolved"
            ));
        }
        Ok(None) => return Some("/etc/resolv.conf is not a link to systemd-resolved".to_owned()),
        Err(e) => return Some(e.clone()),
    }
    if backend == NetworkBackend::NetworkManager {
        match &r.nm_mode {
            Some(Ok(mode)) if mode == "systemd-resolved" => {}
            Some(Ok(mode)) => {
                return Some(format!(
                    "NetworkManager hands its DNS to {mode}, not to systemd-resolved"
                ));
            }
            Some(Err(e)) => return Some(format!("the DNS mode of NetworkManager is unknown: {e}")),
            None => return Some("the DNS mode of NetworkManager is unknown".to_owned()),
        }
    }
    None
}

fn is_dns(key: NetKey) -> bool {
    matches!(
        key,
        NetKey::UseDns | NetKey::DnsMethod | NetKey::DnsServers | NetKey::DnsSearch
    )
}

/// Los motivos de riesgo de un `set` de `key` (D14).
fn reasons(key: NetKey) -> &'static [RiskReason] {
    use RiskReason::{
        ActiveManagementInterfaceWillChange as Access, DefaultRouteWillChange as Route,
        SystemDnsWillChange as Dns,
    };
    match key {
        NetKey::Ipv4Method => &[Access, Route, Dns],
        NetKey::Ipv4Gateway | NetKey::AcceptDefaultRoute => &[Access, Route],
        NetKey::Ipv4Addresses | NetKey::Routes => &[Access],
        NetKey::UseDns | NetKey::DnsMethod | NetKey::DnsServers | NetKey::DnsSearch => &[Dns],
        NetKey::MatchName => &[],
    }
}

/// Lo gestionado de red para `status` (03, `managed` y `drift`).
pub(super) struct NetworkStatus {
    pub managed: Vec<ManagedEntry>,
    pub drift: Vec<DriftEntry>,
    pub warnings: Vec<String>,
}

/// Cada campo de red del índice, en su orden, y su deriva: lo configurado frente a lo último
/// aplicado, con el mismo criterio y las mismas comprobaciones que el plan (`changes_of`). Cada
/// interfaz se lee como en Networking (`view`): sin campos y sin las herramientas de un perfil de
/// Netplan, cuyo YAML no se coteja y un aviso lo dice. Lo que no se puede leer o comparar es
/// deriva con el actual desconocido y el motivo en los avisos, como un campo de sistema
/// (`drifted`). Sin campos de red no se pregunta nada a la red.
pub(super) fn status(
    root: &Root,
    effects: &dyn Effects,
    index: &Managed,
    desired_recipe: Option<&Recipe>,
) -> NetworkStatus {
    let mut out = NetworkStatus {
        managed: Vec::new(),
        drift: Vec::new(),
        warnings: Vec::new(),
    };
    let mut by_id: BTreeMap<String, Vec<(NetKey, FieldId, &ManagedField)>> = BTreeMap::new();
    for (path, m) in &index.fields {
        let Some(FieldId::Network { id, key }) = FieldId::parse(path) else {
            continue;
        };
        let field = FieldId::network(&id, key);
        out.managed.push(ManagedEntry {
            field: field.clone(),
            value: m.value.clone(),
            transaction_id: m.transaction_id.to_string(),
        });
        by_id.entry(id).or_default().push((key, field, m));
    }
    if by_id.is_empty() {
        return out;
    }
    let state = effects.network();
    let declared = desired_recipe
        .and_then(|r| r.network.as_ref())
        .and_then(|n| n.interfaces.as_deref())
        .unwrap_or_default();
    for (id, fields) in &by_id {
        let recipe_interface = declared.iter().find(|i| i.id == *id);
        // El nombre que la ata: el último `match.name` aplicado o, si el índice no lo tiene, el de
        // la receta del sistema para ese `id`, como en el plan. Uno desconocido (una transacción
        // `unknown`) no se sustituye: la identidad no se sabe.
        let applied_name = fields
            .iter()
            .find(|(key, _, _)| *key == NetKey::MatchName)
            .map(|(_, _, m)| &m.value);
        let name = match applied_name {
            Some(Some(Value::Text(name))) => Some(name.clone()),
            Some(_) => None,
            None => recipe_interface.map(|i| i.matches.name.clone()),
        };
        // Lo deseado sirve para leer esta interfaz (los destinos de `routes`, lo que corre) solo si
        // la receta ata el `id` a ella: atarlo a otra es un cambio de identidad, que el plan
        // bloquea antes de comparar nada.
        let same_interface =
            recipe_interface.is_some_and(|i| name.as_deref() == Some(i.matches.name.as_str()));
        let interface = name.as_ref().map(|name| Interface {
            id: id.clone(),
            matches: Match { name: name.clone() },
            backend: None,
            ipv4: None,
            dns: None,
            routes: None,
        });
        let read = match (&state, &interface) {
            (Err(e), _) => Err(format!("the network interfaces cannot be listed: {e}")),
            (Ok(_), None) => Err("the name of its interface is not known".to_owned()),
            (Ok(state), Some(interface)) => match context(&Network::default(), interface, state) {
                Some(cause) => Err(cause.message),
                None => {
                    configured(root, None, interface, state, &mut Vec::new()).map_err(|c| c.message)
                }
            },
        };
        let netplan = match (&state, &name) {
            (Ok(state), Some(name)) => state
                .links
                .get(name)
                .and_then(|l| l.configs.nm.as_ref())
                .is_some_and(|p| p.netplan.is_some()),
            _ => false,
        };
        match &read {
            Err(why) => out.warnings.push(format!(
                "the current values of network.interfaces.{id} cannot be read: {why}"
            )),
            // Sin las herramientas de un perfil de Netplan no se coteja su YAML con el perfil que
            // NetworkManager tiene cargado (como en Networking): se dice qué se compara.
            Ok(f) if netplan => out.warnings.push(format!(
                "network.interfaces.{id}: its profile is kept by Netplan, so status compares the \
                 one NetworkManager has loaded ({}); a change made to its YAML in /etc/netplan \
                 shows once NetworkManager loads it, and debtune plan checks the YAML",
                f.object
            )),
            Ok(_) => {}
        }
        let wanted = recipe_interface.map(desired).unwrap_or_default();
        for (key, field, m) in fields {
            if *key == NetKey::MatchName {
                continue;
            }
            let desired = wanted
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.clone());
            // Lo que el plan no puede adoptar tampoco se puede comparar: desconocido, con el
            // motivo.
            let here = desired.as_ref().filter(|_| same_interface);
            let problem = read
                .as_ref()
                .ok()
                .and_then(|f| unreadable(&f.configured, *key, m.value.as_ref(), here));
            if let Some(why) = &problem {
                out.warnings.push(format!(
                    "the current value of {field} cannot be read: {why}"
                ));
            }
            // Como en el plan: lo configurado en los términos de lo último aplicado.
            let current = match (&m.value, &read, &problem) {
                (Some(last), Ok(f), None) => configured_value(&f.configured, *key, last),
                _ => None,
            };
            let drifted = match (&m.value, &read, &problem) {
                (Some(last), Ok(_), None) => current.as_ref() != Some(last),
                _ => true,
            };
            if !drifted {
                continue;
            }
            // Lo que corre en los términos de lo deseado, como en el plan; sin receta, de lo
            // último aplicado.
            let none = Value::List(Vec::new());
            let reference = here.or(m.value.as_ref()).unwrap_or(&none);
            out.drift.push(DriftEntry {
                field: field.clone(),
                current_effective: match (&state, &name) {
                    (Ok(state), Some(name)) => effective_value(state, name, *key, reference),
                    _ => None,
                },
                desired,
                last_applied: m.value.clone(),
                current,
            });
        }
    }
    out
}

/// Por qué lo configurado de un campo no se puede comparar con lo último aplicado, con las
/// comprobaciones del plan (`changes_of`): un `Problem` de su lectura o, en `routes`, una ruta a
/// un destino aplicado o deseado con opciones que la receta no gestiona.
fn unreadable(
    c: &Configured,
    key: NetKey,
    last: Option<&Value>,
    desired: Option<&Value>,
) -> Option<String> {
    if let Some(problem) = c.problem(key) {
        return Some(problem.message.clone());
    }
    if key != NetKey::Routes {
        return None;
    }
    let mut managed = desired.map(destinations).unwrap_or_default();
    managed.extend(last.map(destinations).unwrap_or_default());
    c.routes
        .iter()
        .find(|r| r.extra && managed.contains(&r.destination))
        .map(|r| {
            format!(
                "the route to {}/{} has options the recipe does not manage (table, scope, type…)",
                r.destination.0, r.destination.1
            )
        })
}

/// El último aplicado de un campo: `None` si no está gestionado; `Some(None)` si se desconoce.
fn last_applied(cx: &Context<'_>, field: &FieldId) -> Option<Option<Value>> {
    cx.index?.fields.get(&field.path()).map(|f| f.value.clone())
}

/// Los cambios de una interfaz que pasa el contexto, su deriva y, con algún `set`, sus
/// verificaciones, su reactivación y sus motivos de riesgo. Su fichero va después (`effect_of`).
fn changes_of(cx: &Context<'_>, f: &mut Found<'_>, state: &NetworkState, out: &mut NetworkPlan) {
    let interface = f.interface;
    let (id, name) = (&interface.id, &interface.matches.name);
    let cause = |code: ErrorCode, field: &FieldId, why: String| {
        Cause::at(
            Some(code),
            Some(field.clone()),
            format!("network interface {id} ({name}): {why}"),
        )
    };
    let identity = FieldId::network(id, NetKey::MatchName);
    let recorded = last_applied(cx, &identity);
    let wanted = desired(interface);
    // Con `dhcp` o sin `ipv4`, `via` se comprueba contra lo efectivo (§2.7).
    let static_ = interface
        .ipv4
        .as_ref()
        .is_some_and(|v| v.method == Ipv4Method::Static);
    if let (Some(routes), false) = (&interface.routes, static_) {
        let field = FieldId::network(id, NetKey::Routes);
        let effective = match &state.effective {
            Ok(effective) => effective,
            Err(e) => {
                out.causes.push(Cause::at(
                    None,
                    Some(field),
                    format!(
                        "network interface {id} ({name}): the gateways of its routes cannot be \
                         checked against its current network: {e}"
                    ),
                ));
                return;
            }
        };
        let networks: Vec<HostAddress> = effective
            .links
            .get(name)
            .map(|l| {
                l.addresses
                    .iter()
                    .map(|a| HostAddress {
                        address: a.address,
                        prefix: a.prefix,
                    })
                    .collect()
            })
            .unwrap_or_default();
        for route in routes {
            let via = route.via.0;
            if !networks.iter().any(|n| n.has_neighbour(via)) {
                out.causes.push(cause(
                    ErrorCode::InvalidRecipe,
                    &field,
                    format!(
                        "{via} is not a neighbour in a network it has now, so the route to {} \
                         cannot go through it",
                        route.destination
                    ),
                ));
            }
        }
        out.warnings.push(format!(
            "network interface {id} ({name}): its routes go through gateways in the network of the \
             address it has now; another DHCP lease can leave them out"
        ));
    }
    let mut changes = Vec::new();
    for (key, want) in &wanted {
        if *key == NetKey::MatchName {
            continue;
        }
        let field = FieldId::network(id, *key);
        if let Some(problem) = f.configured.problem(*key) {
            out.causes.push(cause(
                ErrorCode::Unsupported,
                &field,
                format!("{} cannot be adopted: {}", key, problem.message),
            ));
            continue;
        }
        // Con `static`, la receta no puede declarar `dhcp.accept_default_route` para quitar el
        // `never-default=true` por el que NetworkManager no usaría la pasarela escrita.
        if *key == NetKey::Ipv4Gateway
            && f.backend == NetworkBackend::NetworkManager
            && !f.configured.accept_default_route
        {
            out.causes.push(cause(
                ErrorCode::Unsupported,
                &field,
                format!(
                    "{key} cannot be written: [ipv4] never-default=true makes NetworkManager \
                     ignore gateway=; remove it by hand"
                ),
            ));
            continue;
        }
        let last = last_applied(cx, &field);
        // Una ruta con opciones que la receta no gestiona (tabla, ámbito, `routeN_options`) a un
        // destino declarado o gestionado no se puede conservar.
        if *key == NetKey::Routes {
            let mut managed = destinations(want);
            if let Some(Some(l)) = &last {
                managed.extend(destinations(l));
            }
            let extra = f
                .configured
                .routes
                .iter()
                .find(|r| r.extra && managed.contains(&r.destination));
            if let Some(r) = extra {
                out.causes.push(cause(
                    ErrorCode::Unsupported,
                    &field,
                    format!(
                        "routes cannot be adopted: the route to {}/{} has options the recipe \
                         does not manage (table, scope, type…)",
                        r.destination.0, r.destination.1
                    ),
                ));
                continue;
            }
        }
        let current = configured_value(&f.configured, *key, want);
        // Lo que la sección de la TUI tomó de lo configurado tiene que seguir siéndolo en esta
        // lectura: si otro escritor lo cambió entre las dos, escribirlo repondría lo de antes
        // (plan de P3, §2.11).
        let completed = cx.completed.get(id);
        if let Some(why) = changed_since_read(completed, &f.configured, *key, want, &current) {
            out.causes.push(cause(ErrorCode::PlanStale, &field, why));
            continue;
        }
        let effective = effective_value(state, name, *key, want);
        // Deriva: lo configurado frente a lo último aplicado (no lo efectivo: una concesión DHCP
        // cambia sin que nadie toque la configuración).
        let drifted = match &last {
            Some(Some(last)) => configured_value(&f.configured, *key, last).as_ref() != Some(last),
            Some(None) => true,
            None => false,
        };
        if drifted {
            let applied = last.clone().flatten();
            out.drift.push(DriftEntry {
                field: field.clone(),
                desired: Some(want.clone()),
                current: applied
                    .as_ref()
                    .and_then(|l| configured_value(&f.configured, *key, l)),
                last_applied: applied,
                current_effective: effective.clone(),
            });
            // En la TUI, la deriva de `routes` se decide destino a destino, y cada uno que deriva
            // según esta lectura tiene que estar decidido (decisión 4): uno que derivó después de
            // Review no se sobrescribe sin decirlo.
            let unresolved = if *key == NetKey::Routes && cx.keep_managed {
                undecided_routes(&f.configured, last.as_ref(), completed)
            } else if cx.resolve_drift.contains(&field) {
                None
            } else {
                Some(format!(
                    "{key} was changed outside DebTune since it was last applied; resolve it with \
                     --resolve-drift {field}"
                ))
            };
            if let Some(why) = unresolved {
                out.causes
                    .push(cause(ErrorCode::DriftConflict, &field, why));
                continue;
            }
        }
        let differs = current.as_ref() != Some(want);
        if differs && is_dns(*key) {
            if let Some(why) = resolver_problem(state, f.backend) {
                out.causes.push(cause(
                    ErrorCode::Unsupported,
                    &field,
                    format!("{key} is read_only here: {why} (D8)"),
                ));
                continue;
            }
        }
        // `adopt` también si una lista de `routes` deja destinos: su ruta queda y deja de
        // gestionarse (D15).
        let narrowed = *key == NetKey::Routes && matches!(&last, Some(Some(l)) if l != want);
        let kind = if differs {
            ChangeKind::Set
        } else if drifted || (cx.index.is_some() && last.is_none()) || narrowed {
            ChangeKind::Adopt
        } else {
            continue;
        };
        if kind == ChangeKind::Set {
            f.set.push(*key);
        }
        changes.push(ChangeEntry {
            id: field,
            kind,
            before: current.clone(),
            before_effective: effective,
            after: match kind {
                ChangeKind::Adopt => current,
                _ => Some(want.clone()),
            },
            owned_files: vec![f.object.clone()],
            reversibility: Reversibility::Conditional,
        });
    }
    if cx.keep_managed {
        unmanaged_by_method(cx, f, state, &mut changes, out);
        if let Some(gone) = removed(f) {
            out.warnings.push(format!(
                "network interface {id} ({name}): the editor removes {gone} from its configuration"
            ));
        }
    }
    if changes.is_empty() {
        return;
    }
    // La primera vez que se gestiona algo de este `id`, se registra su interfaz.
    if recorded.is_none() && cx.index.is_some() {
        out.changes.push(ChangeEntry {
            id: identity,
            kind: ChangeKind::Adopt,
            before: None,
            before_effective: None,
            after: Some(Value::Text(name.clone())),
            owned_files: Vec::new(),
            reversibility: Reversibility::Reversible,
        });
    }
    out.changes.extend(changes);
    if f.set.is_empty() {
        return;
    }
    for v in verifications(f, state) {
        if !out.verification.contains(&v) {
            out.verification.push(v);
        }
    }
    out.activation.push(f.activation.clone());
    for key in &f.set {
        for reason in reasons(*key) {
            if !out.reasons.contains(reason) {
                out.reasons.push(*reason);
            }
        }
    }
}

/// Las entradas de `value`, una lista de `routes`, que van a `d`.
fn routes_of(value: &Value, d: (Ipv4Addr, u8)) -> Vec<String> {
    match value {
        Value::List(texts) => texts
            .iter()
            .filter(|t| t.split_whitespace().next().and_then(ipv4_prefix) == Some(d))
            .cloned()
            .collect(),
        _ => Vec::new(),
    }
}

/// Si lo que la sección de la TUI tomó de lo configurado (`completed`) ya no lo es en esta lectura
/// (plan de P3, §2.11): por qué. En `routes`, destino a destino, con lo configurado proyectado
/// sobre cada uno; así adoptar A mientras se escribe B sigue siendo válido.
fn changed_since_read(
    completed: Option<&complete::Completed>,
    c: &Configured,
    key: NetKey,
    want: &Value,
    current: &Option<Value>,
) -> Option<String> {
    let completed = completed?;
    if key == NetKey::Routes {
        let changed: Vec<String> = completed
            .configured_routes
            .iter()
            .filter(|d| c.routes_to(&[**d]) != routes_of(want, **d))
            .map(|(a, p)| format!("{a}/{p}"))
            .collect();
        return (!changed.is_empty()).then(|| {
            format!(
                "the route to {} changed in its configuration while the plan was computed: review \
                 the plan again",
                changed.join(", ")
            )
        });
    }
    (completed.configured.contains(&key) && current.as_ref() != Some(want)).then(|| {
        format!(
            "{key} changed in its configuration while the plan was computed: review the plan again"
        )
    })
}

/// Con `keep_managed`, los destinos de `routes` que derivan según esta lectura (lo configurado
/// frente a lo último aplicado, destino a destino) y no se decidieron en Review (decisión 4): por
/// qué bloquean. `None` si no queda ninguno.
fn undecided_routes(
    c: &Configured,
    last: Option<&Option<Value>>,
    completed: Option<&complete::Completed>,
) -> Option<String> {
    let decided: &[(Ipv4Addr, u8)] = completed.map_or(&[], |x| x.decided_routes.as_slice());
    let Some(Some(last)) = last else {
        return Some(
            "routes were changed outside DebTune and their last applied value is unknown: apply a \
             recipe that declares them with debtune apply"
                .to_owned(),
        );
    };
    let undecided: Vec<String> = destinations(last)
        .into_iter()
        .filter(|d| c.routes_to(&[*d]) != routes_of(last, *d) && !decided.contains(d))
        .map(|(a, p)| format!("{a}/{p}"))
        .collect();
    (!undecided.is_empty()).then(|| {
        format!(
            "the routes to {} were changed outside DebTune since they were last applied: adopt or \
             overwrite each one",
            undecided.join(", ")
        )
    })
}

/// Las hojas que prohíbe el método que declara `interface`, con ese método.
fn prohibited(interface: &Interface) -> Vec<(NetKey, &'static str)> {
    let mut out = Vec::new();
    if let Some(v4) = &interface.ipv4 {
        let (keys, why) = match v4.method {
            Ipv4Method::Dhcp => (
                [NetKey::Ipv4Addresses, NetKey::Ipv4Gateway],
                "ipv4.method dhcp",
            ),
            Ipv4Method::Static => (
                [NetKey::AcceptDefaultRoute, NetKey::UseDns],
                "ipv4.method static",
            ),
        };
        out.extend(keys.map(|k| (k, why)));
    }
    if interface
        .dns
        .as_ref()
        .is_some_and(|d| d.method == DnsMethod::Inherit)
    {
        out.push((NetKey::DnsServers, "dns.method inherit"));
    }
    out
}

/// Con `keep_managed`, las hojas gestionadas de una interfaz declarada que su método prohíbe dejan
/// de gestionarse (plan de P3, §2.11, decisión 2), decidido con lo configurado ya leído:
/// una que no se lee bloquea, y una con deriva bloquea hasta resolverla, solo sobrescribiendo,
/// porque el método no deja adoptarla.
fn unmanaged_by_method(
    cx: &Context<'_>,
    f: &Found<'_>,
    state: &NetworkState,
    changes: &mut Vec<ChangeEntry>,
    out: &mut NetworkPlan,
) {
    let (id, name) = (&f.interface.id, &f.interface.matches.name);
    let none = Value::List(Vec::new());
    for (key, method) in prohibited(f.interface) {
        let field = FieldId::network(id, key);
        let Some(last) = last_applied(cx, &field) else {
            continue;
        };
        let cause = |code: ErrorCode, why: String| {
            Cause::at(
                Some(code),
                Some(field.clone()),
                format!("network interface {id} ({name}): {why}"),
            )
        };
        if let Some(problem) = f.configured.problem(key) {
            out.causes.push(cause(
                ErrorCode::Unsupported,
                format!(
                    "{key} stops being managed with {method}, but its configuration cannot be \
                     read: {}",
                    problem.message
                ),
            ));
            continue;
        }
        let current = configured_value(&f.configured, key, &none);
        if last.is_none() || current != last {
            out.drift.push(DriftEntry {
                field: field.clone(),
                desired: None,
                last_applied: last.clone(),
                current,
                current_effective: effective_value(state, name, key, &none),
            });
            if !cx.resolve_drift.contains(&field) {
                out.causes.push(cause(
                    ErrorCode::DriftConflict,
                    format!(
                        "{key} was changed outside DebTune since it was last applied, and {method} \
                         stops managing it: overwrite it to go on"
                    ),
                ));
                continue;
            }
        }
        changes.push(ChangeEntry {
            id: field,
            kind: ChangeKind::Unmanage,
            before: last,
            before_effective: None,
            after: None,
            owned_files: Vec::new(),
            reversibility: Reversibility::Reversible,
        });
    }
}

/// Lo configurado que quita el editor con los `set` de `f` (plan de P3, §2.11, decisión 2), como
/// lo hacen `edit` y `keyfile_edit`: pasar a `dhcp` quita las direcciones IPv4, y con
/// NetworkManager también la pasarela (`dropped_gateway`); pasar a `inherit` quita los DNS.
fn removed(f: &Found<'_>) -> Option<String> {
    let c = &f.configured;
    let mut gone = Vec::new();
    let to_dhcp = f
        .interface
        .ipv4
        .as_ref()
        .is_some_and(|v| v.method == Ipv4Method::Dhcp);
    if f.set.contains(&NetKey::Ipv4Method) && to_dhcp {
        if !c.addresses.is_empty() {
            let shown: Vec<String> = c
                .addresses
                .iter()
                .map(|(a, p)| format!("{a}/{p}"))
                .collect();
            gone.push(format!("its addresses {}", shown.join(", ")));
        }
        if let Some(g) = dropped_gateway(c, Some(f.interface), f.backend) {
            gone.push(format!("its gateway {g}"));
        }
    }
    let to_inherit = f
        .interface
        .dns
        .as_ref()
        .is_some_and(|d| d.method == DnsMethod::Inherit);
    if f.set.contains(&NetKey::DnsMethod) && to_inherit && !c.dns_servers.is_empty() {
        let shown: Vec<String> = c.dns_servers.iter().map(ToString::to_string).collect();
        gone.push(format!("its DNS servers {}", shown.join(", ")));
    }
    (!gone.is_empty()).then(|| gone.join(" and "))
}

/// Lo que se pasa al editor. Con `keep_managed`, `routes` solo con los destinos cuyo valor cambia:
/// el editor deja byte a byte los demás, también uno adoptado (DA-03; plan de P3, §2.11).
fn to_write(cx: &Context<'_>, c: &Configured, wanted: &[(NetKey, Value)]) -> Vec<(NetKey, Value)> {
    wanted
        .iter()
        .map(|(key, value)| match (key, value) {
            (NetKey::Routes, Value::List(items)) if cx.keep_managed => (
                *key,
                Value::List(
                    items
                        .iter()
                        .filter(|t| {
                            let d = destinations(&Value::List(vec![(*t).clone()]));
                            c.routes_to(&d) != vec![(*t).clone()]
                        })
                        .cloned()
                        .collect(),
                ),
            ),
            _ => (*key, value.clone()),
        })
        .collect()
}

/// El fichero de una interfaz con algún `set` (§2.8, §2.9): el `.network` o el keyfile editado,
/// que `apply` prepara, o, si no se puede editar, solo mostrado y sin `after`: el fichero de una
/// interfaz con alguna causa, que editado sin ese campo no sería el pedido.
fn effect_of(cx: &Context<'_>, f: &Found<'_>, state: &NetworkState, out: &mut NetworkPlan) {
    if f.set.is_empty() {
        return;
    }
    let (id, name) = (&f.interface.id, &f.interface.matches.name);
    // Con un perfil de Netplan, también su YAML, que es lo que persiste (plan de P3, §2.10).
    let mut shown = vec![EffectEntry {
        object: f.object.clone(),
        before: f.before.clone(),
        after: None,
    }];
    if let Some(np) = &f.netplan {
        shown.push(EffectEntry {
            object: np.yaml.clone(),
            before: np.yaml_before.clone(),
            after: None,
        });
    }
    let caused = out
        .causes
        .iter()
        .any(|c| matches!(&c.field, Some(FieldId::Network { id: of, .. }) if of == id));
    let mount = || shown.iter().find_map(|e| mounted(cx, &e.object));
    if caused {
        out.effects.extend(shown);
    } else if let Some((code, why)) = mount() {
        out.causes.push(Cause::new(
            code,
            None,
            format!("network interface {id} ({name}): {why}"),
        ));
        out.effects.extend(shown);
    } else {
        let wanted = desired(f.interface);
        let editing = to_write(cx, &f.configured, &wanted);
        match written(cx.root, cx.effects.tools(), f, &wanted, &editing, state).and_then(
            |(effects, after, warning)| {
                if let Some(why) = unhanded_dns(f, &after) {
                    return Err((Some(ErrorCode::Unsupported), why));
                }
                let withheld = withheld_dns(f, &after, state);
                let mut target = target(f, &after, state).map_err(|why| (None, why))?;
                // Un perfil de Netplan suelto se adoptó con un aviso: `APPLY` vuelve a mirar que su
                // interfaz siga siendo la única Ethernet (plan de P3, §2.10, regla 6).
                if let (
                    Some(_),
                    Some(Reactivate::NetworkManager {
                        netplan: Some(n), ..
                    }),
                ) = (&warning, target.record.reactivate.as_mut())
                {
                    n.unbound = true;
                }
                Ok((effects, target, warning, withheld))
            },
        ) {
            Ok((effects, target, warning, withheld)) => {
                for effect in effects {
                    out.planned.push(effect);
                    out.owners.push(FieldId::network(id, NetKey::MatchName));
                }
                out.targets.push(target);
                out.warnings.extend(warning);
                out.warnings
                    .extend(withheld.map(|why| format!("network interface {id} ({name}): {why}")));
            }
            Err((code, why)) => {
                out.causes.push(Cause::new(
                    code,
                    None,
                    format!("network interface {id} ({name}): {why}"),
                ));
                out.effects.extend(shown);
            }
        }
    }
}

/// NetworkManager no entrega a systemd-resolved los servidores DNS de un perfil con
/// `never-default=true` y sin dominios, de búsqueda ni de encaminamiento (VMs `rpi` y `nm`, 1.52.1,
/// 3-12-2026): un cambio de DNS que deja así el perfil editado (`after`) no se usaría.
fn unhanded_dns(f: &Found<'_>, after: &Configured) -> Option<String> {
    (f.backend == NetworkBackend::NetworkManager
        && f.set.iter().any(|k| is_dns(*k))
        && !after.accept_default_route
        && !after.dns_servers.is_empty()
        && after.search.is_empty()
        && after.routing_domains.is_empty())
    .then(|| {
        "NetworkManager does not hand the DNS servers of a profile with never-default=true and \
         no DNS domains, search or routing, to systemd-resolved: they would not be used; declare \
         dns.search, or let it take the default route"
            .to_owned()
    })
}

/// Lo mismo sin cambiar el DNS (VMs `rpi` y `nm`, 1.52.1; la `eth0` de la Pi, 3-12-2026): un plan
/// que deja así un perfil que no lo estaba le quita al enlace el DNS que entregaba a resolved,
/// también el de DHCP. `VERIFY` no lo ve, porque nada del DNS cambia: se avisa. Solo si se lo
/// entrega: con otro resolver, el plan no le quita nada.
fn withheld_dns(f: &Found<'_>, after: &Configured, state: &NetworkState) -> Option<&'static str> {
    let withholds = |c: &Configured| {
        !c.accept_default_route && c.search.is_empty() && c.routing_domains.is_empty()
    };
    let has_dns =
        !after.dns_servers.is_empty() || after.method == Some(Ipv4Method::Dhcp) && after.use_dns;
    (f.backend == NetworkBackend::NetworkManager
        && resolver_problem(state, f.backend).is_none()
        && withholds(after)
        && !withholds(&f.configured)
        && has_dns)
        .then_some(
            "with never-default=true and no DNS domains, search or routing, NetworkManager hands \
             no DNS of this link to systemd-resolved, also none from DHCP: the link is left \
             without DNS; declare dns.search to keep it",
        )
}

/// Si `object` no se puede sustituir con `rename` porque es la raíz de un montaje (como en P2,
/// `check_mounts`), con su código; o si no se puede saber.
fn mounted(cx: &Context<'_>, object: &str) -> Option<(Option<ErrorCode>, String)> {
    match cx
        .mounts
        .is_root(cx.root, Path::new(object.trim_start_matches('/')))
    {
        Ok(false) => None,
        Ok(true) => Some((
            Some(ErrorCode::Unsupported),
            format!(
                "{object} is a mount point (as in a container): it cannot be replaced with rename"
            ),
        )),
        Err(e) => Some((
            None,
            format!("whether {object} is a mount point cannot be read: {e}"),
        )),
    }
}

/// La interfaz de `f` para `ARM`, `APPLY` y `VERIFY` (§2.8), con lo que deja su `.network`
/// editado (`after`): su tanda (primero las que pierden su fuente de ruta por defecto), lo efectivo de antes y lo que se espera después.
///
fn target(
    f: &Found<'_>,
    after: &Configured,
    state: &NetworkState,
) -> Result<NetworkTarget, String> {
    let name = &f.interface.matches.name;
    let effective = state.effective.as_ref().map_err(|e| {
        format!("what runs on it cannot be read, so its rollback could not be verified: {e}")
    })?;
    let declared: Vec<(Ipv4Addr, u8)> = f
        .interface
        .routes
        .iter()
        .flatten()
        .map(|r| (r.destination.network, r.destination.prefix))
        .collect();
    let destinations: Vec<Destination> = declared
        .iter()
        .map(|(address, prefix)| Destination {
            address: *address,
            prefix: *prefix,
        })
        .collect();
    let had = source_after(&f.configured, None, f.backend).is_some()
        || running_default(effective, name).is_some();
    let keeps = source_after(&f.configured, Some(f.interface), f.backend).is_some();
    let dhcp = after.method == Some(Ipv4Method::Dhcp);
    let expected = Expected {
        checks: verifications(f, state)
            .into_iter()
            .filter(|v| *v != Verification::ManagementConnection)
            .collect(),
        addresses: if dhcp {
            ExpectedAddresses::Dynamic
        } else {
            ExpectedAddresses::Static(after.addresses.clone())
        },
        default_route: match after.gateway {
            Some(g) => ExpectedDefault::Via(g),
            None if after.other_default_route => ExpectedDefault::Unchecked,
            None if dhcp && after.accept_default_route => ExpectedDefault::Dhcp,
            None => ExpectedDefault::Absent,
        },
        routes: declared
            .iter()
            .flat_map(|d| after.routes.iter().filter(move |r| r.destination == *d))
            .map(|r| RouteRecord {
                destination: Destination {
                    address: r.destination.0,
                    prefix: r.destination.1,
                },
                gateway: r.via,
                metric: r.metric,
            })
            .collect(),
        dns: after.dns_servers.clone(),
        // NetworkManager no entrega a resolved los dominios de búsqueda de un enlace sin
        // servidores DNS (P3-4b, `p34b.dns-search-without-servers`): sin servidores propios no se
        // esperan. Con DHCP y `use_dns`, los servidores pueden no llegar: tampoco.
        domains: if f.backend == NetworkBackend::NetworkManager && after.dns_servers.is_empty() {
            Vec::new()
        } else {
            after.search.clone()
        },
        exact_dns: !(dhcp && after.use_dns),
    };
    Ok(NetworkTarget {
        record: InterfaceRecord {
            id: f.interface.id.clone(),
            name: name.clone(),
            batch: if had && !keeps {
                Batch::LosesDefault
            } else {
                Batch::Other
            },
            before: link_record(effective, name, &destinations),
            destinations,
            reactivate: Some(f.reactivate.clone()),
        },
        expected,
        remote: f
            .set
            .iter()
            .any(|k| reasons(*k).contains(&RiskReason::ActiveManagementInterfaceWillChange)),
    })
}

/// El `.network` de una interfaz de networkd con sus `set` escritos (§2.8, «Editor»), como efecto
/// con su contenido y su «después», con lo que se lee de él; o por qué no se puede escribir. Lo
/// leído del resultado tiene que dar, en cada campo declarado, lo deseado si cambia y lo que había
/// si no. Un perfil de Netplan da dos efectos, su perfil de `/run` y su YAML, y quizá un aviso
/// (plan de P3, §2.10).
fn written(
    root: &Root,
    tools: &dyn Tools,
    f: &Found<'_>,
    wanted: &[(NetKey, Value)],
    editing: &[(NetKey, Value)],
    state: &NetworkState,
) -> Result<(Vec<PlannedEffect>, Configured, Option<String>), Refused> {
    let Some(text) = &f.text else {
        let what = if f.backend == NetworkBackend::NetworkManager {
            "keyfile"
        } else {
            ".network"
        };
        return Err((
            None,
            format!(
                "its {what} is not UTF-8 text, so it cannot be edited keeping the rest as it is"
            ),
        ));
    };
    let name = &f.interface.matches.name;
    if let Some(np) = &f.netplan {
        let new = keyfile_edit::edit(text, editing, &f.set, f.configured.gateway);
        let read = keyfile::read_netplan(&new);
        reproduces(&f.configured, &read, wanted, &f.set).map_err(|why| (None, why))?;
        let (effects, warning) = netplan::written(tools, f, np, &new, state)?;
        return Ok((effects, read, warning));
    }
    let (new, read) = if f.backend == NetworkBackend::NetworkManager {
        let new = keyfile_edit::edit(text, editing, &f.set, f.configured.gateway);
        let read = keyfile::read(&new, name, f.mac.as_deref());
        (new, read)
    } else {
        let new = edit::edit(text, editing, &f.set).map_err(|why| (None, why))?;
        let read = networkd::read(&new, &[], name);
        (new, read)
    };
    reproduces(&f.configured, &read, wanted, &f.set).map_err(|why| (None, why))?;
    let content = new.into_bytes();
    // Uno que se sustituye conserva su modo, dueño y grupo; la copia de uno de `/usr/lib` es
    // nueva (§2.1).
    let meta = match &f.before {
        Description::File { mode, uid, gid, .. } => Meta {
            mode: *mode,
            uid: *uid,
            gid: *gid,
        },
        _ => root.new_file_meta(0o644),
    };
    Ok((
        vec![PlannedEffect {
            object: f.object.clone(),
            before: f.before.clone(),
            after: Some(file_after(&content, meta)),
            content: Some(content),
            extra: 0,
            builds: Vec::new(),
            netplan: None,
        }],
        read,
        None,
    ))
}

/// Si lo leído del `.network` editado (`after`) da, en cada campo declarado, lo deseado si está en
/// `set` y lo que había (`before`) si no (§2.8). Lo que ya no se podía adoptar tiene su causa.
fn reproduces(
    before: &Configured,
    after: &Configured,
    wanted: &[(NetKey, Value)],
    set: &[NetKey],
) -> Result<(), String> {
    for (key, want) in wanted {
        if *key == NetKey::MatchName || before.problem(*key).is_some() {
            continue;
        }
        if let Some(p) = after.problem(*key) {
            return Err(format!(
                "the editor does not reproduce what is asked for {key}: the edited file has \
                 \"{}\" (internal error)",
                p.message
            ));
        }
        let expected = if set.contains(key) {
            Some(want.clone())
        } else {
            configured_value(before, *key, want)
        };
        let got = configured_value(after, *key, want);
        if got != expected {
            return Err(format!(
                "the editor does not reproduce what is asked for {key}: the edited file gives \
                 {} (internal error)",
                got.as_ref()
                    .map_or_else(|| "nothing".to_owned(), describe_value)
            ));
        }
    }
    Ok(())
}

fn describe_value(value: &Value) -> String {
    match value {
        Value::Text(t) => t.clone(),
        Value::List(items) => format!("[{}]", items.join(", ")),
        Value::Bool(b) => b.to_string(),
    }
}

/// Las verificaciones de lo que cambia en una interfaz (§2.8, D16).
fn verifications(f: &Found<'_>, state: &NetworkState) -> Vec<Verification> {
    let any = |keys: &[NetKey]| keys.iter().any(|k| f.set.contains(k));
    let mut out = Vec::new();
    if any(&[NetKey::Ipv4Method, NetKey::Ipv4Addresses]) {
        out.push(Verification::ConfiguredAddress);
    }
    if any(&[
        NetKey::Ipv4Method,
        NetKey::Ipv4Gateway,
        NetKey::AcceptDefaultRoute,
        NetKey::Routes,
    ]) {
        out.push(Verification::ConfiguredRoutes);
    }
    // El DNS solo cambia con resolved (D8); con él, el método cambia también los DNS que aporta
    // DHCP al enlace. Sin él no hay DNS por enlace que verificar.
    let resolved = resolver_problem(state, f.backend).is_none();
    if any(&[
        NetKey::UseDns,
        NetKey::DnsMethod,
        NetKey::DnsServers,
        NetKey::DnsSearch,
    ]) || (resolved && any(&[NetKey::Ipv4Method]))
    {
        out.push(Verification::ConfiguredDns);
    }
    out.push(Verification::ManagementConnection);
    out
}

/// La pasarela configurada que el plan quita: la de un perfil de NetworkManager que pasa a `dhcp`,
/// porque su editor la quita con las direcciones (NM no carga una pasarela sin direcciones, §2.9). networkd conserva su `Gateway=`.
///
fn dropped_gateway(
    c: &Configured,
    interface: Option<&Interface>,
    backend: NetworkBackend,
) -> Option<Ipv4Addr> {
    let v4 = interface.and_then(|i| i.ipv4.as_ref());
    let to_dhcp = v4.is_some_and(|v| v.method == Ipv4Method::Dhcp);
    c.gateway
        .filter(|_| backend == NetworkBackend::NetworkManager && to_dhcp)
}

/// Si una interfaz tendrá una fuente de ruta por defecto tras el plan, según su configuración, su
/// gestor y lo que la receta declara (`interface`, si la declara): una pasarela, otra forma
/// estática que la receta no gestiona, una que no se pudo leer, o la de DHCP sin rechazar.
fn source_after(
    c: &Configured,
    interface: Option<&Interface>,
    backend: NetworkBackend,
) -> Option<String> {
    let v4 = interface.and_then(|i| i.ipv4.as_ref());
    let kept = c
        .gateway
        .filter(|_| dropped_gateway(c, interface, backend).is_none());
    let gateway = v4.and_then(|v| v.gateway.map(|g| g.0)).or(kept);
    if let Some(g) = gateway {
        return Some(format!("the gateway {g}"));
    }
    if c.other_default_route {
        return Some("another form of default route in its configuration".to_owned());
    }
    // Lo que no se pudo leer de la ruta por defecto puede ser una (revisión de Rust, hallazgo 3).
    if let Some(p) = c
        .problem(NetKey::Ipv4Gateway)
        .or_else(|| c.problem(NetKey::AcceptDefaultRoute))
    {
        return Some(format!(
            "a default route this build cannot read: {}",
            p.message
        ));
    }
    // Lo aplicado por NetworkManager, que no se lee, puede aceptar aún la ruta de DHCP.
    if backend == NetworkBackend::NetworkManager && !c.accept_default_route {
        return Some(
            "a default route this build cannot rule out: [ipv4] never-default=true in its \
             profile, and what NetworkManager applied is not read"
                .to_owned(),
        );
    }
    dhcp_default_after(c, interface).then(|| "the default route of DHCP".to_owned())
}

/// Si la interfaz aceptará la ruta por defecto de DHCP tras el plan.
fn dhcp_default_after(c: &Configured, interface: Option<&Interface>) -> bool {
    let v4 = interface.and_then(|i| i.ipv4.as_ref());
    let method = v4.map(|v| v.method).or(c.method);
    let accept = v4
        .and_then(|v| v.dhcp.as_ref())
        .and_then(|d| d.accept_default_route)
        .unwrap_or(c.accept_default_route);
    method == Some(Ipv4Method::Dhcp) && accept
}

/// La ruta por defecto que corre por `name`, si la hay.
fn running_default<'s>(
    effective: &'s crate::inventory::Effective,
    name: &str,
) -> Option<&'s crate::inventory::EffectiveRoute> {
    effective
        .routes
        .iter()
        .find(|r| r.device == name && r.destination.is_none())
}

fn running_text(route: &crate::inventory::EffectiveRoute) -> String {
    match route.gateway {
        Some(g) => format!("the running default route via {g}"),
        None => "a running default route".to_owned(),
    }
}

/// No se crea una ruta por defecto en X si otra interfaz Y la tendrá (§2.7).
fn default_routes(
    cx: &Context<'_>,
    found: &[Found<'_>],
    state: &NetworkState,
    described: &mut Vec<(String, Description)>,
    out: &mut NetworkPlan,
) {
    let by_name: BTreeMap<&str, &Found<'_>> = found
        .iter()
        .map(|f| (f.interface.matches.name.as_str(), f))
        .collect();
    let declared: BTreeMap<&str, &Interface> = cx
        .recipe
        .network
        .iter()
        .flat_map(|n| n.interfaces.iter().flatten())
        .map(|i| (i.matches.name.as_str(), i))
        .collect();
    for x in found {
        let v4 = x.interface.ipv4.as_ref();
        let accept_after = v4
            .and_then(|v| v.dhcp.as_ref())
            .and_then(|d| d.accept_default_route)
            .unwrap_or(x.configured.accept_default_route);
        let creates = x.set.iter().copied().find(|key| match key {
            NetKey::Ipv4Gateway => v4.is_some_and(|v| v.gateway.is_some()),
            NetKey::AcceptDefaultRoute => accept_after,
            NetKey::Ipv4Method => v4.is_some_and(|v| v.method == Ipv4Method::Dhcp) && accept_after,
            _ => false,
        });
        let Some(key) = creates else {
            continue;
        };
        let x_name = x.interface.matches.name.as_str();
        let field = FieldId::network(&x.interface.id, key);
        // La propia interfaz: la ruta de DHCP no se
        // añade a una fuente que su configuración conserva, como el `Gateway=` que networkd deja
        // al pasar a DHCP o una ruta por defecto que la receta no gestiona. Una pasarela
        // declarada sustituye a la suya. Las otras formas, cada una con lo que vale de verdad
        // (`other_defaults`: varias `Gateway=`, el último `DefaultRouteOnDevice=` válido), no el indicador acumulado de la regla entre interfaces.
        //
        if key != NetKey::Ipv4Gateway {
            let own = x
                .configured
                .gateway
                .filter(|_| dropped_gateway(&x.configured, Some(x.interface), x.backend).is_none())
                .map(|g| format!("the gateway {g}"))
                .or_else(|| {
                    x.configured
                        .other_defaults
                        .first()
                        .map(|d| format!("another form of default route, {}", d.text()))
                });
            if let Some(own) = own {
                out.causes.push(Cause::at(
                    Some(ErrorCode::InvalidRecipe),
                    Some(field.clone()),
                    format!(
                        "network interface {} ({x_name}): its configuration keeps {own}, and DHCP \
                         would give it a second one: DebTune does not create a second default \
                         route; declare dhcp.accept_default_route: false, or remove it by hand",
                        x.interface.id
                    ),
                ));
            }
        }
        // Sin lo que corre, no se puede saber si otra interfaz ya tiene una.
        //
        let effective = match &state.effective {
            Ok(effective) => effective,
            Err(e) => {
                out.causes.push(Cause::at(
                    None,
                    Some(field),
                    format!(
                        "network interface {} ({x_name}): whether another interface already has \
                         a default route cannot be checked: {e}",
                        x.interface.id
                    ),
                ));
                continue;
            }
        };
        for y_name in state.owners.interfaces.keys().map(String::as_str) {
            if y_name == x_name {
                continue;
            }
            let source = match by_name.get(y_name) {
                Some(y) => {
                    source_after(&y.configured, Some(y.interface), y.backend).or_else(|| {
                        // Una ruta que corre y que no viene de su configuración queda, salvo la de
                        // DHCP si deja de aceptarla y la estática de la
                        // pasarela que el plan quita. Esa solo se reconoce
                        // si es la única estática por esa pasarela: con más, alguna es ajena y
                        // cuenta.
                        // Todas las que corren por Y, no solo la primera.
                        let dropped = dropped_gateway(&y.configured, Some(y.interface), y.backend);
                        let defaults = || {
                            effective
                                .routes
                                .iter()
                                .filter(|r| r.device == y_name && r.destination.is_none())
                        };
                        let own: Vec<_> = defaults()
                            .filter(|r| {
                                r.protocol == "static"
                                    && dropped.is_some_and(|g| r.gateway == Some(g))
                            })
                            .collect();
                        let leaves = match own.as_slice() {
                            [only] => Some(*only),
                            _ => None,
                        };
                        defaults()
                            .filter(|r| !leaves.is_some_and(|l| std::ptr::eq(*r, l)))
                            .find(|r| {
                                r.protocol != "dhcp"
                                    || dhcp_default_after(&y.configured, Some(y.interface))
                            })
                            .map(running_text)
                    })
                }
                None => other_source(
                    cx,
                    y_name,
                    declared.get(y_name).copied(),
                    state,
                    effective,
                    described,
                ),
            };
            let Some(source) = source else {
                continue;
            };
            out.causes.push(Cause::at(
                Some(ErrorCode::InvalidRecipe),
                Some(field.clone()),
                format!(
                    "network interface {} ({x_name}): {y_name} already has a default route \
                     ({source}), and DebTune does not create a second one: declare that {y_name} \
                     does not take it, or remove it by hand",
                    x.interface.id
                ),
            ));
        }
    }
}

/// La fuente de ruta por defecto de una interfaz cuya configuración no se leyó para el plan (no
/// declarada, declarada sin campos o bloqueada en el contexto): la ruta que corre y, si no hay,
/// su configuración. La de networkd o NetworkManager se lee; la que no se puede leer cuenta como
/// una fuente, salvo un fichero que solo root puede leer (§2.7: `apply` lo lee como root). La de
/// ifupdown o Netplan, que DebTune no lee, también cuenta (revisión de Rust, hallazgo 2).
fn other_source(
    cx: &Context<'_>,
    name: &str,
    interface: Option<&Interface>,
    state: &NetworkState,
    effective: &crate::inventory::Effective,
    described: &mut Vec<(String, Description)>,
) -> Option<String> {
    if let Some(route) = running_default(effective, name) {
        return Some(running_text(route));
    }
    // El loopback solo cuenta por la ruta por defecto que corre por él: la configuración que
    // ifupdown le da en un Debian con NetworkManager (`lo=lo` en `/run/network/ifstate`, sin
    // estrofa) no da una, y tomarla por una bloqueaba mover la ruta por defecto (P3-4b,
    // `p34b.lo-ifupdown`).
    if state.links.get(name).is_some_and(|l| l.loopback) {
        return None;
    }
    let owner = state.owners.interfaces.get(name)?;
    if ambiguous(owner) {
        return Some(format!(
            "its configuration may give one: several managers claim it ({})",
            owner.summary()
        ));
    }
    match owner.backend {
        NetworkBackend::Unknown => None,
        NetworkBackend::Netplan | NetworkBackend::Ifupdown => Some(format!(
            "its {} configuration, which DebTune does not read, may give one",
            owner.backend
        )),
        NetworkBackend::SystemdNetworkd | NetworkBackend::NetworkManager => {
            let stub;
            let interface = match interface {
                Some(i) => i,
                None => {
                    stub = Interface {
                        id: "undeclared".to_owned(),
                        matches: crate::model::recipe::Match {
                            name: name.to_owned(),
                        },
                        backend: None,
                        ipv4: None,
                        dns: None,
                        routes: None,
                    };
                    &stub
                }
            };
            match configured(cx.root, None, interface, state, described) {
                Ok(found) => source_after(&found.configured, Some(interface), found.backend),
                Err(cause) if cause.code == Some(ErrorCode::PrivilegeRequired) => None,
                Err(cause) => Some(format!(
                    "its configuration cannot be read, so it may give one: {}",
                    cause.message
                )),
            }
        }
    }
}

/// Los campos de red gestionados que la receta ya no declara dejan de gestionarse, salvo con
/// `keep_managed`.
fn unmanaged(cx: &Context<'_>, interfaces: &[Interface], out: &mut NetworkPlan) {
    let Some(index) = cx.index.filter(|_| !cx.keep_managed) else {
        return;
    };
    for (path, managed) in &index.fields {
        let Some(FieldId::Network { id, key }) = FieldId::parse(path) else {
            continue;
        };
        let interface = interfaces.iter().find(|i| i.id == id);
        let declared = interface.is_some_and(|i| desired(i).iter().any(|(k, _)| *k == key));
        if declared {
            continue;
        }
        out.changes.push(ChangeEntry {
            id: FieldId::Network { id, key },
            kind: ChangeKind::Unmanage,
            before: managed.value.clone(),
            before_effective: None,
            after: None,
            owned_files: Vec::new(),
            reversibility: Reversibility::Reversible,
        });
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::{reproduces, source_after};
    use crate::adapters::network::{Configured, NetKey, Problem};
    use crate::model::NetworkBackend;
    use crate::model::recipe::{Dhcp, Interface, Ipv4, Ipv4Method, Match};
    use crate::state::Value;

    /// Una interfaz con pasarela que pasa a DHCP sin ruta por defecto: con NetworkManager deja de
    /// tener fuente, porque su editor quita la pasarela con las direcciones; con networkd la
    /// conserva (`Gateway=` queda). De eso dependen su tanda y la regla de una sola ruta por
    /// defecto.
    #[test]
    fn a_network_manager_profile_going_to_dhcp_loses_its_gateway() {
        // Sin `never-default=true`, como lo lee `keyfile::read`.
        let configured = Configured {
            method: Some(Ipv4Method::Static),
            gateway: Some(Ipv4Addr::new(10, 0, 2, 2)),
            accept_default_route: true,
            ..Configured::default()
        };
        let dhcp = Interface {
            id: "wan".to_owned(),
            matches: Match {
                name: "ens3".to_owned(),
            },
            backend: None,
            ipv4: Some(Ipv4 {
                method: Ipv4Method::Dhcp,
                addresses: None,
                gateway: None,
                dhcp: Some(Dhcp {
                    accept_default_route: Some(false),
                    use_dns: None,
                }),
            }),
            dns: None,
            routes: None,
        };
        let nm = NetworkBackend::NetworkManager;
        let networkd = NetworkBackend::SystemdNetworkd;
        assert_eq!(source_after(&configured, Some(&dhcp), nm), None);
        assert_eq!(
            source_after(&configured, Some(&dhcp), networkd).as_deref(),
            Some("the gateway 10.0.2.2")
        );
        // Antes del plan las dos la tienen.
        assert!(source_after(&configured, None, nm).is_some());
    }

    fn gateway(g: [u8; 4]) -> Configured {
        Configured {
            gateway: Some(Ipv4Addr::from(g)),
            ..Configured::default()
        }
    }

    /// Lo leído del `.network` editado tiene que dar lo deseado en lo que cambia y lo de antes en
    /// lo demás; lo que ya no se podía adoptar no se mira (plan de P3, §2.8).
    #[test]
    fn the_edited_file_must_read_as_asked() {
        let wanted = [(NetKey::Ipv4Gateway, Value::Text("192.0.2.1".to_owned()))];
        let set = [NetKey::Ipv4Gateway];
        let asked = gateway([192, 0, 2, 1]);
        let other = gateway([192, 0, 2, 9]);
        assert_eq!(reproduces(&other, &asked, &wanted, &set), Ok(()));
        let err = reproduces(&other, &other, &wanted, &set).expect_err("no lo escribió");
        assert!(
            err.contains("does not reproduce what is asked for ipv4.gateway")
                && err.contains("gives 192.0.2.9"),
            "{err}"
        );
        // Sin `set`, tiene que quedar lo que había.
        assert_eq!(reproduces(&other, &other, &wanted, &[]), Ok(()));
        let err = reproduces(&other, &asked, &wanted, &[]).expect_err("lo cambió sin pedirlo");
        assert!(err.contains("gives 192.0.2.1"), "{err}");
        // Un problema en lo leído.
        let mut broken = asked.clone();
        broken
            .problems
            .push(Problem::of(&[NetKey::Ipv4Gateway], "two gateways"));
        let err = reproduces(&other, &broken, &wanted, &set).expect_err("problema");
        assert!(err.contains("has \"two gateways\""), "{err}");
        // Lo que antes tenía un problema ya tiene su causa.
        let mut before = other.clone();
        before.problems.push(Problem::all("broad match"));
        assert_eq!(reproduces(&before, &broken, &wanted, &set), Ok(()));
    }
}
