//! El gestor de cada interfaz (plan de P3, §2.6): las señales `config` (su configuración
//! persistida la reclama) y `runtime` (la configura ahora) de cada gestor, y el owner que se sigue
//! de ellas. Para networkd y NetworkManager se pregunta al servicio, solo si está activo; para
//! ifupdown y Netplan solo se leen ficheros.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;

use serde_json::Value;

use super::{
    Configs, Evidence, NetplanProfile, NetworkdFiles, NmProfile, Owner, Sources, Warnings,
    cannot_read, read,
};
use crate::model::recipe::yaml_tree;
use crate::model::{EvidenceKind, NetworkBackend, OwnerConfidence};

/// Señales por nombre de interfaz.
type Signals = BTreeMap<String, Vec<Evidence>>;

/// Los `id` de Netplan cuya salida generada usa cada interfaz, para casarlos con su YAML.
type NetplanIds = BTreeMap<String, Vec<String>>;

/// Donde networkd lee `.network` persistidos (`systemd.network(5)`); `/run` no lo es.
const NETWORKD_PERSISTED: [&str; 4] = [
    "/etc/systemd/network/",
    "/usr/local/lib/systemd/network/",
    "/usr/lib/systemd/network/",
    "/lib/systemd/network/",
];
/// Lo que Netplan genera para networkd: `10-netplan-<id>.network`.
const NETPLAN_NETWORKD: (&str, &str) = ("/run/systemd/network/10-netplan-", ".network");

/// Donde NetworkManager lee perfiles persistidos; `/run` es memoria.
const NM_PERSISTED: [&str; 2] = [
    "/etc/NetworkManager/system-connections/",
    "/usr/lib/NetworkManager/system-connections/",
];
/// Lo que Netplan genera para NetworkManager: `netplan-<id>.nmconnection`.
const NETPLAN_NM: (&str, &str) = (
    "/run/NetworkManager/system-connections/netplan-",
    ".nmconnection",
);

/// Donde el NetworkManager de Raspberry Pi OS guarda cada perfil: `90-NM-<uuid>.yaml` (plan de P3,
/// §2.10).
const NM_NETPLAN_DIR: &str = "/etc/netplan";
const NM_NETPLAN_YAML: (&str, &str) = ("90-NM-", ".yaml");

const INTERFACES: &str = "/etc/network/interfaces";
/// Cota de `source` anidados, contra un fichero que se incluye a sí mismo.
const MAX_SOURCE_DEPTH: usize = 8;

/// Directorios de Netplan de más a menos precedencia: uno de `/run` sombrea al del mismo nombre
/// en `/etc`, y este al de `/lib` (P3-1, `report.txt`).
const NETPLAN_DIRS: [&str; 3] = ["/run/netplan", "/etc/netplan", "/lib/netplan"];
/// Las claves de `network` que definen dispositivos (netplan(5)).
const NETPLAN_TYPES: [&str; 11] = [
    "ethernets",
    "wifis",
    "modems",
    "bridges",
    "bonds",
    "tunnels",
    "vlans",
    "vrfs",
    "dummy-devices",
    "virtual-ethernets",
    "nm-devices",
];

/// El owner de cada interfaz de `names`. Las señales de interfaces que no están en la lista
/// (una estrofa de ifupdown para una NIC ausente) no se muestran.
pub(super) fn owners(
    sources: &Sources<'_>,
    names: &[String],
    w: &mut Warnings,
) -> BTreeMap<String, Owner> {
    detect(sources, names, w).0
}

/// Los owners y, de cada interfaz que networkd o NetworkManager configuran ahora, dónde está su
/// configuración (plan de P3, §2.7): lo mismo que leen sus señales, sin pasar por el texto del
/// `detail`, que es para personas.
pub(super) fn detect(
    sources: &Sources<'_>,
    names: &[String],
    w: &mut Warnings,
) -> (BTreeMap<String, Owner>, BTreeMap<String, Configs>) {
    let mut signals = Signals::new();
    let mut netplan_ids = NetplanIds::new();
    let mut configs = BTreeMap::new();
    let mut adopted = BTreeSet::new();
    networkd(sources, &mut signals, &mut netplan_ids, &mut configs, w);
    network_manager(
        sources,
        &mut signals,
        &mut netplan_ids,
        &mut configs,
        &mut adopted,
        w,
    );
    ifupdown(sources, names, &mut signals, w);
    netplan(sources, names, &netplan_ids, &adopted, &mut signals, w);
    let owners = names
        .iter()
        .map(|name| {
            let evidence = signals.remove(name).unwrap_or_default();
            (name.clone(), owner(evidence))
        })
        .collect();
    (owners, configs)
}

/// El owner que se sigue de las señales: el gestor si todas son de uno, con `confirmed` si tiene
/// las dos clases; `unknown` sin `confidence` si no hay ninguna o son de varios (glosario §13).
fn owner(mut evidence: Vec<Evidence>) -> Owner {
    evidence.sort_by(|a, b| order(a).cmp(&order(b)));
    evidence.dedup();
    let mut backends: Vec<NetworkBackend> = evidence.iter().map(|e| e.backend).collect();
    backends.dedup();
    let (backend, confidence) = match backends.as_slice() {
        [single] => {
            let has = |kind| evidence.iter().any(|e| e.kind == kind);
            let confidence = if has(EvidenceKind::Config) && has(EvidenceKind::Runtime) {
                OwnerConfidence::Confirmed
            } else {
                OwnerConfidence::Inferred
            };
            (*single, Some(confidence))
        }
        _ => (NetworkBackend::Unknown, None),
    };
    Owner {
        backend,
        confidence,
        evidence,
    }
}

/// Gestor en el orden del enumerado, `config` antes que `runtime`, y el detalle.
fn order(e: &Evidence) -> (usize, usize, &str) {
    let backend = NetworkBackend::ALL.iter().position(|b| *b == e.backend);
    let kind = EvidenceKind::ALL.iter().position(|k| *k == e.kind);
    (
        backend.unwrap_or(usize::MAX),
        kind.unwrap_or(usize::MAX),
        &e.detail,
    )
}

fn push(
    signals: &mut Signals,
    name: &str,
    backend: NetworkBackend,
    kind: EvidenceKind,
    detail: String,
) {
    signals.entry(name.to_owned()).or_default().push(Evidence {
        backend,
        kind,
        detail,
    });
}

/// La salida de `query` si `unit` está activa. Parada, no se le pregunta (§1.1); si no se sabe,
/// aviso.
fn if_running(
    sources: &Sources<'_>,
    unit: &str,
    query: impl FnOnce() -> Result<String, String>,
    w: &mut Warnings,
) -> Option<String> {
    match sources.tools.unit_active(unit) {
        Ok(true) => w.keep(query()),
        Ok(false) => None,
        Err(e) => {
            w.push(format!(
                "cannot tell whether {unit} is running, so its interfaces are not read: {e}"
            ));
            None
        }
    }
}

/// El `<id>` de un fichero que Netplan generó, si `path` lo es.
fn netplan_id(path: &str, (prefix, suffix): (&str, &str)) -> Option<String> {
    path.strip_prefix(prefix)
        .and_then(|rest| rest.strip_suffix(suffix))
        .filter(|id| !id.is_empty())
        .map(str::to_owned)
}

fn persisted(path: &str, dirs: &[&str]) -> bool {
    dirs.iter().any(|dir| path.starts_with(dir))
}

/// networkd: `runtime` si el enlace no está `unmanaged`; `config` si su `NetworkFile` es
/// persistido. Lo que Netplan generó cuenta como Netplan.
fn networkd(
    sources: &Sources<'_>,
    signals: &mut Signals,
    netplan_ids: &mut NetplanIds,
    configs: &mut BTreeMap<String, Configs>,
    w: &mut Warnings,
) {
    let tools = sources.tools;
    let Some(text) = if_running(
        sources,
        "systemd-networkd.service",
        || tools.networkctl_list(),
        w,
    ) else {
        return;
    };
    let json = match serde_json::from_str::<Value>(&text) {
        Ok(json) => json,
        Err(e) => {
            w.push(format!(
                "networkctl --json=short list printed invalid JSON: {e}"
            ));
            return;
        }
    };
    let Some(links) = json.get("Interfaces").and_then(Value::as_array) else {
        w.push("networkctl --json=short list has no Interfaces list".to_owned());
        return;
    };
    for link in links {
        let name = link.get("Name").and_then(Value::as_str);
        let state = link.get("AdministrativeState").and_then(Value::as_str);
        let (Some(name), Some(state)) = (name, state) else {
            w.push(format!(
                "networkctl --json=short list has a link without Name or AdministrativeState: \
                 {link}"
            ));
            continue;
        };
        if state == "unmanaged" {
            continue;
        }
        let file = link.get("NetworkFile").and_then(Value::as_str);
        let dropins = link
            .get("NetworkFileDropins")
            .and_then(Value::as_array)
            .map(|d| {
                d.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        configs.entry(name.to_owned()).or_default().networkd = Some(NetworkdFiles {
            network_file: file.map(str::to_owned),
            dropins,
        });
        match file.and_then(|f| netplan_id(f, NETPLAN_NETWORKD).map(|id| (f, id))) {
            Some((file, id)) => {
                let detail = format!("networkctl: {state} ({file})");
                push(
                    signals,
                    name,
                    NetworkBackend::Netplan,
                    EvidenceKind::Runtime,
                    detail,
                );
                netplan_ids.entry(name.to_owned()).or_default().push(id);
            }
            None => {
                let detail = format!("networkctl: {state}");
                let backend = NetworkBackend::SystemdNetworkd;
                push(signals, name, backend, EvidenceKind::Runtime, detail);
                if let Some(file) = file.filter(|f| persisted(f, &NETWORKD_PERSISTED)) {
                    push(
                        signals,
                        name,
                        backend,
                        EvidenceKind::Config,
                        file.to_owned(),
                    );
                }
            }
        }
    }
}

/// NetworkManager: `runtime` si gestiona el dispositivo (todo estado salvo `unmanaged` y
/// `connected (externally)`, D11); `config` si el fichero de su perfil activo es persistido. Lo
/// que Netplan generó cuenta como Netplan, salvo un perfil del NetworkManager de Raspberry Pi OS
/// (`nm_netplan_yamls`), que es suyo, con su YAML como `config` y en `adopted`.
fn network_manager(
    sources: &Sources<'_>,
    signals: &mut Signals,
    netplan_ids: &mut NetplanIds,
    configs: &mut BTreeMap<String, Configs>,
    adopted: &mut BTreeSet<String>,
    w: &mut Warnings,
) {
    let tools = sources.tools;
    let Some(devices) = if_running(
        sources,
        "NetworkManager.service",
        || tools.nmcli_devices(),
        w,
    ) else {
        return;
    };
    // Sin los ficheros de los perfiles quedan las señales `runtime`, con su aviso.
    let files = w
        .keep(
            tools
                .nmcli_connections()
                .and_then(|text| profile_files(&text)),
        )
        .unwrap_or_default();
    let yamls = nm_netplan_yamls(sources);
    for line in devices.lines().filter(|l| !l.is_empty()) {
        let [device, state, uuid] = match terse(line) {
            Ok(fields) => fields,
            Err(e) => {
                w.push(format!("nmcli device: {e}"));
                continue;
            }
        };
        if state == "unmanaged" || state.starts_with("connected (externally)") {
            continue;
        }
        let file = files.get(&uuid).map(String::as_str);
        let generated = file.and_then(|f| netplan_id(f, NETPLAN_NM).map(|id| (f, id)));
        // Regla 2: su YAML es el de su uuid, con la definición `ethernets.<id>` del activo.
        let netplan = generated.as_ref().and_then(|(_, id)| {
            let yaml = yamls.as_ref()?.get(&uuid)?;
            (yaml.kind == "ethernets" && yaml.id == *id).then(|| NetplanProfile {
                yaml: yaml.path.clone(),
                id: id.clone(),
            })
        });
        configs.entry(device.clone()).or_default().nm = Some(NmProfile {
            uuid: uuid.clone(),
            file: file.map(str::to_owned),
            netplan: netplan.clone(),
        });
        match (generated, netplan) {
            (Some((file, _)), Some(profile)) => {
                let backend = NetworkBackend::NetworkManager;
                let detail = format!("nmcli: {state} ({file})");
                push(signals, &device, backend, EvidenceKind::Runtime, detail);
                let yaml = profile.yaml;
                push(
                    signals,
                    &device,
                    backend,
                    EvidenceKind::Config,
                    yaml.clone(),
                );
                adopted.insert(yaml);
            }
            (Some((file, id)), None) => {
                let detail = format!("nmcli: {state} ({file})");
                push(
                    signals,
                    &device,
                    NetworkBackend::Netplan,
                    EvidenceKind::Runtime,
                    detail,
                );
                netplan_ids.entry(device).or_default().push(id);
            }
            (None, _) => {
                let detail = format!("nmcli: {state}");
                let backend = NetworkBackend::NetworkManager;
                push(signals, &device, backend, EvidenceKind::Runtime, detail);
                if let Some(file) = file.filter(|f| persisted(f, &NM_PERSISTED)) {
                    push(
                        signals,
                        &device,
                        backend,
                        EvidenceKind::Config,
                        file.to_owned(),
                    );
                }
            }
        }
    }
}

/// La definición de un YAML del NetworkManager de Raspberry Pi OS.
struct NmNetplanYaml {
    path: String,
    /// `ethernets`, `wifis`…
    kind: String,
    id: String,
}

/// Los YAML del NetworkManager de Raspberry Pi OS por uuid (plan de P3, §2.10, regla 1): cada
/// `*.yaml` o `*.yml` de `/etc/netplan` se llama `90-NM-<uuid>.yaml` y tiene una sola definición,
/// con `networkmanager.uuid` igual a ese uuid. Si no (otro fichero, uno que no se puede leer, sin
/// root, o con otra forma), `None`: su reparto borra al recargar o arrancar los YAML que no son
/// suyos, y no se adopta ninguno. Sin avisos: los de los YAML ilegibles los da `netplan`.
fn nm_netplan_yamls(sources: &Sources<'_>) -> Option<BTreeMap<String, NmNetplanYaml>> {
    let entries = fs::read_dir(sources.path(NM_NETPLAN_DIR)).ok()?;
    let mut yamls = BTreeMap::new();
    for entry in entries {
        let name = entry.ok()?.file_name().into_string().ok()?;
        if !(name.ends_with(".yaml") || name.ends_with(".yml")) {
            continue;
        }
        let uuid = name
            .strip_prefix(NM_NETPLAN_YAML.0)?
            .strip_suffix(NM_NETPLAN_YAML.1)?
            .to_owned();
        let path = format!("{NM_NETPLAN_DIR}/{name}");
        let tree = yaml_tree(&read(sources, &path).ok()?).ok()?;
        let network = tree.get("network")?.as_object()?;
        let mut all = NETPLAN_TYPES
            .iter()
            .filter_map(|kind| {
                let map = network.get(*kind)?.as_object()?;
                Some(map.iter().map(move |(id, def)| (*kind, id, def)))
            })
            .flatten();
        let (kind, id, def) = all.next()?;
        let own = def.get("networkmanager").and_then(|n| n.get("uuid"));
        if all.next().is_some() || own.and_then(Value::as_str) != Some(uuid.as_str()) {
            return None;
        }
        let yaml = NmNetplanYaml {
            path,
            kind: kind.to_owned(),
            id: id.clone(),
        };
        yamls.insert(uuid, yaml);
    }
    Some(yamls)
}

/// El fichero de cada perfil por su UUID, de `nmcli -t -f UUID,FILENAME connection show`.
pub(crate) fn profile_files(text: &str) -> Result<BTreeMap<String, String>, String> {
    text.lines()
        .filter(|l| !l.is_empty())
        .map(|line| {
            terse(line)
                .map(|[uuid, file]| (uuid, file))
                .map_err(|e| format!("nmcli connection show: {e}"))
        })
        .collect()
}

/// Los `N` campos de una línea de `nmcli -t`, que separa con `:` y escapa `:` y `\` con `\`.
fn terse<const N: usize>(line: &str) -> Result<[String; N], String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some(escaped) => current.push(escaped),
                None => return Err(format!("the line ends in an escape: {line:?}")),
            },
            ':' => fields.push(std::mem::take(&mut current)),
            c => current.push(c),
        }
    }
    fields.push(current);
    let found = fields.len();
    fields
        .try_into()
        .map_err(|_| format!("{found} fields instead of {N}: {line:?}"))
}

/// ifupdown: `config` por cada estrofa `iface`; `runtime` si `ifstate.<if>` tiene contenido
/// (tras `ifdown` queda vacío, P3-1).
fn ifupdown(sources: &Sources<'_>, names: &[String], signals: &mut Signals, w: &mut Warnings) {
    let mut stanzas = Vec::new();
    let mut seen = BTreeMap::new();
    interfaces_file(sources, INTERFACES, 0, &mut seen, &mut stanzas, w);
    for (iface, file) in stanzas {
        push(
            signals,
            &iface,
            NetworkBackend::Ifupdown,
            EvidenceKind::Config,
            file,
        );
    }
    for name in names {
        let path = format!("/run/network/ifstate.{name}");
        match read(sources, &path) {
            Ok(text) => {
                let logical = text.trim();
                if !logical.is_empty() {
                    let detail = format!("{path}: {logical}");
                    push(
                        signals,
                        name,
                        NetworkBackend::Ifupdown,
                        EvidenceKind::Runtime,
                        detail,
                    );
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => w.push(cannot_read(&path, &e)),
        }
    }
}

/// Las estrofas `iface` de `path` y de lo que incluye con `source` y `source-directory`
/// (interfaces(5)): las rutas relativas lo son al directorio del fichero que las nombra. Que
/// `/etc/network/interfaces` no exista no es un hueco: no hay ifupdown configurado.
fn interfaces_file(
    sources: &Sources<'_>,
    path: &str,
    depth: usize,
    seen: &mut BTreeMap<String, usize>,
    stanzas: &mut Vec<(String, String)>,
    w: &mut Warnings,
) {
    // `seen`: la menor profundidad a la que se leyó cada fichero. Leído a esa o menos no aporta
    // nada nuevo, así que los que se incluyen entre sí no se releen (ni avisan de la cota); por un
    // camino más corto se relee, porque sus inclusiones quedan dentro de la cota. Cada fichero se
    // lee como mucho una vez por profundidad. Lo que corta la cota no se marca: otro camino más
    // corto puede leerlo.
    if seen.get(path).is_some_and(|&read| read <= depth) {
        return;
    }
    if depth > MAX_SOURCE_DEPTH {
        w.push(format!(
            "{path}: more than {MAX_SOURCE_DEPTH} nested source lines; not read"
        ));
        return;
    }
    seen.insert(path.to_owned(), depth);
    let text = match read(sources, path) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound && depth == 0 => return,
        Err(e) => {
            w.push(cannot_read(path, &e));
            return;
        }
    };
    let dir = path.rsplit_once('/').map_or("/", |(dir, _)| dir);
    let absolute = |p: &str| {
        if p.starts_with('/') {
            p.to_owned()
        } else {
            format!("{dir}/{p}")
        }
    };
    // `source` y `source-directory` leen todos sus argumentos (P3-1, `report.txt`).
    for line in logical_lines(&text) {
        let mut words = line.split_whitespace();
        match words.next() {
            Some("iface") => {
                if let Some(name) = words.next() {
                    stanzas.push((name.to_owned(), path.to_owned()));
                }
            }
            Some("source") => {
                for pattern in words {
                    for file in expand(sources, &absolute(pattern), w) {
                        interfaces_file(sources, &file, depth + 1, seen, stanzas, w);
                    }
                }
            }
            Some("source-directory") => {
                for pattern in words {
                    for dir in expand(sources, &absolute(pattern), w) {
                        let files = listed(entries(sources, &dir, w), w);
                        for file in files.into_iter().filter(|name| source_directory_name(name)) {
                            let file = format!("{dir}/{file}");
                            interfaces_file(sources, &file, depth + 1, seen, stanzas, w);
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

/// Las líneas de `interfaces(5)`: sin las de comentario (`#` al principio) y con las que acaban
/// en `\` unidas a la siguiente.
fn logical_lines(text: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut current = String::new();
    for raw in text.lines() {
        if current.is_empty() && raw.trim_start().starts_with('#') {
            continue;
        }
        match raw.strip_suffix('\\') {
            Some(start) => current.push_str(start),
            None => {
                current.push_str(raw);
                lines.push(std::mem::take(&mut current));
            }
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    lines
}

/// `[a-zA-Z0-9_-]+`, los nombres que `source-directory` incluye.
fn source_directory_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Las rutas que nombra `pattern`: ella misma si no tiene comodines, o las entradas de su
/// directorio que casan con su último componente (`*` y `?`, sin las ocultas, por orden). Un
/// comodín en un directorio o `[` no se interpretan: aviso.
fn expand(sources: &Sources<'_>, pattern: &str, w: &mut Warnings) -> Vec<String> {
    let wild = |s: &str| s.contains(['*', '?', '[']);
    if !wild(pattern) {
        return vec![pattern.to_owned()];
    }
    let (dir, last) = pattern.rsplit_once('/').unwrap_or(("", pattern));
    if wild(dir) || last.contains('[') {
        w.push(format!(
            "{pattern}: this kind of wildcard is not read; its files are left out"
        ));
        return Vec::new();
    }
    listed(entries(sources, dir, w), w)
        .into_iter()
        .filter(|name| !name.starts_with('.') && glob(last.as_bytes(), name.as_bytes()))
        .map(|name| format!("{dir}/{name}"))
        .collect()
}

/// `*` y `?` de la shell sobre un nombre, sin vuelta atrás exponencial: ante un fallo se vuelve
/// solo al último `*`, que absorbe un byte más.
fn glob(pattern: &[u8], name: &[u8]) -> bool {
    let (mut p, mut n) = (0, 0);
    // Tras el último `*`: dónde sigue el patrón y desde qué byte del nombre se intenta.
    let mut star: Option<(usize, usize)> = None;
    while n < name.len() {
        match pattern.get(p) {
            Some(b'*') => {
                star = Some((p + 1, n));
                p += 1;
            }
            Some(&c) if c == b'?' || c == name[n] => {
                p += 1;
                n += 1;
            }
            _ => match star {
                Some((after, from)) => {
                    star = Some((after, from + 1));
                    p = after;
                    n = from + 1;
                }
                None => return false,
            },
        }
    }
    pattern[p..].iter().all(|&c| c == b'*')
}

/// Los nombres de un directorio, por orden. Que no exista no es un hueco (ninguno); que no se
/// pueda listar entero es un error, para que quien sombrea por nombre no elija a ciegas.
fn entries(sources: &Sources<'_>, dir: &str, w: &mut Warnings) -> Result<Vec<String>, String> {
    let listing = match fs::read_dir(sources.path(dir)) {
        Ok(listing) => listing,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(cannot_read(dir, &e)),
    };
    let mut names = Vec::new();
    for entry in listing {
        let entry = entry.map_err(|e| cannot_read(dir, &e))?;
        match entry.file_name().into_string() {
            Ok(name) => names.push(name),
            Err(name) => w.push(format!("{dir} has a name that is not UTF-8: {name:?}")),
        }
    }
    names.sort();
    Ok(names)
}

/// Lo listado, o ninguno con el aviso.
fn listed(names: Result<Vec<String>, String>, w: &mut Warnings) -> Vec<String> {
    w.keep(names).unwrap_or_default()
}

/// Netplan: `config` si un dispositivo del YAML que gana por nombre, que está en `/etc` o `/lib` y
/// que no es de un perfil adoptado por NetworkManager, es la interfaz: por su `id` (el de su salida generada, o su nombre si no tiene
/// `match`), su `set-name` o su `match.name` exacto.
fn netplan(
    sources: &Sources<'_>,
    names: &[String],
    netplan_ids: &NetplanIds,
    adopted: &BTreeSet<String>,
    signals: &mut Signals,
    w: &mut Warnings,
) {
    // Los YAML de perfiles que NetworkManager reclama (`network_manager`) son su `config`.
    let devices: Vec<(NetplanDevice, String)> = netplan_files(sources, w)
        .into_iter()
        .filter(|path| !path.starts_with(NETPLAN_DIRS[0]) && !adopted.contains(path))
        .flat_map(|path| {
            netplan_devices(sources, &path, w)
                .into_iter()
                .map(move |device| (device, path.clone()))
        })
        .collect();
    for name in names {
        let ids = netplan_ids.get(name);
        for (device, path) in &devices {
            // Con `match`, el `id` es una etiqueta y no el nombre de la interfaz (netplan(5)).
            let claims = (device.id == *name && !device.has_match)
                || ids.is_some_and(|ids| ids.contains(&device.id))
                || device.set_name.as_deref() == Some(name.as_str())
                || device.match_name.as_deref() == Some(name.as_str());
            if claims {
                push(
                    signals,
                    name,
                    NetworkBackend::Netplan,
                    EvidenceKind::Config,
                    path.clone(),
                );
            }
        }
    }
}

/// Los YAML que Netplan lee, uno por nombre: el del directorio de más precedencia. Si un
/// directorio no se puede listar no se sabe cuál gana: ninguno, con su aviso.
fn netplan_files(sources: &Sources<'_>, w: &mut Warnings) -> Vec<String> {
    let mut winners: BTreeMap<String, &str> = BTreeMap::new();
    for dir in NETPLAN_DIRS.iter().rev() {
        let names = match entries(sources, dir, w) {
            Ok(names) => names,
            Err(e) => {
                w.push(format!(
                    "{e}; which Netplan file wins cannot be told, so none is read"
                ));
                return Vec::new();
            }
        };
        for name in names.into_iter().filter(|n| n.ends_with(".yaml")) {
            winners.insert(name, dir);
        }
    }
    winners
        .into_iter()
        .map(|(name, dir)| format!("{dir}/{name}"))
        .collect()
}

struct NetplanDevice {
    id: String,
    has_match: bool,
    set_name: Option<String>,
    match_name: Option<String>,
}

/// Los dispositivos de un YAML de Netplan. Ilegible (p. ej. 0600 sin root) o con una forma que
/// no se lee: aviso y ninguno.
fn netplan_devices(sources: &Sources<'_>, path: &str, w: &mut Warnings) -> Vec<NetplanDevice> {
    let text = match read(sources, path) {
        Ok(text) => text,
        Err(e) => {
            w.push(cannot_read(path, &e));
            return Vec::new();
        }
    };
    let tree = match yaml_tree(&text) {
        Ok(tree) => tree,
        Err(e) => {
            w.push(format!("{path} cannot be read as Netplan YAML: {e}"));
            return Vec::new();
        }
    };
    let Some(network) = tree.get("network") else {
        return Vec::new();
    };
    let text_at = |v: &Value, key: &str| v.get(key).and_then(Value::as_str).map(str::to_owned);
    NETPLAN_TYPES
        .iter()
        .filter_map(|kind| network.get(kind).and_then(Value::as_object))
        .flat_map(|map| map.iter())
        .map(|(id, device)| NetplanDevice {
            id: id.clone(),
            has_match: device.get("match").is_some(),
            set_name: text_at(device, "set-name"),
            match_name: device.get("match").and_then(|m| text_at(m, "name")),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{glob, logical_lines, source_directory_name, terse};

    #[test]
    fn nmcli_fields_are_unescaped() {
        let [uuid, file] = terse::<2>(r"2ea1:/etc/NetworkManager/system-connections/a\:b\\c")
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(uuid, "2ea1");
        assert_eq!(file, r"/etc/NetworkManager/system-connections/a:b\c");
        let [device, state, uuid] = terse::<3>("ens4:unmanaged:").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            (device.as_str(), state.as_str(), uuid.as_str()),
            ("ens4", "unmanaged", "")
        );
        assert!(terse::<3>("ens3:connected").is_err());
        assert!(terse::<2>(r"a:b\").is_err());
    }

    #[test]
    fn interfaces_lines_join_continuations_and_drop_comments() {
        let text = "# auto eth0\nauto lo\niface ens3 inet \\\n  dhcp\n  # comment\n";
        assert_eq!(logical_lines(text), ["auto lo", "iface ens3 inet   dhcp"]);
    }

    #[test]
    fn globs_and_source_directory_names() {
        assert!(glob(b"*", b"ens3"));
        assert!(glob(b"*.cfg", b"a.cfg"));
        assert!(!glob(b"*.cfg", b"a.conf"));
        assert!(glob(b"e?s3", b"ens3"));
        assert!(glob(b"a*b*c", b"axxbyyc"));
        assert!(!glob(b"a*b*c", b"axxbyy"));
        assert!(glob(b"", b"") && !glob(b"", b"a") && glob(b"**", b""));
        // Muchos `*` sobre un nombre largo que no casa: lineal, no exponencial.
        let name = [b'a'; 255];
        assert!(!glob(b"*a*a*a*a*a*a*a*a*a*b", &name));
        assert!(source_directory_name("my-if_1"));
        assert!(!source_directory_name("a.cfg"));
        assert!(!source_directory_name(""));
    }
}
