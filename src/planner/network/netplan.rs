//! Los perfiles del NetworkManager de Raspberry Pi OS (plan de P3, §2.10): NetworkManager guarda
//! cada uno en `/etc/netplan/90-NM-<uuid>.yaml` y activa el que Netplan genera de él en
//! `/run/NetworkManager/system-connections/netplan-<id>.nmconnection`. DebTune escribe el de `/run`
//! (la entrada) y NetworkManager, al cargarlo, escribe el YAML (el objeto), que el plan predice.
//!
//! Lo que impide adoptarlo, en el orden en que se mira: el `connection.id` (regla 3), un
//! `/run/netplan` con YAML (4c), un keyfile de `/etc/NetworkManager/system-connections` con el
//! uuid o con el prefijo de Netplan (2), un `connection.id` repetido (4d), un YAML o un
//! `/etc/netplan` que no se pueden escribir (5), un «antes» que no es un punto fijo (4) y un perfil
//! de `/run` que no es lo que `netplan generate` da de los YAML (4b). La 1 la mira la detección; la
//! 6, el atado, se mira en el YAML predicho del perfil editado (`written`).

use std::path::Path;

use nix::errno::Errno;

use super::{Activation, Found, NM_LOAD, Refused, read_bytes};
use crate::adapters::hostname::file_after;
use crate::adapters::network::keyfile;
use crate::adapters::nm::{
    ETC_NETPLAN, NETPLAN_PREFIX, NM_BARRIER, NM_ETC_DIR, NM_RUN_DIR, RUN_NETPLAN,
};
use crate::adapters::{Cause, NetplanPlanned, PlannedEffect};
use crate::fsops::{Dir, FsError, Meta, Root};
use crate::inventory::{Link, NetplanProfile, NetplanSource, NetworkState, NmProfile, Tools};
use crate::model::recipe::{Interface, yaml_tree};
use crate::model::{ErrorCode, NetworkBackend};
use crate::state::{Description, NetplanRecord, Prediction, Reactivate};

/// Lo que se leyó de un perfil de Netplan al planificarlo.
pub(super) struct Netplan {
    pub yaml: String,
    pub yaml_before: Description,
    pub id: String,
    pub connection_id: String,
    pub uuid: String,
    /// `nmcli --offline` del perfil de `/run` de partida: lo que la carga normaliza.
    pub normalized_before: String,
}

/// Una causa de la interfaz, como las de `configured`.
fn cause(interface: &Interface, code: Option<ErrorCode>, why: String) -> Cause {
    Cause::new(
        code,
        None,
        format!(
            "network interface {} ({}): {why}",
            interface.id, interface.matches.name
        ),
    )
}

fn cannot_read(interface: &Interface, path: &str, e: &FsError) -> Cause {
    if matches!(e.errno(), Some(Errno::EACCES | Errno::EPERM)) {
        cause(
            interface,
            Some(ErrorCode::PrivilegeRequired),
            format!("{path} can only be read as root: run the plan as root"),
        )
    } else {
        cause(interface, None, format!("{path} cannot be read: {e}"))
    }
}

/// El directorio `path` bajo `root`; `None` si no existe.
fn dir_if_exists(root: &Root, path: &str) -> Result<Option<Dir>, FsError> {
    match root.dir(Path::new(path.trim_start_matches('/'))) {
        Ok(dir) => Ok(Some(dir)),
        Err(e) if e.errno() == Some(Errno::ENOENT) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Un nombre de fichero que NetworkManager puede usar para un keyfile: sin `/`, sin NUL y que no
/// sea `.` ni `..`.
fn file_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\0'])
}

/// Los keyfiles `netplan-*.nmconnection` de `/run`, con su texto y su descripción.
fn run_profiles(
    root: &Root,
    interface: &Interface,
) -> Result<Vec<(String, String, Description)>, Cause> {
    let dir = root
        .dir(Path::new(NM_RUN_DIR.trim_start_matches('/')))
        .map_err(|e| cannot_read(interface, NM_RUN_DIR, &e))?;
    let names = dir
        .entries()
        .map_err(|e| cannot_read(interface, NM_RUN_DIR, &e))?;
    let mut out = Vec::new();
    for name in names {
        let name = name.to_string_lossy().into_owned();
        if !(name.starts_with(NETPLAN_PREFIX) && name.ends_with(".nmconnection")) {
            continue;
        }
        let path = format!("{NM_RUN_DIR}/{name}");
        let (bytes, desc) = dir
            .read(&name)
            .map_err(|e| cannot_read(interface, &path, &e))?
            .ok_or_else(|| cause(interface, None, format!("{path} disappeared while read")))?;
        out.push((
            name,
            String::from_utf8_lossy(&bytes).into_owned(),
            Description::from(desc),
        ));
    }
    Ok(out)
}

/// El perfil de `/run` de `profile`: su ruta, su texto y su descripción.
fn input(
    root: &Root,
    interface: &Interface,
    profile: &NmProfile,
    described: &mut Vec<(String, Description)>,
) -> Result<(String, String, Description), Cause> {
    let Some(path) = profile.file.as_deref() else {
        return Err(cause(
            interface,
            None,
            "nmcli gives no file for its active profile".to_owned(),
        ));
    };
    let Some((bytes, run_before)) =
        read_bytes(root, path).map_err(|e| cannot_read(interface, path, &e))?
    else {
        return Err(cause(interface, None, format!("{path} does not exist")));
    };
    described.push((path.to_owned(), run_before.clone()));
    let Ok(text) = String::from_utf8(bytes) else {
        return Err(cause(
            interface,
            Some(ErrorCode::Unsupported),
            format!("{path} is not UTF-8 text, so it cannot be edited keeping the rest as it is"),
        ));
    };
    Ok((path.to_owned(), text, run_before))
}

/// Solo lo configurado de un perfil de Netplan, de su perfil de `/run`, que es lo que corre: para
/// saber si da una ruta por defecto a otra interfaz (`other_source`), que no se escribe.
pub(super) fn read_only<'a>(
    root: &Root,
    interface: &'a Interface,
    link: &Link,
    profile: &NmProfile,
    described: &mut Vec<(String, Description)>,
) -> Result<Found<'a>, Cause> {
    let (path, text, before) = input(root, interface, profile, described)?;
    let name = &interface.matches.name;
    Ok(Found {
        interface,
        backend: NetworkBackend::NetworkManager,
        configured: keyfile::read_netplan(&text),
        text: Some(text),
        mac: link.mac.as_ref().ok().cloned(),
        object: path.clone(),
        before,
        activation: Activation {
            interface: name.clone(),
            backend: NetworkBackend::NetworkManager,
            steps: Vec::new(),
        },
        reactivate: Reactivate::NetworkManager {
            file: path,
            uuid: profile.uuid.clone(),
            netplan: None,
        },
        set: Vec::new(),
        netplan: None,
    })
}

/// Lo configurado de un perfil de Netplan que pasa el contexto, con su perfil de `/run` como
/// entrada, y las reglas que no dependen de lo que se escribe.
pub(super) fn configured<'a>(
    root: &Root,
    tools: &dyn Tools,
    interface: &'a Interface,
    link: &Link,
    profile: &NmProfile,
    np: &NetplanProfile,
    described: &mut Vec<(String, Description)>,
) -> Result<Found<'a>, Cause> {
    let name = &interface.matches.name;
    let unsupported = |why: String| cause(interface, Some(ErrorCode::Unsupported), why);
    let (path, text, run_before) = input(root, interface, profile, described)?;
    let path = path.as_str();
    // Regla 3: el prefijo con el que el parche propaga el perfil al YAML, y un nombre de fichero.
    let connection_id = keyfile::value(&text, "connection", "id").unwrap_or_default();
    if !connection_id.starts_with(NETPLAN_PREFIX)
        || !file_name(&format!("{connection_id}.nmconnection"))
    {
        return Err(unsupported(format!(
            "its profile is named \"{connection_id}\": NetworkManager only writes a Netplan profile \
             back to its YAML when its connection.id starts with {NETPLAN_PREFIX}"
        )));
    }
    if keyfile::value(&text, "connection", "uuid").as_deref() != Some(profile.uuid.as_str()) {
        return Err(cause(
            interface,
            None,
            format!(
                "{path} is not the profile {} that is active on it",
                profile.uuid
            ),
        ));
    }
    let Some((yaml_bytes, yaml_before)) =
        read_bytes(root, &np.yaml).map_err(|e| cannot_read(interface, &np.yaml, &e))?
    else {
        return Err(cause(
            interface,
            None,
            format!("{} does not exist", np.yaml),
        ));
    };
    described.push((np.yaml.clone(), yaml_before.clone()));
    // Regla 4c: un YAML de `/run/netplan` tapa al de `/etc/netplan` (76.8, 77.5).
    if let Some(dir) =
        dir_if_exists(root, RUN_NETPLAN).map_err(|e| cannot_read(interface, RUN_NETPLAN, &e))?
    {
        let names = dir
            .entries()
            .map_err(|e| cannot_read(interface, RUN_NETPLAN, &e))?;
        if let Some(yaml) = names
            .iter()
            .map(|n| n.to_string_lossy())
            .find(|n| n.ends_with(".yaml") || n.ends_with(".yml"))
        {
            return Err(unsupported(format!(
                "{RUN_NETPLAN}/{yaml} takes precedence over {ETC_NETPLAN}: what DebTune restores \
                 would not be what runs"
            )));
        }
    }
    // Regla 2: NetworkManager propaga al YAML un keyfile de `/etc` con su uuid
    // (`p34c.residues`), y el parche trata como suyo un fichero con el prefijo de Netplan (78.5).
    if let Some(dir) =
        dir_if_exists(root, NM_ETC_DIR).map_err(|e| cannot_read(interface, NM_ETC_DIR, &e))?
    {
        let names = dir
            .entries()
            .map_err(|e| cannot_read(interface, NM_ETC_DIR, &e))?;
        for entry in names {
            let entry = entry.to_string_lossy().into_owned();
            let entry_path = format!("{NM_ETC_DIR}/{entry}");
            if entry.starts_with(NETPLAN_PREFIX) {
                return Err(unsupported(format!(
                    "{entry_path} has the name of a Netplan profile: NetworkManager would write it \
                     to a YAML of {ETC_NETPLAN} when it loads its profiles"
                )));
            }
            if dir.entry_kind(&entry).ok().flatten() != Some("file") {
                continue;
            }
            let Some((bytes, desc)) = dir
                .read(&entry)
                .map_err(|e| cannot_read(interface, &entry_path, &e))?
            else {
                continue;
            };
            described.push((entry_path.clone(), Description::from(desc)));
            let other = String::from_utf8_lossy(&bytes);
            if keyfile::value(&other, "connection", "uuid").as_deref() == Some(&profile.uuid) {
                return Err(unsupported(format!(
                    "{entry_path} is also the profile {}: NetworkManager would write it to {} \
                     when it loads its profiles",
                    profile.uuid, np.yaml
                )));
            }
        }
    }
    // Regla 4d: el reparto de `+rpt4` deduplica los perfiles de Netplan por nombre (76.5).
    let generated_now = run_profiles(root, interface)?;
    let same_name: Vec<&str> = generated_now
        .iter()
        .filter(|(_, t, _)| {
            keyfile::value(t, "connection", "id").as_deref() == Some(&connection_id)
        })
        .map(|(n, _, _)| n.as_str())
        .collect();
    if same_name.len() != 1 {
        return Err(unsupported(format!(
            "{} Netplan profiles are named \"{connection_id}\" in {NM_RUN_DIR} ({}): NetworkManager \
             would write one of them over the other",
            same_name.len(),
            same_name.join(", ")
        )));
    }
    // Regla 5: con el YAML inmutable o de solo añadir, NetworkManager aborta al escribirlo
    // (`p34c.yaml-unwritable`); con `/etc/netplan` así, la restauración de DebTune no puede
    // sustituirlo (77.9).
    let consequence = [
        format!("NetworkManager could not write {} and would abort", np.yaml),
        format!("DebTune could not restore {} with rename", np.yaml),
    ];
    for (target, consequence) in [np.yaml.as_str(), ETC_NETPLAN].into_iter().zip(consequence) {
        match tools.inode_flags(target) {
            Ok(flags) => {
                if let Some(flag) = flags.blocking() {
                    return Err(unsupported(format!("{target} is {flag}: {consequence}")));
                }
            }
            Err(e) => {
                return Err(cause(
                    interface,
                    None,
                    format!("whether {target} can be written cannot be read: {e}"),
                ));
            }
        }
    }
    let etc_netplan = root
        .dir(Path::new(ETC_NETPLAN.trim_start_matches('/')))
        .map_err(|e| cannot_read(interface, ETC_NETPLAN, &e))?;
    match etc_netplan.read_only() {
        Ok(false) => {}
        Ok(true) => {
            return Err(unsupported(format!(
                "{ETC_NETPLAN} is on a read-only file system"
            )));
        }
        Err(e) => return Err(cannot_read(interface, ETC_NETPLAN, &e)),
    }
    // Regla 4: el «antes» es lo que NetworkManager escribe de su perfil (75.8).
    let predict = |why: String| {
        cause(
            interface,
            None,
            format!("its YAML cannot be predicted: {why}"),
        )
    };
    let normalized_before = tools.nm_normalize(&text, &connection_id).map_err(predict)?;
    let (predicted_name, predicted) = tools
        .netplan_yaml(&normalized_before, NetplanSource::Run { id: &np.id })
        .map_err(predict)?;
    let yaml_name = Path::new(&np.yaml)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if predicted_name != yaml_name || predicted.as_bytes() != yaml_bytes.as_slice() {
        return Err(unsupported(format!(
            "NetworkManager would rewrite {} when it loads the profile: it is not what NetworkManager \
             writes from {path} (an edit by hand?)",
            np.yaml
        )));
    }
    // Regla 4b: el perfil de `/run` es lo que `netplan generate` da de los YAML, con lo que compara
    // el `precheck` (76.7, 77.8).
    let generated = tools.netplan_regenerated().map_err(|e| {
        cause(
            interface,
            None,
            format!("what netplan generate gives cannot be read: {e}"),
        )
    })?;
    for g in &generated {
        let desc = Description::File {
            sha256: g.sha256.clone(),
            size: g.size,
            mode: g.mode,
            uid: g.uid,
            gid: g.gid,
        };
        described.push((format!("netplan generate: {}", g.name), desc.clone()));
        let now = generated_now.iter().find(|(n, _, _)| *n == g.name);
        if now.map(|(_, _, d)| d) != Some(&desc) {
            return Err(unsupported(format!(
                "{NM_RUN_DIR}/{} is not what netplan generate gives from the YAML files",
                g.name
            )));
        }
    }
    if let Some((extra, _, _)) = generated_now
        .iter()
        .find(|(n, _, _)| !generated.iter().any(|g| g.name == *n))
    {
        return Err(unsupported(format!(
            "netplan generate does not give {NM_RUN_DIR}/{extra} from the YAML files"
        )));
    }
    let mac = link.mac.as_ref().ok().cloned();
    let configured = keyfile::read_netplan(&text);
    Ok(Found {
        interface,
        backend: NetworkBackend::NetworkManager,
        configured,
        text: Some(text),
        mac,
        object: path.to_owned(),
        before: run_before,
        activation: Activation {
            interface: name.clone(),
            backend: NetworkBackend::NetworkManager,
            steps: vec![
                format!("busctl call {NM_LOAD} as 1 {path}"),
                // La barrera: espera a que acabe una carga vencida (`p34c.dbus-barrier`).
                format!("busctl get-property {}", NM_BARRIER.join(" ")),
                format!(
                    "nmcli -w 0 connection up uuid {} ifname {name}",
                    profile.uuid
                ),
            ],
        },
        reactivate: Reactivate::NetworkManager {
            file: path.to_owned(),
            uuid: profile.uuid.clone(),
            netplan: Some(NetplanRecord {
                yaml: np.yaml.clone(),
                id: np.id.clone(),
                connection_id: connection_id.clone(),
                unbound: false,
            }),
        },
        set: Vec::new(),
        netplan: Some(Netplan {
            yaml: np.yaml.clone(),
            yaml_before,
            id: np.id.clone(),
            connection_id,
            uuid: profile.uuid.clone(),
            normalized_before,
        }),
    })
}

/// Los efectos de un perfil de Netplan con su keyfile editado `new`: su perfil de `/run` y su YAML
/// con el «después» predicho y las demás predicciones; con un aviso si el perfil está suelto. O
/// por qué no se puede escribir.
pub(super) fn written(
    tools: &dyn Tools,
    f: &Found<'_>,
    np: &Netplan,
    new: &str,
    state: &NetworkState,
) -> Result<(Vec<PlannedEffect>, Option<String>), Refused> {
    let predict = |why: String| (None, format!("its YAML cannot be predicted: {why}"));
    let normalized_after = tools
        .nm_normalize(new, &np.connection_id)
        .map_err(predict)?;
    let (after_name, after) = tools
        .netplan_yaml(&normalized_after, NetplanSource::Run { id: &np.id })
        .map_err(predict)?;
    // Los YAML de una propagación de residuos desde `/etc` (77.3): el id es `NM-<uuid>`.
    let residue = format!("{}.nmconnection", np.connection_id);
    let etc = NetplanSource::Etc {
        name: &residue,
        uuid: &np.uuid,
    };
    let (before_etc_name, propagated_before) = tools
        .netplan_yaml(&np.normalized_before, etc)
        .map_err(predict)?;
    let (after_etc_name, propagated_after) = tools
        .netplan_yaml(&normalized_after, etc)
        .map_err(predict)?;
    let yaml_name = Path::new(&np.yaml)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    for name in [&after_name, &before_etc_name, &after_etc_name] {
        if *name != yaml_name {
            return Err((
                Some(ErrorCode::Unsupported),
                format!(
                    "NetworkManager would write {ETC_NETPLAN}/{name}, not {}",
                    np.yaml
                ),
            ));
        }
    }
    let warning = binding(&after, f, np, state)?;
    let meta_of = |d: &Description| match d {
        Description::File { mode, uid, gid, .. } => Ok(Meta {
            mode: *mode,
            uid: *uid,
            gid: *gid,
        }),
        _ => Err((
            None,
            "its files are not regular files (internal error)".to_owned(),
        )),
    };
    let input = new.as_bytes().to_vec();
    let after = after.into_bytes();
    Ok((
        vec![
            PlannedEffect {
                object: f.object.clone(),
                before: f.before.clone(),
                after: Some(file_after(&input, meta_of(&f.before)?)),
                content: Some(input),
                extra: 0,
                builds: Vec::new(),
                netplan: Some(NetplanPlanned::Input),
            },
            PlannedEffect {
                object: np.yaml.clone(),
                before: np.yaml_before.clone(),
                // NetworkManager lo escribe en sitio (`fopen("wb")`): conserva modo y dueño.
                after: Some(file_after(&after, meta_of(&np.yaml_before)?)),
                content: Some(after),
                extra: 0,
                builds: Vec::new(),
                netplan: Some(NetplanPlanned::ManagerWritten {
                    connection_id: np.connection_id.clone(),
                    predictions: vec![
                        (
                            Prediction::NormalizedBefore,
                            np.normalized_before.clone().into_bytes(),
                        ),
                        (Prediction::NormalizedAfter, normalized_after.into_bytes()),
                        (Prediction::PropagatedBefore, propagated_before.into_bytes()),
                        (Prediction::PropagatedAfter, propagated_after.into_bytes()),
                    ],
                }),
            },
        ],
        warning,
    ))
}

/// Regla 6 (75.9): el atado de la definición del YAML predicho, que es lo que persiste. Atado por
/// MAC, si es la de la interfaz; suelto (`match: {}`), solo si es la única Ethernet y no queda
/// ningún enlace sin clasificar, con un aviso; cualquier otro `match`, no.
fn binding(
    yaml: &str,
    f: &Found<'_>,
    np: &Netplan,
    state: &NetworkState,
) -> Result<Option<String>, Refused> {
    let name = &f.interface.matches.name;
    let unsupported = |why: String| (Some(ErrorCode::Unsupported), why);
    let tree =
        yaml_tree(yaml).map_err(|e| (None, format!("its predicted YAML cannot be read: {e}")))?;
    let matching = tree
        .get("network")
        .and_then(|n| n.get("ethernets"))
        .and_then(|e| e.get(&np.id))
        .and_then(|d| d.get("match"))
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| {
            unsupported(format!(
                "its predicted YAML has no match for ethernets.{}, so it is not known which \
                 interface it is applied to",
                np.id
            ))
        })?;
    if matching.is_empty() {
        let mut others = Vec::new();
        for (other, l) in &state.links {
            if other == name || l.loopback {
                continue;
            }
            match &l.ethernet {
                Ok(true) => others.push(other.clone()),
                Ok(false) => {}
                Err(e) => {
                    return Err((
                        None,
                        format!(
                            "its profile is not bound to it (match: {{}}) and whether {other} is \
                             an Ethernet interface cannot be read: {e}"
                        ),
                    ));
                }
            }
        }
        if !others.is_empty() {
            return Err(unsupported(format!(
                "its profile is not bound to it (match: {{}}), so NetworkManager may apply it to \
                 {} too: bind it to the MAC of {name} first",
                others.join(", ")
            )));
        }
        return Ok(Some(format!(
            "the profile of {name} is not bound to it (match: {{}}): it is adopted because {name} \
             is the only Ethernet interface"
        )));
    }
    let mac = matching
        .get("macaddress")
        .and_then(serde_json::Value::as_str);
    match (mac, f.mac.as_deref()) {
        (Some(m), Some(current)) if matching.len() == 1 && m.eq_ignore_ascii_case(current) => {
            Ok(None)
        }
        _ => Err(unsupported(format!(
            "its profile is bound with {} in {}, not with the MAC of {name}",
            serde_json::Value::Object(matching.clone()),
            np.yaml
        ))),
    }
}
