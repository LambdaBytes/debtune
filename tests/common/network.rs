//! Los gestores de red de los tests: `FakeTools` responde por `systemctl`, `networkctl`, `nmcli`,
//! `ip` y `busctl` con las salidas reales de las VMs de P3-0, P3-1 y P3-2
//! (`tests/fixtures/network/<vm>/`).

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use debtune::app::{BusProperty, Generated, InodeFlags, NetplanSource, Tools};
use debtune::fsops::sha256_hex;

use super::board::{Tree, debian_board};

/// Lo que responderían los gestores. `None`: el servicio está parado.
pub struct FakeTools {
    /// `networkctl --json=short list`.
    pub networkd: Option<Result<String, String>>,
    /// `nmcli` `device` y `connection show`.
    pub nm: Option<(Result<String, String>, Result<String, String>)>,
    /// Lo que dice `systemctl is-active` cuando no puede responder (p. ej. sin systemd).
    pub units: Result<(), String>,
    /// `ip -j -4 addr show` e `ip -j -4 route show table main`.
    pub ip: (Result<String, String>, Result<String, String>),
    /// Las propiedades `DNS` y `Domains` de systemd-resolved; `None`: parado.
    pub resolved: Option<(Result<String, String>, Result<String, String>)>,
    /// `DnsManager.Mode` de NetworkManager.
    pub dns_mode: Result<String, String>,
    /// Las órdenes de Netplan de Raspberry Pi OS; `None`: no se ejecutan (fallan).
    pub netplan: Option<FakeNetplan>,
}

/// Lo que responderían `nmcli --offline`, la conversión de libnetplan y `netplan generate` en
/// Raspberry Pi OS (plan de P3, §2.10).
#[derive(Clone)]
pub struct FakeNetplan {
    /// `nmcli --offline`: el keyfile tal cual (ya normalizado), o este error.
    pub normalize: Result<(), String>,
    /// Las conversiones conocidas, keyfile → YAML: la del perfil de `/run` del fixture da su YAML
    /// (el «antes» es un punto fijo). Las demás, `fake_yaml`.
    pub known: Vec<(String, String)>,
    /// La conversión falla con este error.
    pub yaml_error: Option<String>,
    pub regenerated: Result<Vec<Generated>, String>,
    /// Las marcas de inodo (`lsattr -d`) de cada ruta; las que no están, ninguna.
    pub flags: Vec<(String, Result<InodeFlags, String>)>,
}

/// El valor de `key` en la sección `section` de un keyfile.
fn keyfile_value(keyfile: &str, section: &str, key: &str) -> Option<String> {
    let mut current = "";
    for line in keyfile.lines() {
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            current = name;
        } else if current == section {
            if let Some(value) = line.strip_prefix(&format!("{key}=")) {
                return Some(value.to_owned());
            }
        }
    }
    None
}

/// Un YAML con la forma de los de NetworkManager para un keyfile que no está en `known`: su
/// `match` sale de `mac-address` y lleva el keyfile como comentario, para que dos keyfiles
/// distintos den YAML distintos.
pub fn fake_yaml(keyfile: &str, netdef_id: &str) -> String {
    let uuid = keyfile_value(keyfile, "connection", "uuid").unwrap_or_default();
    let name = keyfile_value(keyfile, "connection", "id").unwrap_or_default();
    let matching = match keyfile_value(keyfile, "ethernet", "mac-address") {
        Some(mac) => format!("\n        macaddress: \"{}\"", mac.replace("\\", "")),
        None => " {}".to_owned(),
    };
    format!(
        "network:\n  version: 2\n  ethernets:\n    {netdef_id}:\n      renderer: NetworkManager\n      \
         match:{matching}\n      networkmanager:\n        uuid: \"{uuid}\"\n        name: \"{name}\"\n\
         # {}\n",
        keyfile.replace('\n', "|")
    )
}

impl FakeNetplan {
    fn yaml(&self, keyfile: &str, source: NetplanSource<'_>) -> Result<(String, String), String> {
        if let Some(e) = &self.yaml_error {
            return Err(e.clone());
        }
        let uuid = keyfile_value(keyfile, "connection", "uuid")
            .ok_or_else(|| "the keyfile has no uuid".to_owned())?;
        let name = format!("90-NM-{uuid}.yaml");
        let text = match source {
            NetplanSource::Run { id } => self
                .known
                .iter()
                .find(|(k, _)| k == keyfile)
                .map(|(_, y)| y.clone())
                .unwrap_or_else(|| fake_yaml(keyfile, id)),
            NetplanSource::Etc { .. } => fake_yaml(keyfile, &format!("NM-{uuid}")),
        };
        Ok((name, text))
    }
}

/// `FakeTools` de la VM `rpi` sobre `tree`, con `install(tree, "rpi")` ya hecho: las conversiones
/// conocidas son las de sus perfiles de `/run` a sus YAML, y `netplan generate` regenera
/// exactamente los `netplan-*` de `/run` tal como están ahora en el árbol.
pub fn rpi_tools(tree: &Tree) -> FakeTools {
    let run = tree.at("/run/NetworkManager/system-connections");
    let mut known = Vec::new();
    let mut regenerated = Vec::new();
    let mut names: Vec<_> = fs::read_dir(&run)
        .unwrap_or_else(|e| panic!("{}: {e}", run.display()))
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("netplan-") && n.ends_with(".nmconnection"))
        .collect();
    names.sort();
    for name in names {
        let path = run.join(&name);
        let keyfile = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{e}"));
        let meta = fs::metadata(&path).unwrap_or_else(|e| panic!("{e}"));
        regenerated.push(Generated {
            name: name.clone(),
            sha256: sha256_hex(keyfile.as_bytes()),
            size: meta.len(),
            mode: meta.mode() & 0o7777,
            uid: meta.uid(),
            gid: meta.gid(),
        });
        let uuid = keyfile_value(&keyfile, "connection", "uuid").unwrap_or_default();
        let yaml = tree.at(&format!("/etc/netplan/90-NM-{uuid}.yaml"));
        if let Ok(text) = fs::read_to_string(&yaml) {
            known.push((keyfile, text));
        }
    }
    FakeTools {
        netplan: Some(FakeNetplan {
            normalize: Ok(()),
            known,
            yaml_error: None,
            regenerated: Ok(regenerated),
            flags: Vec::new(),
        }),
        ..captured("rpi")
    }
}

impl Tools for FakeTools {
    fn unit_active(&self, unit: &str) -> Result<bool, String> {
        self.units.clone()?;
        Ok(match unit {
            "systemd-networkd.service" => self.networkd.is_some(),
            "NetworkManager.service" => self.nm.is_some(),
            "systemd-resolved.service" => self.resolved.is_some(),
            other => panic!("unidad inesperada: {other}"),
        })
    }

    fn networkctl_list(&self) -> Result<String, String> {
        let out = self.networkd.as_ref();
        out.unwrap_or_else(|| panic!("networkctl con networkd parado"))
            .clone()
    }

    fn nmcli_devices(&self) -> Result<String, String> {
        let out = self.nm.as_ref().map(|(devices, _)| devices);
        out.unwrap_or_else(|| panic!("nmcli con NetworkManager parado"))
            .clone()
    }

    fn nmcli_connections(&self) -> Result<String, String> {
        let out = self.nm.as_ref().map(|(_, connections)| connections);
        out.unwrap_or_else(|| panic!("nmcli con NetworkManager parado"))
            .clone()
    }

    fn ip_addresses(&self) -> Result<String, String> {
        self.ip.0.clone()
    }

    fn ip_routes(&self) -> Result<String, String> {
        self.ip.1.clone()
    }

    fn recovery_problem(&self) -> Option<String> {
        Some("the recovery units are not installed in this tree".to_owned())
    }

    fn nm_normalize(&self, keyfile: &str, _id: &str) -> Result<String, String> {
        let netplan = self
            .netplan
            .as_ref()
            .ok_or("nmcli --offline is not run here")?;
        netplan.normalize.clone().map(|()| keyfile.to_owned())
    }

    fn netplan_yaml(
        &self,
        keyfile: &str,
        source: NetplanSource<'_>,
    ) -> Result<(String, String), String> {
        let netplan = self.netplan.as_ref().ok_or("libnetplan is not run here")?;
        netplan.yaml(keyfile, source)
    }

    fn netplan_regenerated(&self) -> Result<Vec<Generated>, String> {
        let netplan = self
            .netplan
            .as_ref()
            .ok_or("netplan generate is not run here")?;
        netplan.regenerated.clone()
    }

    fn inode_flags(&self, path: &str) -> Result<InodeFlags, String> {
        let netplan = self.netplan.as_ref().ok_or("lsattr is not run here")?;
        netplan
            .flags
            .iter()
            .find(|(p, _)| p == path)
            .map_or(Ok(InodeFlags::default()), |(_, f)| f.clone())
    }

    fn bus_property(&self, property: BusProperty) -> Result<String, String> {
        match property {
            BusProperty::ResolvedDns | BusProperty::ResolvedDomains => {
                let resolved = self.resolved.as_ref();
                let (dns, domains) =
                    resolved.unwrap_or_else(|| panic!("busctl con resolved parado"));
                if property == BusProperty::ResolvedDns {
                    dns.clone()
                } else {
                    domains.clone()
                }
            }
            BusProperty::NetworkManagerDnsMode => {
                assert!(self.nm.is_some(), "busctl a NetworkManager parado");
                self.dns_mode.clone()
            }
        }
    }
}

/// Sin `ip` ni D-Bus: lo que no se observa en un test que no lo usa.
fn not_observed() -> Result<String, String> {
    Err("not observed in this test".to_owned())
}

/// Ningún gestor en ejecución.
pub fn stopped() -> FakeTools {
    FakeTools {
        networkd: None,
        nm: None,
        units: Ok(()),
        ip: (not_observed(), not_observed()),
        resolved: None,
        dns_mode: not_observed(),
        netplan: None,
    }
}

/// Lo que respondieron los servicios activos de la VM `vm` (los ficheros que hay en su fixture).
pub fn captured(vm: &str) -> FakeTools {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/network")
        .join(vm);
    let read = |file: &str| {
        let path = dir.join(file);
        path.exists().then(|| {
            fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        })
    };
    let nm = read("nmcli-device.txt").map(|devices| {
        let connections = read("nmcli-connection.txt");
        let connections = connections.unwrap_or_else(|| panic!("{vm}: falta nmcli-connection"));
        (Ok(devices), Ok(connections))
    });
    let units = read("units.txt").unwrap_or_default();
    let resolved = units
        .lines()
        .any(|l| l == "systemd-resolved active")
        .then(|| {
            let dns =
                read("resolved-dns.json").unwrap_or_else(|| panic!("{vm}: falta resolved-dns"));
            let domains = read("resolved-domains.json");
            let domains = domains.unwrap_or_else(|| panic!("{vm}: falta resolved-domains"));
            (Ok(dns), Ok(domains))
        });
    let observed = |file: &str| read(file).ok_or_else(|| format!("{vm}: no {file} captured"));
    FakeTools {
        networkd: read("networkctl.json").map(Ok),
        nm,
        units: Ok(()),
        ip: (observed("ip-addr.json"), observed("ip-route.json")),
        resolved,
        dns_mode: observed("nm-dns-mode.json"),
        netplan: None,
    }
}

/// Los ficheros de configuración de red de la VM `vm` (`files/` de su fixture) en `tree`, en
/// sus rutas, y el destino de `/etc/resolv.conf` si era un enlace.
pub fn install(tree: &Tree, vm: &str) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/network")
        .join(vm);
    let files = dir.join("files");
    let mut pending = vec![files.clone()];
    while let Some(d) = pending.pop() {
        let Ok(entries) = fs::read_dir(&d) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                pending.push(path);
                continue;
            }
            let rel = path.strip_prefix(&files).unwrap_or_else(|e| panic!("{e}"));
            let body = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{e}"));
            tree.file(&format!("/{}", rel.display()), &body);
        }
    }
    let link = fs::read_to_string(dir.join("resolv-link.txt")).unwrap_or_default();
    let link = link.trim();
    if !link.is_empty() && !link.starts_with('(') {
        let at = tree.at("/etc/resolv.conf");
        let _ = fs::remove_file(&at);
        std::os::unix::fs::symlink(link, &at).unwrap_or_else(|e| panic!("{}: {e}", at.display()));
    }
}

/// La placa de 03 B1 (`end0`, `lo`) con las interfaces de una VM.
pub fn vm(name: &str, interfaces: &[&str]) -> Tree {
    let tree = debian_board(name);
    // Donde `plan` mide el sitio del estado de DebTune.
    tree.dir("/var/lib");
    for (n, i) in interfaces.iter().enumerate() {
        tree.file(
            &format!("/sys/class/net/{i}/address"),
            "52:54:00:00:01:01\n",
        )
        .file(&format!("/sys/class/net/{i}/operstate"), "up\n")
        // Ethernet, como las virtio de las VMs: tipo ARP 1 y sin `DEVTYPE`.
        .file(&format!("/sys/class/net/{i}/type"), "1\n")
        .file(
            &format!("/sys/class/net/{i}/uevent"),
            &format!("INTERFACE={i}\nIFINDEX={}\n", n + 2),
        );
    }
    tree
}
