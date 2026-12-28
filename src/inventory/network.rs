//! `network` (03 B1): las interfaces de `/sys/class/net`, con su dirección de hardware actual, su
//! estado, sus direcciones IPv4 según el kernel y su gestor (`owner`, plan de P3, §2.6).

use std::fs;
use std::net::Ipv4Addr;

use super::{
    Interface, Ipv4Entry, Link, Network, NetworkState, Owner, Owners, Sources, Warnings,
    cannot_read, effective, owner, read,
};
use crate::model::LinkState;

const CLASS_NET: &str = "/sys/class/net";

/// Las interfaces y, aparte, los avisos de sus detectores de owner, que también van en `w`: con
/// alguno, ningún owner se puede dar por bueno (plan de P3, §2.7).
pub(super) fn network(sources: &Sources<'_>, w: &mut Warnings) -> Option<(Network, Vec<String>)> {
    let names = interface_names(sources, w);
    let names = w.keep(names)?;
    let addresses = w.keep(
        sources
            .kernel
            .ipv4_addresses()
            .map_err(|e| format!("cannot query the IPv4 addresses (getifaddrs): {e}")),
    );
    for orphan in addresses
        .iter()
        .flatten()
        .filter(|a| !names.contains(&a.interface))
    {
        w.push(format!(
            "{} has the IPv4 address {}, but {CLASS_NET} does not list it",
            orphan.interface, orphan.address
        ));
    }
    let mut problems = Warnings::default();
    let mut owners = owner::owners(sources, &names, &mut problems);
    w.0.extend(problems.0.iter().cloned());
    let interfaces = names
        .into_iter()
        .map(|name| Interface {
            mac_current: w.keep(mac_current(sources, &name)),
            link: w.keep(link(sources, &name)),
            ipv4: addresses.as_deref().map(|a| ipv4(&name, a, w)),
            owner: owners.remove(&name).unwrap_or_else(Owner::unknown),
            name,
        })
        .collect();
    Some((Network { interfaces }, problems.0))
}

/// Solo las interfaces con su owner, para el plan de red (plan de P3, §2.7). Error si no se
/// puede listar `/sys/class/net`.
pub(super) fn owners(sources: &Sources<'_>) -> Result<Owners, String> {
    let mut warnings = Warnings::default();
    let names = interface_names(sources, &mut warnings)?;
    let mut problems = Warnings::default();
    let mut found = owner::owners(sources, &names, &mut problems);
    Ok(Owners {
        interfaces: names
            .into_iter()
            .map(|name| {
                let owner = found.remove(&name).unwrap_or_else(Owner::unknown);
                (name, owner)
            })
            .collect(),
        problems: problems.0,
        warnings: warnings.0,
    })
}

/// Lo que el plan de red observa (plan de P3, §2.7): los owners, cada interfaz con su MAC, si es
/// Ethernet y dónde está su configuración, lo efectivo y el resolver. Error si no se puede listar
/// `/sys/class/net`.
pub(super) fn state(sources: &Sources<'_>) -> Result<NetworkState, String> {
    let mut warnings = Warnings::default();
    let names = interface_names(sources, &mut warnings)?;
    let mut problems = Warnings::default();
    let (mut found, mut configs) = owner::detect(sources, &names, &mut problems);
    let links = names
        .iter()
        .map(|name| {
            let link = Link {
                mac: mac_current(sources, name),
                ethernet: ethernet(sources, name),
                loopback: loopback(sources, name),
                configs: configs.remove(name).unwrap_or_default(),
            };
            (name.clone(), link)
        })
        .collect::<std::collections::BTreeMap<_, _>>();
    // Solo hace falta su modo si NetworkManager configura alguna interfaz.
    let network_manager = links.values().any(|l: &Link| l.configs.nm.is_some());
    let resolver = effective::resolver(sources, network_manager);
    let effective = effective::effective(sources, resolver.resolved == Ok(true));
    let interfaces = names
        .into_iter()
        .map(|name| {
            let owner = found.remove(&name).unwrap_or_else(Owner::unknown);
            (name, owner)
        })
        .collect();
    Ok(NetworkState {
        owners: Owners {
            interfaces,
            problems: problems.0,
            warnings: warnings.0,
        },
        links,
        effective,
        resolver,
    })
}

/// Si `name` es Ethernet: tipo ARP 1 (`ARPHRD_ETHER`), sin el directorio `wireless` y sin
/// `DEVTYPE` en `uevent`, que tienen Wi-Fi, VLAN, bridge, bond y demás.
fn ethernet(sources: &Sources<'_>, name: &str) -> Result<bool, String> {
    let type_path = format!("{CLASS_NET}/{name}/type");
    let kind = read(sources, &type_path).map_err(|e| cannot_read(&type_path, &e))?;
    let wireless = sources
        .path(&format!("{CLASS_NET}/{name}/wireless"))
        .is_dir();
    let uevent_path = format!("{CLASS_NET}/{name}/uevent");
    let uevent = read(sources, &uevent_path).map_err(|e| cannot_read(&uevent_path, &e))?;
    let devtype = uevent.lines().any(|l| l.starts_with("DEVTYPE="));
    Ok(kind.trim() == "1" && !wireless && !devtype)
}

/// Si `name` es el loopback: tipo ARP 772 (`ARPHRD_LOOPBACK`). Lo que no se puede leer no lo es: la
/// regla de la ruta por defecto lo trata entonces como cualquier interfaz (plan de P3, §2.9).
fn loopback(sources: &Sources<'_>, name: &str) -> bool {
    read(sources, &format!("{CLASS_NET}/{name}/type")).is_ok_and(|kind| kind.trim() == "772")
}

/// Nombres de las interfaces, ordenados. Cada interfaz es un directorio (un enlace a su
/// dispositivo); las demás entradas, como `bonding_masters`, no son interfaces.
fn interface_names(sources: &Sources<'_>, w: &mut Warnings) -> Result<Vec<String>, String> {
    let entries = fs::read_dir(sources.path(CLASS_NET)).map_err(|e| cannot_read(CLASS_NET, &e))?;
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| cannot_read(CLASS_NET, &e))?;
        if !entry.path().is_dir() {
            continue;
        }
        match entry.file_name().into_string() {
            Ok(name) => names.push(name),
            Err(name) => w.push(format!(
                "{CLASS_NET} lists an interface whose name is not UTF-8: {name:?}"
            )),
        }
    }
    names.sort();
    Ok(names)
}

fn mac_current(sources: &Sources<'_>, name: &str) -> Result<String, String> {
    let path = format!("{CLASS_NET}/{name}/address");
    let text = read(sources, &path).map_err(|e| cannot_read(&path, &e))?;
    match text.trim() {
        "" => Err(format!("{name} has no hardware address ({path} is empty)")),
        mac => Ok(mac.to_owned()),
    }
}

fn link(sources: &Sources<'_>, name: &str) -> Result<LinkState, String> {
    let path = format!("{CLASS_NET}/{name}/operstate");
    let text = read(sources, &path).map_err(|e| cannot_read(&path, &e))?;
    let state = text.trim();
    LinkState::ALL
        .iter()
        .copied()
        .find(|s| s.as_str() == state)
        .ok_or_else(|| format!("unexpected value in {path}: {state:?}"))
}

/// Direcciones de `name` como `dirección/prefijo`. Una dirección sin máscara o con una máscara
/// que no es un prefijo se omite con su aviso.
fn ipv4(name: &str, addresses: &[Ipv4Entry], w: &mut Warnings) -> Vec<String> {
    addresses
        .iter()
        .filter(|a| a.interface == name)
        .filter_map(|a| match a.netmask {
            None => {
                w.push(format!(
                    "{name}: the IPv4 address {} has no netmask",
                    a.address
                ));
                None
            }
            Some(mask) => match prefix_len(mask) {
                Some(prefix) => Some(format!("{}/{prefix}", a.address)),
                None => {
                    w.push(format!(
                        "{name}: the netmask {mask} of {} is not a prefix",
                        a.address
                    ));
                    None
                }
            },
        })
        .collect()
}

/// Longitud del prefijo de una máscara de unos seguidos de ceros (`255.255.255.0` → 24).
fn prefix_len(mask: Ipv4Addr) -> Option<u32> {
    let bits = u32::from(mask);
    let ones = bits.leading_ones();
    (bits == u32::MAX.checked_shl(32 - ones).unwrap_or(0)).then_some(ones)
}

#[cfg(test)]
mod tests {
    use super::prefix_len;

    #[test]
    fn prefixes_are_contiguous_masks() {
        let cases = [
            ([0, 0, 0, 0], Some(0)),
            ([255, 0, 0, 0], Some(8)),
            ([255, 255, 255, 0], Some(24)),
            ([255, 255, 255, 254], Some(31)),
            ([255, 255, 255, 255], Some(32)),
            ([255, 0, 255, 0], None),
            ([0, 0, 0, 255], None),
        ];
        for (mask, expected) in cases {
            assert_eq!(prefix_len(mask.into()), expected, "{mask:?}");
        }
    }
}
