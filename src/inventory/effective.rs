//! Lo efectivo de la red para el plan (plan de P3, §2.7): las direcciones y las rutas IPv4 del
//! kernel (`ip -j`), los DNS y dominios por enlace de systemd-resolved y las evidencias del resolver
//! (D8). Solo lee: órdenes de `Tools` y el enlace de `/etc/resolv.conf`.

use std::collections::BTreeMap;
use std::fs;
use std::net::Ipv4Addr;

use serde_json::Value;

use super::tools::BusProperty;
use super::{Effective, EffectiveAddress, EffectiveLink, EffectiveRoute, Resolver, Sources};

const RESOLVED: &str = "systemd-resolved.service";
const RESOLV_CONF: &str = "/etc/resolv.conf";

/// Las direcciones y rutas del kernel y, con resolved activo, sus DNS y dominios por enlace.
pub(super) fn effective(sources: &Sources<'_>, resolved: bool) -> Result<Effective, String> {
    let tools = sources.tools;
    let addresses = tools.ip_addresses().and_then(|t| addresses(&t))?;
    let routes = tools.ip_routes().and_then(|t| routes(&t))?;
    let mut links = addresses;
    let mut dns_problem = None;
    if resolved {
        let per_link = tools
            .bus_property(BusProperty::ResolvedDns)
            .and_then(|t| resolved_dns(&t))
            .and_then(|dns| {
                let domains = tools
                    .bus_property(BusProperty::ResolvedDomains)
                    .and_then(|t| resolved_domains(&t))?;
                Ok((dns, domains))
            });
        match per_link {
            Ok((dns, domains)) => {
                for link in links.values_mut() {
                    link.dns = Some(dns.get(&link.index).cloned().unwrap_or_default());
                    link.domains = Some(domains.get(&link.index).cloned().unwrap_or_default());
                }
            }
            Err(e) => dns_problem = Some(e),
        }
    }
    Ok(Effective {
        links,
        routes,
        dns_problem,
    })
}

/// Las evidencias del resolver (D8): si resolved está activo, adónde apunta `/etc/resolv.conf` y,
/// con NetworkManager activo, `DnsManager.Mode`.
pub(super) fn resolver(sources: &Sources<'_>, network_manager: bool) -> Resolver {
    let tools = sources.tools;
    let resolved = tools.unit_active(RESOLVED);
    let resolv_conf = match fs::symlink_metadata(sources.path(RESOLV_CONF)) {
        Ok(m) if m.file_type().is_symlink() => fs::read_link(sources.path(RESOLV_CONF))
            .map(|t| Some(t.to_string_lossy().into_owned()))
            .map_err(|e| format!("cannot read the link {RESOLV_CONF}: {e}")),
        Ok(_) => Ok(None),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot read {RESOLV_CONF}: {e}")),
    };
    let nm_mode = network_manager.then(|| {
        tools
            .bus_property(BusProperty::NetworkManagerDnsMode)
            .and_then(|t| string_property(&t))
    });
    Resolver {
        resolved,
        resolv_conf,
        nm_mode,
    }
}

fn json(text: &str, what: &str) -> Result<Value, String> {
    serde_json::from_str(text).map_err(|e| format!("{what} printed invalid JSON: {e}"))
}

/// Por nombre: el índice y las direcciones IPv4 de `ip -j -4 addr show`.
fn addresses(text: &str) -> Result<BTreeMap<String, EffectiveLink>, String> {
    const WHAT: &str = "ip -j -4 addr show";
    let json = json(text, WHAT)?;
    let links = json
        .as_array()
        .ok_or_else(|| format!("{WHAT} did not print a list"))?;
    let mut out = BTreeMap::new();
    for link in links {
        let name = link.get("ifname").and_then(Value::as_str);
        let index = link
            .get("ifindex")
            .and_then(Value::as_u64)
            .and_then(|i| u32::try_from(i).ok());
        let (Some(name), Some(index)) = (name, index) else {
            return Err(format!(
                "{WHAT} has a link without ifname or ifindex: {link}"
            ));
        };
        let mut found = Vec::new();
        for info in link
            .get("addr_info")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let address = info
                .get("local")
                .and_then(Value::as_str)
                .and_then(|a| a.parse::<Ipv4Addr>().ok());
            let prefix = info
                .get("prefixlen")
                .and_then(Value::as_u64)
                .and_then(|p| u8::try_from(p).ok())
                .filter(|p| *p <= 32);
            let (Some(address), Some(prefix)) = (address, prefix) else {
                return Err(format!(
                    "{WHAT}: {name} has an address without local or prefixlen: {info}"
                ));
            };
            found.push(EffectiveAddress {
                address,
                prefix,
                dynamic: info.get("dynamic").and_then(Value::as_bool) == Some(true),
            });
        }
        out.insert(
            name.to_owned(),
            EffectiveLink {
                index,
                addresses: found,
                dns: None,
                domains: None,
            },
        );
    }
    Ok(out)
}

/// Las rutas de `ip -j -4 route show table main`, una por interfaz de salida: una multipath da
/// una por cada `nexthops`. Las que no salen por una interfaz (`blackhole`, `unreachable`,
/// `prohibit`) no son de ninguna y no se listan.
fn routes(text: &str) -> Result<Vec<EffectiveRoute>, String> {
    const WHAT: &str = "ip -j -4 route show table main";
    let json = json(text, WHAT)?;
    let list = json
        .as_array()
        .ok_or_else(|| format!("{WHAT} did not print a list"))?;
    let gateway = |hop: &Value| match hop.get("gateway").and_then(Value::as_str) {
        Some(g) => g
            .parse::<Ipv4Addr>()
            .map(Some)
            .map_err(|_| format!("{WHAT} has a gateway that is not IPv4: {g}")),
        None => Ok(None),
    };
    let mut out = Vec::new();
    for route in list {
        let Some(dst) = route.get("dst").and_then(Value::as_str) else {
            return Err(format!("{WHAT} has a route without dst: {route}"));
        };
        let destination = match dst {
            "default" => None,
            dst => Some(
                network(dst)
                    .ok_or_else(|| format!("{WHAT} has a destination that is not IPv4: {dst}"))?,
            ),
        };
        let protocol = route
            .get("protocol")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let metric = route
            .get("metric")
            .and_then(Value::as_u64)
            .and_then(|m| u32::try_from(m).ok());
        let hops: Vec<&Value> = match route.get("nexthops").and_then(Value::as_array) {
            Some(hops) => hops.iter().collect(),
            None => vec![route],
        };
        for hop in hops {
            let Some(dev) = hop.get("dev").and_then(Value::as_str) else {
                continue;
            };
            out.push(EffectiveRoute {
                destination,
                gateway: gateway(hop)?,
                device: dev.to_owned(),
                protocol: protocol.to_owned(),
                metric,
            });
        }
    }
    Ok(out)
}

/// `a.b.c.d/p` o `a.b.c.d` (un /32), como lo escribe `ip`.
fn network(text: &str) -> Option<(Ipv4Addr, u8)> {
    match text.split_once('/') {
        Some((a, p)) => Some((a.parse().ok()?, p.parse().ok().filter(|p| *p <= 32)?)),
        None => Some((text.parse().ok()?, 32)),
    }
}

/// `{"type": T, "data": D}` de `busctl --json=short`: `D` si el tipo es `T`.
fn data(text: &str, expected: &str) -> Result<Value, String> {
    let what = "busctl --json=short get-property";
    let mut json = json(text, what)?;
    match json.get("type").and_then(Value::as_str) {
        Some(t) if t == expected => Ok(json.get_mut("data").map(Value::take).unwrap_or_default()),
        other => Err(format!(
            "{what} printed the type {other:?} where {expected} was expected"
        )),
    }
}

fn string_property(text: &str) -> Result<String, String> {
    data(text, "s")?
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| "busctl printed a string property that is not a string".to_owned())
}

/// Los DNS IPv4 de resolved por índice de enlace, de `DNS` (`a(iiay)`). Los de familia 10
/// (IPv6) no se gestionan en P3 y no cuentan; los globales (índice 0), tampoco.
fn resolved_dns(text: &str) -> Result<BTreeMap<u32, Vec<Ipv4Addr>>, String> {
    let bad =
        || "systemd-resolved DNS has an entry that is not (index, family, address)".to_owned();
    let mut out: BTreeMap<u32, Vec<Ipv4Addr>> = BTreeMap::new();
    for entry in data(text, "a(iiay)")?.as_array().ok_or_else(bad)? {
        let [index, family, bytes] = entry.as_array().map(Vec::as_slice).ok_or_else(bad)? else {
            return Err(bad());
        };
        let (Some(index), Some(family), Some(bytes)) =
            (index.as_u64(), family.as_u64(), bytes.as_array())
        else {
            return Err(bad());
        };
        if index == 0 || family != 2 {
            continue;
        }
        let octets: Vec<u8> = bytes
            .iter()
            .map(|b| b.as_u64().and_then(|b| u8::try_from(b).ok()))
            .collect::<Option<_>>()
            .ok_or_else(bad)?;
        let octets: [u8; 4] = octets.try_into().map_err(|_| bad())?;
        let index = u32::try_from(index).map_err(|_| bad())?;
        out.entry(index).or_default().push(Ipv4Addr::from(octets));
    }
    Ok(out)
}

/// Los dominios de búsqueda de resolved por índice de enlace, de `Domains` (`a(isb)`), sin los de
/// enrutado (`~`), que P3 no gestiona.
fn resolved_domains(text: &str) -> Result<BTreeMap<u32, Vec<String>>, String> {
    let bad =
        || "systemd-resolved Domains has an entry that is not (index, domain, route)".to_owned();
    let mut out: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    for entry in data(text, "a(isb)")?.as_array().ok_or_else(bad)? {
        let [index, domain, route_only] = entry.as_array().map(Vec::as_slice).ok_or_else(bad)?
        else {
            return Err(bad());
        };
        let (Some(index), Some(domain), Some(route_only)) =
            (index.as_u64(), domain.as_str(), route_only.as_bool())
        else {
            return Err(bad());
        };
        if index == 0 || route_only {
            continue;
        }
        let index = u32::try_from(index).map_err(|_| bad())?;
        out.entry(index).or_default().push(domain.to_owned());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::{addresses, resolved_dns, resolved_domains, routes};

    #[test]
    fn ip_json_gives_addresses_with_their_origin_and_routes() {
        let links = addresses(
            r#"[{"ifindex":2,"ifname":"ens3","addr_info":[{"family":"inet","local":"10.0.2.15","prefixlen":24,"dynamic":true},{"family":"inet","local":"192.0.2.7","prefixlen":32}]},{"ifindex":3,"ifname":"ens4","addr_info":[]}]"#,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let ens3 = &links["ens3"];
        assert_eq!(ens3.index, 2);
        assert_eq!(ens3.addresses.len(), 2);
        assert!(ens3.addresses[0].dynamic);
        assert!(!ens3.addresses[1].dynamic);
        assert!(links["ens4"].addresses.is_empty());

        let got = routes(
            r#"[{"dst":"default","gateway":"10.0.2.2","dev":"ens3","protocol":"dhcp","metric":1024},{"dst":"10.0.2.0/24","dev":"ens3","protocol":"kernel","scope":"link"},{"dst":"10.0.2.3","dev":"ens3","protocol":"dhcp"}]"#,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(got[0].destination, None);
        assert_eq!(got[0].gateway, Some(Ipv4Addr::new(10, 0, 2, 2)));
        assert_eq!(got[0].metric, Some(1024));
        assert_eq!(got[1].destination, Some((Ipv4Addr::new(10, 0, 2, 0), 24)));
        assert_eq!(got[2].destination, Some((Ipv4Addr::new(10, 0, 2, 3), 32)));
        assert!(addresses("not json").is_err());
        assert!(routes(r#"[{"gateway":"10.0.2.2"}]"#).is_err());
        // Una ruta que no sale por ninguna interfaz no es de ninguna; una multipath, de cada una
        // de las suyas (revisión de Rust de P3-2b, hallazgo 1).
        let got = routes(
            r#"[{"type":"blackhole","dst":"192.0.2.0/24","flags":[]},{"dst":"default","protocol":"static","nexthops":[{"gateway":"10.0.2.2","dev":"ens3","weight":1},{"gateway":"10.0.3.2","dev":"ens4","weight":1}]}]"#,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let devices: Vec<&str> = got.iter().map(|r| r.device.as_str()).collect();
        assert_eq!(devices, ["ens3", "ens4"]);
        assert!(got.iter().all(|r| r.destination.is_none()));
    }

    #[test]
    fn resolved_properties_are_per_link_and_ipv4_only() {
        let dns = resolved_dns(
            r#"{"type":"a(iiay)","data":[[2,2,[10,0,2,3]],[0,2,[9,9,9,9]],[3,10,[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1]],[2,2,[1,1,1,1]]]}"#,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            dns.get(&2),
            Some(&vec![Ipv4Addr::new(10, 0, 2, 3), Ipv4Addr::new(1, 1, 1, 1)])
        );
        assert_eq!(dns.get(&0), None);
        assert_eq!(dns.get(&3), None);
        let domains = resolved_domains(
            r#"{"type":"a(isb)","data":[[2,"example.org",false],[2,"corp",true],[0,"global.example",false]]}"#,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(domains.get(&2), Some(&vec!["example.org".to_owned()]));
        assert!(resolved_dns(r#"{"type":"s","data":"x"}"#).is_err());
    }
}
