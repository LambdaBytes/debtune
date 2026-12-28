//! La red de `APPLY`, `VERIFY` y la reversión (plan de P3, §2.8): las tandas, la reactivación de
//! cada una, la verificación de lo que se escribió y la de que lo efectivo vuelve a lo de antes.
//!
//! `APPLY` empieza por las interfaces que pierden su fuente de ruta por defecto y espera a que la
//! dejen antes de reactivar las demás; la reversión va al revés.
//!
//! Una tanda restaura sus ficheros y reactiva cada interfaz con su gestor (`networkctl reload` y
//! `reconfigure`, o la carga del keyfile y `nmcli connection up`; §2.9), y en la primera (`other`)
//! espera a que las interfaces que no tenían ruta por defecto la dejen.
//! Solo entonces empieza la tanda de las que la perdieron: un `reload` nunca ve restaurado el
//! fichero de la que la recupera con el de la que la recibió aún sin restaurar, y DebTune nunca deja dos rutas por defecto.
//!

use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::time::Duration;

use super::{Ctx, Fail, check};
use crate::adapters::network::link_record;
use crate::adapters::{FieldId, NetKey};
use crate::inventory::Effective;
use crate::model::{TransactionState, Verification};
use crate::planner::{ExpectedAddresses, ExpectedDefault, NetworkTarget};
use crate::state::{
    AddressRecord, Batch, Check, DefaultRoute, InterfaceRecord, LinkRecord, NetworkRecord,
    Reactivate, RouteRecord, Stage,
};

/// Lo que puede tardar cada orden de reactivación al revertir.
pub(super) const REACTIVATE_LIMIT: Duration = Duration::from_secs(10);
/// Lo que se espera a que una interfaz deje la ruta por defecto que recibió.
pub(super) const ROUTE_WAIT: Duration = Duration::from_secs(10);
/// Lo que se espera a que lo efectivo vuelva a lo de antes: una concesión de DHCP (§2.8).
pub(super) const SETTLE_WAIT: Duration = Duration::from_secs(60);
/// Cada cuánto se vuelve a mirar lo efectivo mientras se espera.
const POLL: Duration = Duration::from_millis(250);

/// Las tandas de `APPLY`, en su orden.
pub(super) const APPLY: [Batch; 2] = [Batch::LosesDefault, Batch::Other];
/// Las tandas de la reversión, en su orden: la inversa de `APPLY`.
pub(super) const REVERSE: [Batch; 2] = [Batch::Other, Batch::LosesDefault];

/// El campo dueño de los ficheros de una interfaz (P3-3a): todos sus `set` comparten el fichero.
pub(super) fn owner(id: &str) -> String {
    FieldId::network(id, NetKey::MatchName).path()
}

/// El campo dueño de los ficheros de un campo de red; `None` si no es de red.
pub(super) fn owner_of(field: &str) -> Option<String> {
    match FieldId::parse(field)? {
        FieldId::Network { id, .. } => Some(owner(&id)),
        FieldId::System(_) => None,
    }
}

/// Las interfaces de `batch`, en el orden inverso al de `APPLY`.
pub(super) fn batch(net: &NetworkRecord, batch: Batch) -> Vec<&InterfaceRecord> {
    net.interfaces
        .iter()
        .rev()
        .filter(|i| i.batch == batch)
        .collect()
}

/// Espera, mirando lo efectivo cada `POLL`, a que `done` lo acepte o pase `limit`; devuelve lo
/// último que se leyó, o el error si no se pudo leer.
fn settle(
    ctx: &Ctx<'_>,
    limit: Duration,
    done: impl Fn(&Effective) -> bool,
) -> Result<Effective, String> {
    let start = ctx.actions.now_mono()?;
    let limit_ms = u64::try_from(limit.as_millis()).unwrap_or(u64::MAX);
    loop {
        let last = ctx
            .actions
            .network()
            .and_then(|state| state.effective)
            .map_err(|e| format!("what runs cannot be read: {e}"));
        if last.as_ref().is_ok_and(&done) {
            return last;
        }
        if ctx.actions.now_mono()?.saturating_sub(start) >= limit_ms {
            return last;
        }
        ctx.actions.sleep(POLL);
    }
}

/// Si corre una ruta por defecto por `name`.
fn has_default(e: &Effective, name: &str) -> bool {
    e.routes
        .iter()
        .any(|r| r.destination.is_none() && r.device == name)
}

/// Lo que queda hasta `until` (ms de `CLOCK_MONOTONIC`, `ARM` + 60 s); error si ya pasó.
pub(super) fn left(ctx: &Ctx<'_>, until: u64) -> Result<Duration, String> {
    let now = ctx.actions.now_mono()?;
    until
        .checked_sub(now)
        .filter(|ms| *ms > 0)
        .map(Duration::from_millis)
        .ok_or_else(|| "the 60 s of APPLY and VERIFY ran out".to_owned())
}

/// Reactiva `interfaces` con su gestor (plan de P3, §2.9): un `networkctl reload` si alguna es de
/// networkd y el `reconfigure` de cada una de ellas; después, cada una de NetworkManager en su
/// orden, con la carga de su keyfile y `up` de su perfil en ella. `limit` da el límite de cada
/// orden al lanzarla. Ninguna espera a la configuración IP: la esperan la tanda y la verificación.
fn reactivate_with(
    ctx: &Ctx<'_>,
    interfaces: &[&InterfaceRecord],
    limit: &dyn Fn() -> Result<Duration, String>,
) -> Result<(), String> {
    let networkd: Vec<&InterfaceRecord> = interfaces
        .iter()
        .copied()
        .filter(|i| i.reactivate == Some(Reactivate::Networkd))
        .collect();
    if !networkd.is_empty() {
        ctx.actions
            .networkd_reload(limit()?)
            .map_err(|e| format!("reactivating the network: {e}"))?;
        for i in &networkd {
            ctx.actions
                .networkd_reconfigure(&i.name, limit()?)
                .map_err(|e| format!("reactivating {}: {e}", i.name))?;
        }
    }
    for i in interfaces {
        match &i.reactivate {
            Some(Reactivate::Networkd) => {}
            Some(Reactivate::NetworkManager {
                file,
                uuid,
                netplan: None,
            }) => {
                ctx.actions
                    .nm_load(file, uuid, limit()?)
                    .map_err(|e| format!("reactivating {}: {e}", i.name))?;
                ctx.actions
                    .nm_up(uuid, &i.name, limit()?)
                    .map_err(|e| format!("reactivating {}: {e}", i.name))?;
            }
            // Un perfil de Netplan ya se cargó, con su barrera y sus comprobaciones, al escribirlo
            // o al restaurar su YAML (plan de P3, §2.10, §3 y §4): queda `up`.
            Some(Reactivate::NetworkManager {
                uuid,
                netplan: Some(_),
                ..
            }) => {
                ctx.actions
                    .nm_up(uuid, &i.name, limit()?)
                    .map_err(|e| format!("reactivating {}: {e}", i.name))?;
            }
            // `Store::load` la pone o rechaza la transacción: no llega aquí.
            None => {
                return Err(format!(
                    "reactivating {}: the network record does not say how (internal error)",
                    i.name
                ));
            }
        }
    }
    Ok(())
}

/// Reactiva las interfaces de una tanda de `APPLY`, ya escritos sus ficheros, con cada orden
/// acotada a lo que queda hasta `until` (se mata al vencer). En la tanda `loses_default`, cada
/// interfaz tiene que dejar su ruta por defecto antes de seguir: así nunca hay dos.
pub(super) fn activate(
    ctx: &Ctx<'_>,
    interfaces: &[&InterfaceRecord],
    batch: Batch,
    until: u64,
) -> Result<(), String> {
    if interfaces.is_empty() {
        return Ok(());
    }
    reactivate_with(ctx, interfaces, &|| left(ctx, until))?;
    if batch != Batch::LosesDefault {
        return Ok(());
    }
    let names: Vec<&str> = interfaces.iter().map(|i| i.name.as_str()).collect();
    let last = settle(ctx, left(ctx, until)?, |e| {
        names.iter().all(|name| !has_default(e, name))
    })?;
    let kept: Vec<&str> = names
        .iter()
        .copied()
        .filter(|name| has_default(&last, name))
        .collect();
    if kept.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "{} still has a default route by the deadline of APPLY: the other interfaces were \
             not reactivated, so there are never two",
            kept.join(", ")
        ))
    }
}

/// Si lo efectivo cumple la verificación `v` de `t` (§2.8, paso 3).
fn verdict(e: &Effective, t: &NetworkTarget, v: Verification) -> Result<(), Fail> {
    let name = t.record.name.as_str();
    let expected = &t.expected;
    let Some(link) = e.links.get(name) else {
        return Err(Fail::No(format!("{name} is not there")));
    };
    let mine = || e.routes.iter().filter(|r| r.device == name);
    match v {
        Verification::ConfiguredAddress => match &expected.addresses {
            ExpectedAddresses::Static(list) => {
                let missing: Vec<String> = list
                    .iter()
                    .filter(|(address, prefix)| {
                        !link
                            .addresses
                            .iter()
                            .any(|a| a.address == *address && a.prefix == *prefix && !a.dynamic)
                    })
                    .map(|(a, p)| format!("{a}/{p}"))
                    .collect();
                if missing.is_empty() {
                    Ok(())
                } else {
                    Err(Fail::No(format!("{name} lacks {}", missing.join(", "))))
                }
            }
            ExpectedAddresses::Dynamic => {
                if link.addresses.iter().any(|a| a.dynamic) {
                    Ok(())
                } else {
                    Err(Fail::No(format!("{name} has no address from DHCP")))
                }
            }
        },
        Verification::ConfiguredRoutes => {
            let defaults: Vec<_> = mine().filter(|r| r.destination.is_none()).collect();
            let default_ok = match expected.default_route {
                ExpectedDefault::Via(g) => defaults.iter().any(|r| r.gateway == Some(g)),
                ExpectedDefault::Dhcp => defaults.iter().any(|r| r.protocol == "dhcp"),
                ExpectedDefault::Absent => defaults.is_empty(),
                ExpectedDefault::Unchecked => true,
            };
            if !default_ok {
                return Err(Fail::No(format!(
                    "the default route of {name} is not {:?}",
                    expected.default_route
                )));
            }
            let missing: Vec<String> = expected
                .routes
                .iter()
                .filter(|want| {
                    !mine().any(|r| {
                        r.destination == Some((want.destination.address, want.destination.prefix))
                            && r.gateway == want.gateway
                            // `ip -j route` no da `metric` cuando es 0.
                            && want.metric.is_none_or(|m| r.metric.unwrap_or(0) == m)
                    })
                })
                .map(|r| format!("{}/{}", r.destination.address, r.destination.prefix))
                .collect();
            if missing.is_empty() {
                Ok(())
            } else {
                Err(Fail::No(format!(
                    "{name} has no route to {}",
                    missing.join(", ")
                )))
            }
        }
        Verification::ConfiguredDns => {
            let (Some(dns), Some(domains)) = (&link.dns, &link.domains) else {
                return Err(Fail::Unavailable(format!(
                    "the DNS of {name} in systemd-resolved cannot be read"
                )));
            };
            let have: BTreeSet<&Ipv4Addr> = dns.iter().collect();
            let want: BTreeSet<&Ipv4Addr> = expected.dns.iter().collect();
            let dns_ok = if expected.exact_dns {
                have == want
            } else {
                want.is_subset(&have)
            };
            if !dns_ok {
                return Err(Fail::No(format!(
                    "the DNS of {name} are {dns:?}, {:?} was written",
                    expected.dns
                )));
            }
            // Un nombre DNS no distingue la caja, y resolved deja la grafía del primero: con
            // `Domains=Lab.Example. lab.example`, `Lab.Example` (networkd 257, VM `nd`, 4-12-2026).
            let has = |d: &String| domains.iter().any(|h| h.eq_ignore_ascii_case(d));
            if expected.domains.iter().all(has) {
                Ok(())
            } else {
                Err(Fail::No(format!(
                    "the search domains of {name} are {domains:?}, {:?} was written",
                    expected.domains
                )))
            }
        }
        _ => Ok(()),
    }
}

/// `VERIFY` de la red (§2.8, paso 3): espera hasta `until` a que pasen las verificaciones de cada
/// interfaz (DHCP puede tardar) y da la última lectura de cada una. Cada comprobación va al campo
/// dueño de la interfaz.
pub(super) fn verify_apply(ctx: &Ctx<'_>, targets: &[NetworkTarget], until: u64) -> Vec<Check> {
    let limit = left(ctx, until).unwrap_or(Duration::ZERO);
    let last = settle(ctx, limit, |e| {
        targets
            .iter()
            .all(|t| t.expected.checks.iter().all(|v| verdict(e, t, *v).is_ok()))
    });
    let mut out = Vec::new();
    for t in targets {
        let field = owner(&t.record.id);
        for v in &t.expected.checks {
            let result = match &last {
                Ok(e) => verdict(e, t, *v),
                Err(why) => Err(Fail::Unavailable(why.clone())),
            };
            out.push(check(&field, Stage::Apply, *v, result));
        }
    }
    out
}

/// Por qué se detiene la reversión de red: con el estado final que le corresponde (§2.8: un
/// fallo de activación, `failed`; lo que no se puede comprobar, `unknown`) y el motivo.
pub(super) type Stop = (TransactionState, String);

/// Reactiva las interfaces de una tanda, ya restaurados sus ficheros. En la tanda `other`, las
/// que no tenían ruta por defecto antes tienen que dejar la que recibieron antes de seguir.
pub(super) fn reactivate(
    ctx: &Ctx<'_>,
    interfaces: &[&InterfaceRecord],
    batch: Batch,
) -> Result<(), Stop> {
    let failed = |why: String| (TransactionState::Failed, why);
    if interfaces.is_empty() {
        return Ok(());
    }
    reactivate_with(ctx, interfaces, &|| Ok(REACTIVATE_LIMIT)).map_err(failed)?;
    if batch != Batch::Other {
        return Ok(());
    }
    let gained: Vec<&str> = interfaces
        .iter()
        .filter(|i| i.before.default_routes.is_empty())
        .map(|i| i.name.as_str())
        .collect();
    let last = settle(ctx, ROUTE_WAIT, |e| {
        gained.iter().all(|name| !has_default(e, name))
    })
    .map_err(|why| {
        (
            TransactionState::Unknown,
            format!(
                "whether {} left its default route is unknown: {why}",
                gained.join(", ")
            ),
        )
    })?;
    let left: Vec<&str> = gained
        .iter()
        .copied()
        .filter(|name| has_default(&last, name))
        .collect();
    if left.is_empty() {
        Ok(())
    } else {
        Err(failed(format!(
            "{} still has a default route {} s after it was restored: the interfaces that lost \
             theirs are left as they are, so there are never two",
            left.join(", "),
            ROUTE_WAIT.as_secs()
        )))
    }
}

/// La red de una dirección: la dirección con los bits de host a cero.
fn network(a: &AddressRecord) -> (Ipv4Addr, u8) {
    let bits = u32::from(a.address);
    let mask = u32::MAX.checked_shl(32 - u32::from(a.prefix)).unwrap_or(0);
    (Ipv4Addr::from(bits & mask), a.prefix)
}

/// Por qué las direcciones de `now` no son las de `before`: las estáticas, las mismas; las de
/// DHCP, una en cada red que tenía (la concesión puede dar otra dirección de esa red).
fn addresses_differ(before: &LinkRecord, now: &LinkRecord) -> Option<String> {
    let fixed = |l: &LinkRecord| -> BTreeSet<(Ipv4Addr, u8)> {
        l.addresses
            .iter()
            .filter(|a| !a.dynamic)
            .map(|a| (a.address, a.prefix))
            .collect()
    };
    let leased = |l: &LinkRecord| -> BTreeSet<(Ipv4Addr, u8)> {
        l.addresses
            .iter()
            .filter(|a| a.dynamic)
            .map(network)
            .collect()
    };
    if fixed(before) != fixed(now) {
        return Some(format!(
            "its static addresses are {:?}, they were {:?}",
            fixed(now),
            fixed(before)
        ));
    }
    if leased(before) != leased(now) {
        return Some(format!(
            "its DHCP networks are {:?}, they were {:?}",
            leased(now),
            leased(before)
        ));
    }
    None
}

fn routes_differ(before: &LinkRecord, now: &LinkRecord) -> Option<String> {
    let defaults =
        |l: &LinkRecord| -> BTreeSet<DefaultRoute> { l.default_routes.iter().cloned().collect() };
    let routes = |l: &LinkRecord| -> BTreeSet<RouteRecord> { l.routes.iter().copied().collect() };
    if defaults(before) != defaults(now) {
        return Some(format!(
            "its default routes are {:?}, they were {:?}",
            defaults(now),
            defaults(before)
        ));
    }
    if routes(before) != routes(now) {
        return Some(format!(
            "its managed routes are {:?}, they were {:?}",
            routes(now),
            routes(before)
        ));
    }
    None
}

/// `None` si coinciden; `Some(Ok)` si difieren; `Some(Err)` si no se pueden leer ahora.
fn dns_differ(before: &LinkRecord, now: &LinkRecord) -> Option<Result<String, String>> {
    fn set<T: Ord + Clone>(v: &[T]) -> BTreeSet<T> {
        v.iter().cloned().collect()
    }
    if let Some(dns) = &before.dns {
        match &now.dns {
            None => return Some(Err("its DNS in systemd-resolved cannot be read".to_owned())),
            Some(now_dns) if set(now_dns) != set(dns) => {
                return Some(Ok(format!("its DNS are {now_dns:?}, they were {dns:?}")));
            }
            Some(_) => {}
        }
    }
    if let Some(domains) = &before.domains {
        match &now.domains {
            None => {
                return Some(Err(
                    "its domains in systemd-resolved cannot be read".to_owned()
                ));
            }
            Some(now_domains) if set(now_domains) != set(domains) => {
                return Some(Ok(format!(
                    "its search domains are {now_domains:?}, they were {domains:?}"
                )));
            }
            Some(_) => {}
        }
    }
    None
}

/// Si lo efectivo de `i` vuelve a ser lo de antes.
fn restored(e: &Effective, i: &InterfaceRecord) -> bool {
    let now = link_record(e, &i.name, &i.destinations);
    addresses_differ(&i.before, &now).is_none()
        && routes_differ(&i.before, &now).is_none()
        && dns_differ(&i.before, &now).is_none()
}

/// La verificación de la reversión de red (§2.8): por interfaz, sus direcciones, sus rutas y,
/// si resolved los tenía, sus DNS, contra lo guardado en `ARM`, con hasta `SETTLE_WAIT` para
/// que DHCP los devuelva. Cada comprobación va al campo dueño de la interfaz.
pub(super) fn verify_rollback(ctx: &Ctx<'_>, net: &NetworkRecord) -> Vec<Check> {
    let stage = Stage::Rollback;
    let last = settle(ctx, SETTLE_WAIT, |e| {
        net.interfaces.iter().all(|i| restored(e, i))
    });
    let mut out = Vec::new();
    for i in &net.interfaces {
        let field = owner(&i.id);
        let with_dns = i.before.dns.is_some() || i.before.domains.is_some();
        let effective = match &last {
            Ok(e) => e,
            Err(why) => {
                let unavailable = || Err(Fail::Unavailable(why.clone()));
                out.push(check(
                    &field,
                    stage,
                    Verification::ConfiguredAddress,
                    unavailable(),
                ));
                out.push(check(
                    &field,
                    stage,
                    Verification::ConfiguredRoutes,
                    unavailable(),
                ));
                if with_dns {
                    out.push(check(
                        &field,
                        stage,
                        Verification::ConfiguredDns,
                        unavailable(),
                    ));
                }
                continue;
            }
        };
        let now = link_record(effective, &i.name, &i.destinations);
        let named = |why: String| Fail::No(format!("{}: {why}", i.name));
        out.push(check(
            &field,
            stage,
            Verification::ConfiguredAddress,
            addresses_differ(&i.before, &now).map_or(Ok(()), |why| Err(named(why))),
        ));
        out.push(check(
            &field,
            stage,
            Verification::ConfiguredRoutes,
            routes_differ(&i.before, &now).map_or(Ok(()), |why| Err(named(why))),
        ));
        if with_dns {
            let dns = match dns_differ(&i.before, &now) {
                None => Ok(()),
                Some(Ok(why)) => Err(named(why)),
                Some(Err(why)) => Err(Fail::Unavailable(format!("{}: {why}", i.name))),
            };
            out.push(check(&field, stage, Verification::ConfiguredDns, dns));
        }
    }
    out
}
