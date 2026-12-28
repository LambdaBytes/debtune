//! Lo que leen de NetworkManager las órdenes de reactivación (plan de P3, §2.9): la respuesta de
//! `LoadConnections`, el fichero de un perfil y la activación de un dispositivo. Sin procesos: las
//! órdenes las lanza `LiveEffects`, y aquí se decide sobre su salida, para que los tests lo fijen.

use std::time::{Duration, Instant};

/// Donde NetworkManager guarda sus keyfiles, y donde deja los temporales al abortar
/// (`p34c.residues`).
pub(crate) const NM_ETC_DIR: &str = "/etc/NetworkManager/system-connections";
/// Donde Netplan genera los perfiles que activa el NetworkManager de Raspberry Pi OS.
pub(crate) const NM_RUN_DIR: &str = "/run/NetworkManager/system-connections";
/// Los YAML de Netplan, y los de `/run/netplan`, que tapan a los de `/etc/netplan` con su nombre.
pub(crate) const ETC_NETPLAN: &str = "/etc/netplan";
pub(crate) const RUN_NETPLAN: &str = "/run/netplan";
/// El prefijo con el que el parche de Netplan de NetworkManager trata un fichero o un perfil como
/// suyo (`0002-netplan-…`).
pub(crate) const NETPLAN_PREFIX: &str = "netplan-";
/// La llamada barata que espera a que NetworkManager acabe una carga vencida
/// (`p34c.dbus-barrier`): atiende las llamadas en orden.
pub(crate) const NM_BARRIER: [&str; 4] = [
    "org.freedesktop.NetworkManager",
    "/org/freedesktop/NetworkManager",
    "org.freedesktop.NetworkManager",
    "State",
];

/// Cada cuánto se mira la conexión activa de un dispositivo tras `nmcli connection up`.
const POLL: Duration = Duration::from_millis(100);

/// Si `LoadConnections` cargó `file`: responde `(bas)`, si cargó y los que no pudo cargar
/// (`p34.f4-loadconnections`).
pub(crate) fn loaded(reply: &str, file: &str) -> Result<(), String> {
    let parsed: serde_json::Value = serde_json::from_str(reply.trim())
        .map_err(|e| format!("LoadConnections answered {:?}: {e}", reply.trim()))?;
    let ok = parsed["data"][0].as_bool() == Some(true)
        && parsed["data"][1].as_array().is_some_and(Vec::is_empty);
    if ok {
        Ok(())
    } else {
        Err(format!(
            "NetworkManager did not load {file}: LoadConnections answered {}",
            reply.trim()
        ))
    }
}

/// Si el perfil `uuid` viene de `file`, según `nmcli -t -f UUID,FILENAME connection show`:
/// `LoadConnections` también acepta un fichero que no existe (NM lo toma como borrado).
pub(crate) fn profile_is(listed: &str, file: &str, uuid: &str) -> Result<(), String> {
    match crate::inventory::profile_files(listed)?.get(uuid) {
        Some(from) if from == file => Ok(()),
        Some(from) => Err(format!(
            "after loading {file}, the profile {uuid} comes from {from}"
        )),
        None => Err(format!(
            "after loading {file}, NetworkManager has no profile {uuid}"
        )),
    }
}

/// La activación de un dispositivo: el perfil (`GENERAL.CON-UUID`) y su ruta de D-Bus
/// (`GENERAL.CON-PATH`), que cambia con cada activación; vacíos sin ninguna.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Activation {
    pub uuid: String,
    pub path: String,
}

/// La activación de la salida de `nmcli -g GENERAL.CON-UUID,GENERAL.CON-PATH device show`, una
/// línea por campo.
pub(crate) fn activation(text: &str) -> Activation {
    let mut lines = text.lines().map(str::trim);
    Activation {
        uuid: lines.next().unwrap_or_default().to_owned(),
        path: lines.next().unwrap_or_default().to_owned(),
    }
}

/// Espera, desde `start` y hasta `limit`, a que `interface` muestre una activación nueva del
/// perfil `uuid`: ese perfil con otra ruta de D-Bus que la de antes de `up` (`before`). Justo tras
/// `up` el dispositivo puede mostrar aún la activación anterior, también del mismo perfil, que se
/// está desmontando con su configuración IP (`p34b.up-ifname`): aceptarla
/// dejaría verificar sobre lo que había, no sobre lo que se pidió. `read` lee la activación con lo
/// que queda del plazo.
pub(crate) fn wait_new_activation(
    uuid: &str,
    interface: &str,
    before: &Activation,
    limit: Duration,
    start: Instant,
    read: &mut dyn FnMut(Duration) -> Result<Activation, String>,
) -> Result<(), String> {
    let mut seen = before.clone();
    loop {
        let left = limit.saturating_sub(start.elapsed());
        if left.is_zero() {
            return Err(format!(
                "{interface} did not start a new activation of {uuid} within {} ms (before: {} \
                 {}; now: {} {})",
                limit.as_millis(),
                before.uuid,
                before.path,
                seen.uuid,
                seen.path
            ));
        }
        seen = read(left)?;
        if seen.uuid == uuid && !seen.path.is_empty() && seen.path != before.path {
            return Ok(());
        }
        std::thread::sleep(POLL.min(left));
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::{Activation, activation, loaded, profile_is, wait_new_activation};

    const U: &str = "2ea1bcd4-9ecf-489a-87f3-d59bd178bb75";
    const FILE: &str = "/etc/NetworkManager/system-connections/p3-ens3.nmconnection";

    #[test]
    fn load_connections_must_load_the_file() {
        assert_eq!(loaded(r#"{"type":"bas","data":[true,[]]}"#, FILE), Ok(()));
        for reply in [
            format!(r#"{{"type":"bas","data":[false,["{FILE}"]]}}"#),
            r#"{"type":"bas","data":[true,["/x"]]}"#.to_owned(),
            r#"{"type":"bas"}"#.to_owned(),
            "Call failed: Access denied".to_owned(),
        ] {
            assert!(loaded(&reply, FILE).is_err(), "{reply}");
        }
    }

    /// `[true,[]]` también es la respuesta a un fichero que no existe: el perfil tiene que venir
    /// de él.
    #[test]
    fn the_profile_must_come_from_the_loaded_file() {
        let listed = format!("{U}:{FILE}\n72a98199-52df-478f-b8a9-ea80303e0dcb:/run/x\n");
        assert_eq!(profile_is(&listed, FILE, U), Ok(()));
        let err = profile_is(&listed, "/etc/NetworkManager/system-connections/b", U).unwrap_err();
        assert!(err.contains(&format!("comes from {FILE}")), "{err}");
        let err = profile_is("", FILE, U).unwrap_err();
        assert!(err.contains("has no profile"), "{err}");
        assert!(profile_is("a:b:c\n", FILE, U).is_err());
    }

    #[test]
    fn the_activation_of_a_device() {
        let a = activation(&format!(
            "{U}\n/org/freedesktop/NetworkManager/ActiveConnection/28\n"
        ));
        assert_eq!(a.uuid, U);
        assert_eq!(
            a.path,
            "/org/freedesktop/NetworkManager/ActiveConnection/28"
        );
        assert_eq!(activation("\n\n"), Activation::default());
        assert_eq!(activation(""), Activation::default());
    }

    fn act(uuid: &str, n: u32) -> Activation {
        Activation {
            uuid: uuid.to_owned(),
            path: format!("/org/freedesktop/NetworkManager/ActiveConnection/{n}"),
        }
    }

    /// Una activación nueva del perfil es la que tiene otra ruta: la de antes, aunque sea del
    /// mismo perfil y siga en el dispositivo mientras se desmonta, no vale.
    #[test]
    fn only_a_new_activation_of_the_profile_counts() {
        let before = act(U, 28);
        let mut seen = vec![act(U, 28), act(U, 28), act(U, 29)].into_iter();
        let mut read = |_| Ok(seen.next().unwrap_or_else(|| act(U, 29)));
        let r = wait_new_activation(
            U,
            "ens3",
            &before,
            Duration::from_secs(5),
            Instant::now(),
            &mut read,
        );
        assert_eq!(r, Ok(()));

        // Sin activación antes: vale la primera del perfil.
        let mut read = |_| Ok(act(U, 3));
        let r = wait_new_activation(
            U,
            "ens3",
            &Activation::default(),
            Duration::from_secs(5),
            Instant::now(),
            &mut read,
        );
        assert_eq!(r, Ok(()));

        // La de antes sin cambiar, u otro perfil, hasta el límite: error.
        for now in [act(U, 28), act("other", 30), Activation::default()] {
            let mut read = |_| Ok(now.clone());
            let err = wait_new_activation(
                U,
                "ens3",
                &before,
                Duration::from_millis(250),
                Instant::now(),
                &mut read,
            )
            .unwrap_err();
            assert!(err.contains("did not start a new activation"), "{err}");
        }

        // Un fallo al leer se devuelve tal cual.
        let mut read = |_| Err("nmcli device show failed".to_owned());
        let r = wait_new_activation(
            U,
            "ens3",
            &before,
            Duration::from_secs(5),
            Instant::now(),
            &mut read,
        );
        assert_eq!(r, Err("nmcli device show failed".to_owned()));
    }
}
