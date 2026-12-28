//! SSH & Access en solo lectura (glosario DA-01; 02 §5.4): el paquete del servidor, sus unidades y
//! su configuración global en disco, solo como root. Nada de lo que se muestra deriva de una clave (03 E3; glosario
//! DA-03): `sshd -G` no carga las claves de host, que `sshd -T` sí carga (VM `nm`, `strace`,
//! 9-12-2026), y no se abre ningún `.pub`, que podría contener una privada.

use serde::{Deserialize, Serialize};

use super::{Sources, Warnings};

/// El paquete del servidor.
const SERVER_PACKAGE: &str = "openssh-server";
/// Las unidades con que Debian lo arranca: el servicio o, por socket, la unidad `.socket`.
const SERVER_UNITS: [&str; 2] = ["ssh.service", "ssh.socket"];

/// 03 B1, `ssh`. Lo que no se pudo leer falta y lleva su aviso.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ssh {
    /// Si `openssh-server` está instalado: `db:Status-Status` es `installed`, también retenido.
    pub installed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub units: Option<Vec<SshUnit>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<SshConfig>,
}

/// Una unidad como la da `systemctl show`, sin interpretar: activa no es que escuche.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshUnit {
    pub id: String,
    pub load_state: String,
    pub active_state: String,
    pub unit_file_state: String,
}

/// La configuración global en disco (`sshd -G`): fuera de los bloques `Match`, sin comprobar las
/// claves de host ni lo que usa el servidor en ejecución. Los valores, como los escribe `sshd`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshConfig {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub port: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub listen_address: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permit_root_login: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_authentication: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kbd_interactive_authentication: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pubkey_authentication: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authentication_methods: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permit_empty_passwords: Option<String>,
    /// Tal cual: `sshd -G` imprime sin comillas una ruta con espacios.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorized_keys_file: Option<String>,
    /// Las rutas de las claves privadas de host: no se abren.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub host_key: Vec<String>,
}

impl SshConfig {
    /// Cada valor con su palabra clave de `sshd_config(5)`, en el orden en que se muestran; `None`
    /// si `sshd -G` no lo dio. Los de varias líneas, separados por `, `.
    pub fn settings(&self) -> [(&'static str, Option<String>); 10] {
        let list = |v: &[String]| (!v.is_empty()).then(|| v.join(", "));
        [
            ("Port", list(&self.port)),
            ("ListenAddress", list(&self.listen_address)),
            ("PermitRootLogin", self.permit_root_login.clone()),
            (
                "PasswordAuthentication",
                self.password_authentication.clone(),
            ),
            (
                "KbdInteractiveAuthentication",
                self.kbd_interactive_authentication.clone(),
            ),
            ("PubkeyAuthentication", self.pubkey_authentication.clone()),
            ("AuthenticationMethods", self.authentication_methods.clone()),
            ("PermitEmptyPasswords", self.permit_empty_passwords.clone()),
            ("AuthorizedKeysFile", self.authorized_keys_file.clone()),
            ("HostKey", list(&self.host_key)),
        ]
    }
}

/// Lo que se dice de la configuración que se muestra: de dónde sale y lo que no comprueba.
pub const CONFIG_SCOPE: &str =
    "on disk (sshd -G), outside Match blocks; not checked against the running server";

/// `None` si no se pudo saber si está instalado, con su aviso.
pub(super) fn ssh(sources: &Sources<'_>, w: &mut Warnings) -> Option<Ssh> {
    let status = w.keep(sources.tools().package_status(SERVER_PACKAGE))?;
    let Some(text) = status else {
        return Some(not_installed());
    };
    // Una línea por instancia (multiarch): basta una instalada.
    let mut lines = Vec::new();
    for line in text.lines() {
        let Some(fields) = line.split_once('\t') else {
            w.push(format!(
                "dpkg-query printed an unexpected line for {SERVER_PACKAGE}"
            ));
            return None;
        };
        lines.push(fields);
    }
    let version = match lines.iter().find(|(state, _)| *state == "installed") {
        Some((_, version)) => *version,
        None => {
            // Sin instancia instalada: no lo está si dpkg lo da por quitado; en otro estado
            // (`unpacked`, `half-configured`…, p. ej. tras un dpkg interrumpido) no se sabe.
            let unsettled = lines
                .iter()
                .find(|(state, _)| !matches!(*state, "not-installed" | "config-files"));
            if let Some((state, _)) = unsettled {
                w.push(format!(
                    "dpkg reports {SERVER_PACKAGE} as {state}, so the SSH server is not read"
                ));
                return None;
            }
            return Some(not_installed());
        }
    };
    let units = if sources.path("/run/systemd/system").is_dir() {
        let read = w.keep(
            sources
                .tools()
                .unit_properties(&SERVER_UNITS)
                .and_then(|text| units(&text)),
        );
        // Una unidad pedida que `systemctl show` no devuelve falta con su aviso; sin
        // ninguna, no hay lista.
        for id in SERVER_UNITS {
            if read.as_ref().is_some_and(|u| !u.iter().any(|u| u.id == id)) {
                w.push(format!("systemctl show did not print the unit {id}"));
            }
        }
        read.filter(|u| !u.is_empty())
    } else {
        w.push("systemd is not running, so the SSH server units are not read".to_owned());
        None
    };
    let config = match w.keep(sources.tools().sshd_config()) {
        Some(text) => {
            let parsed = config(&text, w);
            w.keep(parsed)
        }
        None => None,
    };
    Some(Ssh {
        installed: true,
        version: Some(version.to_owned()),
        units,
        config,
    })
}

fn not_installed() -> Ssh {
    Ssh {
        installed: false,
        version: None,
        units: None,
        config: None,
    }
}

/// Los bloques de `systemctl show`, separados por una línea vacía.
fn units(text: &str) -> Result<Vec<SshUnit>, String> {
    text.split("\n\n")
        .filter(|block| !block.trim().is_empty())
        .map(|block| {
            let get = |key: &str| {
                block
                    .lines()
                    .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
                    .map(str::to_owned)
                    .ok_or_else(|| format!("systemctl show did not print {key} for the SSH server"))
            };
            Ok(SshUnit {
                id: get("Id")?,
                load_state: get("LoadState")?,
                active_state: get("ActiveState")?,
                unit_file_state: get("UnitFileState")?,
            })
        })
        .collect()
}

/// Las claves de `sshd -G` (`clave valor`, en minúsculas) que se muestran. Una que falta deja su
/// campo vacío con un aviso; sin ninguna línea, error.
fn config(text: &str, w: &mut Warnings) -> Result<SshConfig, String> {
    let mut c = SshConfig::default();
    let mut lines = 0;
    for line in text.lines() {
        let Some((key, value)) = line.split_once(' ') else {
            continue;
        };
        lines += 1;
        let value = value.to_owned();
        match key {
            "port" => c.port.push(value),
            "listenaddress" => c.listen_address.push(value),
            "permitrootlogin" => c.permit_root_login = Some(value),
            "passwordauthentication" => c.password_authentication = Some(value),
            "kbdinteractiveauthentication" => c.kbd_interactive_authentication = Some(value),
            "pubkeyauthentication" => c.pubkey_authentication = Some(value),
            "authenticationmethods" => c.authentication_methods = Some(value),
            "permitemptypasswords" => c.permit_empty_passwords = Some(value),
            "authorizedkeysfile" => c.authorized_keys_file = Some(value),
            "hostkey" => c.host_key.push(value),
            _ => {}
        }
    }
    if lines == 0 {
        return Err("sshd -G printed no configuration".to_owned());
    }
    let missing = [
        ("port", c.port.is_empty()),
        ("listenaddress", c.listen_address.is_empty()),
        ("permitrootlogin", c.permit_root_login.is_none()),
        (
            "passwordauthentication",
            c.password_authentication.is_none(),
        ),
        (
            "kbdinteractiveauthentication",
            c.kbd_interactive_authentication.is_none(),
        ),
        ("pubkeyauthentication", c.pubkey_authentication.is_none()),
        ("authenticationmethods", c.authentication_methods.is_none()),
        ("permitemptypasswords", c.permit_empty_passwords.is_none()),
        ("authorizedkeysfile", c.authorized_keys_file.is_none()),
        ("hostkey", c.host_key.is_empty()),
    ];
    for (key, absent) in missing {
        if absent {
            w.push(format!("sshd -G did not print {key}"));
        }
    }
    Ok(c)
}

#[cfg(test)]
mod tests;
