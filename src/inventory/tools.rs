//! Órdenes externas de solo lectura con las que el inventario pregunta a los gestores de red en
//! ejecución (plan de P3, §2.6). Van detrás de `Tools`, como el kernel detrás de `Kernel`, para
//! que los tests fijen su salida: ningún test de detector ejecuta `LiveTools`.

use std::io::Read;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::apt::{AptMode, AptOutput, INSTALLED_FORMAT, NO_HOOKS, READ_ONLY};
use super::nm_netplan::{self, Generated, InodeFlags, NetplanSource};
use crate::adapters::FIXED_PATH;

pub trait Tools {
    /// Si la unidad de systemd está activa (`systemctl is-active`). Error si no se puede saber,
    /// p. ej. porque systemd no es el init.
    fn unit_active(&self, unit: &str) -> Result<bool, String>;
    /// La salida de `networkctl --json=short list`.
    fn networkctl_list(&self) -> Result<String, String>;
    /// La salida de `nmcli -t -f DEVICE,STATE,CON-UUID device`.
    fn nmcli_devices(&self) -> Result<String, String>;
    /// La salida de `nmcli -t -f UUID,FILENAME connection show`.
    fn nmcli_connections(&self) -> Result<String, String>;
    /// La salida de `ip -j -4 addr show` (plan de P3, §2.7).
    fn ip_addresses(&self) -> Result<String, String>;
    /// La salida de `ip -j -4 route show table main`.
    fn ip_routes(&self) -> Result<String, String>;
    /// La salida de `busctl --json=short get-property` de `property`.
    fn bus_property(&self, property: BusProperty) -> Result<String, String>;
    /// Por qué no está armada en este sistema la reversión de red al arrancar (`rollback_armed`,
    /// plan de P3, §2.8); `None` si lo está. Decide si su red se puede escribir.
    fn recovery_problem(&self) -> Option<String>;
    /// Raspberry Pi OS (plan de P3, §2.10): `keyfile` como lo serializa NetworkManager, con
    /// `nmcli --offline connection modify connection.id <id>`.
    fn nm_normalize(&self, _keyfile: &str, _id: &str) -> Result<String, String> {
        Err(NO_NETPLAN.to_owned())
    }
    /// El YAML que su NetworkManager escribiría de `keyfile`, ya normalizado: `(nombre, texto)`.
    fn netplan_yaml(
        &self,
        _keyfile: &str,
        _source: NetplanSource<'_>,
    ) -> Result<(String, String), String> {
        Err(NO_NETPLAN.to_owned())
    }
    /// Los `netplan-*.nmconnection` que `netplan generate` da de los YAML actuales.
    fn netplan_regenerated(&self) -> Result<Vec<Generated>, String> {
        Err(NO_NETPLAN.to_owned())
    }
    /// Las marcas de inodo de `path` (`lsattr -d`), de un fichero o de un directorio.
    fn inode_flags(&self, _path: &str) -> Result<InodeFlags, String> {
        Err(NO_NETPLAN.to_owned())
    }
    /// `${db:Status-Status}<TAB>${Version}` de `package` (`dpkg-query -W`); `None` si dpkg no lo
    /// conoce. Las fuentes que no lo sobrescriben no tienen paquetes instalados.
    fn package_status(&self, _package: &str) -> Result<Option<String>, String> {
        Ok(None)
    }
    /// `systemctl show -p Id,LoadState,ActiveState,UnitFileState` de `units`.
    fn unit_properties(&self, _units: &[&str]) -> Result<String, String> {
        Err(NO_UNITS.to_owned())
    }
    /// Los servicios que systemd tiene en memoria (`systemctl list-units --type=service --all
    /// --output=json`). Las fuentes que no lo sobrescriben no tienen ninguno.
    fn service_units(&self) -> Result<String, String> {
        Ok("[]".to_owned())
    }
    /// El estado de fichero de `units` (`systemctl list-unit-files --type=service --output=json --
    /// units`): cada nombre es un patrón, sin escapes. Sin ninguno, systemd los listaría todos.
    fn unit_files(&self, _units: &[&str]) -> Result<String, String> {
        Ok("[]".to_owned())
    }
    /// La salida de `sshd -G`: la configuración global en disco, sin cargar las claves de host. Su
    /// error es de una categoría fija, nunca su stderr, que puede traer bytes de una clave.
    fn sshd_config(&self) -> Result<String, String> {
        Err("the SSH server is not observed on this source".to_owned())
    }
    /// Los objetivos configurados de APT (`apt-get indextargets --no-release-info`): un bloque de
    /// campos por objetivo, separados por una línea vacía.
    fn apt_index_targets(&self) -> Result<AptOutput, String> {
        Err(NO_APT.to_owned())
    }
    /// La simulación de `apt-get -s` de `mode`.
    fn apt_simulate(&self, _mode: AptMode) -> Result<AptOutput, String> {
        Err(NO_APT.to_owned())
    }
    /// Las simulaciones de `upgrade` y de `dist-upgrade`, en ese orden. Las fuentes que no lo
    /// sobrescriben las hacen una tras otra.
    fn apt_simulations(&self) -> [Result<AptOutput, String>; 2] {
        [
            self.apt_simulate(AptMode::Upgrade),
            self.apt_simulate(AptMode::DistUpgrade),
        ]
    }
    /// `${db:Status-Want}<TAB>${binary:Package}` de cada paquete (`dpkg-query -W`).
    fn package_wants(&self) -> Result<String, String> {
        Err(NO_APT.to_owned())
    }
    /// Lo que dice `dpkg --audit`.
    fn dpkg_audit(&self) -> Result<String, String> {
        Err(NO_APT.to_owned())
    }
    /// Los registros de `apt-cache show` de cada `pkg:arch=version` de `specs` (plan de P4, P4-3).
    fn apt_cache_show(&self, _specs: &[String]) -> Result<AptOutput, String> {
        Err(NO_APT.to_owned())
    }
    /// `dpkg-query -W -f INSTALLED_FORMAT`: una línea por paquete que dpkg conoce.
    fn installed_packages(&self) -> Result<String, String> {
        Err(NO_APT.to_owned())
    }
}

/// Lo que dicen las órdenes de Netplan donde no se ejecutan.
const NO_NETPLAN: &str = "Netplan is not run on this source";
/// Lo que dicen las órdenes de APT donde no se ejecutan.
const NO_APT: &str = "APT is not observed on this source";
/// Lo que dicen las órdenes de los servicios donde no se ejecutan.
const NO_UNITS: &str = "no service is observed on this source";

/// Las propiedades de D-Bus que lee el plan de red (plan de P3, §2.7), sin root (P3-2, VMs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BusProperty {
    /// Los DNS de systemd-resolved por enlace, `a(iiay)`: índice, familia y dirección.
    ResolvedDns,
    /// Los dominios de systemd-resolved por enlace, `a(isb)`: índice, dominio y si es de
    /// enrutado.
    ResolvedDomains,
    /// A quién entrega NetworkManager sus DNS, `s` (§1.6).
    NetworkManagerDnsMode,
}

impl BusProperty {
    /// Servicio, objeto, interfaz y propiedad.
    pub const fn args(self) -> [&'static str; 4] {
        match self {
            BusProperty::ResolvedDns => [
                "org.freedesktop.resolve1",
                "/org/freedesktop/resolve1",
                "org.freedesktop.resolve1.Manager",
                "DNS",
            ],
            BusProperty::ResolvedDomains => [
                "org.freedesktop.resolve1",
                "/org/freedesktop/resolve1",
                "org.freedesktop.resolve1.Manager",
                "Domains",
            ],
            BusProperty::NetworkManagerDnsMode => [
                "org.freedesktop.NetworkManager",
                "/org/freedesktop/NetworkManager/DnsManager",
                "org.freedesktop.NetworkManager.DnsManager",
                "Mode",
            ],
        }
    }
}

/// Las órdenes del sistema en ejecución.
#[derive(Debug, Clone, Copy, Default)]
pub struct LiveTools;

/// Un sistema sin gestores de red en ejecución: ninguna unidad está activa, así que no se le
/// pregunta nada más. Es lo que usa `Sources::new`, la de los tests que no tratan de ellos.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoServices;

const SYSTEMCTL: &str = "/usr/bin/systemctl";
const NETWORKCTL: &str = "/usr/bin/networkctl";
const NMCLI: &str = "/usr/bin/nmcli";
const IP: &str = "/usr/bin/ip";
const BUSCTL: &str = "/usr/bin/busctl";
const DPKG_QUERY: &str = "/usr/bin/dpkg-query";
const SSHD: &str = "/usr/sbin/sshd";
const CAT: &str = "/usr/bin/cat";
const APT_GET: &str = "/usr/bin/apt-get";
const APT_CACHE: &str = "/usr/bin/apt-cache";
const DPKG: &str = "/usr/bin/dpkg";

/// Lo que puede tardar cada orden de APT: sin su caché, cada una vuelve a leer las listas, de 1,1 a
/// 1,4 s en la VM `nm` y bastante más en una Raspberry Pi 3B+. Van en un hilo, así que la TUI no
/// las espera.
const APT_LIMIT: Duration = Duration::from_secs(120);

/// Lo que puede tardar una orden antes de que se mate: `nmcli`, `networkctl` y `busctl` esperan a
/// D-Bus, y un servicio colgado no puede colgar el inventario. Las del inventario van en serie y la
/// TUI las espera: en el peor caso, 22 s, con las tres del servidor SSH y las tres de los servicios
/// (en VM responden en milisegundos); el plan de red suma las de `ip`, `busctl` y `systemctl` del
/// resolver (plan de P3, §2.7).
const LIMIT: Duration = Duration::from_secs(2);

impl Tools for LiveTools {
    fn recovery_problem(&self) -> Option<String> {
        crate::adapters::recovery::live_problem()
    }

    fn unit_active(&self, unit: &str) -> Result<bool, String> {
        let out = run(SYSTEMCTL, &["is-active", "--quiet", unit])?;
        active(out.status.code()).ok_or_else(|| out.failure(SYSTEMCTL, &["is-active", unit]))
    }

    fn networkctl_list(&self) -> Result<String, String> {
        stdout(NETWORKCTL, &["--json=short", "list"])
    }

    fn nmcli_devices(&self) -> Result<String, String> {
        stdout(NMCLI, &["-t", "-f", "DEVICE,STATE,CON-UUID", "device"])
    }

    fn nmcli_connections(&self) -> Result<String, String> {
        stdout(NMCLI, &["-t", "-f", "UUID,FILENAME", "connection", "show"])
    }

    fn ip_addresses(&self) -> Result<String, String> {
        stdout(IP, &["-j", "-4", "addr", "show"])
    }

    fn ip_routes(&self) -> Result<String, String> {
        stdout(IP, &["-j", "-4", "route", "show", "table", "main"])
    }

    fn nm_normalize(&self, keyfile: &str, id: &str) -> Result<String, String> {
        let args = nm_netplan::normalize_args(id);
        stdout_fed(
            nm_netplan::PYTHON,
            &args,
            keyfile.as_bytes(),
            nm_netplan::LIMIT,
        )
    }

    fn netplan_yaml(
        &self,
        keyfile: &str,
        source: NetplanSource<'_>,
    ) -> Result<(String, String), String> {
        let args = nm_netplan::yaml_args(source);
        nm_netplan::parse_yaml(&stdout_fed(
            nm_netplan::PYTHON,
            &args,
            keyfile.as_bytes(),
            nm_netplan::LIMIT,
        )?)
    }

    fn netplan_regenerated(&self) -> Result<Vec<Generated>, String> {
        let args = nm_netplan::regenerate_args();
        nm_netplan::parse_generated(&stdout_within(
            nm_netplan::PYTHON,
            &args,
            nm_netplan::LIMIT,
        )?)
    }

    fn inode_flags(&self, path: &str) -> Result<InodeFlags, String> {
        nm_netplan::parse_lsattr(&stdout(nm_netplan::LSATTR, &["-d", "--", path])?)
    }

    fn package_status(&self, package: &str) -> Result<Option<String>, String> {
        // `dpkg-query` expande `\t` y `\n`: con los caracteres de verdad en los argumentos, un aviso
        // que los copia ya no sería de una línea.
        let args = [
            "-W",
            "-f",
            r"${db:Status-Status}\t${Version}\n",
            "--",
            package,
        ];
        let out = run(DPKG_QUERY, &args)?;
        if out.status.success() {
            return String::from_utf8(out.stdout)
                .map(Some)
                .map_err(|_| format!("{DPKG_QUERY} printed text that is not UTF-8"));
        }
        // dpkg 1.22: exit 1 y «no packages found matching» para un paquete que no conoce.
        let unknown = String::from_utf8_lossy(&out.stderr).contains("no packages found matching");
        if out.status.code() == Some(1) && unknown {
            return Ok(None);
        }
        Err(out.failure(DPKG_QUERY, &args))
    }

    fn unit_properties(&self, units: &[&str]) -> Result<String, String> {
        let mut args = vec!["show", "-p", "Id,LoadState,ActiveState,UnitFileState", "--"];
        args.extend_from_slice(units);
        stdout(SYSTEMCTL, &args)
    }

    fn service_units(&self) -> Result<String, String> {
        stdout(
            SYSTEMCTL,
            &[
                "list-units",
                "--type=service",
                "--all",
                "--output=json",
                "--no-pager",
            ],
        )
    }

    fn unit_files(&self, units: &[&str]) -> Result<String, String> {
        let mut args = vec![
            "list-unit-files",
            "--type=service",
            "--output=json",
            "--no-pager",
            "--",
        ];
        args.extend_from_slice(units);
        unit_files(run(SYSTEMCTL, &args)?, &args)
    }

    fn sshd_config(&self) -> Result<String, String> {
        // `sshd -G` deja fuera sin decirlo lo que un `Include` con comodín no puede listar, y sale
        // con 0: solo se lee con un root que lo lee todo.
        if !nix::unistd::geteuid().is_root() {
            return Err("the SSH server configuration is read only as root".to_owned());
        }
        // Las capacidades que conserva un hijo tras `execve`, no las de este proceso:
        // un `cat` de su propio `status`, ejecutado como `sshd`, sin capacidades de fichero.
        let status = stdout(CAT, &["/proc/self/status"])?;
        let uid_map = std::fs::read_to_string("/proc/self/uid_map").unwrap_or_default();
        let gid_map = std::fs::read_to_string("/proc/self/gid_map").unwrap_or_default();
        if !reads_everything(&uid_map, &gid_map, &status) {
            return Err(
                "the SSH server configuration is not read: this root cannot read every file \
                 (a user namespace or missing capabilities)"
                    .to_owned(),
            );
        }
        sshd_output(run(SSHD, &["-G"])?)
    }

    fn apt_index_targets(&self) -> Result<AptOutput, String> {
        // Sin `--format`: `Optional` solo sale en los bloques (APT 3.0.4, VM `nm`).
        apt("indextargets", &["indextargets", "--no-release-info"])
    }

    fn apt_simulate(&self, mode: AptMode) -> Result<AptOutput, String> {
        let quiet = "APT::Get::Show-User-Simulation-Note=false";
        let what = format!("-s {}", mode.command());
        apt(&what, &["-s", "-o", quiet, mode.command()])
    }

    /// A la vez: cada una es un `apt-get` de un solo hilo que en una Raspberry Pi 3B+, de cuatro
    /// núcleos, tarda unos 31 s de CPU (#28, #30), y en serie sumaban 63 s.
    fn apt_simulations(&self) -> [Result<AptOutput, String>; 2] {
        let (upgrade, dist_upgrade) = both(
            || self.apt_simulate(AptMode::Upgrade),
            || self.apt_simulate(AptMode::DistUpgrade),
            "apt-get -s dist-upgrade",
        );
        [upgrade, dist_upgrade]
    }

    fn package_wants(&self) -> Result<String, String> {
        let args = ["-W", "-f", r"${db:Status-Want}\t${binary:Package}\n"];
        stdout_bounded(DPKG_QUERY, &args, APT_LIMIT, &STOP_APT)
    }

    /// Sin lock ni cachés, como las demás lecturas de APT, y con `--all-versions`, que pasa por encima
    /// de un `APT::Cache::AllVersions=false` del sistema (VM `nd`). Un `spec` que no existe no da
    /// registro y no cambia el exit: quien lee comprueba que cada uno tenga el suyo.
    fn apt_cache_show(&self, specs: &[String]) -> Result<AptOutput, String> {
        let mut all: Vec<&str> = READ_ONLY.to_vec();
        all.extend_from_slice(&["--all-versions", "show"]);
        all.extend(specs.iter().map(String::as_str));
        let out = run_bounded_fed(APT_CACHE, &all, APT_LIMIT, &STOP_APT, None)?;
        apt_output(out, "apt-cache", "show")
    }

    fn installed_packages(&self) -> Result<String, String> {
        stdout_bounded(
            DPKG_QUERY,
            &["-W", "-f", INSTALLED_FORMAT],
            APT_LIMIT,
            &STOP_APT,
        )
    }

    fn dpkg_audit(&self) -> Result<String, String> {
        // Es una comprobación (dpkg(1), EXIT STATUS): 1 si encuentra algo, con su texto.
        let out = run_bounded(DPKG, &["--audit"], APT_LIMIT, &STOP_APT)?;
        let text = match out.status.code() {
            Some(0 | 1) => utf8(out.stdout, DPKG, &["--audit"])?,
            _ => return Err(out.failure(DPKG, &["--audit"])),
        };
        Ok(audit_text(text, &out.stderr))
    }

    fn bus_property(&self, property: BusProperty) -> Result<String, String> {
        let [service, object, interface, name] = property.args();
        stdout(
            BUSCTL,
            &[
                "--json=short",
                "get-property",
                service,
                object,
                interface,
                name,
            ],
        )
    }
}

/// Lo que dice `dpkg --audit`: su stdout y, si escribió por stderr (algunas quejas, como un campo
/// obligatorio que falta, van solo por ahí), cuántas líneas, sin copiarlas.
fn audit_text(mut stdout: String, stderr: &[u8]) -> String {
    let said = String::from_utf8_lossy(stderr)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .count();
    if said > 0 {
        stdout.push_str(&format!(
            "dpkg --audit wrote {said} lines to stderr: run sudo dpkg --audit to see them\n"
        ));
    }
    stdout
}

/// Si root lo lee todo: con `uid_map` y `gid_map` iguales a la identidad entera (el espacio de
/// nombres de usuario inicial: en otro, un fichero cuyo UID o GID no está en el mapa no se salta) y
/// con `CAP_DAC_OVERRIDE` efectiva en `status` (`CapEff`, bit 1), el de un hijo, que salta los
/// permisos de lectura y de recorrido de ficheros y directorios (capabilities(7)).
fn reads_everything(uid_map: &str, gid_map: &str, status: &str) -> bool {
    let identity = |map: &str| map.split_whitespace().eq(["0", "0", "4294967295"]);
    let dac_override = status
        .lines()
        .find_map(|l| l.strip_prefix("CapEff:"))
        .and_then(|v| u64::from_str_radix(v.trim(), 16).ok())
        .is_some_and(|caps| caps & 0b10 != 0);
    identity(uid_map) && identity(gid_map) && dac_override
}

/// `first` en este hilo y `second` en otro, a la vez. Sin hilo, `second` no corre y su resultado es
/// ese error; un pánico de `second` sigue en este hilo.
fn both<A, B: Send>(
    first: impl FnOnce() -> A,
    second: impl FnOnce() -> Result<B, String> + Send,
    what: &str,
) -> (A, Result<B, String>) {
    thread::scope(|scope| {
        let spawned = thread::Builder::new()
            .name("apt".to_owned())
            .spawn_scoped(scope, second);
        let a = first();
        let b = match spawned {
            Ok(handle) => handle
                .join()
                .unwrap_or_else(|p| std::panic::resume_unwind(p)),
            Err(e) => Err(format!("cannot start {what}: {e}")),
        };
        (a, b)
    })
}

/// `apt-get` sin lock, sin escribir sus cachés (`READ_ONLY`, plan de P4, P4-1) y sin ganchos: los
/// de `APT::Install` se ejecutan también al simular (VM `nm`, 9-12-2026), y `NO_HOOKS`, leído al
/// final con `-c /dev/stdin`, los vacía. `what` nombra la orden en los avisos.
fn apt(what: &str, args: &[&str]) -> Result<AptOutput, String> {
    apt_with(what, args, &STOP_APT)
}

fn apt_with(what: &str, args: &[&str], stop: &AtomicBool) -> Result<AptOutput, String> {
    let mut all: Vec<&str> = READ_ONLY.to_vec();
    all.extend_from_slice(args);
    all.extend_from_slice(&["-c", "/dev/stdin"]);
    let out = run_bounded_fed(APT_GET, &all, APT_LIMIT, stop, Some(NO_HOOKS.as_bytes()))?;
    apt_output(out, "apt-get", what)
}

/// Lo que dejó una orden de APT, sin nada de lo que escribió: sus mensajes copian URIs con las
/// credenciales que lleven, y APT imprime la contraseña decodificada (VM `nm`).
/// Su fallo es de una categoría fija, y su stderr al acabar bien, un recuento.
fn apt_output(out: Output, program: &str, what: &str) -> Result<AptOutput, String> {
    if !out.status.success() {
        return Err(format!(
            "{program} {what} failed ({}); run {program} {what} to see why",
            out.status
        ));
    }
    let said = String::from_utf8_lossy(&out.stderr);
    let warnings = said.lines().filter(|l| !l.trim().is_empty()).count();
    let problems = said
        .lines()
        .filter(|l| l.starts_with("W:") || l.starts_with("E:"))
        .count();
    let stdout = String::from_utf8(out.stdout)
        .map_err(|_| format!("{program} {what} printed text that is not UTF-8"))?;
    Ok(AptOutput {
        stdout,
        warnings,
        problems,
    })
}

/// La configuración que imprimió `sshd -G`, o la categoría de su fallo.
fn sshd_output(out: Output) -> Result<String, String> {
    if out.status.success() {
        return String::from_utf8(out.stdout)
            .map_err(|_| format!("{SSHD} -G printed text that is not UTF-8"));
    }
    Err(sshd_failure(&out.stderr).to_owned())
}

/// La categoría de un fallo de `sshd -G`. Su stderr solo se compara con un patrón fijo y se
/// descarta: con un `Include` que nombra una clave de host, trae trozos de ella.
fn sshd_failure(stderr: &[u8]) -> &'static str {
    let denied = b"Permission denied";
    if stderr.windows(denied.len()).any(|w| w == denied) {
        "sshd -G cannot read the SSH server configuration: permission denied"
    } else {
        "sshd -G rejects the SSH server configuration; sudo sshd -t shows why"
    }
}

/// Lo que dice el exit code de `systemctl is-active` (systemd 257): 0 activa, 3 parada, 4 no
/// existe (P3-1, VM netinst); otro valor, p. ej. sin systemd como init, no dice si lo está.
fn active(code: Option<i32>) -> Option<bool> {
    match code {
        Some(0) => Some(true),
        Some(3 | 4) => Some(false),
        _ => None,
    }
}

impl Tools for NoServices {
    fn unit_active(&self, _unit: &str) -> Result<bool, String> {
        Ok(false)
    }

    fn recovery_problem(&self) -> Option<String> {
        Some("no systemd unit runs on this source".to_owned())
    }

    fn networkctl_list(&self) -> Result<String, String> {
        Err("systemd-networkd is not running".to_owned())
    }

    fn nmcli_devices(&self) -> Result<String, String> {
        Err("NetworkManager is not running".to_owned())
    }

    fn nmcli_connections(&self) -> Result<String, String> {
        Err("NetworkManager is not running".to_owned())
    }

    fn ip_addresses(&self) -> Result<String, String> {
        Err("the running network is not observed from this source".to_owned())
    }

    fn ip_routes(&self) -> Result<String, String> {
        Err("the running network is not observed from this source".to_owned())
    }

    fn bus_property(&self, _property: BusProperty) -> Result<String, String> {
        Err("no service is running".to_owned())
    }
}

struct Output {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

impl Output {
    /// En una línea, como todo aviso: el stderr puede traer varias.
    fn failure(&self, program: &str, args: &[&str]) -> String {
        let stderr = String::from_utf8_lossy(&self.stderr);
        let stderr: Vec<&str> = stderr
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        format!(
            "{program} {} failed ({}): {}",
            args.join(" "),
            self.status,
            stderr.join(" ")
        )
    }
}

/// Una orden que tiene que acabar bien en `limit` (plan de P3, §2.8: `networkctl`, `systemd-run` y
/// `systemctl` del protocolo de red), con su fallo en una línea.
pub(crate) fn run_checked(program: &str, args: &[&str], limit: Duration) -> Result<(), String> {
    let out = run_within(program, args, limit)?;
    if out.status.success() {
        Ok(())
    } else {
        Err(out.failure(program, args))
    }
}

/// La salida de una orden que tiene que acabar bien, como texto.
pub(crate) fn stdout(program: &str, args: &[&str]) -> Result<String, String> {
    stdout_within(program, args, LIMIT)
}

/// `stdout` con su límite: se mata si no acaba en `limit` (las órdenes de NetworkManager del
/// protocolo de red, plan de P3, §2.9).
pub(crate) fn stdout_within(
    program: &str,
    args: &[&str],
    limit: Duration,
) -> Result<String, String> {
    let out = run_within(program, args, limit)?;
    if !out.status.success() {
        return Err(out.failure(program, args));
    }
    String::from_utf8(out.stdout).map_err(|_| {
        format!(
            "{program} {} printed text that is not UTF-8",
            args.join(" ")
        )
    })
}

/// `run_within` con el límite de las órdenes del inventario.
fn run(program: &str, args: &[&str]) -> Result<Output, String> {
    run_within(program, args, LIMIT)
}

/// `stdout_within` con `stdin` como entrada del hijo: el descriptor del bloqueo que tiene que
/// retener (plan de P3, §2.10, §3, paso 5).
pub(crate) fn stdout_holding(
    program: &str,
    args: &[&str],
    limit: Duration,
    stdin: std::os::fd::OwnedFd,
) -> Result<String, String> {
    let out = run_with(program, args, limit, Stdio::from(stdin), None)?;
    if !out.status.success() {
        return Err(out.failure(program, args));
    }
    String::from_utf8(out.stdout).map_err(|_| {
        format!(
            "{program} {} printed text that is not UTF-8",
            args.join(" ")
        )
    })
}

/// `program` con el entorno vacío salvo el `PATH` fijo y `LC_ALL=C` (los estados de `nmcli` en
/// inglés), desde `/`, sin shell y con stdin nulo; se mata si no acaba en `limit`.
fn run_within(program: &str, args: &[&str], limit: Duration) -> Result<Output, String> {
    run_with(program, args, limit, Stdio::null(), None)
}

/// `stdout_within` con `input` como entrada del hijo: lo que no puede ir en sus argumentos, que
/// cualquiera lee en `/proc/<pid>/cmdline` y que `failure` copia en el error (un keyfile con los
/// secretos de 802.1X).
pub(crate) fn stdout_fed(
    program: &str,
    args: &[&str],
    input: &[u8],
    limit: Duration,
) -> Result<String, String> {
    let out = run_with(program, args, limit, Stdio::piped(), Some(input.to_vec()))?;
    if !out.status.success() {
        return Err(out.failure(program, args));
    }
    String::from_utf8(out.stdout).map_err(|_| {
        format!(
            "{program} {} printed text that is not UTF-8",
            args.join(" ")
        )
    })
}

/// La salida de `systemctl list-unit-files`: si ningún patrón casa, systemd 257 imprime `[]` y sale
/// con 1, y eso es una lista vacía, no un fallo.
fn unit_files(out: Output, args: &[&str]) -> Result<String, String> {
    let none = out.status.code() == Some(1) && out.stdout.trim_ascii() == b"[]";
    if !out.status.success() && !none {
        return Err(out.failure(SYSTEMCTL, args));
    }
    String::from_utf8(out.stdout).map_err(|_| {
        format!(
            "{SYSTEMCTL} {} printed text that is not UTF-8",
            args.join(" ")
        )
    })
}

#[cfg(test)]
mod at_once {
    use std::sync::mpsc;
    use std::time::Duration;

    use super::both;

    /// Cada una espera a ver empezar a la otra: en serie, la primera no la vería nunca y daría
    /// `false` a los 10 s.
    #[test]
    fn both_run_at_the_same_time_and_keep_their_order() {
        let (to_second, from_first) = mpsc::channel();
        let (to_first, from_second) = mpsc::channel();
        let wait = Duration::from_secs(10);
        let (first, second) = both(
            move || {
                to_second.send("first").unwrap();
                from_second.recv_timeout(wait)
            },
            move || {
                to_first.send("second").unwrap();
                Ok::<_, String>(from_first.recv_timeout(wait))
            },
            "the second",
        );
        assert_eq!(first, Ok("second"));
        assert_eq!(second, Ok(Ok("first")));
    }

    #[test]
    #[should_panic(expected = "the second broke")]
    fn a_panic_of_the_second_is_not_swallowed() {
        let _ = both(
            || (),
            || -> Result<(), String> { panic!("the second broke") },
            "it",
        );
    }
}

#[cfg(test)]
mod listed_files {
    use std::os::unix::process::ExitStatusExt;
    use std::process::ExitStatus;

    use super::{Output, unit_files};

    fn out(code: i32, stdout: &str) -> Output {
        Output {
            status: ExitStatus::from_raw(code << 8),
            stdout: stdout.as_bytes().to_vec(),
            stderr: b"boom".to_vec(),
        }
    }

    /// systemd 257 (host, 10-12-2026): `[]` y 1 sin coincidencias; otra salida con 1 es un fallo.
    #[test]
    fn no_matching_unit_file_is_an_empty_list() {
        let args = ["list-unit-files", "--", "getty@tty1.service"];
        assert_eq!(unit_files(out(1, "[]\n"), &args).as_deref(), Ok("[]\n"));
        assert_eq!(unit_files(out(0, "[{}]\n"), &args).as_deref(), Ok("[{}]\n"));
        assert_eq!(
            unit_files(out(1, ""), &args),
            Err(
                "/usr/bin/systemctl list-unit-files -- getty@tty1.service failed (exit status: 1): \
                 boom"
                    .to_owned()
            )
        );
        assert!(unit_files(out(4, "[]\n"), &args).is_err());
    }
}

#[cfg(test)]
mod fed {
    /// Lo que va por la entrada no está en los argumentos y llega entero, aunque pase de la
    /// tubería.
    #[test]
    fn the_input_reaches_the_child_through_stdin() {
        let input = "secret=x\n".repeat(20_000);
        let out = super::stdout_fed(
            "/usr/bin/cat",
            &[],
            input.as_bytes(),
            std::time::Duration::from_secs(10),
        );
        assert_eq!(out.as_deref(), Ok(input.as_str()));
    }
}

/// `run_within` con `stdin` como entrada del hijo y, si hay `feed`, esos bytes escritos en ella
/// desde otro hilo (una entrada mayor que la tubería la bloquearía).
fn run_with(
    program: &str,
    args: &[&str],
    limit: Duration,
    stdin: Stdio,
    feed: Option<Vec<u8>>,
) -> Result<Output, String> {
    let mut child = spawn(program, args, stdin)?;
    if let (Some(bytes), Some(mut pipe)) = (feed, child.stdin.take()) {
        let writer = thread::Builder::new().spawn(move || {
            use std::io::Write as _;
            // Si la orden sale sin leerla, la escritura falla con EPIPE: decide su estado.
            let _ = pipe.write_all(&bytes);
        });
        if let Err(e) = writer {
            let problem = format!("cannot write the input of {program}: {e}");
            return Err(stopped(&mut child, problem));
        }
    }
    // Las dos salidas se leen mientras corre: una salida mayor que la tubería la bloquearía. Sin
    // hilo para leerlas, se mata y se recoge (el lector que ya exista acaba con la tubería).
    let readers = drain(child.stdout.take())
        .and_then(|stdout| drain(child.stderr.take()).map(|stderr| (stdout, stderr)));
    let (stdout, stderr) = match readers {
        Ok(readers) => readers,
        Err(e) => {
            let problem = format!("cannot read the output of {program}: {e}");
            return Err(stopped(&mut child, problem));
        }
    };
    let status = wait(&mut child, program, args, limit);
    // Muerta la orden, sus tuberías se cierran y los hilos acaban (ni `nmcli` ni `networkctl`
    // dejan procesos hijos con ellas abiertas).
    let stdout = joined(stdout, program)?;
    let stderr = joined(stderr, program)?;
    Ok(Output {
        status: status?,
        stdout,
        stderr,
    })
}

/// `program` con el entorno vacío salvo el `PATH` fijo y `LC_ALL=C`, desde `/` y sin shell, con
/// stdout y stderr en tuberías.
fn spawn(program: &str, args: &[&str], stdin: Stdio) -> Result<Child, String> {
    Command::new(program)
        .args(args)
        .env_clear()
        .env("PATH", FIXED_PATH)
        .env("LC_ALL", "C")
        .current_dir("/")
        .stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot run {program}: {e}"))
}

/// Lo que pide la TUI al salir (plan de P4, P4-1): que las órdenes de APT en curso se maten y se
/// recojan, y que su recogida de salidas deje de esperar.
pub(crate) static STOP_APT: AtomicBool = AtomicBool::new(false);

/// `stdout_within` para las órdenes de APT (plan de P4, P4-1), que van en un hilo de la TUI: el
/// plazo cubre también la recogida de stdout y stderr, que un descendiente que conserve una
/// tubería retendría, y `stop` corta la espera y mata la orden.
pub(crate) fn stdout_bounded(
    program: &str,
    args: &[&str],
    limit: Duration,
    stop: &AtomicBool,
) -> Result<String, String> {
    let out = run_bounded(program, args, limit, stop)?;
    if !out.status.success() {
        return Err(out.failure(program, args));
    }
    utf8(out.stdout, program, args)
}

/// `stdout_bounded` sin juzgar el estado de salida.
fn run_bounded(
    program: &str,
    args: &[&str],
    limit: Duration,
    stop: &AtomicBool,
) -> Result<Output, String> {
    run_bounded_fed(program, args, limit, stop, None)
}

/// `run_bounded` con `feed` como su stdin, si lo hay.
fn run_bounded_fed(
    program: &str,
    args: &[&str],
    limit: Duration,
    stop: &AtomicBool,
    feed: Option<&[u8]>,
) -> Result<Output, String> {
    // Tras salir de la TUI no se lanza otra orden solo para matarla.
    if stop.load(Ordering::SeqCst) {
        return Err(format!("{program} was not run: DebTune quit"));
    }
    let deadline = Instant::now() + limit;
    let stdin = if feed.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    };
    let mut child = spawn(program, args, stdin)?;
    if let (Some(bytes), Some(mut pipe)) = (feed.map(<[u8]>::to_vec), child.stdin.take()) {
        let writer = thread::Builder::new().spawn(move || {
            use std::io::Write as _;
            // Si la orden sale sin leerla, la escritura falla con EPIPE: decide su estado.
            let _ = pipe.write_all(&bytes);
        });
        if let Err(e) = writer {
            let problem = format!("cannot write the input of {program}: {e}");
            return Err(stopped(&mut child, problem));
        }
    }
    let readers = drain(child.stdout.take())
        .and_then(|stdout| drain(child.stderr.take()).map(|stderr| (stdout, stderr)));
    let (stdout, stderr) = match readers {
        Ok(readers) => readers,
        Err(e) => {
            let problem = format!("cannot read the output of {program}: {e}");
            return Err(stopped(&mut child, problem));
        }
    };
    let status = wait_until(&mut child, program, args, limit, deadline, Some(stop))?;
    let stdout = joined_until(stdout, program, deadline, stop)?;
    let stderr = joined_until(stderr, program, deadline, stop)?;
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

fn utf8(bytes: Vec<u8>, program: &str, args: &[&str]) -> Result<String, String> {
    String::from_utf8(bytes).map_err(|_| {
        format!(
            "{program} {} printed text that is not UTF-8",
            args.join(" ")
        )
    })
}

/// `joined` hasta `deadline` o hasta `stop`: si un descendiente conserva la tubería, el lector se
/// suelta y acaba cuando él la cierre.
fn joined_until(
    handle: JoinHandle<std::io::Result<Vec<u8>>>,
    program: &str,
    deadline: Instant,
    stop: &AtomicBool,
) -> Result<Vec<u8>, String> {
    while !handle.is_finished() {
        if stop.load(Ordering::SeqCst) {
            return Err(format!("{program} was still running when DebTune quit"));
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "{program} ended, but something it started kept its output open"
            ));
        }
        thread::sleep(Duration::from_millis(10));
    }
    joined(handle, program)
}

/// Un hilo que lee `pipe` entera. `thread::spawn` aborta si el sistema no da hilos; `Builder`
/// lo devuelve como error.
fn drain<R: Read + Send + 'static>(
    pipe: Option<R>,
) -> std::io::Result<JoinHandle<std::io::Result<Vec<u8>>>> {
    thread::Builder::new().spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut pipe) = pipe {
            pipe.read_to_end(&mut buf)?;
        }
        Ok(buf)
    })
}

fn joined(handle: JoinHandle<std::io::Result<Vec<u8>>>, program: &str) -> Result<Vec<u8>, String> {
    handle
        .join()
        .map_err(|_| format!("the reader of {program} panicked"))?
        .map_err(|e| format!("cannot read the output of {program}: {e}"))
}

/// El estado de salida, o el error si no acaba en `limit` o no se puede esperar. En los dos
/// casos se mata y se recoge, para que sus tuberías se cierren.
fn wait(
    child: &mut Child,
    program: &str,
    args: &[&str],
    limit: Duration,
) -> Result<ExitStatus, String> {
    wait_until(child, program, args, limit, Instant::now() + limit, None)
}

/// `wait` hasta `deadline`, el final de `limit`; con `stop` puesto, se mata y se recoge en cuanto
/// se ve.
fn wait_until(
    child: &mut Child,
    program: &str,
    args: &[&str],
    limit: Duration,
    deadline: Instant,
    stop: Option<&AtomicBool>,
) -> Result<ExitStatus, String> {
    loop {
        let problem = match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) if stop.is_some_and(|s| s.load(Ordering::SeqCst)) => {
                format!("{program} was still running when DebTune quit")
            }
            Ok(None) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(10));
                continue;
            }
            Ok(None) => format!(
                "{program} {} did not answer in {}",
                args.join(" "),
                span(limit)
            ),
            Err(e) => format!("cannot wait for {program}: {e}"),
        };
        return Err(stopped(child, problem));
    }
}

/// `2 s`, o `350 ms` si no son segundos enteros.
fn span(limit: Duration) -> String {
    if limit.subsec_millis() == 0 {
        format!("{} s", limit.as_secs())
    } else {
        format!("{} ms", limit.as_millis())
    }
}

/// Mata y recoge la orden, y lo añade a `problem`.
fn stopped(child: &mut Child, problem: String) -> String {
    match child.kill().and_then(|()| child.wait()) {
        Ok(_) => format!("{problem}, so it was stopped"),
        Err(e) => format!("{problem}, and it could not be stopped: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use std::os::unix::process::ExitStatusExt;
    use std::process::ExitStatus;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::{
        APT_GET, APT_LIMIT, AptOutput, LIMIT, LiveTools, Output, Tools, active, apt_output,
        apt_with, audit_text, reads_everything, run, run_bounded, run_checked, sshd_failure,
        sshd_output, stdout, stdout_bounded,
    };
    use crate::inventory::apt::READ_ONLY;

    #[test]
    fn systemctl_exit_codes_say_whether_a_unit_runs() {
        assert_eq!(active(Some(0)), Some(true));
        assert_eq!(active(Some(3)), Some(false));
        assert_eq!(active(Some(4)), Some(false));
        // Sin systemd como init sale con 1: no dice nada.
        assert_eq!(active(Some(1)), None);
        assert_eq!(active(None), None);
    }

    #[test]
    fn a_command_that_does_not_answer_is_stopped() {
        let start = Instant::now();
        let err = match run("/usr/bin/sleep", &["60"]) {
            Ok(_) => panic!("sleep 60 acabó antes del límite"),
            Err(e) => e,
        };
        assert_eq!(
            err,
            format!(
                "/usr/bin/sleep 60 did not answer in {} s, so it was stopped",
                LIMIT.as_secs()
            )
        );
        assert!(start.elapsed() < LIMIT * 2, "{:?}", start.elapsed());
    }

    #[test]
    fn a_checked_command_has_its_own_limit() {
        assert_eq!(
            run_checked("/usr/bin/sleep", &["60"], Duration::from_millis(300)),
            Err("/usr/bin/sleep 60 did not answer in 300 ms, so it was stopped".to_owned())
        );
        assert_eq!(run_checked("/bin/true", &[], LIMIT), Ok(()));
        assert!(run_checked("/bin/false", &[], LIMIT).is_err());
    }

    #[test]
    fn an_output_larger_than_a_pipe_is_read_whole() {
        let out =
            run("/usr/bin/head", &["-c", "300000", "/dev/zero"]).unwrap_or_else(|e| panic!("{e}"));
        assert!(out.status.success());
        assert_eq!(out.stdout.len(), 300_000);
    }

    #[test]
    fn a_failure_is_one_line_with_its_stderr() {
        let err = stdout(
            "/bin/sh",
            &["-c", "echo first >&2; echo; echo second >&2; exit 3"],
        );
        assert_eq!(
            err,
            Err(
                "/bin/sh -c echo first >&2; echo; echo second >&2; exit 3 failed \
                 (exit status: 3): first second"
                    .to_owned()
            )
        );
    }

    #[test]
    fn a_failure_of_sshd_is_a_fixed_category_without_its_stderr() {
        // Con un `Include` que nombra una clave de host, el stderr de `sshd -G` trae trozos de ella.
        let leaked = b"/etc/ssh/k line 2: Bad configuration option: b3BlbnNzaC1rZXktdjEAAAAA";
        let category = sshd_failure(leaked);
        assert_eq!(
            category,
            "sshd -G rejects the SSH server configuration; sudo sshd -t shows why"
        );
        assert!(!category.contains("b3Blbn") && !category.contains("/etc/ssh/k"));
        assert_eq!(
            sshd_failure(b"/etc/ssh/sshd_config.d/50-cloud-init.conf: Permission denied\n"),
            "sshd -G cannot read the SSH server configuration: permission denied"
        );
    }

    #[test]
    fn only_a_root_that_reads_every_file_reads_the_sshd_configuration() {
        let all = "         0          0 4294967295\n";
        let full = "Name:\tdebtune\nCapEff:\t000001ffffffffff\n";
        assert!(reads_everything(all, all, full));
        // Un espacio de nombres de usuario (podman sin privilegios, un contenedor con userns),
        // también con solo el mapa de GID parcial.
        let partial = "         0       1001          1\n";
        assert!(!reads_everything(partial, all, full));
        assert!(!reads_everything(all, partial, full));
        // Sin CAP_DAC_OVERRIDE (bit 1); CAP_DAC_READ_SEARCH (bit 2) no hace falta con ella.
        assert!(!reads_everything(all, all, "CapEff:\t000001fffffffffd\n"));
        assert!(reads_everything(all, all, "CapEff:\t0000000000000002\n"));
        assert!(!reads_everything(all, all, "Name:\tdebtune\n"));
    }

    #[test]
    fn a_rejected_sshd_configuration_leaves_nothing_of_its_stderr() {
        let leaked = "/etc/ssh/k line 2: Bad configuration option: b3BlbnNzaC1rZXktdjEAAAAA";
        let out = Output {
            status: ExitStatus::from_raw(255 << 8),
            stdout: Vec::new(),
            stderr: leaked.as_bytes().to_vec(),
        };
        let err = sshd_output(out).unwrap_err();
        assert!(
            !err.contains("b3Blbn") && !err.contains("/etc/ssh/k"),
            "{err}"
        );
        let ok = Output {
            status: ExitStatus::from_raw(0),
            stdout: b"port 22\n".to_vec(),
            stderr: leaked.as_bytes().to_vec(),
        };
        assert_eq!(sshd_output(ok), Ok("port 22\n".to_owned()));
    }

    #[test]
    fn dpkg_query_tells_an_installed_package_from_an_unknown_one() {
        let dpkg = LiveTools
            .package_status("dpkg")
            .unwrap_or_else(|e| panic!("{e}"));
        let line = dpkg.unwrap_or_else(|| panic!("dpkg is not known to dpkg-query"));
        assert!(line.starts_with("installed\t"), "{line:?}");
        assert_eq!(
            LiveTools.package_status("debtune-no-such-package"),
            Ok(None)
        );
    }

    #[test]
    fn a_descendant_that_keeps_the_output_does_not_hold_a_bounded_command() {
        let stop = AtomicBool::new(false);
        let start = Instant::now();
        // Un plazo holgado para el hijo directo, incluso emulado, y menor que el del descendiente.
        let err = stdout_bounded(
            "/bin/sh",
            &["-c", "sleep 20 & echo started"],
            Duration::from_secs(4),
            &stop,
        )
        .unwrap_err();
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "{:?}",
            start.elapsed()
        );
        assert_eq!(
            err,
            "/bin/sh ended, but something it started kept its output open"
        );
        assert_eq!(
            stdout_bounded("/bin/echo", &["ok"], LIMIT, &stop),
            Ok("ok\n".to_owned())
        );
    }

    #[test]
    fn apt_runs_no_hook_of_the_system_configuration() {
        // Un gancho que `apt-get -s` ejecuta aunque solo simule (VM `nm`): sin `NO_HOOKS`, lo
        // ejecuta aquí también (el control); con él, no.
        let mark = |name: &str| {
            std::env::temp_dir().join(format!("debtune-hook-{}-{name}", std::process::id()))
        };
        let (control, guarded) = (mark("control"), mark("guarded"));
        let hook = |path: &std::path::Path| {
            format!(
                "APT::Install::Pre-Invoke::=/usr/bin/touch {}",
                path.display()
            )
        };
        let stop = AtomicBool::new(false);
        let control_hook = hook(&control);
        let mut plain: Vec<&str> = READ_ONLY.to_vec();
        plain.extend_from_slice(&["-o", &control_hook, "-s", "upgrade"]);
        let _ = run_bounded(APT_GET, &plain, APT_LIMIT, &stop);
        let guarded_hook = hook(&guarded);
        let read = apt_with("-s upgrade", &["-o", &guarded_hook, "-s", "upgrade"], &stop);
        let ran = (control.exists(), guarded.exists());
        let _ = std::fs::remove_file(&control);
        let _ = std::fs::remove_file(&guarded);
        assert!(read.is_ok(), "{read:?}");
        assert_eq!(ran, (true, false));
    }

    #[test]
    fn what_dpkg_audit_writes_to_stderr_is_counted_not_shown() {
        assert_eq!(audit_text(String::new(), b""), "");
        assert_eq!(audit_text("x\n".into(), b"\n"), "x\n");
        assert_eq!(
            audit_text(String::new(), b"dpkg: warning: missing Maintainer field\n"),
            "dpkg --audit wrote 1 lines to stderr: run sudo dpkg --audit to see them\n"
        );
    }

    #[test]
    fn what_apt_says_is_counted_not_shown() {
        // Una nota (`N:`) se cuenta como línea, pero no como error o aviso.
        let said = "W: duplicated source https://user:secret@deb.example.org/debian/ x\n\nE: y\n\
                    N: Ignoring file x\n";
        let output = |code: i32, stdout: &[u8]| Output {
            status: ExitStatus::from_raw(code << 8),
            stdout: stdout.to_vec(),
            stderr: said.as_bytes().to_vec(),
        };
        assert_eq!(
            apt_output(output(0, b"ok\n"), "apt-get", "indextargets"),
            Ok(AptOutput {
                stdout: "ok\n".to_owned(),
                warnings: 3,
                problems: 2,
            })
        );
        for (code, stdout) in [(0, &b"\xff\n"[..]), (100, &b""[..])] {
            let err = apt_output(output(code, stdout), "apt-get", "-s upgrade").unwrap_err();
            assert!(!err.contains("secret") && !err.contains("example"), "{err}");
        }
        assert_eq!(
            apt_output(output(100, b""), "apt-get", "-s upgrade"),
            Err(
                "apt-get -s upgrade failed (exit status: 100); run apt-get -s upgrade to see why"
                    .to_owned()
            )
        );
    }

    #[test]
    fn stop_ends_a_bounded_command_at_once() {
        let stop = Arc::new(AtomicBool::new(false));
        let setter = {
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(200));
                stop.store(true, Ordering::SeqCst);
            })
        };
        let start = Instant::now();
        let err =
            stdout_bounded("/bin/sleep", &["30"], Duration::from_secs(60), &stop).unwrap_err();
        setter.join().unwrap();
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "{:?}",
            start.elapsed()
        );
        assert_eq!(
            err,
            "/bin/sleep was still running when DebTune quit, so it was stopped"
        );
    }
}
