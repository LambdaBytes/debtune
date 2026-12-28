//! El modelo de `updates.plan` (plan de P4, P4-3, objetivo B): las acciones de un modo de APT con
//! su identidad exacta (paquete, arquitectura, versiones y la SHA-256 del `.deb` en el índice),
//! sacadas de `apt-get -s` de forma estricta. Lo que no se entiende bloquea el plan, nunca se
//! descarta: lo que se autorice tiene que ser lo que dpkg haga.

use serde::{Deserialize, Serialize};

pub use crate::state::{ActionKind, PackageAction};

use crate::inventory::{Candidate, inst, remv};
use crate::model::{RiskLevel, RiskReason};
use crate::planner::Risk;

/// Un paquete que dpkg conoce, de `INSTALLED_FORMAT`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installed {
    pub package: String,
    pub architecture: String,
    pub version: String,
    pub essential: bool,
    pub protected: bool,
    /// KiB, como lo da dpkg.
    pub installed_size: Option<u64>,
    /// `ii`, `rc`, `iU`…
    pub status: String,
}

/// Las líneas de `INSTALLED_FORMAT`; las que no tienen sus siete campos no se usan.
pub fn installed(text: &str) -> Vec<Installed> {
    text.lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            let [
                package,
                architecture,
                version,
                essential,
                protected,
                size,
                status,
            ] = f[..]
            else {
                return None;
            };
            Some(Installed {
                package: package.to_owned(),
                architecture: architecture.to_owned(),
                version: version.to_owned(),
                essential: essential == "yes",
                protected: protected == "yes",
                installed_size: size.parse().ok(),
                status: status.trim().to_owned(),
            })
        })
        .collect()
}

/// Lo que dice la simulación de un modo: sus acciones y por qué no se puede autorizar.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Simulated {
    pub actions: Vec<PackageAction>,
    pub blocked: Vec<String>,
}

/// Las acciones de `apt-get -s` (sus líneas `Inst`, `Conf`, `Remv` y `Purg`), en orden por paquete y
/// arquitectura. Bloquea, sin copiar la línea (puede llevar datos de una URI):
/// - una línea de acción que no se entiende, o sin arquitectura;
/// - un paquete con dos acciones;
/// - una purga: la puerta de dpkg no la distingue de una baja;
/// - una baja cuyo paquete instalado no se sabe con certeza;
/// - un `Conf` de algo que no se instala aquí: es una configuración pendiente, que dpkg haría sin
///   que la puerta lo vea;
/// - la baja de un paquete `Essential` o `Protected`.
pub fn simulated(stdout: &str, known: &[Installed]) -> Simulated {
    let mut out = Simulated::default();
    let mut confs = Vec::new();
    let mut unknown = 0;
    for line in stdout.lines() {
        if let Some(rest) = line.strip_prefix("Inst ") {
            match inst(rest).and_then(identity) {
                Some((package, architecture, c)) => {
                    let action = if c.installed.is_some() {
                        ActionKind::Upgrade
                    } else {
                        ActionKind::Install
                    };
                    out.actions.push(PackageAction {
                        action,
                        package,
                        architecture,
                        installed: c.installed,
                        version: Some(c.version),
                        sha256: None,
                        origins: c.origins,
                    });
                }
                None => unknown += 1,
            }
        } else if let Some(rest) = line.strip_prefix("Conf ") {
            match inst(rest).and_then(identity) {
                Some((package, architecture, c)) => confs.push((package, architecture, c.version)),
                None => unknown += 1,
            }
        } else if let Some(rest) = line.strip_prefix("Remv ") {
            match removal(rest) {
                Some(r) => match removed(&r.package, r.installed.as_deref(), known) {
                    Ok(i) => out.actions.push(PackageAction {
                        action: ActionKind::Remove,
                        package: i.package.clone(),
                        architecture: i.architecture.clone(),
                        installed: Some(i.version.clone()),
                        version: None,
                        sha256: None,
                        origins: Vec::new(),
                    }),
                    Err(why) => out.blocked.push(why),
                },
                None => unknown += 1,
            }
        } else if let Some(rest) = line.strip_prefix("Purg ") {
            match removal(rest) {
                Some(r) => out.blocked.push(format!(
                    "the plan would purge {}: DebTune does not purge packages",
                    r.package
                )),
                None => unknown += 1,
            }
        }
    }
    if unknown > 0 {
        out.blocked.push(format!(
            "apt-get -s printed {unknown} action lines that are not understood"
        ));
    }
    out.actions
        .sort_by(|a, b| (&a.package, &a.architecture).cmp(&(&b.package, &b.architecture)));
    for pair in out.actions.windows(2) {
        if (&pair[0].package, &pair[0].architecture) == (&pair[1].package, &pair[1].architecture) {
            out.blocked.push(format!(
                "the plan has two actions on {}:{}",
                pair[0].package, pair[0].architecture
            ));
        }
    }
    for (package, architecture, version) in confs {
        let planned = out.actions.iter().any(|a| {
            a.action != ActionKind::Remove
                && a.package == package
                && a.architecture == architecture
                && a.version.as_deref() == Some(version.as_str())
        });
        if !planned {
            out.blocked.push(format!(
                "the plan configures {package}:{architecture} {version}, which it does not install: \
                 a configuration is pending; run sudo dpkg --configure -a"
            ));
        }
    }
    for a in out
        .actions
        .iter()
        .filter(|a| a.action == ActionKind::Remove)
    {
        let i = known
            .iter()
            .find(|i| i.package == a.package && i.architecture == a.architecture);
        if i.is_some_and(|i| i.essential || i.protected) {
            out.blocked.push(format!(
                "the plan removes {}:{}, which is essential or protected",
                a.package, a.architecture
            ));
        }
    }
    out
}

/// `NAME[:ARCH] [VERSION]` de un `Remv` o `Purg`, con un `[...]` opcional detrás y nada más: con la
/// versión entera (el parser de `updates check` la deja como ausente si no se cierra).
fn removal(rest: &str) -> Option<crate::inventory::Removal> {
    let r = remv(rest)?;
    let version = r.installed.as_deref()?;
    let tail = rest.strip_prefix(r.package.as_str())?.strip_prefix(" [")?;
    let tail = tail.strip_prefix(version)?.strip_prefix(']')?;
    let closed = tail.is_empty()
        || tail
            .strip_prefix(" [")
            .and_then(|t| t.strip_suffix(']'))
            .is_some_and(|inner| !inner.contains(['[', ']']));
    closed.then_some(r)
}

/// El nombre sin `:arch` y la arquitectura de un `Inst` o `Conf`: la de los corchetes, que tiene
/// que coincidir con la del nombre si la lleva.
fn identity(c: Candidate) -> Option<(String, String, Candidate)> {
    let architecture = c.architecture.clone()?;
    let package = match c.package.split_once(':') {
        Some((name, arch)) if arch == architecture => name.to_owned(),
        Some(_) => return None,
        None => c.package.clone(),
    };
    Some((package, architecture, c))
}

/// El paquete instalado que da de baja un `Remv NAME[:ARCH] [VERSION]`: uno solo con ese nombre,
/// esa arquitectura si la dice y esa versión.
fn removed<'a>(
    name: &str,
    version: Option<&str>,
    known: &'a [Installed],
) -> Result<&'a Installed, String> {
    let (package, architecture) = match name.split_once(':') {
        Some((p, a)) => (p, Some(a)),
        None => (name, None),
    };
    // Sin los que dpkg solo recuerda: `rc` (sus conffiles) y `n` (no instalados).
    let found: Vec<&Installed> = known
        .iter()
        .filter(|i| {
            i.package == package
                && architecture.is_none_or(|a| i.architecture == a)
                && version.is_none_or(|v| i.version == v)
                && present(i)
        })
        .collect();
    match found[..] {
        [one] => Ok(one),
        [] => Err(format!(
            "the plan removes {name}, which dpkg does not list as installed"
        )),
        _ => Err(format!(
            "the plan removes {name}, and dpkg lists it for more than one architecture"
        )),
    }
}

/// Si dpkg lo tiene, al menos desempaquetado; no lo que solo recuerda: `rc` (sus conffiles) y `n`
/// (no instalado).
fn present(i: &Installed) -> bool {
    !matches!(i.status.chars().nth(1), Some('c' | 'n'))
}

/// Un registro de `apt-cache show`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IndexRecord {
    /// Lleva `Filename`: es de un índice y APT puede descargarlo. El de dpkg no lo lleva; un
    /// `Status` no basta para distinguirlo, porque un índice también puede traerlo.
    pub downloadable: bool,
    pub package: String,
    pub architecture: String,
    pub version: String,
    pub sha256: Option<String>,
    /// Bytes del `.deb`.
    pub size: Option<u64>,
    /// KiB instalados.
    pub installed_size: Option<u64>,
}

/// Los registros de `apt-cache show` (párrafos deb822 separados por una línea en blanco). Solo los
/// campos de una línea que se usan; las continuaciones se saltan.
pub fn records(text: &str) -> Vec<IndexRecord> {
    let mut out = Vec::new();
    let mut r = IndexRecord::default();
    // Solo una línea vacía acaba el párrafo, y también el final del texto. Una continuación de un
    // espacio y un U+00A0 no lo acaba: `trim` lo tomaría por vacía y partiría el registro.
    for line in text.lines().chain(std::iter::once("")) {
        if line.is_empty() {
            let done = std::mem::take(&mut r);
            if !done.package.is_empty() {
                out.push(done);
            }
            continue;
        }
        // Las continuaciones de un campo empiezan por espacio o tabulador (deb822(5)).
        if line.starts_with([' ', '\t']) {
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        // Los nombres de campo no distinguen mayúsculas, y tras `:` puede ir un tabulador: APT
        // 3.0.3 los conserva así en `apt-cache show`.
        let is = |name: &str| key.eq_ignore_ascii_case(name);
        if is("Package") {
            r.package = value.to_owned();
        } else if is("Filename") {
            r.downloadable = true;
        } else if is("Architecture") {
            r.architecture = value.to_owned();
        } else if is("Version") {
            r.version = value.to_owned();
        } else if is("SHA256") {
            r.sha256 = Some(value.to_owned());
        } else if is("Size") {
            r.size = value.parse().ok();
        } else if is("Installed-Size") {
            r.installed_size = value.parse().ok();
        }
    }
    out
}

/// Lo que ocuparía un plan: la descarga y el cambio del espacio instalado, si se sabe de cada
/// paquete.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageSpace {
    /// Bytes de los `.deb` del plan, estén o no en la caché.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_bytes: Option<u64>,
    /// KiB instalados de más (o de menos, en negativo).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_change_kib: Option<i64>,
}

/// La SHA-256 de cada alta o actualización, de los registros de índice de su paquete, arquitectura y
/// versión, y lo que ocuparía el plan. Todos tienen que dar la misma SHA-256 válida: si uno no la da
/// o dan dos, no se sabría qué `.deb` descarga APT, que elige una fuente.
pub fn attach(
    actions: &mut [PackageAction],
    index: &[IndexRecord],
    known: &[Installed],
) -> (PackageSpace, Vec<String>) {
    let mut blocked = Vec::new();
    let mut download = Some(0u64);
    let mut change = Some(0i64);
    let kib = |v: Option<u64>| v.and_then(|v| i64::try_from(v).ok());
    for a in actions.iter_mut() {
        // El instalado de esa arquitectura o, si solo hay uno, de otra: un paquete puede pasar de
        // `all` a una arquitectura concreta, o al revés.
        let same = |i: &&Installed| {
            present(i) && i.package == a.package && Some(&i.version) == a.installed.as_ref()
        };
        let old = known
            .iter()
            .filter(same)
            .find(|i| i.architecture == a.architecture)
            .or_else(|| match known.iter().filter(same).collect::<Vec<_>>()[..] {
                [one] => Some(one),
                _ => None,
            })
            .map(|i| i.installed_size);
        if a.action != ActionKind::Install {
            change = match (change, old.flatten().and_then(|v| i64::try_from(v).ok())) {
                (Some(c), Some(o)) => c.checked_sub(o),
                _ => None,
            };
        }
        let Some(version) = a.version.clone() else {
            continue;
        };
        let matching: Vec<&IndexRecord> = index
            .iter()
            .filter(|r| {
                r.downloadable
                    && r.package == a.package
                    && r.architecture == a.architecture
                    && r.version == version
            })
            .collect();
        let mut hashes: Vec<&str> = matching
            .iter()
            .filter_map(|r| r.sha256.as_deref())
            .collect();
        hashes.sort_unstable();
        hashes.dedup();
        let name = format!("{}:{} {version}", a.package, a.architecture);
        match hashes[..] {
            _ if matching.is_empty() => {
                blocked.push(format!("the package index has no record of {name}"));
            }
            _ if matching.iter().any(|r| r.sha256.is_none()) => {
                blocked.push(format!("a source of {name} gives no SHA-256"));
            }
            [one] if sha256_hex(one) => a.sha256 = Some(one.to_owned()),
            [_] => blocked.push(format!(
                "the package index gives a SHA-256 for {name} that is not one"
            )),
            _ => blocked.push(format!(
                "the package index gives {} different files for {name}",
                hashes.len()
            )),
        }
        let record = matching.first();
        download = match (download, record.and_then(|r| r.size)) {
            (Some(d), Some(s)) => d.checked_add(s),
            _ => None,
        };
        change = match (change, kib(record.and_then(|r| r.installed_size))) {
            (Some(c), Some(n)) => c.checked_add(n),
            _ => None,
        };
    }
    (
        PackageSpace {
            download_bytes: download,
            installed_change_kib: change,
        },
        blocked,
    )
}

/// 64 dígitos hexadecimales en minúscula.
fn sha256_hex(v: &str) -> bool {
    v.len() == 64
        && v.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Paquetes de los que depende el acceso remoto o el arranque: cambiarlos es riesgo `high`.
const ACCESS_OR_BOOT: [&str; 10] = [
    "openssh-server",
    "systemd",
    "network-manager",
    "netplan.io",
    "ifupdown",
    "libc6",
    "dbus",
    "raspi-firmware",
    "raspberrypi-kernel",
    "raspberrypi-bootloader",
];

/// El riesgo de las acciones (glosario §13): `high` con bajas o con un paquete del acceso o del
/// arranque (`ACCESS_OR_BOOT` y los `linux-image-*`); si no, `low`. Que no se puedan revertir es otra
/// dimensión (`reversibility`).
pub fn risk(actions: &[PackageAction]) -> Risk {
    let mut reasons = Vec::new();
    if actions.iter().any(|a| a.action == ActionKind::Remove) {
        reasons.push(RiskReason::PackagesWillBeRemoved);
    }
    if actions.iter().any(|a| {
        ACCESS_OR_BOOT.contains(&a.package.as_str()) || a.package.starts_with("linux-image-")
    }) {
        reasons.push(RiskReason::AccessOrBootPackageWillChange);
    }
    let level = if reasons.is_empty() {
        RiskLevel::Low
    } else {
        RiskLevel::High
    };
    Risk { level, reasons }
}

/// Una línea de acción de lo que APT pasa a la puerta (`DPkg::Pre-Install-Pkgs`, `Version 3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateStep {
    /// dpkg desempaqueta ese `.deb`; `installed`, la versión de la que parte (`None` en un alta).
    Unpack {
        package: String,
        architecture: String,
        version: String,
        installed: Option<String>,
        deb: String,
    },
    Configure {
        package: String,
        architecture: String,
        version: String,
    },
    Remove {
        package: String,
        architecture: String,
        version: String,
    },
}

/// Las acciones de lo que APT pasa a la puerta: `VERSION 3`, su configuración, una línea vacía y una
/// línea por acción, `pkg verant arqant ma CMP vernueva arqnueva ma ACCIÓN` (`-` si no hay), donde
/// ACCIÓN es la ruta del `.deb`, `**CONFIGURE**` o `**REMOVE**` (VM `nd`, APT 3.0.4). Una línea
/// que no tiene esa forma, `**ERROR**` incluido, es un error: nunca se aprueba lo que no se entiende.
pub fn gate_steps(stdin: &str) -> Result<Vec<GateStep>, String> {
    let mut lines = stdin.lines();
    if lines.next() != Some("VERSION 3") {
        return Err("the hook did not get VERSION 3".to_owned());
    }
    // La configuración de APT acaba en una línea vacía; no se lee.
    if !lines.by_ref().any(str::is_empty) {
        return Err("the hook got no list of actions".to_owned());
    }
    let mut steps = Vec::new();
    for line in lines.filter(|l| !l.is_empty()) {
        let fields: Vec<&str> = line.splitn(9, ' ').collect();
        let [
            package,
            old_version,
            old_arch,
            _,
            _,
            new_version,
            new_arch,
            _,
            action,
        ] = fields[..]
        else {
            return Err("the hook got an action line it does not understand".to_owned());
        };
        let known = |v: &str| (v != "-").then(|| v.to_owned());
        let step = match action {
            "**CONFIGURE**" => {
                known(new_version)
                    .zip(known(new_arch))
                    .map(|(version, architecture)| GateStep::Configure {
                        package: package.to_owned(),
                        architecture,
                        version,
                    })
            }
            "**REMOVE**" => {
                known(old_version)
                    .zip(known(old_arch))
                    .map(|(version, architecture)| GateStep::Remove {
                        package: package.to_owned(),
                        architecture,
                        version,
                    })
            }
            deb if deb.starts_with('/') => {
                known(new_version)
                    .zip(known(new_arch))
                    .map(|(version, architecture)| GateStep::Unpack {
                        package: package.to_owned(),
                        architecture,
                        version,
                        installed: known(old_version),
                        deb: deb.to_owned(),
                    })
            }
            _ => None,
        };
        steps.push(step.ok_or_else(|| {
            format!("the hook got an action on {package} it does not understand")
        })?);
    }
    Ok(steps)
}

/// Si lo que APT va a hacer es exactamente lo autorizado: cada alta o actualización desempaquetada
/// una vez con su `.deb`, desde la versión instalada que se autorizó (ninguna en un alta), y
/// configurada a lo sumo una vez, cada baja una vez, y nada más. Las SHA-256 de los `.deb` las
/// comprueba quien los lee (`gate_debs`).
pub fn gate_check(steps: &[GateStep], actions: &[PackageAction]) -> Result<(), String> {
    /// Quita de `pending` la acción de `package`, `architecture` y `version` (la nueva, o la
    /// instalada en una baja), si está.
    fn take<'a>(
        pending: &mut Vec<&'a PackageAction>,
        package: &str,
        architecture: &str,
        version: &str,
    ) -> Option<&'a PackageAction> {
        let at = pending.iter().position(|a| {
            let v = if a.action == ActionKind::Remove {
                &a.installed
            } else {
                &a.version
            };
            a.package == package && a.architecture == architecture && v.as_deref() == Some(version)
        })?;
        Some(pending.remove(at))
    }
    let (removals, news): (Vec<&PackageAction>, Vec<&PackageAction>) =
        actions.iter().partition(|a| a.action == ActionKind::Remove);
    let (mut unpack, mut configure, mut remove) = (news.clone(), news, removals);
    for step in steps {
        let (pending, package, architecture, version) = match step {
            GateStep::Unpack {
                package,
                architecture,
                version,
                ..
            } => (&mut unpack, package, architecture, version),
            GateStep::Configure {
                package,
                architecture,
                version,
            } => (&mut configure, package, architecture, version),
            GateStep::Remove {
                package,
                architecture,
                version,
            } => (&mut remove, package, architecture, version),
        };
        let taken = take(pending, package, architecture, version);
        // Otro gestor pudo cambiar la versión instalada después del plan.
        let from_as_authorized = match (step, taken) {
            (GateStep::Unpack { installed, .. }, Some(a)) => a.installed == *installed,
            (_, taken) => taken.is_some(),
        };
        if !from_as_authorized {
            return Err(format!(
                "APT would do something on {package}:{architecture} that was not authorized"
            ));
        }
    }
    if let Some(a) = unpack.first().or_else(|| remove.first()) {
        return Err(format!(
            "APT would leave out {}:{}, which was authorized",
            a.package, a.architecture
        ));
    }
    Ok(())
}

/// Los `.deb` que va a desempaquetar dpkg, con la SHA-256 autorizada de cada uno.
pub fn gate_debs<'a>(
    steps: &'a [GateStep],
    actions: &'a [PackageAction],
) -> Vec<(&'a str, Option<&'a str>)> {
    steps
        .iter()
        .filter_map(|s| match s {
            GateStep::Unpack {
                package,
                architecture,
                version,
                deb,
                ..
            } => {
                let sha = actions
                    .iter()
                    .find(|a| {
                        &a.package == package
                            && &a.architecture == architecture
                            && a.version.as_ref() == Some(version)
                    })
                    .and_then(|a| a.sha256.as_deref());
                Some((deb.as_str(), sha))
            }
            _ => None,
        })
        .collect()
}

/// Lo que dpkg tiene sin acabar: los paquetes cuyo estado no es `installed`, `config-files` ni
/// `not-installed` (`INSTALLED_FORMAT`). Con ellos, dpkg haría trabajo que la puerta no ve
/// (`DPkg::ConfigurePending`).
pub fn unsettled(known: &[Installed]) -> Vec<String> {
    known
        .iter()
        .filter(|i| !matches!(i.status.chars().nth(1), Some('i' | 'c' | 'n')))
        .map(|i| format!("{}:{}", i.package, i.architecture))
        .collect()
}

/// Lo que se ve de una transacción de paquetes al cerrarla: si la puerta aprobó, los exits de los
/// dos `apt-get` y lo que dicen dpkg (`dpkg --audit` y los paquetes) después.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seen<'a> {
    pub gated: bool,
    /// Por qué vetó la puerta, si vetó.
    pub vetoed: Option<&'a str>,
    pub download_exit: Option<i32>,
    pub install_exit: Option<i32>,
    /// `None` si no se pudo leer.
    pub audit: Option<&'a str>,
    pub known: Option<&'a [Installed]>,
}

/// Cómo acaba una transacción de paquetes. La misma regla cierra la del trabajador al acabar y la
/// de uno que murió (plan de P4, P4-3); nunca `rolled_back`:
/// - sin poder leer dpkg: `unverified`;
/// - con `dpkg --audit` sucio: `partial`, se alcanzara algo o no;
/// - con todo alcanzado: `committed` solo si la puerta aprobó y los dos `apt-get` acabaron con 0; si
///   no, `unverified`;
/// - con una parte alcanzada: `partial`;
/// - sin nada alcanzado: `failed` si la puerta no aprobó (dpkg no corrió); si aprobó, `unverified`,
///   porque no se puede descartar que dpkg empezara.
pub fn closing(
    actions: &[PackageAction],
    seen: &Seen<'_>,
) -> (crate::model::TransactionState, String) {
    use crate::model::TransactionState as S;
    let (Some(audit), Some(known)) = (seen.audit, seen.known) else {
        return (S::Unverified, "dpkg could not be read after APT".to_owned());
    };
    if !audit.trim().is_empty() {
        return (
            S::Partial,
            "dpkg --audit reports unfinished work: run sudo dpkg --configure -a, then debtune updates \
             check"
                .to_owned(),
        );
    }
    let reached = actions.iter().filter(|a| reached(a, known)).count();
    let exits_ok = seen.download_exit == Some(0) && seen.install_exit == Some(0);
    match reached {
        r if r == actions.len() && seen.gated && exits_ok => (S::Committed, String::new()),
        r if r == actions.len() => (
            S::Unverified,
            "every package is as planned, but APT did not end well: see /var/log/apt/term.log"
                .to_owned(),
        ),
        0 if !seen.gated => (S::Failed, not_run(seen)),
        0 => (
            S::Unverified,
            "no package is as planned, and dpkg may have started: see /var/log/apt/term.log"
                .to_owned(),
        ),
        r => (
            S::Partial,
            format!(
                "{r} of {} actions are done: run sudo dpkg --configure -a, then debtune updates \
                 check",
                actions.len()
            ),
        ),
    }
}

/// Por qué no llegó a correr dpkg. Antes de la puerta pueden haber corrido los hooks de APT del
/// sistema (`DPkg::Pre-Invoke`), así que solo se afirma de dpkg.
fn not_run(seen: &Seen<'_>) -> String {
    let hooks = "the system's APT hooks that run before dpkg may have run";
    match (seen.vetoed, seen.download_exit, seen.install_exit) {
        (Some(why), _, _) => {
            format!("dpkg was not run: the gate refused what APT would do ({why}); {hooks}")
        }
        (None, _, Some(exit)) => {
            format!("dpkg was not run: APT stopped before it (exit {exit}); {hooks}")
        }
        (None, Some(exit), None) if exit != 0 => {
            format!("no package was changed: apt-get could not download them (exit {exit})")
        }
        _ => "no package was changed: dpkg was not run".to_owned(),
    }
}

/// Si dpkg tiene la acción hecha: el paquete en esa versión y arquitectura, instalado (`ii`), o, en
/// una baja, sin instalar (solo lo que dpkg recuerda, o nada).
pub fn reached(a: &PackageAction, known: &[Installed]) -> bool {
    let entry = known
        .iter()
        .find(|i| i.package == a.package && i.architecture == a.architecture && present(i));
    match a.action {
        ActionKind::Remove => entry.is_none(),
        ActionKind::Upgrade | ActionKind::Install => entry.is_some_and(|i| {
            Some(&i.version) == a.version.as_ref() && i.status.chars().nth(1) == Some('i')
        }),
    }
}

#[cfg(test)]
mod tests;
