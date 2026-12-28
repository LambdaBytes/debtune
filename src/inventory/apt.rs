//! System Updates en solo lectura (plan de P4, P4-1; glosario §5, `updates.check`; 03 G): lo que
//! APT haría con los índices que ya tiene, sin refrescarlos ni escribir nada. Las órdenes de APT
//! llevan `READ_ONLY`: sin esas opciones, como root y con la caché caducada, `apt-get -s` y
//! `apt-get indextargets` reescriben `pkgcache.bin` (VM `nm`, 9-12-2026), y con algo que instalar,
//! `apt-get -s` borra y reescribe `/var/log/apt/eipp.log.xz`, el registro del planificador (VM `nm`,
//! 17-12-2026). Los retenidos salen de `dpkg-query`, porque `apt-mark showhold` también la reescribe.

use std::io;

use serde::{Deserialize, Serialize};

use super::{Sources, Warnings};
use crate::state::time::{parse_release_date, rfc3339};

/// Las opciones que dejan a APT sin lock y sin escribir sus cachés ni el registro del planificador.
pub const READ_ONLY: [&str; 8] = [
    "-o",
    "Debug::NoLocking=true",
    "-o",
    "Dir::Cache::pkgcache=",
    "-o",
    "Dir::Cache::srcpkgcache=",
    "-o",
    "Dir::Log::Planner=",
];

/// Lo que vacía los ganchos que `apt-get -s` ejecuta aunque solo simule: `APT::Install::Pre-Invoke`
/// y `Post-Invoke-Success` corren con `-s dist-upgrade` (VM `nm`, 9-12-2026). Se lee el último,
/// con `-c /dev/stdin`, después de la configuración del sistema.
pub const NO_HOOKS: &str = "#clear APT::Install::Pre-Invoke;\n\
                            #clear APT::Install::Post-Invoke-Success;\n\
                            #clear APT::Install::Post-Invoke;\n";

/// Lo que se pide a `dpkg-query -W -f` de cada paquete que dpkg conoce (plan de P4, P4-3): lo lee
/// `executor::packages::installed`.
pub const INSTALLED_FORMAT: &str = "${Package}\\t${Architecture}\\t${Version}\\t${Essential}\\t\
                                    ${Protected}\\t${Installed-Size}\\t${db:Status-Abbrev}\\n";

/// Las extensiones con que APT guarda un índice comprimido (`Acquire::CompressionTypes`).
const COMPRESSED: [&str; 6] = ["lz4", "zst", "gz", "xz", "bz2", "lzma"];
/// El marcador de reinicio que dejan algunos paquetes, y su lista de paquetes.
const REBOOT_MARKER: &str = "/run/reboot-required";
const REBOOT_PACKAGES: &str = "/run/reboot-required.pkgs";

/// Lo que imprimió una orden de APT que acabó bien: su salida y cuántas líneas escribió por stderr,
/// que pueden avisar de algo que dejó fuera aunque salga con 0. Su texto no se guarda:
/// copia URIs con sus credenciales.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AptOutput {
    pub stdout: String,
    pub warnings: usize,
    /// De ellas, las de error o aviso (`E:`, `W:`): sin root, APT se salta así un fichero de
    /// configuración que no puede leer y sigue con 0, con otro resultado que el de root.
    pub problems: usize,
}

/// Una simulación de `apt-get`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AptMode {
    Upgrade,
    DistUpgrade,
}

impl AptMode {
    pub const fn command(self) -> &'static str {
        match self {
            AptMode::Upgrade => "upgrade",
            AptMode::DistUpgrade => "dist-upgrade",
        }
    }
}

/// Lo que ve APT (`updates.check`). Lo que no se pudo leer falta y lleva su aviso.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Updates {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sources: Option<Vec<AptSource>>,
    /// Lo que haría `apt-get upgrade`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upgrade: Option<Simulation>,
    /// Lo que haría `apt-get dist-upgrade` (full-upgrade), en otra lectura: los dos modos no se
    /// comparan por paquete.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dist_upgrade: Option<Simulation>,
    /// Los paquetes retenidos (`hold`), con su arquitectura si no es la nativa.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reboot: Option<Reboot>,
    /// Lo que dice `dpkg --audit`, tal cual; vacío si no dice nada. Es un diagnóstico.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpkg_audit: Option<String>,
}

/// Una fuente activa de APT (`apt-get indextargets`). Su URI no se muestra: lleva las credenciales
/// que tenga, y APT la imprime con la contraseña decodificada (VM `nm`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AptSource {
    /// Su entrada en los ficheros de fuentes (`Sourcesentry`): `fichero:línea`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suite: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codename: Option<String>,
    /// `Version` del `Release`, solo para cotejar los orígenes: no se muestra.
    #[serde(skip)]
    pub version: Option<String>,
    /// `Date` del `Release`: cuándo se publicó, no cuándo se descargó.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub date: Option<String>,
    /// `Valid-Until` del `Release`, si lo da y se entiende.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<String>,
    /// Si las listas siguen valiendo a la hora de la consulta.
    pub expiry: Expiry,
    /// Sus índices de paquetes (`Packages`).
    pub indexes: Vec<AptIndex>,
}

/// La caducidad de un `Release`: `valid` y `expired` según `Valid-Until`;
/// `not_published` si el `Release` no la da; `unknown` si no se pudo leer o entender.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Expiry {
    Valid,
    Expired,
    NotPublished,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AptIndex {
    /// Su `MetaKey` (`main/binary-amd64/Packages`), con el que se busca en el `Release`. No se
    /// muestra: sus componentes los escribe el administrador en las fuentes y pueden ser
    /// cualquier cosa.
    #[serde(skip)]
    pub target: String,
    pub state: IndexState,
}

/// Si está el índice: `present` (sin comprimir o con una de las compresiones de APT), `missing`
/// (ninguno existe), `empty` (ninguno existe y su `Release` lo declara vacío: APT no guarda las
/// listas vacías) o `unknown` (no se pudo mirar; con su aviso).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IndexState {
    Present,
    Missing,
    Empty,
    Unknown,
}

/// Lo que daría un modo: actualizaciones, altas y bajas, como las imprime `apt-get -s`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Simulation {
    pub upgrades: Vec<Candidate>,
    pub installs: Vec<Candidate>,
    pub removals: Vec<Removal>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Candidate {
    pub package: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    /// La versión instalada; falta en un alta.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed: Option<String>,
    pub version: String,
    /// Los orígenes tal como los imprime `apt-get -s` (`Label:Version/Suite`), sin clasificar (no se
    /// pueden ligar a una fuente autenticada en la misma lectura), y solo los que
    /// nombran el `Label` y la `Suite` de un `Release` leído.
    pub origins: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Removal {
    pub package: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed: Option<String>,
}

/// `/run/reboot-required`: sin él, ningún paquete pidió reiniciar, lo que no quiere decir que no
/// haga falta.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reboot {
    pub marker: bool,
    /// Los paquetes de `/run/reboot-required.pkgs`, sin repetir; falta, con su aviso, si no se
    /// pudo leer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packages: Option<Vec<String>>,
}

/// Todo `updates.check`; `now`, en segundos UTC, decide si un `Release` caducó.
pub(super) fn updates(sources: &Sources<'_>, now: i64, w: &mut Warnings) -> Updates {
    let tools = sources.tools();
    let apt_sources = match apt_sources(sources, now, w) {
        Ok(s) => Some(s),
        Err(e) => {
            w.push(e);
            None
        }
    };
    let [upgrade, dist_upgrade] = tools.apt_simulations();
    let mut simulate = |mode: AptMode, read: Result<AptOutput, String>| match read {
        Ok(out) => {
            said(&format!("-s {}", mode.command()), out.warnings, w);
            Some(simulation(
                &out.stdout,
                &format!("-s {}", mode.command()),
                w,
            ))
        }
        Err(e) => {
            w.push(e);
            None
        }
    };
    let mut upgrade = simulate(AptMode::Upgrade, upgrade);
    let mut dist_upgrade = simulate(AptMode::DistUpgrade, dist_upgrade);
    let known = known_labels(apt_sources.as_deref());
    let hidden: usize = [&mut upgrade, &mut dist_upgrade]
        .into_iter()
        .flatten()
        .map(|sim| known_origins(sim, &known))
        .sum();
    if hidden > 0 {
        w.push(format!(
            "{hidden} origins of candidates are not shown: they name no Release that was read, or one \
             whose fields are not plain names"
        ));
    }
    Updates {
        sources: apt_sources,
        upgrade,
        dist_upgrade,
        held: w.keep(tools.package_wants().map(|t| held(&t))),
        reboot: {
            let read = reboot(sources, w);
            w.keep(read)
        },
        dpkg_audit: w.keep(tools.dpkg_audit()),
    }
}

/// Los orígenes que se muestran: solo los de un `Release` leído, porque sin él APT forma el origen
/// con la URI. Son las formas exactas que da APT con los datos de cada uno, `Label:Version/Suite`
/// y, sin `Version`, `Label:Suite`.
pub(crate) fn known_labels(sources: Option<&[AptSource]>) -> Vec<String> {
    sources
        .into_iter()
        .flatten()
        .filter_map(|s| {
            let (label, suite) = (s.label.as_ref()?, s.suite.as_ref()?);
            // Cada pieza, un nombre simple.
            if !plain(label) || !plain(suite) || !s.version.as_deref().is_none_or(plain) {
                return None;
            }
            Some(match &s.version {
                Some(version) => format!("{label}:{version}/{suite}"),
                None => format!("{label}:{suite}"),
            })
        })
        .collect()
}

/// Lo que lee `updates.plan` de un modo (plan de P4, P4-3). Lo que no se pudo leer falta, con su
/// aviso.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PlanReading {
    pub sources: Option<Vec<AptSource>>,
    /// Los orígenes que se pueden mostrar (`known_labels`).
    pub known_origins: Vec<String>,
    /// La salida de `apt-get -s`, entera: el modelo estricto la analiza.
    pub simulation: Option<String>,
    /// Sus líneas de error o aviso (`AptOutput::problems`).
    pub simulation_problems: usize,
    pub held: Option<Vec<String>>,
    pub dpkg_audit: Option<String>,
    /// `dpkg-query -W -f INSTALLED_FORMAT`.
    pub installed: Option<String>,
    /// La SHA-256 de `/var/lib/dpkg/status` antes de leer nada (`dpkg_status`). Quien acaba la
    /// lectura vuelve a tomarla: si difieren, lo leído no es de un solo estado.
    pub dpkg_status_before: Option<String>,
}

/// Lo que lee `updates.plan` de `mode`: lo de `updates.check` que le hace falta, la simulación de
/// ese modo sin analizar, los paquetes que dpkg conoce y la huella de su estado.
pub(super) fn plan_reading(
    sources: &Sources<'_>,
    mode: AptMode,
    now: i64,
    w: &mut Warnings,
) -> PlanReading {
    let tools = sources.tools();
    let before = dpkg_status(sources);
    let read = apt_sources(sources, now, w);
    let apt_sources = w.keep(read);
    let (simulation, simulation_problems) = match tools.apt_simulate(mode) {
        Ok(out) => {
            said(&format!("-s {}", mode.command()), out.warnings, w);
            (Some(out.stdout), out.problems)
        }
        Err(e) => {
            w.push(e);
            (None, 0)
        }
    };
    let held = w.keep(tools.package_wants().map(|t| held(&t)));
    let dpkg_audit = w.keep(tools.dpkg_audit());
    let installed = w.keep(tools.installed_packages());
    PlanReading {
        known_origins: known_labels(apt_sources.as_deref()),
        sources: apt_sources,
        simulation,
        simulation_problems,
        held,
        dpkg_audit,
        installed,
        dpkg_status_before: w.keep(before),
    }
}

/// La SHA-256 de `/var/lib/dpkg/status`: con ella, el plan ata lo que vio dpkg.
pub(crate) fn dpkg_status(sources: &Sources<'_>) -> Result<String, String> {
    std::fs::read(sources.path(DPKG_STATUS))
        .map(|bytes| crate::fsops::sha256_hex(&bytes))
        .map_err(|e| format!("cannot read {DPKG_STATUS}: {e}"))
}

/// El estado de dpkg.
const DPKG_STATUS: &str = "/var/lib/dpkg/status";

/// Las fuentes, por `Base-URI` y en su orden: los objetivos configurados (`--no-release-info`, que
/// también da los que aún no tienen `Release`), con lo que dice su `Release`.
fn apt_sources(
    sources: &Sources<'_>,
    now: i64,
    w: &mut Warnings,
) -> Result<Vec<AptSource>, String> {
    let configured = sources.tools().apt_index_targets()?;
    said("indextargets", configured.warnings, w);
    let configured = configured.stdout;
    // Por `Base-URI`: el prefijo de sus ficheros en las listas, si se pudo deducir, y la fuente.
    let mut found: Vec<(String, Option<String>, AptSource)> = Vec::new();
    for block in configured.split("\n\n").filter(|b| !b.trim().is_empty()) {
        let field = |name: &str| {
            block
                .lines()
                .find_map(|l| l.strip_prefix(name)?.strip_prefix(": "))
                .map(str::trim)
        };
        let (Some(base), Some(meta_key), Some(filename)) =
            (field("Base-URI"), field("MetaKey"), field("Filename"))
        else {
            return Err("apt-get indextargets printed a target without its fields".to_owned());
        };
        // Por entrada y `Base-URI`: dos entradas pueden dar la misma.
        let entry = entry(block, w);
        let entry = entry.as_deref();
        let at = match found
            .iter()
            .position(|(b, _, s)| b == base && s.entry.as_deref() == entry)
        {
            Some(at) => at,
            None => {
                let prefix = filename
                    .strip_suffix(&meta_key.replace('/', "_"))
                    .map(str::to_owned);
                found.push((base.to_owned(), prefix, source(entry)));
                found.len() - 1
            }
        };
        // Solo las listas de paquetes que APT necesita: `binary-all` es opcional, porque Debian lo
        // da dentro de cada arquitectura (`No-Support-for-Architecture-all`).
        // `Packages` a secas es el de un repositorio plano (`deb URI ./`).
        if field("Target-Of") == Some("deb")
            && (meta_key == "Packages" || meta_key.ends_with("/Packages"))
            && field("Optional") != Some("yes")
        {
            let name = found[at].2.name();
            let state = index_state(sources, filename, &format!("of {name}"), w);
            found[at].2.indexes.push(AptIndex {
                target: meta_key.to_owned(),
                state,
            });
        }
    }
    Ok(found
        .into_iter()
        .map(|(_, prefix, mut s)| {
            match prefix {
                Some(prefix) => release(sources, &prefix, now, &mut s, w),
                None => w.push(format!("the Release file of {} is not located", s.name())),
            }
            s
        })
        .collect())
}

/// La entrada de la fuente del bloque, si es exactamente una con la forma de un fichero de fuentes de
/// APT y su línea. Una URI con un salto de línea codificado mete líneas en la salida de
/// `indextargets`, también un `Sourcesentry`: solo se acepta esa forma, y con más de un
/// valor distinto, ninguno.
fn entry(block: &str, w: &mut Warnings) -> Option<String> {
    let mut found: Vec<&str> = block
        .lines()
        .filter_map(|l| l.strip_prefix("Sourcesentry: "))
        .map(str::trim)
        .collect();
    if found.is_empty() {
        return None;
    }
    found.sort_unstable();
    found.dedup();
    match found.as_slice() {
        [one] if sources_entry(one) => Some((*one).to_owned()),
        _ => {
            w.push("the entry of an APT source is not shown: APT printed it in a form that is not a sources file and its line".to_owned());
            None
        }
    }
}

/// `/etc/apt/sources.list:N` o `/etc/apt/sources.list.d/<nombre>.list|.sources:N`.
fn sources_entry(v: &str) -> bool {
    let Some((path, line)) = v.rsplit_once(':') else {
        return false;
    };
    let line_ok = !line.is_empty() && line.len() <= 9 && line.chars().all(|c| c.is_ascii_digit());
    let path_ok = path == "/etc/apt/sources.list"
        || path
            .strip_prefix("/etc/apt/sources.list.d/")
            .is_some_and(|name| {
                (name.ends_with(".list") || name.ends_with(".sources"))
                    && name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
            });
    line_ok && path_ok
}

/// Lo que una orden de APT que acabó bien escribió por stderr, como un aviso sin su texto: la lectura
/// no se da por completa, y APT lo dice al volver a ejecutarla.
fn said(what: &str, warnings: usize, w: &mut Warnings) {
    if warnings > 0 {
        w.push(format!(
            "apt-get {what} printed {warnings} warning lines; run apt-get {what} to see them"
        ));
    }
}

/// Una fuente aún sin lo que dice su `Release`.
fn source(entry: Option<&str>) -> AptSource {
    AptSource {
        entry: entry.map(str::to_owned),
        label: None,
        suite: None,
        codename: None,
        version: None,
        date: None,
        valid_until: None,
        expiry: Expiry::Unknown,
        indexes: Vec::new(),
    }
}

impl AptSource {
    /// Cómo se nombra en los avisos: su entrada y su suite, lo que se sepa.
    pub fn name(&self) -> String {
        match (&self.entry, &self.suite) {
            (Some(entry), Some(suite)) => format!("{entry} ({suite})"),
            (Some(name), None) | (None, Some(name)) => name.clone(),
            (None, None) => "an APT source".to_owned(),
        }
    }
}

/// `present` si está el índice o una de sus variantes comprimidas; `missing` solo si todas dan
/// `ENOENT`; con otro error, `unknown` y su aviso.
/// `what` la nombra en el aviso: la ruta de la caché sale de la URI, y APT deja en ella el usuario y
/// trozos de la contraseña, así que nunca se muestra.
fn index_state(sources: &Sources<'_>, filename: &str, what: &str, w: &mut Warnings) -> IndexState {
    let mut problem = None;
    let variants = std::iter::once(filename.to_owned())
        .chain(COMPRESSED.iter().map(|e| format!("{filename}.{e}")));
    for path in variants {
        match std::fs::symlink_metadata(sources.path(&path)) {
            Ok(_) => return IndexState::Present,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                problem.get_or_insert(format!("cannot look at a package list {what}: {e}"));
            }
        }
    }
    // Un aviso por lista, y solo si al final no se sabe.
    match problem {
        Some(p) => {
            w.push(p);
            IndexState::Unknown
        }
        None => IndexState::Missing,
    }
}

/// Lo que dice el `InRelease` (o `Release`) de `prefix`: `Label`, `Suite`, `Codename`, `Date` y
/// `Valid-Until`, y si caducó a `now`.
fn release(sources: &Sources<'_>, prefix: &str, now: i64, s: &mut AptSource, w: &mut Warnings) {
    let mut text = None;
    for name in ["InRelease", "Release"] {
        // Sin la ruta en el aviso: sale de la URI.
        match std::fs::read_to_string(sources.path(&format!("{prefix}{name}"))) {
            Ok(t) => {
                text = Some(t);
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                w.push(format!("cannot read the {name} file of {}: {e}", s.name()));
                return;
            }
        }
    }
    let Some(text) = text else {
        w.push(format!("no Release file of {} is downloaded", s.name()));
        return;
    };
    // APT no guarda una lista que su `Release` declara vacía (apt 3.0.3): no falta.
    for i in &mut s.indexes {
        if i.state == IndexState::Missing && declared_empty(&text, &i.target) {
            i.state = IndexState::Empty;
        }
    }
    // Los campos van antes de la firma; en un `InRelease`, tras la cabecera de PGP.
    let field = |name: &str| {
        text.lines()
            .take_while(|l| !l.starts_with("-----BEGIN PGP SIGNATURE"))
            .find_map(|l| l.strip_prefix(name)?.strip_prefix(':'))
            .map(str::trim)
    };
    // Un campo vacío es como si no estuviera: APT lo omite igual. Uno que no es un nombre
    // simple no se muestra: lo publica el repositorio, y podría ser una URI.
    let mut odd = 0;
    let mut value = |name: &str| match field(name).filter(|v| !v.is_empty()) {
        Some(v) if plain(v) => Some(v.to_owned()),
        Some(_) => {
            odd += 1;
            None
        }
        None => None,
    };
    s.label = value("Label");
    s.suite = value("Suite");
    s.codename = value("Codename");
    s.version = value("Version");
    if odd > 0 {
        w.push(format!(
            "{odd} fields of the Release file of {} are not shown: they are not plain names",
            s.name()
        ));
    }
    match field("Date") {
        Some(d) => match parse_release_date(d) {
            Some(t) => s.date = Some(rfc3339(t)),
            None => w.push(format!(
                "the Release file of {} has a Date that is not understood",
                s.name()
            )),
        },
        None => w.push(format!("the Release file of {} has no Date", s.name())),
    }
    match field("Valid-Until") {
        Some(d) => match parse_release_date(d) {
            Some(t) => {
                s.valid_until = Some(rfc3339(t));
                s.expiry = if t < now {
                    Expiry::Expired
                } else {
                    Expiry::Valid
                };
            }
            None => w.push(format!(
                "the Release file of {} has a Valid-Until that is not understood",
                s.name()
            )),
        },
        None => s.expiry = Expiry::NotPublished,
    }
}

/// Si APT 3.0.3 salta la lista `name` por vacía: lo hace si carga el `Release`
/// (`debReleaseIndex::Load`: una suma fuerte, ternas y `Valid-Until` legibles) y la primera suma de
/// la lista da tamaño 0. Solo con la forma de los `Release` de Debian, que APT lee igual que esto;
/// con otra, `false`, y la lista sigue `missing`.
fn declared_empty(text: &str, name: &str) -> bool {
    const SUMS: [&str; 4] = ["SHA512", "SHA256", "SHA1", "MD5Sum"];
    // Solo ASCII imprimible, sin blancos al final: APT parte las ternas por espacios y tabuladores,
    // y en un `InRelease` quita los blancos del final de cada línea.
    let usual = text
        .bytes()
        .all(|b| b == b'\n' || (b' '..=b'~').contains(&b))
        && !text.lines().any(|l| l.ends_with(' '));
    let Some(message) = release_message(text).filter(|_| usual) else {
        return false;
    };
    let mut fields: Vec<&str> = Vec::new();
    // El campo de sumas en curso y sus ternas.
    let mut sum: Option<(&str, usize)> = None;
    let (mut seen, mut strong) = (false, false);
    // APT solo lee el primer párrafo.
    for line in message.iter().take_while(|l| !l.is_empty()) {
        if let Some(entry) = line.strip_prefix(' ') {
            match (&mut sum, fields.last()) {
                (Some((kind, count)), _) => {
                    let words: Vec<&str> = entry.split(' ').filter(|w| !w.is_empty()).collect();
                    let [_, size, file] = words[..] else {
                        return false;
                    };
                    let Some(size) = size
                        .bytes()
                        .all(|b| b.is_ascii_digit())
                        .then(|| size.parse::<u64>().ok())
                        .flatten()
                    else {
                        return false;
                    };
                    *count += 1;
                    if file == name {
                        if size != 0 {
                            return false;
                        }
                        seen = true;
                        strong |= matches!(*kind, "SHA512" | "SHA256");
                    }
                }
                (None, None | Some(&"Valid-Until")) => return false,
                (None, Some(_)) => {}
            }
            continue;
        }
        if sum.is_some_and(|(_, count)| count == 0) {
            return false;
        }
        // Un campo repetido o con otra grafía, que APT busca sin distinguir mayúsculas.
        let Some((field, value)) = line.split_once(':') else {
            return false;
        };
        if field.is_empty()
            || field.contains(' ')
            || field.starts_with('#')
            || fields.iter().any(|f| f.eq_ignore_ascii_case(field))
        {
            return false;
        }
        fields.push(field);
        sum = None;
        if let Some(kind) = SUMS.iter().find(|s| s.eq_ignore_ascii_case(field)) {
            if *kind != field || !value.is_empty() {
                return false;
            }
            sum = Some((kind, 0));
        } else if field.eq_ignore_ascii_case("Valid-Until")
            && (field != "Valid-Until" || !value.strip_prefix(' ').is_some_and(apt_date))
        {
            return false;
        }
    }
    seen && strong && sum.is_none_or(|(_, count)| count > 0)
}

/// Las líneas del mensaje: el fichero entero o, en un `InRelease`, lo firmado, como lo separa APT
/// (`SplitClearSignedFile`). `None` con una línea que empieza por `-` fuera de las de PGP (también
/// un escape `- `), sin la línea vacía tras la armadura, sin cerrar la firma o con algo tras ella.
fn release_message(text: &str) -> Option<Vec<&str>> {
    let mut lines = text.lines();
    if lines.next() != Some("-----BEGIN PGP SIGNED MESSAGE-----") {
        return (!text.lines().any(|l| l.starts_with('-'))).then(|| text.lines().collect());
    }
    loop {
        match lines.next()? {
            "" => break,
            l if l.starts_with('-') => return None,
            _ => {}
        }
    }
    let mut message = Vec::new();
    loop {
        match lines.next()? {
            "-----BEGIN PGP SIGNATURE-----" => break,
            l if l.starts_with('-') => return None,
            l => message.push(l),
        }
    }
    loop {
        match lines.next()? {
            "-----END PGP SIGNATURE-----" => break,
            l if l.starts_with('-') => return None,
            _ => {}
        }
    }
    lines.next().is_none().then_some(message)
}

/// Si APT lee la fecha (`RFC1123StrToTime`) en la forma en que la escribe Debian:
/// `Wed, 16 Dec 2026 03:17:19 UTC`. Sin el día de la semana o con otra zona, no carga el `Release`.
fn apt_date(v: &str) -> bool {
    const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    let digits = |s: &str, len: std::ops::RangeInclusive<usize>| {
        len.contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
    };
    let Some((weekday, rest)) = v.split_once(", ") else {
        return false;
    };
    let [day, _, year, clock, "UTC" | "GMT"] = rest.split(' ').collect::<Vec<_>>()[..] else {
        return false;
    };
    DAYS.contains(&weekday)
        && digits(day, 1..=2)
        && digits(year, 4..=4)
        && clock.len() == 8
        && clock.split(':').all(|p| digits(p, 2..=2))
        && parse_release_date(v).is_some()
}

/// `apt-get -s` de un modo: las líneas `Inst` y `Remv`; las `Conf` no añaden nada. Una línea
/// `Inst` o `Remv` que no se entiende es un aviso, nunca un valor inventado.
fn simulation(text: &str, what: &str, w: &mut Warnings) -> Simulation {
    let mut s = Simulation::default();
    // Una línea que no se entiende se cuenta y no se copia: puede llevar datos de la URI.
    let mut unknown = 0;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Inst ") {
            match inst(rest) {
                Some(c) if c.installed.is_some() => s.upgrades.push(c),
                Some(c) => s.installs.push(c),
                None => unknown += 1,
            }
        } else if let Some(rest) = line
            .strip_prefix("Remv ")
            .or_else(|| line.strip_prefix("Purg "))
        {
            // `Purg` con `APT::Get::Purge`: también es una baja.
            match remv(rest) {
                Some(r) => s.removals.push(r),
                None => unknown += 1,
            }
        }
    }
    if unknown > 0 {
        w.push(format!(
            "apt-get {what} printed {unknown} lines that are not understood"
        ));
    }
    s
}

/// Si `v` es un nombre o una versión simple: letras y dígitos ASCII, espacio y `._+~-`. Sin `:` ni
/// `/`, ninguna URI lo es.
fn plain(v: &str) -> bool {
    v.chars()
        .all(|c| c.is_ascii_alphanumeric() || " ._+~-".contains(c))
}

/// Deja en cada candidato solo los orígenes que son exactamente uno de `known`, y devuelve cuántos
/// quitó.
fn known_origins(sim: &mut Simulation, known: &[String]) -> usize {
    let mut hidden = 0;
    for c in sim.upgrades.iter_mut().chain(sim.installs.iter_mut()) {
        let before = c.origins.len();
        c.origins.retain(|o| known.contains(o));
        hidden += before - c.origins.len();
    }
    hidden
}

/// `NAME [OLD] (NEW ORIGINS [ARCH])` o `NAME (NEW ORIGINS [ARCH])`, con un `[...]` opcional detrás.
pub(crate) fn inst(rest: &str) -> Option<Candidate> {
    let (package, rest) = rest.split_once(' ')?;
    let (installed, rest) = match rest.strip_prefix('[') {
        Some(r) => {
            let (old, r) = r.split_once("] ")?;
            (Some(old.to_owned()), r)
        }
        None => (None, rest),
    };
    // El grupo acaba en el último `)`: un `Label` puede tener paréntesis, y lo que
    // puede ir detrás, `[...]`, no los lleva.
    let inner = rest.strip_prefix('(')?;
    let inner = &inner[..inner.rfind(')')?];
    let (inner, architecture) = match inner.rfind(" [") {
        Some(at) if inner.ends_with(']') => (
            &inner[..at],
            Some(inner[at + 2..inner.len() - 1].to_owned()),
        ),
        _ => (inner, None),
    };
    let (version, origins) = match inner.split_once(' ') {
        Some((v, o)) => (v, o.split(", ").map(str::to_owned).collect()),
        None => (inner, Vec::new()),
    };
    // Con la sintaxis de Debian, o la línea no se entiende y se cuenta: el índice lo publica el
    // repositorio, y una versión no puede ser una URI.
    let valid = debian_package(package)
        && debian_version(version)
        && installed.as_deref().is_none_or(debian_version)
        && architecture.as_deref().is_none_or(debian_arch);
    valid.then(|| Candidate {
        package: package.to_owned(),
        architecture,
        installed,
        version: version.to_owned(),
        origins,
    })
}

/// `NAME [OLD]`, con un `[...]` opcional detrás.
pub(crate) fn remv(rest: &str) -> Option<Removal> {
    let (package, installed) = match rest.split_once(' ') {
        Some((p, r)) => (
            p,
            r.strip_prefix('[')
                .and_then(|r| r.split_once(']'))
                .map(|(v, _)| v.to_owned()),
        ),
        None => (rest, None),
    };
    (debian_package(package) && installed.as_deref().is_none_or(debian_version)).then(|| Removal {
        package: package.to_owned(),
        installed,
    })
}

/// Un nombre de paquete de Debian (Policy §5.6.1: minúsculas, dígitos y `+-.`, desde dos caracteres
/// y empezando por alfanumérico), con su `:arch` si APT la añade.
fn debian_package(v: &str) -> bool {
    let (name, arch) = match v.split_once(':') {
        Some((name, arch)) => (name, Some(arch)),
        None => (v, None),
    };
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && name.len() >= 2
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "+-.".contains(c))
        && arch.is_none_or(debian_arch)
}

/// Una versión de Debian (Policy §5.6.12): dígitos y letras ASCII y `.+~:-`, empezando por dígito.
fn debian_version(v: &str) -> bool {
    v.chars().next().is_some_and(|c| c.is_ascii_digit())
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || ".+~:-".contains(c))
}

/// Una arquitectura de Debian: minúsculas, dígitos y `-` (`amd64`, `arm64`, `all`).
fn debian_arch(v: &str) -> bool {
    !v.is_empty()
        && v.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// Los retenidos de `${db:Status-Want}<TAB>${binary:Package}`.
fn held(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| l.split_once('\t'))
        .filter(|(want, _)| *want == "hold")
        .map(|(_, package)| package.to_owned())
        .collect()
}

/// El marcador de reinicio y sus paquetes: sin poder leer `.pkgs`, el marcador queda.
pub(super) fn reboot(sources: &Sources<'_>, w: &mut Warnings) -> Result<Reboot, String> {
    let marker = match std::fs::symlink_metadata(sources.path(REBOOT_MARKER)) {
        Ok(_) => true,
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => return Err(format!("cannot look at {REBOOT_MARKER}: {e}")),
    };
    let packages = w.keep(reboot_packages(sources)).map(|text| {
        let mut p: Vec<String> = text
            .unwrap_or_default()
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_owned)
            .collect();
        p.sort();
        p.dedup();
        p
    });
    Ok(Reboot { marker, packages })
}

/// Lo más que se lee de `.pkgs`: una línea por paquete.
const REBOOT_PACKAGES_LIMIT: usize = 64 * 1024;

/// `.pkgs`, `None` si no existe. El inventario lo lee antes del primer dibujo de la TUI: solo un
/// fichero regular de `/run`, sin seguir un enlace (roto, o a otro sistema de ficheros), abierto sin
/// esperar a un FIFO y hasta `REBOOT_PACKAGES_LIMIT` bytes. Los paquetes lo escriben con `>>`.
fn reboot_packages(sources: &Sources<'_>) -> Result<Option<String>, String> {
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let unreadable = |why: &str| format!("cannot read {REBOOT_PACKAGES}: {why}");
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(sources.path(REBOOT_PACKAGES))
    {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(unreadable("it is a symbolic link"));
        }
        Err(e) => return Err(unreadable(&e.to_string())),
    };
    let kind = file.metadata().map_err(|e| unreadable(&e.to_string()))?;
    if !kind.is_file() {
        return Err(unreadable("it is not a regular file"));
    }
    let mut bytes = Vec::new();
    file.take(REBOOT_PACKAGES_LIMIT as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| unreadable(&e.to_string()))?;
    if bytes.len() > REBOOT_PACKAGES_LIMIT {
        return Err(unreadable("it is larger than 64 KiB"));
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| unreadable("it is not UTF-8 text"))
}

/// Los locks que toma `apt-get update` (plan de P4, P4-3): el de las listas y el frontend de dpkg.
pub const UPDATE_LOCKS: [&str; 2] = ["/var/lib/apt/lists/lock", "/var/lib/dpkg/lock-frontend"];

/// Un lock de APT o dpkg que otro proceso tiene tomado, y quién: el `pid` que da `F_GETLK` y su
/// nombre en `/proc`, si se saben.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AptLock {
    pub path: &'static str,
    pub pid: Option<i32>,
    pub name: Option<String>,
}

/// El primero de `locks` que otro proceso tiene tomado. APT y dpkg toman locks POSIX de `fcntl`,
/// que `F_GETLK` ve con su `pid` (los OFD, sin él). Un lock que no existe está libre. Solo
/// pregunta: no reserva nada, y quien lo use después tiene que tomarlo sin esperar.
pub fn apt_lock_holder(
    sources: &Sources<'_>,
    locks: &[&'static str],
) -> Result<Option<AptLock>, String> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    for &path in locks {
        let file = match std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
            .open(sources.path(path))
        {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("cannot open {path}: {e}")),
        };
        let mut probe = libc::flock {
            l_type: libc::F_WRLCK as libc::c_short,
            l_whence: libc::SEEK_SET as libc::c_short,
            l_start: 0,
            l_len: 0,
            l_pid: 0,
        };
        nix::fcntl::fcntl(file.as_raw_fd(), nix::fcntl::FcntlArg::F_GETLK(&mut probe))
            .map_err(|e| format!("cannot ask who holds {path}: {}", e.desc()))?;
        if probe.l_type != libc::F_UNLCK as libc::c_short {
            let pid = (probe.l_pid > 0).then_some(probe.l_pid);
            let name = pid
                .and_then(|p| std::fs::read_to_string(format!("/proc/{p}/comm")).ok())
                .map(|n| n.trim().to_owned());
            return Ok(Some(AptLock { path, pid, name }));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests;
