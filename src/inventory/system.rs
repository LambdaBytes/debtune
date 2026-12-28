//! Detectores de `system` (03 B1). Cada uno devuelve el valor o el aviso que explica su ausencia;
//! los avisos citan la ruta absoluta del sistema observado, no la de la raíz.

use std::fs;
use std::io::{self, Read};
use std::path::Path;

use super::{Hardware, Locale, Memory, Os, Sources, Space, Warnings, cannot_read, optional, read};

/// Valor no vacío de un fichero de una sola línea (`/proc/sys/kernel/*`).
fn single_line(sources: &Sources<'_>, path: &str) -> Result<String, String> {
    let text = read(sources, path).map_err(|e| cannot_read(path, &e))?;
    match text.trim() {
        "" => Err(format!("{path} is empty")),
        value => Ok(value.to_owned()),
    }
}

/// os-release(5): manda `/etc/os-release`; `/usr/lib/os-release` solo se lee si aquel no existe.
/// Cada campo que falta deja su aviso; sin ninguno, `os` falta entero.
pub(super) fn os(sources: &Sources<'_>, w: &mut Warnings) -> Option<Os> {
    const ETC: &str = "/etc/os-release";
    const USR: &str = "/usr/lib/os-release";
    let (path, text) = match read(sources, ETC) {
        Ok(text) => (ETC, text),
        Err(e) if e.kind() == io::ErrorKind::NotFound => match read(sources, USR) {
            Ok(text) => (USR, text),
            Err(e) => {
                w.push(format!("{ETC} does not exist and {}", cannot_read(USR, &e)));
                return None;
            }
        },
        Err(e) => {
            w.push(cannot_read(ETC, &e));
            return None;
        }
    };
    let mut field = |key| w.keep(last_value(&text, path, key));
    let os = Os {
        id: field("ID"),
        version_id: field("VERSION_ID"),
        codename: field("VERSION_CODENAME"),
        pretty_name: field("PRETTY_NAME"),
    };
    (os != Os::default()).then_some(os)
}

/// Asignaciones `CLAVE=valor` de un fichero con la sintaxis de os-release(5), que también usa
/// `/etc/default/locale`, en su orden. El valor es `None` si no tiene esa sintaxis. Se saltan los
/// comentarios y las líneas que no son asignaciones.
fn assignments(text: &str) -> impl Iterator<Item = (&str, Option<String>)> {
    text.lines().filter_map(|line| {
        let line = line.trim();
        if line.starts_with('#') {
            return None;
        }
        let (key, raw) = line.split_once('=')?;
        let valid_key =
            !key.is_empty() && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
        valid_key.then(|| (key, shell_value(raw)))
    })
}

/// Valor de `key`: el de su última asignación, que es la que manda. Si esa asignación está vacía
/// o no se puede leer no hay valor, aunque una anterior lo tuviera.
pub(crate) fn last_value(text: &str, path: &str, key: &str) -> Result<String, String> {
    match assignments(text).filter(|(k, _)| *k == key).last() {
        None => Err(format!("{path} does not set {key}")),
        Some((_, None)) => Err(format!("cannot parse the value of {key} in {path}")),
        Some((_, Some(value))) if value.is_empty() => {
            Err(format!("{path} sets {key} to an empty value"))
        }
        Some((_, Some(value))) => Ok(value),
    }
}

/// Valor de una asignación de os-release(5): sin comillas (sin espacios ni caracteres especiales
/// de la shell), entre comillas simples, o entre dobles, donde `\` escapa `"`, `\`, `$` y `` ` ``.
/// `None` si no tiene esa forma.
fn shell_value(raw: &str) -> Option<String> {
    const SPECIAL: [char; 5] = ['"', '\'', '\\', '$', '`'];
    let mut chars = raw.chars();
    match chars.next() {
        Some('"') => {
            let mut value = String::new();
            loop {
                match chars.next()? {
                    '"' => break,
                    '\\' => {
                        let c = chars.next()?;
                        if !matches!(c, '"' | '\\' | '$' | '`') {
                            value.push('\\');
                        }
                        value.push(c);
                    }
                    c => value.push(c),
                }
            }
            chars.as_str().is_empty().then_some(value)
        }
        Some('\'') => {
            let rest = chars.as_str();
            let end = rest.find('\'')?;
            (end + 1 == rest.len()).then(|| rest[..end].to_owned())
        }
        _ => (!raw.contains(char::is_whitespace) && !raw.contains(SPECIAL)).then(|| raw.to_owned()),
    }
}

pub(super) fn hostname(sources: &Sources<'_>) -> Result<String, String> {
    single_line(sources, "/proc/sys/kernel/hostname")
}

pub(super) fn kernel(sources: &Sources<'_>) -> Result<String, String> {
    single_line(sources, "/proc/sys/kernel/osrelease")
}

pub(super) fn architecture(sources: &Sources<'_>) -> Result<String, String> {
    match sources.kernel.machine() {
        Ok(machine) if !machine.is_empty() => Ok(machine),
        Ok(_) => Err("the kernel reports an empty machine (uname)".to_owned()),
        Err(e) => Err(format!(
            "cannot query the machine of the kernel (uname): {e}"
        )),
    }
}

/// Segundos enteros desde el arranque: la parte entera del primer número de `/proc/uptime`.
pub(super) fn uptime_seconds(sources: &Sources<'_>) -> Result<u64, String> {
    const PATH: &str = "/proc/uptime";
    let text = read(sources, PATH).map_err(|e| cannot_read(PATH, &e))?;
    let first = text.split_whitespace().next().unwrap_or_default();
    let (whole, fraction) = first.split_once('.').unwrap_or((first, ""));
    match whole.parse::<u64>() {
        Ok(seconds) if fraction.bytes().all(|b| b.is_ascii_digit()) => Ok(seconds),
        _ => Err(format!("unexpected content in {PATH}: {:?}", text.trim())),
    }
}

/// Modelo del Device Tree (cadena terminada en NUL) o, si no hay, fabricante y producto de DMI.
/// No se deduce un modelo de otras fuentes (02 §4.1).
pub(super) fn hardware(sources: &Sources<'_>) -> Result<Hardware, String> {
    const DEVICE_TREE: &str = "/proc/device-tree/model";
    const VENDOR: &str = "/sys/class/dmi/id/sys_vendor";
    const PRODUCT: &str = "/sys/class/dmi/id/product_name";
    if let Some(model) = optional(sources, DEVICE_TREE)? {
        let model = model.trim_end_matches('\0').trim();
        if !model.is_empty() {
            return Ok(Hardware {
                model: model.to_owned(),
            });
        }
    }
    // Sin producto no hay modelo: el fabricante solo no lo es.
    let product = optional(sources, PRODUCT)?;
    let Some(product) = product.as_deref().map(str::trim).filter(|p| !p.is_empty()) else {
        return Err(format!("no hardware model in {DEVICE_TREE} or {PRODUCT}"));
    };
    let vendor = optional(sources, VENDOR)?;
    let model = match vendor.as_deref().map(str::trim).filter(|v| !v.is_empty()) {
        Some(vendor) => format!("{vendor} {product}"),
        None => product.to_owned(),
    };
    Ok(Hardware { model })
}

pub(super) fn memory(sources: &Sources<'_>) -> Result<Memory, String> {
    const PATH: &str = "/proc/meminfo";
    let text = read(sources, PATH).map_err(|e| cannot_read(PATH, &e))?;
    let field = |key: &str| {
        meminfo_bytes(&text, key).ok_or_else(|| format!("{PATH} has no valid {key} line"))
    };
    Ok(Memory {
        total_bytes: field("MemTotal")?,
        available_bytes: field("MemAvailable")?,
    })
}

/// Bytes de una línea `Clave:   N kB` de `/proc/meminfo` (el kernel escribe KiB como `kB`).
fn meminfo_bytes(text: &str, key: &str) -> Option<u64> {
    let rest = text
        .lines()
        .find_map(|line| line.strip_prefix(key)?.strip_prefix(':'))?;
    let mut parts = rest.split_whitespace();
    let kib: u64 = parts.next()?.parse().ok()?;
    match (parts.next(), parts.next()) {
        (Some("kB"), None) => kib.checked_mul(1024),
        _ => None,
    }
}

pub(super) fn rootfs(sources: &Sources<'_>) -> Result<Space, String> {
    let stats = sources
        .kernel
        .root_fs()
        .map_err(|e| format!("cannot query the root filesystem (statvfs /): {e}"))?;
    let bytes = |blocks: u64| blocks.checked_mul(stats.fragment_size);
    match (bytes(stats.blocks), bytes(stats.blocks_available)) {
        (Some(total_bytes), Some(available_bytes)) => Ok(Space {
            total_bytes,
            available_bytes,
        }),
        _ => Err("the size of the root filesystem does not fit in 64 bits".to_owned()),
    }
}

/// Zona configurada: lo que sigue a `/usr/share/zoneinfo/` en el destino de `/etc/localtime`,
/// como lo lee systemd (`timedatectl`), si es un nombre de zona y la zona está instalada (un
/// fichero TZif). Una copia del fichero de zona no dice su nombre.
pub(super) fn timezone(sources: &Sources<'_>) -> Result<String, String> {
    const PATH: &str = "/etc/localtime";
    const ZONEINFO: [&str; 2] = ["/usr/share/zoneinfo/", "../usr/share/zoneinfo/"];
    let target = fs::read_link(sources.path(PATH)).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => format!("{PATH} does not exist"),
        io::ErrorKind::InvalidInput => {
            format!("{PATH} is not a symbolic link, so it does not name its zone")
        }
        _ => cannot_read(PATH, &e),
    })?;
    let target = target
        .to_str()
        .ok_or_else(|| format!("{PATH} points to a path that is not UTF-8"))?;
    let zone = ZONEINFO
        .iter()
        .find_map(|prefix| target.strip_prefix(prefix))
        .ok_or_else(|| format!("{PATH} does not point into /usr/share/zoneinfo: {target}"))?;
    // Componentes no vacíos y sin `.` ni `..`: el nombre no puede salir de la base de zonas.
    let named = zone
        .split('/')
        .all(|part| !part.is_empty() && part != "." && part != "..");
    if !named {
        return Err(format!("{PATH} points to an invalid zone name: {target}"));
    }
    zone_file(&sources.path("/usr/share/zoneinfo").join(zone)).map_err(|reason| {
        format!("{PATH} points to {zone}, which is not an installed zone: {reason}")
    })?;
    Ok(zone.to_owned())
}

/// Un fichero de zona instalado es un fichero regular que empieza por la marca `TZif` (tzfile(5)).
fn zone_file(path: &Path) -> Result<(), String> {
    let metadata = fs::metadata(path).map_err(|e| e.to_string())?;
    if !metadata.is_file() {
        return Err("it is not a regular file".to_owned());
    }
    let mut magic = [0; 4];
    fs::File::open(path)
        .and_then(|mut file| file.read_exact(&mut magic))
        .map_err(|e| e.to_string())?;
    if &magic != b"TZif" {
        return Err("it does not start with TZif".to_owned());
    }
    Ok(())
}

/// Locale predeterminado y locales que se generan; sin ninguno de los dos, `locale` falta entero.
pub(super) fn locale(sources: &Sources<'_>, w: &mut Warnings) -> Option<Locale> {
    let default = w.keep(default_locale(sources));
    let generate = locale_gen(sources, w);
    (default.is_some() || generate.is_some()).then_some(Locale { default, generate })
}

/// `LANG` de `/etc/default/locale`.
fn default_locale(sources: &Sources<'_>) -> Result<String, String> {
    const PATH: &str = "/etc/default/locale";
    let text = read(sources, PATH).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => format!("{PATH} does not exist"),
        _ => cannot_read(PATH, &e),
    })?;
    last_value(&text, PATH, "LANG")
}

/// Locale de cada línea activa de `/etc/locale.gen`, en su orden. Como `locale-gen` de Debian
/// (paquete `locales`), una línea es `locale charset`; sin charset, `locale-gen` la descarta y aquí
/// se omite con su aviso.
fn locale_gen(sources: &Sources<'_>, w: &mut Warnings) -> Option<Vec<String>> {
    const PATH: &str = "/etc/locale.gen";
    let text = w.keep(read(sources, PATH).map_err(|e| cannot_read(PATH, &e)))?;
    let mut locales = Vec::new();
    for line in text.lines().map(str::trim) {
        let mut words = line.split_whitespace();
        match (words.next(), words.next()) {
            (None, _) => {}
            (Some(locale), _) if locale.starts_with('#') => {}
            (Some(locale), None) => w.push(format!(
                "{PATH}: the entry {locale} has no charset, so locale-gen skips it"
            )),
            (Some(locale), Some(_)) => locales.push(locale.to_owned()),
        }
    }
    Some(locales)
}

#[cfg(test)]
mod tests {
    use super::shell_value;

    #[test]
    fn shell_values_follow_os_release() {
        let cases = [
            ("debian", Some("debian")),
            ("13", Some("13")),
            (
                "\"Debian GNU/Linux 13 (trixie)\"",
                Some("Debian GNU/Linux 13 (trixie)"),
            ),
            ("'single quoted'", Some("single quoted")),
            (r#""a \"b\" \\ \$ \` \n""#, Some(r#"a "b" \ $ ` \n"#)),
            ("", Some("")),
            ("two words", None),
            ("\"unterminated", None),
            ("\"closed\" trailing", None),
            ("'closed' trailing", None),
            ("$HOME", None),
            ("\"ends in backslash\\", None),
        ];
        for (raw, expected) in cases {
            assert_eq!(shell_value(raw).as_deref(), expected, "{raw:?}");
        }
    }
}
