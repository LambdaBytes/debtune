//! Comprobaciones de valor de la receta que no dependen del sistema objetivo (plan de P2, §2.1).
//!
//! Se aplican al leer cada campo, así que su error lleva la ruta y la posición del campo, como los
//! de tipo (en `generate`, también el índice). Que la zona o el locale existan en el target lo
//! comprueban los adaptadores frente a ese target.

use serde::de::Error as _;
use serde::{Deserialize, Deserializer};

use super::present;

/// Longitud máxima de una etiqueta de nombre de host (RFC 1123).
const MAX_LABEL: usize = 63;

/// Un valor más largo no se repite en el mensaje de error.
const MAX_SHOWN: usize = 64;

/// Una etiqueta RFC 1123 en minúsculas: `[a-z0-9-]`, de 1 a 63, sin guion al principio ni al
/// final. Sin dominio: en Debian `/etc/hostname` lleva el nombre corto.
pub(crate) fn is_hostname(s: &str) -> bool {
    let bytes = s.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_LABEL
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        && bytes.first() != Some(&b'-')
        && bytes.last() != Some(&b'-')
}

/// Nombre de zona de tzdata: componentes separados por `/`, no vacíos, sin `.` ni `..` (la
/// forma que exige el detector de M3, que impide salir de la base de zonas) y con los caracteres
/// de los nombres de tzdata (`A-Za-z0-9_+-`). Que sea un TZif instalado lo comprueba el adaptador.
pub(crate) fn is_zone(s: &str) -> bool {
    !s.is_empty()
        && s.split('/').all(|part| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'-'))
        })
}

/// `idioma[_PAÍS][.CHARSET][@modificador]` (idioma de 2 o 3 minúsculas, país de 2 mayúsculas,
/// charset alfanumérico con guiones, modificador en minúsculas), o `C.UTF-8`. Es la forma de todos
/// los nombres de `/usr/share/i18n/SUPPORTED` de Debian 13.
pub(crate) fn is_locale(s: &str) -> bool {
    if s == "C.UTF-8" {
        return true;
    }
    let (rest, modifier) = match s.split_once('@') {
        Some((rest, m)) => (rest, Some(m)),
        None => (s, None),
    };
    let (rest, charset) = match rest.split_once('.') {
        Some((rest, c)) => (rest, Some(c)),
        None => (rest, None),
    };
    let (language, territory) = match rest.split_once('_') {
        Some((l, t)) => (l, Some(t)),
        None => (rest, None),
    };
    (2..=3).contains(&language.len())
        && language.bytes().all(|b| b.is_ascii_lowercase())
        && territory.is_none_or(|t| t.len() == 2 && t.bytes().all(|b| b.is_ascii_uppercase()))
        && charset.is_none_or(|c| {
            !c.is_empty() && c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && modifier.is_none_or(|m| !m.is_empty() && m.bytes().all(|b| b.is_ascii_lowercase()))
}

pub(super) fn shown(s: &str) -> String {
    if s.chars().count() <= MAX_SHOWN {
        format!("{s:?}")
    } else {
        "the value".to_owned()
    }
}

/// Un texto que cumple `ok`; si no, el error dice qué se esperaba.
fn checked<'de, D: Deserializer<'de>>(
    d: D,
    ok: fn(&str) -> bool,
    expected: &str,
) -> Result<String, D::Error> {
    let s = String::deserialize(d)?;
    if ok(&s) {
        Ok(s)
    } else {
        Err(D::Error::custom(format!("{} is not {expected}", shown(&s))))
    }
}

const HOSTNAME: &str = "a hostname: one lowercase label of 1 to 63 letters, digits or \
                        hyphens, not starting or ending with a hyphen, without a domain";
const ZONE: &str = "a time zone name such as Europe/Madrid";
const LOCALE: &str = "a locale name such as en_US.UTF-8 (language[_TERRITORY][.CHARSET][@modifier] \
                      or C.UTF-8)";

struct Hostname(String);
struct Zone(String);
struct LocaleName(String);

impl<'de> Deserialize<'de> for Hostname {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        checked(d, is_hostname, HOSTNAME).map(Hostname)
    }
}

impl<'de> Deserialize<'de> for Zone {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        checked(d, is_zone, ZONE).map(Zone)
    }
}

impl<'de> Deserialize<'de> for LocaleName {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        checked(d, is_locale, LOCALE).map(LocaleName)
    }
}

pub(super) fn hostname<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Ok(present::<D, Hostname>(d)?.map(|v| v.0))
}

pub(super) fn timezone<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Ok(present::<D, Zone>(d)?.map(|v| v.0))
}

pub(super) fn locale<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Ok(present::<D, LocaleName>(d)?.map(|v| v.0))
}

/// Cada elemento se lee como un locale, así que el error lleva su índice
/// (`system.locale.generate[1]`).
pub(super) fn locales<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<String>>, D::Error> {
    Ok(present::<D, Vec<LocaleName>>(d)?.map(|v| v.into_iter().map(|l| l.0).collect()))
}

#[cfg(test)]
mod tests {
    use super::{is_hostname, is_locale, is_zone};

    #[test]
    fn hostnames_are_one_lowercase_rfc1123_label() {
        for ok in ["a", "bd-gateway", "edge01", "0", "a-b-c", &"a".repeat(63)] {
            assert!(is_hostname(ok), "{ok}");
        }
        for bad in [
            "",
            "-a",
            "a-",
            "Bd-gateway",
            "bd_gateway",
            "gw.example.com",
            "gw ",
            "ñu",
            &"a".repeat(64),
        ] {
            assert!(!is_hostname(bad), "{bad}");
        }
    }

    #[test]
    fn zones_keep_inside_the_zone_base_and_use_tzdata_characters() {
        for ok in [
            "UTC",
            "Europe/Madrid",
            "America/Argentina/ComodRivadavia",
            "Etc/GMT+5",
            "America/Port-au-Prince",
        ] {
            assert!(is_zone(ok), "{ok}");
        }
        for bad in [
            "",
            "/etc/passwd",
            "Europe/",
            "Europe//Madrid",
            "../etc",
            "Europe/./Madrid",
            "zone.tab",
            "Europe/Madrid ",
            "Europe\\Madrid",
        ] {
            assert!(!is_zone(bad), "{bad}");
        }
    }

    #[test]
    fn locales_have_the_shape_of_the_supported_names() {
        for ok in [
            "C.UTF-8",
            "en_US.UTF-8",
            "en_US",
            "eo.UTF-8",
            "ca_ES.UTF-8@valencia",
            "sr_RS@latin",
            "be_BY.CP1251",
            "zh_HK.BIG5-HKSCS",
            "ast_ES.UTF-8",
        ] {
            assert!(is_locale(ok), "{ok}");
        }
        for bad in [
            "",
            "C",
            "POSIX",
            "c.UTF-8",
            "EN_us.UTF-8",
            "e_US",
            "english_US",
            "en_USA",
            "en_US.",
            "en_US.UTF 8",
            "en_US@",
            "en_US@Euro",
            "en_US.UTF-8\n",
            "../en_US",
        ] {
            assert!(!is_locale(bad), "{bad}");
        }
    }
}
