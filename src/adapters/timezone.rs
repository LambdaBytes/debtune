//! Zona horaria (plan de P2, §2.2): `/etc/localtime` como enlace absoluto a
//! `/usr/share/zoneinfo/<zona>`, como lo deja tzdata, y `/etc/timezone` solo si existe.

use std::path::Path;

use super::hostname::{check_mounts, file_after, kept_meta, mounted};
use super::{Cause, Current, Field, PlannedEffect, Proposal};
use crate::fsops::{FsError, Mounts, Object, Root, resolve_confined};
use crate::model::{ErrorCode, recipe};
use crate::state::{Description, Value};

pub const LOCALTIME: &str = "/etc/localtime";
pub const TIMEZONE: &str = "/etc/timezone";
pub const ZONEINFO: &str = "/usr/share/zoneinfo";

/// Lo observado de la zona horaria.
pub struct Observed {
    localtime: Result<Object, FsError>,
    timezone: Result<Option<(Vec<u8>, Object)>, FsError>,
    /// `/etc/localtime` y `/etc/timezone` que son raíz de un montaje, o por qué no se sabe.
    mounted: Result<Vec<&'static str>, FsError>,
}

pub fn observe(root: &Root, mounts: &Mounts) -> Observed {
    let etc = root.dir(Path::new("etc"));
    Observed {
        localtime: etc
            .as_ref()
            .map_err(Clone::clone)
            .and_then(|d| d.describe("localtime")),
        timezone: etc
            .as_ref()
            .map_err(Clone::clone)
            .and_then(|d| d.read("timezone")),
        mounted: mounted(root, mounts, &REPLACED),
    }
}

/// Los ficheros que `apply` sustituye con `rename` (ruta relativa a la raíz y absoluta). Si uno es
/// raíz de un montaje, `plan` bloquea el cambio que lo sustituiría y la capacidad es
/// `read_only` (plan de P2, §2.10).
pub(crate) const REPLACED: [(&str, &str); 2] =
    [("etc/localtime", LOCALTIME), ("etc/timezone", TIMEZONE)];

/// La zona que nombra un enlace a la base de zonas (absoluto, como tzdata, o relativo); como el
/// detector de M3, un fichero regular no nombra ninguna.
fn zone_of(object: &Object) -> Option<String> {
    let Object::Symlink { target } = object else {
        return None;
    };
    ["/usr/share/zoneinfo/", "../usr/share/zoneinfo/"]
        .iter()
        .find_map(|prefix| target.strip_prefix(prefix))
        .filter(|zone| {
            zone.split('/')
                .all(|part| !part.is_empty() && part != "." && part != "..")
        })
        .map(str::to_owned)
}

impl Observed {
    pub fn current(&self) -> Current {
        Current {
            value: self
                .localtime
                .as_ref()
                .ok()
                .and_then(zone_of)
                .map(Value::Text),
            effective: None,
        }
    }

    /// Lo que no se pudo leer para el valor actual (los avisos de `status`).
    pub fn unreadable(&self) -> Vec<String> {
        self.localtime
            .as_ref()
            .err()
            .map(ToString::to_string)
            .into_iter()
            .collect()
    }

    pub fn described(&self) -> Vec<(String, Description)> {
        let mut out = Vec::new();
        if let Ok(object) = &self.localtime {
            out.push((LOCALTIME.to_owned(), Description::from(object.clone())));
        }
        if let Ok(found) = &self.timezone {
            let object = found.as_ref().map_or(Object::Absent, |(_, o)| o.clone());
            out.push((TIMEZONE.to_owned(), Description::from(object)));
        }
        out
    }
}

/// Las zonas instaladas para elegir en la TUI (plan de P2, §2.11, D13), en orden: cada nombre
/// bajo la base de zonas con la forma que admite la receta y que `installed_zone` acepta (un TZif,
/// también a través de un alias dentro de la base). Fuera `posixrules`, que es de tzdata y no una
/// zona. Una entrada que no se puede leer no se ofrece: `plan` sigue siendo quien la valida. `None`
/// sin la base de zonas.
pub fn catalog(root: &Root) -> Result<Option<Vec<String>>, FsError> {
    let base = match root.dir(Path::new(ZONEINFO.trim_start_matches('/'))) {
        Ok(base) => base,
        Err(e) if e.errno() == Some(nix::errno::Errno::ENOENT) => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut out = Vec::new();
    let mut pending = vec![(String::new(), base)];
    while let Some((prefix, dir)) = pending.pop() {
        for (name, kind) in dir.listing()? {
            let Some(name) = name.to_str() else {
                continue;
            };
            let zone = if prefix.is_empty() {
                name.to_owned()
            } else {
                format!("{prefix}/{name}")
            };
            match kind {
                "dir" if recipe::is_zone(&zone) => pending.push((zone, dir.subdir(name)?)),
                "file" | "symlink"
                    if zone != "posixrules"
                        && recipe::is_zone(&zone)
                        && installed_zone(root, &zone).is_ok() =>
                {
                    out.push(zone);
                }
                _ => {}
            }
        }
    }
    out.sort();
    Ok(Some(out))
}

/// El fichero de zona `zone` resuelto dentro de la base con el seguimiento confinado de §2.6, si
/// es un TZif. Devuelve su ruta relativa a la base y su descripción.
fn installed_zone(root: &Root, zone: &str) -> Result<(String, Object), Cause> {
    let field = Some(Field::Timezone);
    let base = root
        .dir(Path::new(ZONEINFO.trim_start_matches('/')))
        .map_err(|e| match e.errno() {
            // Solo si no existe falta tzdata; otro error (EACCES sin root, EIO) no lo dice.
            Some(nix::errno::Errno::ENOENT) => Cause::new(
                Some(ErrorCode::MissingDependency),
                field,
                format!("{ZONEINFO} cannot be opened ({e}): install the tzdata package"),
            ),
            _ => Cause::from_fs(Field::Timezone, &e),
        })?;
    let invalid = |reason: String| {
        Cause::new(
            Some(ErrorCode::InvalidRecipe),
            field,
            format!("{zone:?} is not an installed time zone: {reason}"),
        )
    };
    let resolved = resolve_confined(&base, zone).map_err(|e| match e {
        FsError::Escapes { .. } | FsError::Unsupported { .. } => invalid(e.to_string()),
        _ => Cause::from_fs(Field::Timezone, &e),
    })?;
    let rel = Path::new(&resolved);
    let (dir_rel, name) = match (rel.parent(), rel.file_name()) {
        (Some(parent), Some(name)) => (
            Path::new(ZONEINFO.trim_start_matches('/')).join(parent),
            name.to_string_lossy().into_owned(),
        ),
        _ => return Err(invalid("it does not name a file".to_owned())),
    };
    let read = root
        .dir(&dir_rel)
        .and_then(|d| d.read(&name))
        .map_err(|e| Cause::from_fs(Field::Timezone, &e))?;
    match read {
        Some((bytes, object)) if bytes.starts_with(b"TZif") => Ok((resolved, object)),
        Some(_) => Err(invalid(format!(
            "{ZONEINFO}/{resolved} does not start with TZif"
        ))),
        None => Err(invalid(format!("{ZONEINFO}/{resolved} does not exist"))),
    }
}

pub fn propose(obs: &Observed, root: &Root, desired: &str) -> Proposal {
    let field = Field::Timezone;
    let mut p = Proposal {
        verification: Field::Timezone.verifications().to_vec(),
        ..Proposal::default()
    };
    let localtime = match &obs.localtime {
        Ok(object) => Some(object.clone()),
        Err(e) => {
            p.causes.push(Cause::from_fs(field, e));
            None
        }
    };
    let timezone = match &obs.timezone {
        Ok(found) => found.clone(),
        Err(e) => {
            p.causes.push(Cause::from_fs(field, e));
            None
        }
    };
    match installed_zone(root, desired) {
        Ok((resolved, object)) => p
            .sources
            .push((format!("{ZONEINFO}/{resolved}"), Description::from(object))),
        Err(cause) => p.causes.push(cause),
    }
    if let Some(Object::File { .. }) = &localtime {
        p.warnings.push(format!(
            "{LOCALTIME} is a copy of a zone file, so it does not name its zone; it will become \
             a link to {ZONEINFO}/{desired}"
        ));
    }
    let Some(localtime) = localtime else {
        return p;
    };
    if !p.causes.is_empty() {
        return p;
    }

    if zone_of(&localtime).as_deref() != Some(desired) {
        p.effects.push(PlannedEffect {
            object: LOCALTIME.to_owned(),
            before: Description::from(localtime),
            after: Some(Description::Symlink {
                target: format!("{ZONEINFO}/{desired}"),
            }),
            content: None,
            extra: 0,
            builds: Vec::new(),
            netplan: None,
        });
        p.owned_files.push(LOCALTIME.to_owned());
    }
    // /etc/timezone solo se reescribe si existe (tzdata.postinst).
    if let Some((bytes, object)) = timezone {
        let content = format!("{desired}\n").into_bytes();
        if bytes != content {
            let meta = kept_meta(&object, root);
            p.effects.push(PlannedEffect {
                object: TIMEZONE.to_owned(),
                before: Description::from(object),
                after: Some(file_after(&content, meta)),
                content: Some(content),
                extra: 0,
                builds: Vec::new(),
                netplan: None,
            });
            p.owned_files.push(TIMEZONE.to_owned());
        }
    }
    check_mounts(&mut p, field, &obs.mounted);
    if !p.effects.is_empty() {
        p.warnings
            .push("processes already running keep the previous time zone".to_owned());
    }
    p
}

#[cfg(test)]
mod tests {
    use std::fs::Permissions;
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::{LOCALTIME, TIMEZONE, catalog, observe, propose, zone_of};
    use crate::adapters::hostname::tests::no_mounts;
    use crate::fsops::Mounts;
    use crate::fsops::Object;
    use crate::fsops::tests::TempRoot;
    use crate::model::ErrorCode;
    use crate::state::{Description, Value};

    /// Una base de zonas mínima: Etc/UTC, Europe/Madrid, el alias UTC y el enlace de tzdata
    /// `localtime -> /etc/localtime`, que sale de la base (P2-0, hecho 11).
    fn zones(t: &TempRoot) {
        for d in ["usr/share/zoneinfo/Etc", "usr/share/zoneinfo/Europe"] {
            t.mkdir_mode(d, 0o755);
        }
        t.write("usr/share/zoneinfo/Etc/UTC", b"TZif2utc", 0o644);
        t.write("usr/share/zoneinfo/Europe/Madrid", b"TZif2mad", 0o644);
        t.write("usr/share/zoneinfo/zone.tab", b"# not a zone", 0o644);
        symlink("Etc/UTC", t.abs("usr/share/zoneinfo/UTC")).unwrap();
        symlink("/etc/localtime", t.abs("usr/share/zoneinfo/localtime")).unwrap();
        symlink("/usr/share/zoneinfo/Etc/UTC", t.abs("etc/localtime")).unwrap();
    }

    #[test]
    fn the_current_zone_is_named_by_the_link() {
        assert_eq!(
            zone_of(&Object::Symlink {
                target: "/usr/share/zoneinfo/Europe/Madrid".into()
            }),
            Some("Europe/Madrid".into())
        );
        assert_eq!(
            zone_of(&Object::Symlink {
                target: "../usr/share/zoneinfo/UTC".into()
            }),
            Some("UTC".into())
        );
        assert_eq!(
            zone_of(&Object::Symlink {
                target: "/usr/share/zoneinfo/../../etc/passwd".into()
            }),
            None
        );
    }

    #[test]
    fn a_new_zone_relinks_localtime_and_keeps_its_source_in_the_fingerprint() {
        let t = TempRoot::new("tz-set");
        zones(&t);
        let root = t.root();
        let obs = observe(&root, &no_mounts());
        assert_eq!(obs.current().value, Some(Value::Text("Etc/UTC".into())));
        let p = propose(&obs, &root, "Europe/Madrid");
        assert!(p.causes.is_empty(), "{:?}", p.causes);
        assert_eq!(p.effects.len(), 1);
        assert_eq!(p.effects[0].object, LOCALTIME);
        assert_eq!(
            p.effects[0].after,
            Some(Description::Symlink {
                target: "/usr/share/zoneinfo/Europe/Madrid".into()
            })
        );
        assert_eq!(p.sources[0].0, "/usr/share/zoneinfo/Europe/Madrid");
        assert!(propose(&obs, &root, "Etc/UTC").effects.is_empty());
    }

    #[test]
    fn an_existing_etc_timezone_is_rewritten_too() {
        let t = TempRoot::new("tz-file");
        zones(&t);
        t.write("etc/timezone", b"Etc/UTC\n", 0o644);
        let root = t.root();
        let p = propose(&observe(&root, &no_mounts()), &root, "Europe/Madrid");
        let objects: Vec<&str> = p.effects.iter().map(|e| e.object.as_str()).collect();
        assert_eq!(objects, [LOCALTIME, TIMEZONE]);
        assert_eq!(
            p.effects[1].content.as_deref(),
            Some(&b"Europe/Madrid\n"[..])
        );
    }

    #[test]
    fn an_alias_is_accepted_but_zones_outside_the_base_or_not_tzif_are_invalid() {
        let t = TempRoot::new("tz-invalid");
        zones(&t);
        let root = t.root();
        let obs = observe(&root, &no_mounts());
        let p = propose(&obs, &root, "UTC");
        assert!(p.causes.is_empty(), "{:?}", p.causes);
        assert_eq!(p.sources[0].0, "/usr/share/zoneinfo/Etc/UTC");
        for bad in ["localtime", "zone.tab", "Nope/Nope", "Europe"] {
            let p = propose(&obs, &root, bad);
            assert_eq!(p.causes.len(), 1, "{bad}: {:?}", p.causes);
            assert_eq!(p.causes[0].code, Some(ErrorCode::InvalidRecipe), "{bad}");
        }
    }

    #[test]
    fn a_mounted_etc_timezone_blocks_the_change() {
        let t = TempRoot::new("tz-mounted");
        zones(&t);
        t.write("etc/timezone", b"Etc/UTC\n", 0o644);
        let root = t.root();
        let mounts = Mounts::given(Ok(vec![t.abs("etc/timezone")]));
        let p = propose(&observe(&root, &mounts), &root, "Europe/Madrid");
        assert_eq!(p.causes.len(), 1, "{:?}", p.causes);
        assert_eq!(p.causes[0].code, Some(ErrorCode::Unsupported));
        assert!(p.causes[0].message.starts_with(TIMEZONE));
        assert!(p.effects.is_empty());

        // Si ya dice lo deseado y la zona coincide, no se sustituye nada y no bloquea.
        let p = propose(&observe(&root, &mounts), &root, "Etc/UTC");
        assert!(p.causes.is_empty() && p.effects.is_empty(), "{p:?}");
    }

    #[test]
    fn a_mounted_etc_timezone_that_already_says_the_zone_does_not_block() {
        let t = TempRoot::new("tz-mounted-same");
        zones(&t);
        t.write("etc/timezone", b"Europe/Madrid\n", 0o644);
        let root = t.root();
        let mounts = Mounts::given(Ok(vec![t.abs("etc/timezone")]));
        let p = propose(&observe(&root, &mounts), &root, "Europe/Madrid");
        assert!(p.causes.is_empty(), "{:?}", p.causes);
        let objects: Vec<&str> = p.effects.iter().map(|e| e.object.as_str()).collect();
        assert_eq!(objects, [LOCALTIME]);
    }

    #[test]
    fn without_the_zone_base_tzdata_is_missing() {
        let t = TempRoot::new("tz-missing");
        std::fs::remove_dir(t.abs("usr/share/zoneinfo")).unwrap();
        let root = t.root();
        let p = propose(&observe(&root, &no_mounts()), &root, "Europe/Madrid");
        assert_eq!(p.causes[0].code, Some(ErrorCode::MissingDependency));
    }

    #[test]
    fn a_zone_base_that_cannot_be_opened_does_not_ask_for_tzdata() {
        // Solo ENOENT dice que falta tzdata. Otro error del sistema al abrir la base (aquí EACCES,
        // sin root) bloquea con ese error y sin código, como `unknown` en las capacidades.
        assert!(!nix::unistd::geteuid().is_root(), "esta prueba es sin root");
        let t = TempRoot::new("tz-base-denied");
        zones(&t);
        let base = t.abs("usr/share/zoneinfo");
        let mode = |m| std::fs::set_permissions(&base, Permissions::from_mode(m)).unwrap();
        mode(0o000);
        let root = t.root();
        let p = propose(&observe(&root, &no_mounts()), &root, "Europe/Madrid");
        mode(0o755); // Para que `TempRoot` pueda borrarla.
        assert_eq!(p.causes.len(), 1, "{:?}", p.causes);
        assert_eq!(p.causes[0].code, None, "{:?}", p.causes);
        assert!(
            p.causes[0].message.contains("Permission denied")
                && !p.causes[0].message.contains("tzdata"),
            "{:?}",
            p.causes
        );
    }

    #[test]
    fn a_regular_localtime_has_no_current_zone_and_is_replaced_by_the_link() {
        let t = TempRoot::new("tz-regular");
        zones(&t);
        std::fs::remove_file(t.abs("etc/localtime")).unwrap();
        t.write("etc/localtime", b"TZif2utc", 0o644);
        let root = t.root();
        let obs = observe(&root, &no_mounts());
        assert_eq!(obs.current().value, None);
        let p = propose(&obs, &root, "Etc/UTC");
        assert_eq!(p.effects.len(), 1);
        assert!(p.warnings.iter().any(|w| w.contains("copy of a zone file")));
    }

    /// El catálogo de zonas (D13): los TZif de la base, también por un alias dentro de ella, en
    /// orden; fuera lo que no es un TZif, lo que sale de la base, `posixrules` y los nombres que la
    /// receta no admite. Sin la base, `None`.
    #[test]
    fn the_catalog_lists_the_installed_zones() {
        let t = TempRoot::new("tz-catalog");
        zones(&t);
        symlink("Etc/UTC", t.abs("usr/share/zoneinfo/posixrules")).unwrap();
        t.write("usr/share/zoneinfo/Etc/GMT.old", b"TZif2gmt", 0o644);
        assert_eq!(
            catalog(&t.root()).unwrap(),
            Some(vec![
                "Etc/UTC".to_owned(),
                "Europe/Madrid".to_owned(),
                "UTC".to_owned()
            ])
        );
        let t = TempRoot::new("tz-catalog-none");
        std::fs::remove_dir(t.abs("usr/share/zoneinfo")).unwrap();
        assert_eq!(catalog(&t.root()).unwrap(), None);
    }
}
