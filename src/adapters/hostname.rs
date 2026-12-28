//! Hostname (plan de P2, §2.2): `/etc/hostname`, la línea `127.0.1.1` de `/etc/hosts` y el nombre
//! del kernel.

use std::path::Path;

use super::{Cause, Current, Effects, Field, PlannedEffect, Proposal, hosts};
use crate::fsops::{FsError, Meta, Mounts, Object, Root, sha256_hex};
use crate::model::ErrorCode;
use crate::state::{Description, Value};

pub const HOSTNAME: &str = "/etc/hostname";
pub const HOSTS: &str = "/etc/hosts";
/// El nombre del kernel como objeto de un efecto.
pub const KERNEL: &str = "kernel.hostname";

/// Un fichero leído: `None` si no existe.
type Read = Result<Option<(Vec<u8>, Object)>, FsError>;

/// Lo observado del hostname.
pub struct Observed {
    hostname: Read,
    hosts: Read,
    kernel: Result<String, String>,
    /// Objetos que son raíz de un montaje (`/etc/hosts` en un contenedor), o por qué no se
    /// pudo saber.
    mounted: Result<Vec<&'static str>, FsError>,
    cloud_init: Result<bool, FsError>,
}

fn read(root: &Root, name: &str) -> Read {
    root.dir(Path::new("etc"))?.read(name)
}

/// cloud-init fija el nombre al arrancar si está instalado y no desactivado (plan de P2, §2.2).
/// También decide la capacidad `ambiguous` del hostname (§2.10).
pub(crate) fn cloud_init(root: &Root) -> Result<bool, FsError> {
    let etc = root.dir(Path::new("etc"))?;
    if !etc.exists("cloud")? {
        return Ok(false);
    }
    let cloud = etc.subdir("cloud")?;
    Ok(cloud.exists("cloud.cfg")? && !cloud.exists("cloud-init.disabled")?)
}

/// Cuáles de `objects` (ruta relativa a la raíz y absoluta) son raíz de un montaje.
pub(crate) fn mounted(
    root: &Root,
    mounts: &Mounts,
    objects: &[(&str, &'static str)],
) -> Result<Vec<&'static str>, FsError> {
    let mut out = Vec::new();
    for (rel, abs) in objects {
        if mounts.is_root(root, Path::new(rel))? {
            out.push(*abs);
        }
    }
    Ok(out)
}

/// Los ficheros que `apply` sustituye con `rename` (ruta relativa a la raíz y absoluta). Si uno es
/// raíz de un montaje, `plan` bloquea el cambio que lo sustituiría y la capacidad es
/// `read_only` (plan de P2, §2.10).
pub(crate) const REPLACED: [(&str, &str); 2] = [("etc/hostname", HOSTNAME), ("etc/hosts", HOSTS)];

pub fn observe(root: &Root, effects: &dyn Effects, mounts: &Mounts) -> Observed {
    let mounted = mounted(root, mounts, &REPLACED);
    Observed {
        hostname: read(root, "hostname"),
        hosts: read(root, "hosts"),
        kernel: effects.kernel_hostname(),
        mounted,
        cloud_init: cloud_init(root),
    }
}

/// El nombre de `/etc/hostname` (hostname(5)): la primera línea que no es un comentario, sin
/// blancos alrededor. `None` si no hay ninguna.
fn persisted_name(bytes: &[u8]) -> Option<String> {
    String::from_utf8_lossy(bytes)
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_owned)
}

impl Observed {
    fn persisted(&self) -> Option<String> {
        match &self.hostname {
            Ok(Some((bytes, _))) => persisted_name(bytes),
            _ => None,
        }
    }

    pub fn current(&self) -> Current {
        Current {
            value: self.persisted().map(Value::Text),
            effective: self.kernel.as_ref().ok().cloned().map(Value::Text),
        }
    }

    /// Lo que no se pudo leer para el valor actual (los avisos de `status`).
    pub fn unreadable(&self) -> Vec<String> {
        let persisted = self.hostname.as_ref().err().map(ToString::to_string);
        persisted
            .into_iter()
            .chain(self.kernel.as_ref().err().cloned())
            .collect()
    }

    /// Lo que entra en `observed_revision`.
    pub fn described(&self) -> Vec<(String, Description)> {
        let mut out = Vec::new();
        for (path, read) in [(HOSTNAME, &self.hostname), (HOSTS, &self.hosts)] {
            if let Ok(found) = read {
                let object = found.as_ref().map_or(Object::Absent, |(_, o)| o.clone());
                out.push((path.to_owned(), Description::from(object)));
            }
        }
        if let Ok(name) = &self.kernel {
            out.push((
                KERNEL.to_owned(),
                Description::Value {
                    value: name.clone(),
                },
            ));
        }
        if let Ok(on) = self.cloud_init {
            let value = if on { "enabled" } else { "disabled or absent" };
            out.push((
                "cloud-init".to_owned(),
                Description::Value {
                    value: value.to_owned(),
                },
            ));
        }
        out
    }
}

/// Un objeto montado encima no admite `rename` (EBUSY; P2-0, hecho 14), así que bloquea si se va
/// a sustituir; si no se va a tocar, da igual. Si no se pudo saber qué está montado, bloquea
/// cualquier sustitución. Con una causa, la propuesta no lleva efectos.
pub(crate) fn check_mounts(
    p: &mut Proposal,
    field: Field,
    mounted: &Result<Vec<&'static str>, FsError>,
) {
    let replaced: Vec<&str> = p
        .effects
        .iter()
        .map(|e| e.object.as_str())
        .filter(|o| o.starts_with('/'))
        .collect();
    if replaced.is_empty() {
        return;
    }
    match mounted {
        Ok(paths) => {
            for path in paths.iter().filter(|m| replaced.contains(m)) {
                p.causes.push(Cause::new(
                    Some(ErrorCode::Unsupported),
                    Some(field),
                    format!(
                        "{path} is a mount point (as in a container): it cannot be replaced \
                         with rename"
                    ),
                ));
            }
        }
        Err(e) => p.causes.push(Cause::from_fs(field, e)),
    }
    if !p.causes.is_empty() {
        p.effects.clear();
        p.owned_files.clear();
    }
}

/// La descripción que tendrá un fichero con `content` y `meta`.
pub(crate) fn file_after(content: &[u8], meta: Meta) -> Description {
    Description::File {
        sha256: sha256_hex(content),
        size: content.len() as u64,
        mode: meta.mode,
        uid: meta.uid,
        gid: meta.gid,
    }
}

/// Modo, propietario y grupo que conserva un fichero que se sustituye, o los de uno nuevo.
pub(crate) fn kept_meta(object: &Object, root: &Root) -> Meta {
    match object {
        Object::File { mode, uid, gid, .. } => Meta {
            mode: *mode,
            uid: *uid,
            gid: *gid,
        },
        _ => root.new_file_meta(0o644),
    }
}

pub fn propose(obs: &Observed, root: &Root, desired: &str) -> Proposal {
    let field = Field::Hostname;
    let mut p = Proposal {
        verification: Field::Hostname.verifications().to_vec(),
        ..Proposal::default()
    };
    match &obs.cloud_init {
        Ok(true) => p.causes.push(Cause::new(
            Some(ErrorCode::AmbiguousBackend),
            Some(field),
            "cloud-init is installed and not disabled: it can set the hostname at boot \
             (/etc/cloud/cloud-init.disabled turns it off)",
        )),
        Ok(false) => {}
        Err(e) => p.causes.push(Cause::from_fs(field, e)),
    }
    if let Err(e) = &obs.kernel {
        p.causes.push(Cause::new(None, Some(field), e.clone()));
    }
    let hostname = match &obs.hostname {
        Ok(found) => found.clone(),
        Err(e) => {
            p.causes.push(Cause::from_fs(field, e));
            None
        }
    };
    let hosts = match &obs.hosts {
        Ok(Some(found)) => Some(found.clone()),
        Ok(None) => {
            p.causes.push(Cause::new(
                Some(ErrorCode::Unsupported),
                Some(field),
                format!("{HOSTS} does not exist; DebTune edits its 127.0.1.1 line but does not create it"),
            ));
            None
        }
        Err(e) => {
            p.causes.push(Cause::from_fs(field, e));
            None
        }
    };
    let olds: Vec<String> = [obs.persisted(), obs.kernel.as_ref().ok().cloned()]
        .into_iter()
        .flatten()
        .collect();
    let old_refs: Vec<&str> = olds.iter().map(String::as_str).collect();
    let new_hosts = hosts
        .as_ref()
        .map(|(bytes, _)| hosts::with_hostname(bytes, &old_refs, desired));
    if let Some(Err(hosts::SeveralLines(lines))) = &new_hosts {
        p.causes.push(Cause::new(
            Some(ErrorCode::Unsupported),
            Some(field),
            format!("{HOSTS} has more than one 127.0.1.1 line (lines {lines:?}); keep only one"),
        ));
    }
    if !p.causes.is_empty() {
        return p;
    }

    // /etc/hostname, si el nombre persistido no es el deseado.
    let hostname_object = hostname.as_ref().map_or(Object::Absent, |(_, o)| o.clone());
    if obs.persisted().as_deref() != Some(desired) {
        let content = format!("{desired}\n").into_bytes();
        let meta = kept_meta(&hostname_object, root);
        p.effects.push(PlannedEffect {
            object: HOSTNAME.to_owned(),
            before: Description::from(hostname_object),
            after: Some(file_after(&content, meta)),
            content: Some(content),
            extra: 0,
            builds: Vec::new(),
            netplan: None,
        });
        p.owned_files.push(HOSTNAME.to_owned());
    }
    // /etc/hosts, si su línea 127.0.1.1 cambia.
    if let (Some((bytes, object)), Some(Ok(new))) = (hosts, new_hosts) {
        if new != bytes {
            let meta = kept_meta(&object, root);
            p.effects.push(PlannedEffect {
                object: HOSTS.to_owned(),
                before: Description::from(object),
                after: Some(file_after(&new, meta)),
                content: Some(new),
                extra: 0,
                builds: Vec::new(),
                netplan: None,
            });
            p.owned_files.push(HOSTS.to_owned());
        }
    }
    // El nombre del kernel, por último (el orden de `apply`).
    if let Ok(kernel) = &obs.kernel {
        if kernel != desired {
            p.effects.push(PlannedEffect {
                object: KERNEL.to_owned(),
                before: Description::Value {
                    value: kernel.clone(),
                },
                after: Some(Description::Value {
                    value: desired.to_owned(),
                }),
                content: None,
                extra: 0,
                builds: Vec::new(),
                netplan: None,
            });
        }
    }
    check_mounts(&mut p, field, &obs.mounted);
    p
}

#[cfg(test)]
pub(crate) mod tests {
    use super::{HOSTNAME, HOSTS, KERNEL, observe, persisted_name, propose};
    use crate::adapters::{Effects, Field};
    use crate::fsops::tests::TempRoot;
    use crate::model::ErrorCode;
    use crate::state::{Description, Value};

    pub(crate) struct Kernel(pub(crate) &'static str);

    /// Sin ningún punto de montaje (los árboles temporales no lo son).
    pub(crate) fn no_mounts() -> crate::fsops::Mounts {
        crate::fsops::Mounts::given(Ok(Vec::new()))
    }

    impl Effects for Kernel {
        fn kernel_hostname(&self) -> Result<String, String> {
            Ok(self.0.to_owned())
        }

        fn list_archive(&self, _archive: &std::path::Path) -> Result<Vec<String>, String> {
            Ok(Vec::new())
        }

        fn network(&self) -> Result<crate::inventory::NetworkState, String> {
            Err("this test does not observe the network".to_owned())
        }

        fn recovery_problem(&self) -> Option<String> {
            Some("this test does not observe the recovery".to_owned())
        }
    }

    fn system(t: &TempRoot, hostname: &str, hosts: &str) {
        t.write("etc/hostname", hostname.as_bytes(), 0o644);
        t.write("etc/hosts", hosts.as_bytes(), 0o644);
    }

    const HOSTS_OLD: &str = "127.0.0.1\tlocalhost\n127.0.1.1\told.example\told\n";

    #[test]
    fn the_persisted_name_skips_comments_and_blanks() {
        assert_eq!(
            persisted_name(b"# set by me\n\n  gw-01  \n"),
            Some("gw-01".into())
        );
        assert_eq!(persisted_name(b"# nothing\n"), None);
    }

    #[test]
    fn a_new_name_writes_both_files_and_the_kernel_name_in_order() {
        let t = TempRoot::new("hostname-set");
        system(&t, "old\n", HOSTS_OLD);
        let root = t.root();
        let obs = observe(&root, &Kernel("old"), &no_mounts());
        assert_eq!(obs.current().value, Some(Value::Text("old".into())));
        let p = propose(&obs, &root, "new");
        assert!(p.causes.is_empty(), "{:?}", p.causes);
        let objects: Vec<&str> = p.effects.iter().map(|e| e.object.as_str()).collect();
        assert_eq!(objects, [HOSTNAME, HOSTS, KERNEL]);
        assert_eq!(p.effects[0].content.as_deref(), Some(&b"new\n"[..]));
        assert_eq!(
            p.effects[1].content.as_deref(),
            Some(&b"127.0.0.1\tlocalhost\n127.0.1.1\tnew.example\tnew\n"[..])
        );
        assert_eq!(p.owned_files, [HOSTNAME, HOSTS]);
    }

    #[test]
    fn an_up_to_date_system_needs_no_effect() {
        let t = TempRoot::new("hostname-same");
        system(&t, "new\n", "127.0.1.1\tnew\n");
        let root = t.root();
        let p = propose(&observe(&root, &Kernel("new"), &no_mounts()), &root, "new");
        assert!(p.causes.is_empty() && p.effects.is_empty(), "{p:?}");
    }

    #[test]
    fn only_the_kernel_name_differs() {
        let t = TempRoot::new("hostname-kernel");
        system(&t, "new\n", "127.0.1.1\tnew\n");
        let root = t.root();
        let obs = observe(&root, &Kernel("transient"), &no_mounts());
        assert_eq!(
            obs.current().effective,
            Some(Value::Text("transient".into()))
        );
        let p = propose(&obs, &root, "new");
        assert_eq!(p.effects.len(), 1);
        assert_eq!(p.effects[0].object, KERNEL);
        assert_eq!(
            p.effects[0].before,
            Description::Value {
                value: "transient".into()
            }
        );
    }

    #[test]
    fn each_blocking_cause_has_its_code() {
        let t = TempRoot::new("hostname-causes");
        system(&t, "old\n", "127.0.1.1 a\n127.0.1.1 b\n");
        t.mkdir_mode("etc/cloud", 0o755);
        t.write("etc/cloud/cloud.cfg", b"#cloud-config\n", 0o644);
        let root = t.root();
        let p = propose(&observe(&root, &Kernel("old"), &no_mounts()), &root, "new");
        let codes: Vec<_> = p.causes.iter().map(|c| c.code).collect();
        assert_eq!(
            codes,
            [
                Some(ErrorCode::AmbiguousBackend),
                Some(ErrorCode::Unsupported)
            ]
        );
        assert!(
            p.causes
                .iter()
                .all(|c| c.field == Some(Field::Hostname.into()))
        );
        assert!(p.effects.is_empty(), "nada se propone con una causa");

        t.write("etc/cloud/cloud-init.disabled", b"", 0o644);
        std::fs::remove_file(t.abs("etc/hosts")).unwrap();
        let p = propose(&observe(&root, &Kernel("old"), &no_mounts()), &root, "new");
        assert_eq!(p.causes.len(), 1, "{:?}", p.causes);
        assert!(p.causes[0].message.contains("does not exist"));
    }

    #[test]
    fn a_hosts_file_that_is_a_symbolic_link_is_unsupported() {
        let t = TempRoot::new("hostname-link");
        t.write("etc/hostname", b"old\n", 0o644);
        std::os::unix::fs::symlink("/elsewhere/hosts", t.abs("etc/hosts")).unwrap();
        let root = t.root();
        let p = propose(&observe(&root, &Kernel("old"), &no_mounts()), &root, "new");
        assert_eq!(p.causes.len(), 1, "{:?}", p.causes);
        assert_eq!(p.causes[0].code, Some(ErrorCode::Unsupported));
    }
}

#[cfg(test)]
mod mount_tests {
    use super::{HOSTS, observe, propose};
    use crate::adapters::hostname::tests::Kernel;
    use crate::fsops::tests::TempRoot;
    use crate::fsops::{FsError, Mounts};
    use crate::model::ErrorCode;

    #[test]
    fn a_mounted_hosts_file_or_unreadable_mounts_block() {
        let t = TempRoot::new("hostname-mounts");
        t.write("etc/hostname", b"old\n", 0o644);
        t.write("etc/hosts", b"127.0.1.1 old\n", 0o644);
        let root = t.root();
        let mounted = Mounts::given(Ok(vec![t.abs("etc/hosts")]));
        let p = propose(&observe(&root, &Kernel("old"), &mounted), &root, "new");
        assert_eq!(p.causes.len(), 1, "{:?}", p.causes);
        assert_eq!(p.causes[0].code, Some(ErrorCode::Unsupported));
        assert!(p.causes[0].message.starts_with(HOSTS));

        let failed = Mounts::given(Err(FsError::BadName("x".into())));
        let p = propose(&observe(&root, &Kernel("old"), &failed), &root, "new");
        assert_eq!(p.causes.len(), 1, "{:?}", p.causes);
        assert!(p.effects.is_empty());
    }

    #[test]
    fn a_mounted_file_that_is_not_replaced_does_not_block() {
        let t = TempRoot::new("hostname-mount-untouched");
        t.write("etc/hostname", b"new\n", 0o644);
        t.write("etc/hosts", b"127.0.1.1 new\n", 0o644);
        let root = t.root();
        // Como en un contenedor: los dos montados, y solo difiere el nombre del kernel.
        let mounted = Mounts::given(Ok(vec![t.abs("etc/hostname"), t.abs("etc/hosts")]));
        let p = propose(&observe(&root, &Kernel("old"), &mounted), &root, "new");
        assert!(p.causes.is_empty(), "{:?}", p.causes);
        assert_eq!(p.effects.len(), 1);
        assert_eq!(p.effects[0].object, super::KERNEL);
        let failed = Mounts::given(Err(FsError::BadName("x".into())));
        let p = propose(&observe(&root, &Kernel("old"), &failed), &root, "new");
        assert!(
            p.causes.is_empty(),
            "sin ficheros que sustituir: {:?}",
            p.causes
        );
    }

    #[test]
    fn only_the_mounted_files_that_would_be_replaced_block() {
        let t = TempRoot::new("hostname-mount-mixed");
        t.write("etc/hostname", b"old\n", 0o644);
        t.write("etc/hosts", b"127.0.1.1 new\n", 0o644);
        let root = t.root();
        // /etc/hosts ya dice el nombre nuevo: no se sustituye, aunque esté montado.
        let mounted = Mounts::given(Ok(vec![t.abs("etc/hosts")]));
        let p = propose(&observe(&root, &Kernel("old"), &mounted), &root, "new");
        assert!(p.causes.is_empty(), "{:?}", p.causes);
        let objects: Vec<&str> = p.effects.iter().map(|e| e.object.as_str()).collect();
        assert_eq!(objects, [super::HOSTNAME, super::KERNEL]);
    }
}
