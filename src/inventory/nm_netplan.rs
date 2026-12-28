//! Raspberry Pi OS (plan de P3, §2.10): su NetworkManager guarda cada perfil en
//! `/etc/netplan/90-NM-<uuid>.yaml` con libnetplan. El plan predice ese YAML como lo escribe él
//! (`p34c.yaml-prediction` del plan de P3): normaliza el keyfile con
//! `nmcli --offline` y lo convierte con `netplan_parser_load_keyfile` y `netplan_netdef_write_yaml`.
//! También regenera lo que `netplan generate` daría de los YAML actuales, para saber si el perfil
//! de `/run` es exactamente eso (regla 4b). Todo de solo lectura: lo escribe en un directorio
//! temporal de Python, que lo borra.

use std::time::Duration;

/// Lo que pueden tardar `nmcli --offline`, la conversión y `netplan generate` (en la VM `rpi`,
/// menos de un segundo).
pub(super) const LIMIT: Duration = Duration::from_secs(10);

pub(super) const PYTHON: &str = "/usr/bin/python3";

/// El keyfile desde el que NetworkManager escribiría el YAML.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetplanSource<'a> {
    /// El perfil activo, `/run/NetworkManager/system-connections/netplan-<id>.nmconnection`: el id
    /// de Netplan sale del nombre.
    Run { id: &'a str },
    /// Un keyfile temporal que NetworkManager dejó al abortar en
    /// `/etc/NetworkManager/system-connections` (`p34c.residues`): el id es `NM-<uuid>`.
    Etc { name: &'a str, uuid: &'a str },
}

/// Un `netplan-*.nmconnection` que regenera `netplan generate`, con lo que compara el `precheck`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Generated {
    pub name: String,
    pub sha256: String,
    pub size: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
}

/// Las marcas de inodo que impiden que NetworkManager escriba el YAML o que DebTune lo sustituya
/// (regla 5, `p34c.yaml-unwritable`): `chattr +i` y `chattr +a`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct InodeFlags {
    pub immutable: bool,
    pub append: bool,
}

impl InodeFlags {
    /// La marca que impide escribirlo, para la causa; `None` si no tiene ninguna.
    pub fn blocking(self) -> Option<&'static str> {
        if self.immutable {
            Some("immutable (chattr +i)")
        } else if self.append {
            Some("append-only (chattr +a)")
        } else {
            None
        }
    }
}

pub(super) const LSATTR: &str = "/usr/bin/lsattr";

/// La salida de `lsattr -d -- <ruta>`: las marcas en letras y la ruta (`----i---------e------- /x`).
/// En la forma corta cada letra es una marca, y `i` y `a` solo pueden ser la inmutable y la de
/// solo añadir (`chattr(1)`).
pub(super) fn parse_lsattr(out: &str) -> Result<InodeFlags, String> {
    let letters = out
        .split_whitespace()
        .next()
        .filter(|l| l.chars().all(|c| c == '-' || c.is_ascii_alphabetic()))
        .ok_or_else(|| format!("lsattr printed {:?}", out.trim()))?;
    Ok(InodeFlags {
        immutable: letters.contains('i'),
        append: letters.contains('a'),
    })
}

/// Los argumentos de `python3 -I -c SCRIPT …` para cada orden. El keyfile va por stdin: en los
/// argumentos lo leería cualquiera en `/proc`.
pub(super) fn normalize_args(id: &str) -> [&str; 5] {
    ["-I", "-c", SCRIPT, "normalize", id]
}

pub(super) fn yaml_args(source: NetplanSource<'_>) -> [&str; 7] {
    match source {
        NetplanSource::Run { id } => ["-I", "-c", SCRIPT, "yaml", "run", id, ""],
        NetplanSource::Etc { name, uuid } => ["-I", "-c", SCRIPT, "yaml", "etc", name, uuid],
    }
}

pub(super) fn regenerate_args() -> [&'static str; 4] {
    ["-I", "-c", SCRIPT, "regenerate"]
}

/// La salida de `yaml`: el nombre del fichero en la primera línea y el YAML después.
pub(super) fn parse_yaml(out: &str) -> Result<(String, String), String> {
    let (name, text) = out
        .split_once('\n')
        .ok_or_else(|| "the YAML conversion printed no file name".to_owned())?;
    Ok((name.to_owned(), text.to_owned()))
}

/// La salida de `regenerate`: `[[nombre, sha256, tamaño, modo, uid, gid], …]`.
pub(super) fn parse_generated(out: &str) -> Result<Vec<Generated>, String> {
    let rows: Vec<(String, String, u64, u32, u32, u32)> = serde_json::from_str(out)
        .map_err(|e| format!("netplan generate printed an unexpected list: {e}"))?;
    Ok(rows
        .into_iter()
        .map(|(name, sha256, size, mode, uid, gid)| Generated {
            name,
            sha256,
            size,
            mode,
            uid,
            gid,
        })
        .collect())
}

/// El programa, con `-I` y sin variables de entorno: no carga nada del directorio actual. Lo que
/// falla sale con `sys.exit(mensaje)`, por stderr y con 1.
const SCRIPT: &str = r#"
import ctypes, hashlib, json, os, shutil, subprocess, sys, tempfile

def fail(what, out):
    sys.exit(what + ": " + out.stderr.decode(errors="replace").strip())

def normalize(ident, text):
    out = subprocess.run(
        ["/usr/bin/nmcli", "--offline", "connection", "modify", "connection.id", ident],
        input=text, capture_output=True)
    if out.returncode != 0:
        fail("nmcli --offline", out)
    sys.stdout.buffer.write(out.stdout)

class GError(ctypes.Structure):
    _fields_ = [("domain", ctypes.c_uint32), ("code", ctypes.c_int), ("message", ctypes.c_char_p)]

def yaml(where, name_or_id, uuid, text):
    lib = ctypes.CDLL("libnetplan.so.1")
    ptr = ctypes.c_void_p
    err = ctypes.POINTER(ctypes.POINTER(GError))
    lib.netplan_parser_new.restype = ptr
    lib.netplan_parser_load_keyfile.argtypes = [ptr, ctypes.c_char_p, err]
    lib.netplan_parser_load_keyfile.restype = ctypes.c_bool
    lib.netplan_state_new.restype = ptr
    lib.netplan_state_import_parser_results.argtypes = [ptr, ptr, err]
    lib.netplan_state_import_parser_results.restype = ctypes.c_bool
    lib.netplan_state_get_netdef.argtypes = [ptr, ctypes.c_char_p]
    lib.netplan_state_get_netdef.restype = ptr
    lib.netplan_netdef_write_yaml.argtypes = [ptr, ptr, ctypes.c_char_p, err]
    lib.netplan_netdef_write_yaml.restype = ctypes.c_bool
    def check(ok, what, error):
        if not ok:
            sys.exit(what + ": " + (error.contents.message.decode(errors="replace")
                                    if error else "unknown error"))
    if where == "run":
        name, netdef_id = "netplan-" + name_or_id + ".nmconnection", name_or_id
    else:
        name, netdef_id = name_or_id, "NM-" + uuid
    with tempfile.TemporaryDirectory() as root:
        keyfiles = os.path.join(root, where, "NetworkManager", "system-connections")
        os.makedirs(keyfiles)
        os.makedirs(os.path.join(root, "etc", "netplan"), exist_ok=True)
        path = os.path.join(keyfiles, name)
        with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
            f.write(text)
        error = ctypes.POINTER(GError)()
        parser = lib.netplan_parser_new()
        check(lib.netplan_parser_load_keyfile(parser, path.encode(), ctypes.byref(error)),
              "netplan_parser_load_keyfile", error)
        state = lib.netplan_state_new()
        check(lib.netplan_state_import_parser_results(state, parser, ctypes.byref(error)),
              "netplan_state_import_parser_results", error)
        netdef = lib.netplan_state_get_netdef(state, netdef_id.encode())
        if not netdef:
            sys.exit("the keyfile gives no Netplan definition " + netdef_id)
        check(lib.netplan_netdef_write_yaml(state, netdef, root.encode(), ctypes.byref(error)),
              "netplan_netdef_write_yaml", error)
        written = sorted(os.listdir(os.path.join(root, "etc", "netplan")))
        if len(written) != 1:
            sys.exit("the conversion wrote %d YAML files" % len(written))
        with open(os.path.join(root, "etc", "netplan", written[0]), "rb") as f:
            sys.stdout.buffer.write(written[0].encode() + b"\n" + f.read())

def regenerate():
    with tempfile.TemporaryDirectory() as root:
        for d in ("etc/netplan", "lib/netplan", "run/netplan"):
            if os.path.isdir("/" + d):
                shutil.copytree("/" + d, os.path.join(root, d), symlinks=True)
        out = subprocess.run(["/usr/sbin/netplan", "generate", "--root-dir", root],
                             capture_output=True)
        if out.returncode != 0:
            fail("netplan generate", out)
        generated = os.path.join(root, "run", "NetworkManager", "system-connections")
        rows = []
        for n in sorted(os.listdir(generated)) if os.path.isdir(generated) else []:
            if n.startswith("netplan-") and n.endswith(".nmconnection"):
                p = os.path.join(generated, n)
                st = os.lstat(p)
                with open(p, "rb") as f:
                    digest = hashlib.sha256(f.read()).hexdigest()
                rows.append([n, digest, st.st_size, st.st_mode & 0o7777, st.st_uid, st.st_gid])
        json.dump(rows, sys.stdout)

command = sys.argv[1]
if command == "normalize":
    normalize(sys.argv[2], sys.stdin.buffer.read())
elif command == "yaml":
    yaml(sys.argv[2], sys.argv[3], sys.argv[4], sys.stdin.buffer.read())
elif command == "regenerate":
    regenerate()
else:
    sys.exit("unknown command " + command)
"#;

#[cfg(test)]
mod tests {
    use super::{Generated, InodeFlags, parse_generated, parse_lsattr, parse_yaml};

    #[test]
    fn the_outputs_are_parsed() {
        assert_eq!(
            parse_yaml("90-NM-a.yaml\nnetwork:\n  version: 2\n"),
            Ok((
                "90-NM-a.yaml".to_owned(),
                "network:\n  version: 2\n".to_owned()
            ))
        );
        assert!(parse_yaml("no newline").is_err());
        assert_eq!(
            parse_generated(r#"[["netplan-ens3.nmconnection","ab",10,384,0,0]]"#),
            Ok(vec![Generated {
                name: "netplan-ens3.nmconnection".to_owned(),
                sha256: "ab".to_owned(),
                size: 10,
                mode: 0o600,
                uid: 0,
                gid: 0,
            }])
        );
        assert!(parse_generated("{}").is_err());
        assert_eq!(
            parse_lsattr("--------------e------- /etc/netplan/90-NM-a.yaml\n"),
            Ok(InodeFlags::default())
        );
        assert_eq!(
            parse_lsattr("----i---------e------- /etc/netplan\n").map(InodeFlags::blocking),
            Ok(Some("immutable (chattr +i)"))
        );
        assert_eq!(
            parse_lsattr("-----a--------e------- /etc/netplan/x\n").map(InodeFlags::blocking),
            Ok(Some("append-only (chattr +a)"))
        );
        assert!(parse_lsattr("").is_err());
        assert!(parse_lsattr("lsattr: Operation not supported While reading flags").is_err());
    }
}
