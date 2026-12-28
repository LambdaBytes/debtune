//! Escritura confinada (plan de P2, §2.6): la única vía por la que el crate escribe en el sistema.
//!
//! Cada ruta se abre por componentes desde el descriptor de una raíz, sin seguir enlaces, y cada
//! directorio tiene que ser del propietario esperado y no escribible por grupo ni otros. Un objeto
//! se sustituye con un temporal en su mismo directorio (`O_CREAT | O_EXCL | O_NOFOLLOW`, 0600),
//! `fchown` y `fchmod` a sus valores, escritura, `fsync`, `renameat` y `fsync` del directorio; ante
//! un error, el temporal se borra.
//!
//! Sin `unsafe`: `nix` 0.29 devuelve el descriptor de `openat` como `RawFd`, que solo se puede
//! adoptar con `unsafe`. Los ficheros y directorios se abren con `std::fs` a través de
//! `/proc/self/fd/<dir>/<nombre>`: el núcleo resuelve ese enlace mágico al directorio ya abierto,
//! no a una ruta, y `O_NOFOLLOW` se aplica al último componente, así que equivale a `openat`. Las
//! operaciones sobre nombres (`renameat`, `unlinkat`, `mkdirat`, `symlinkat`, `fstatat`,
//! `readlinkat`) reciben el descriptor del directorio.

#[cfg(test)]
pub(crate) mod fault;
#[cfg(test)]
pub(crate) mod tests;

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

use nix::errno::Errno;
use nix::fcntl::{self, AtFlags, FallocateFlags, OFlag, RenameFlags};
use nix::sys::stat::{self, Mode, SFlag};
use nix::unistd::{self, Gid, Uid, UnlinkatFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Mayor fichero que `read` carga en memoria. Los objetos de texto de la v1 (`/etc/hosts`,
/// `/etc/locale.gen`…) son mucho menores; el archivo de locales se copia sin cargarlo (`copy_into`).
pub const MAX_READ: u64 = 64 * 1024 * 1024;

/// Saltos de enlace que sigue `resolve_confined` antes de rendirse.
pub const MAX_HOPS: usize = 8;

/// Error de `fsops`. `Unsupported` y `Escapes` son decisiones sobre lo que hay en el sistema
/// (glosario §9: `UNSUPPORTED`, o `INVALID_RECIPE` si el nombre viene de la receta); `Sys` es una
/// llamada al sistema que falló.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsError {
    /// El llamador pasó un nombre que no es un solo componente (error de programación).
    BadName(String),
    /// Tipo, propietario o permisos no admitidos.
    Unsupported { path: PathBuf, reason: String },
    /// Un enlace de una fuente de solo lectura sale de su base o encadena demasiados saltos.
    Escapes { path: PathBuf, reason: String },
    Sys {
        path: PathBuf,
        op: &'static str,
        errno: Errno,
    },
}

impl FsError {
    fn unsupported(path: impl Into<PathBuf>, reason: impl Into<String>) -> Self {
        FsError::Unsupported {
            path: path.into(),
            reason: reason.into(),
        }
    }

    fn sys(path: impl Into<PathBuf>, op: &'static str, errno: Errno) -> Self {
        FsError::Sys {
            path: path.into(),
            op,
            errno,
        }
    }

    fn io(path: impl Into<PathBuf>, op: &'static str, e: &io::Error) -> Self {
        FsError::sys(path, op, Errno::from_raw(e.raw_os_error().unwrap_or(0)))
    }

    /// El errno de una llamada fallida, si lo es.
    pub fn errno(&self) -> Option<Errno> {
        match self {
            FsError::Sys { errno, .. } => Some(*errno),
            _ => None,
        }
    }
}

impl fmt::Display for FsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FsError::BadName(name) => write!(f, "{name:?} is not a single path component"),
            FsError::Unsupported { path, reason } | FsError::Escapes { path, reason } => {
                write!(f, "{}: {reason}", path.display())
            }
            FsError::Sys { path, op, errno } => {
                write!(f, "{op} {}: {}", path.display(), errno.desc())
            }
        }
    }
}

impl std::error::Error for FsError {}

pub type Result<T> = std::result::Result<T, FsError>;

/// Modo (bits de permiso), propietario y grupo de un fichero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Meta {
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
}

/// Descripción comparable de un objeto (plan de P2, §2.5): lo que se guarda como «antes» y
/// «después» y lo que se compara al recuperar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Object {
    Absent,
    File {
        sha256: String,
        size: u64,
        mode: u32,
        uid: u32,
        gid: u32,
    },
    Symlink {
        target: String,
    },
}

impl Object {
    fn file(hash: Sha256, meta: &std::fs::Metadata) -> Object {
        Object::File {
            sha256: hex(&hash.finalize()),
            size: meta.size(),
            mode: meta.mode() & 0o7777,
            uid: meta.uid(),
            gid: meta.gid(),
        }
    }
}

/// Identidad de una entrada que DebTune creó (plan de P2, §2.9): dispositivo, inodo y hora de
/// creación (`btime` de `statx`). El inodo solo no basta: al borrar y recrear una entrada, ext4 y
/// overlayfs lo reutilizan; la hora de creación cambia. Sin `btime` no hay identidad.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub dev: u64,
    pub ino: u64,
    pub btime_sec: u64,
    pub btime_nsec: u32,
}

impl Identity {
    /// La de `meta`; `None` si el sistema de ficheros no da la hora de creación.
    fn of(meta: &std::fs::Metadata) -> Option<Identity> {
        hit(Op::Btime).ok()?;
        let born = meta
            .created()
            .ok()?
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?;
        Some(Identity {
            dev: meta.dev(),
            ino: meta.ino(),
            btime_sec: born.as_secs(),
            btime_nsec: born.subsec_nanos(),
        })
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            // Escribir en un `String` no falla.
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// sha256 en hexadecimal, como la de `Object::File`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// Llamadas al sistema en las que los tests provocan fallos (`fault`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Op {
    /// Crear un fichero, un enlace o un directorio.
    Create,
    Write,
    Fsync,
    Rename,
    Unlink,
    Chown,
    Allocate,
    /// Leer la hora de creación: un fallo simula un sistema de ficheros sin `btime`.
    Btime,
}

#[cfg(test)]
use fault::hit;

/// Punto de fallo provocado de los tests; en un build normal no hace nada.
#[cfg(not(test))]
#[inline(always)]
fn hit(_op: Op) -> std::result::Result<(), Errno> {
    Ok(())
}

/// Comprueba que `name` es un solo componente normal (sin `/`, `.`, `..` ni NUL).
fn component(name: &OsStr) -> Result<&OsStr> {
    let bytes = name.as_bytes();
    if bytes.is_empty()
        || bytes == b"."
        || bytes == b".."
        || bytes.contains(&b'/')
        || bytes.contains(&0)
    {
        return Err(FsError::BadName(name.to_string_lossy().into_owned()));
    }
    Ok(name)
}

/// Componentes normales de una ruta relativa.
fn components(rel: &Path) -> Result<Vec<&OsStr>> {
    rel.components()
        .map(|c| match c {
            Component::Normal(name) => component(name),
            _ => Err(FsError::BadName(rel.to_string_lossy().into_owned())),
        })
        .collect()
}

/// Un directorio abierto y comprobado.
pub struct Dir {
    file: File,
    path: PathBuf,
    owner: Uid,
}

/// La raíz de las rutas: `/` en el sistema vivo; un directorio temporal en las pruebas.
pub struct Root {
    dir: Dir,
    group: Gid,
}

impl Root {
    /// `/`, con root como propietario esperado de cada directorio y el grupo 0 para los ficheros
    /// nuevos.
    pub fn live() -> Result<Root> {
        Root::with_group(Path::new("/"), Uid::from_raw(0), Gid::from_raw(0))
    }

    /// `path` tiene que ser absoluta; `owner` es el propietario esperado de cada directorio, y
    /// el grupo de los ficheros nuevos es el del proceso.
    pub fn open(path: &Path, owner: Uid) -> Result<Root> {
        Root::with_group(path, owner, unistd::getegid())
    }

    fn with_group(path: &Path, owner: Uid, group: Gid) -> Result<Root> {
        if !path.is_absolute() {
            return Err(FsError::BadName(path.to_string_lossy().into_owned()));
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc_flags(OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW))
            .open(path)
            .map_err(|e| FsError::io(path, "open", &e))?;
        let dir = Dir {
            file,
            path: path.to_owned(),
            owner,
        };
        dir.check_dir()?;
        Ok(Root { dir, group })
    }

    pub fn path(&self) -> &Path {
        &self.dir.path
    }

    pub fn owner(&self) -> Uid {
        self.dir.owner
    }

    /// Modo, propietario y grupo de un fichero que se crea donde no había nada.
    pub fn new_file_meta(&self, mode: u32) -> Meta {
        Meta {
            mode,
            uid: self.dir.owner.as_raw(),
            gid: self.group.as_raw(),
        }
    }

    /// Un directorio existente, abierto componente a componente.
    pub fn dir(&self, rel: &Path) -> Result<Dir> {
        let mut dir = self.dir.try_clone()?;
        for name in components(rel)? {
            dir = dir.subdir(name)?;
        }
        Ok(dir)
    }

    /// Un directorio de estado (`var/lib/debtune`, `run/debtune`): sus padres tienen que existir;
    /// el último se crea con modo 0700 si no existe y, si existe, tiene que ser 0700.
    pub fn private_dir(&self, rel: &Path) -> Result<Dir> {
        let names = components(rel)?;
        let Some((last, parents)) = names.split_last() else {
            return Err(FsError::BadName(rel.to_string_lossy().into_owned()));
        };
        let mut dir = self.dir.try_clone()?;
        for name in parents {
            dir = dir.subdir(name)?;
        }
        dir.private_subdir(last)
    }

    /// Si `rel` es la raíz de un montaje (según `/proc/self/mountinfo`), como los `/etc/hosts` y
    /// `/etc/hostname` que montan podman y Docker: `rename` sobre ella falla con EBUSY.
    pub fn is_mount_root(&self, rel: &Path) -> Result<bool> {
        Mounts::read().is_root(self, rel)
    }
}

/// Los puntos de montaje de este proceso, leídos una vez de `/proc/self/mountinfo`; si no se
/// pudo leer, el error, que quien pregunte recibe en vez de un «no».
pub struct Mounts(Result<Vec<PathBuf>>);

impl Mounts {
    pub fn read() -> Mounts {
        const INFO: &str = "/proc/self/mountinfo";
        Mounts(
            std::fs::read_to_string(INFO)
                .map(|info| mount_points(&info).collect())
                .map_err(|e| FsError::io(INFO, "read", &e)),
        )
    }

    /// Unos puntos de montaje dados, o un fallo al leerlos (pruebas).
    pub fn given(points: Result<Vec<PathBuf>>) -> Mounts {
        Mounts(points)
    }

    /// Si `rel`, bajo `root`, es la raíz de un montaje.
    pub fn is_root(&self, root: &Root, rel: &Path) -> Result<bool> {
        components(rel)?;
        let abs = root.dir.path.join(rel);
        match &self.0 {
            Ok(points) => Ok(points.contains(&abs)),
            Err(e) => Err(e.clone()),
        }
    }
}

/// El dispositivo, el inodo y la fecha de modificación de una entrada (`Dir::stamp`): lo que la
/// regla de la ventana de un YAML de Netplan compara con sus marcas (plan de P3, §2.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stamp {
    pub dev: u64,
    pub ino: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: u32,
}

/// Espacio de un sistema de ficheros (`Dir::space`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Space {
    pub dev: u64,
    pub available: u64,
    /// Unidad de asignación: un fichero de `n` bytes ocupa `n` redondeado a múltiplos de ella.
    pub block: u64,
}

impl Space {
    /// Lo que ocupan `bytes` de un fichero: múltiplos enteros de `block`.
    pub fn allocated(&self, bytes: u64) -> u64 {
        bytes.div_ceil(self.block).saturating_mul(self.block)
    }
}

/// Un valor de `statvfs` como `u64` (su tipo depende de la arquitectura).
fn to_u64<T: TryInto<u64>>(v: T) -> u64 {
    v.try_into().unwrap_or(u64::MAX)
}

/// Puntos de montaje de `/proc/self/mountinfo` (quinto campo, con los escapes octales `\ooo`).
pub(crate) fn mount_points(info: &str) -> impl Iterator<Item = PathBuf> + '_ {
    info.lines()
        .filter_map(|line| line.split(' ').nth(4))
        .map(|field| PathBuf::from(OsStr::from_bytes(&unescape(field))))
}

fn unescape(field: &str) -> Vec<u8> {
    let b = field.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let octal = b
            .get(i + 1..i + 4)
            .filter(|d| b[i] == b'\\' && d.iter().all(|c| (b'0'..=b'7').contains(c)));
        match octal {
            Some(d) => {
                let v = (u32::from(d[0] - b'0') << 6)
                    | (u32::from(d[1] - b'0') << 3)
                    | u32::from(d[2] - b'0');
                out.push(u8::try_from(v).unwrap_or(b'?'));
                i += 4;
            }
            None => {
                out.push(b[i]);
                i += 1;
            }
        }
    }
    out
}

/// `OFlag` como los `i32` de `custom_flags`. `std` ya añade `O_CLOEXEC`.
fn libc_flags(flags: OFlag) -> i32 {
    flags.bits()
}

/// Lo que hay en un nombre, sin seguir enlaces.
enum Kind {
    Absent,
    File,
    Symlink,
    Dir,
    Other(&'static str),
}

fn kind_of(mode: u32) -> Kind {
    let t = mode & SFlag::S_IFMT.bits();
    if t == SFlag::S_IFREG.bits() {
        Kind::File
    } else if t == SFlag::S_IFLNK.bits() {
        Kind::Symlink
    } else if t == SFlag::S_IFDIR.bits() {
        Kind::Dir
    } else if t == SFlag::S_IFIFO.bits() {
        Kind::Other("a FIFO")
    } else if t == SFlag::S_IFSOCK.bits() {
        Kind::Other("a socket")
    } else if t == SFlag::S_IFCHR.bits() || t == SFlag::S_IFBLK.bits() {
        Kind::Other("a device")
    } else {
        Kind::Other("an unknown file type")
    }
}

impl Dir {
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn fd(&self) -> RawFd {
        self.file.as_raw_fd()
    }

    fn try_clone(&self) -> Result<Dir> {
        Ok(Dir {
            file: self
                .file
                .try_clone()
                .map_err(|e| FsError::io(&self.path, "dup", &e))?,
            path: self.path.clone(),
            owner: self.owner,
        })
    }

    /// Este directorio por su descriptor (ver el comentario del módulo).
    fn proc_dir(&self) -> PathBuf {
        Path::new("/proc/self/fd").join(self.fd().to_string())
    }

    /// Ruta por la que `std` abre `name` relativo a este directorio.
    fn via_proc(&self, name: &OsStr) -> PathBuf {
        self.proc_dir().join(name)
    }

    fn child(&self, name: &OsStr) -> PathBuf {
        self.path.join(name)
    }

    /// Directorio del propietario esperado y no escribible por grupo ni otros.
    fn check_dir(&self) -> Result<()> {
        let meta = self
            .file
            .metadata()
            .map_err(|e| FsError::io(&self.path, "stat", &e))?;
        if !meta.is_dir() {
            return Err(FsError::unsupported(&self.path, "is not a directory"));
        }
        if meta.uid() != self.owner.as_raw() {
            return Err(FsError::unsupported(
                &self.path,
                format!(
                    "is owned by uid {}, not by uid {}",
                    meta.uid(),
                    self.owner.as_raw()
                ),
            ));
        }
        if meta.mode() & 0o022 != 0 {
            return Err(FsError::unsupported(
                &self.path,
                format!(
                    "is writable by its group or by others (mode {:o})",
                    meta.mode() & 0o7777
                ),
            ));
        }
        Ok(())
    }

    fn open_subdir(&self, name: &OsStr) -> Result<Dir> {
        let name = component(name)?;
        let path = self.child(name);
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc_flags(OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW))
            .open(self.via_proc(name))
            .map_err(|e| match e.raw_os_error().map(Errno::from_raw) {
                Some(Errno::ELOOP | Errno::ENOTDIR) => {
                    FsError::unsupported(&path, "is not a directory (or is a symbolic link)")
                }
                _ => FsError::io(&path, "open", &e),
            })?;
        Ok(Dir {
            file,
            path,
            owner: self.owner,
        })
    }

    /// Un subdirectorio existente, comprobado.
    pub fn subdir(&self, name: impl AsRef<OsStr>) -> Result<Dir> {
        let dir = self.open_subdir(name.as_ref())?;
        dir.check_dir()?;
        Ok(dir)
    }

    /// Un subdirectorio privado: se crea con modo 0700 si no existe (y se sincroniza este
    /// directorio); si existe, tiene que ser un directorio del propietario esperado con modo 0700.
    pub fn private_subdir(&self, name: impl AsRef<OsStr>) -> Result<Dir> {
        let name = component(name.as_ref())?;
        if let Kind::Absent = self.kind(name)? {
            hit(Op::Create).map_err(|e| FsError::sys(self.child(name), "mkdir", e))?;
            stat::mkdirat(Some(self.fd()), name, Mode::from_bits_truncate(0o700))
                .map_err(|e| FsError::sys(self.child(name), "mkdir", e))?;
            self.sync()?;
        }
        self.checked_private(name)
    }

    /// Crea el subdirectorio privado `name` (0700), que no puede existir: `mkdirat` falla con
    /// `EEXIST` si otro lo ocupaba (plan de P2, §2.9). Devuelve el directorio abierto sin seguir
    /// enlaces y su identidad, leída de ese descriptor justo tras crearlo (límite declarado en §2.9:
    /// root puede sustituirlo entre `mkdirat` y la apertura).
    pub fn create_private_subdir(
        &self,
        name: impl AsRef<OsStr>,
    ) -> Result<(Dir, Option<Identity>)> {
        let name = component(name.as_ref())?;
        hit(Op::Create).map_err(|e| FsError::sys(self.child(name), "mkdir", e))?;
        stat::mkdirat(Some(self.fd()), name, Mode::from_bits_truncate(0o700))
            .map_err(|e| FsError::sys(self.child(name), "mkdir", e))?;
        let opened = self.checked_private(name).and_then(|dir| {
            let meta = dir
                .file
                .metadata()
                .map_err(|e| FsError::io(&dir.path, "stat", &e))?;
            let identity = Identity::of(&meta);
            self.sync()?;
            Ok((dir, identity))
        });
        if opened.is_err() {
            // Lo acaba de crear esta llamada y sigue vacío: no se deja (`rmdir` no borra otro con
            // contenido).
            let _ = unistd::unlinkat(Some(self.fd()), name, UnlinkatFlags::RemoveDir);
        }
        opened
    }

    /// Un subdirectorio privado existente, sin crear nada: `None` si no existe.
    pub fn existing_private_subdir(&self, name: impl AsRef<OsStr>) -> Result<Option<Dir>> {
        let name = component(name.as_ref())?;
        match self.kind(name)? {
            Kind::Absent => Ok(None),
            _ => self.checked_private(name).map(Some),
        }
    }

    fn checked_private(&self, name: &OsStr) -> Result<Dir> {
        let dir = self.open_subdir(name)?;
        dir.check_dir()?;
        let mode = dir
            .file
            .metadata()
            .map_err(|e| FsError::io(&dir.path, "stat", &e))?
            .mode()
            & 0o7777;
        if mode != 0o700 {
            return Err(FsError::unsupported(
                &dir.path,
                format!("has mode {mode:o}, not 700"),
            ));
        }
        Ok(dir)
    }

    fn kind(&self, name: &OsStr) -> Result<Kind> {
        match stat::fstatat(Some(self.fd()), name, AtFlags::AT_SYMLINK_NOFOLLOW) {
            Ok(st) => Ok(kind_of(st.st_mode)),
            Err(Errno::ENOENT) => Ok(Kind::Absent),
            Err(e) => Err(FsError::sys(self.child(name), "stat", e)),
        }
    }

    /// Abre un fichero regular existente para leerlo, sin seguir enlaces ni bloquearse en un FIFO.
    fn open_regular(&self, name: &OsStr) -> Result<(File, std::fs::Metadata)> {
        let path = self.child(name);
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc_flags(OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK))
            .open(self.via_proc(name))
            .map_err(|e| match e.raw_os_error().map(Errno::from_raw) {
                Some(Errno::ELOOP) => FsError::unsupported(&path, "is a symbolic link"),
                _ => FsError::io(&path, "open", &e),
            })?;
        let meta = file
            .metadata()
            .map_err(|e| FsError::io(&path, "stat", &e))?;
        if !meta.is_file() {
            return Err(FsError::unsupported(&path, "is not a regular file"));
        }
        Ok((file, meta))
    }

    fn read_link(&self, name: &OsStr) -> Result<String> {
        let path = self.child(name);
        let target = fcntl::readlinkat(Some(self.fd()), name)
            .map_err(|e| FsError::sys(&path, "readlink", e))?;
        target
            .into_string()
            .map_err(|_| FsError::unsupported(&path, "is a symbolic link to a non-UTF-8 path"))
    }

    /// El sistema de ficheros de este directorio: su dispositivo, los bytes libres para un usuario
    /// sin privilegios (`f_bavail`, sin contar la reserva de root: lo prudente) y su unidad de
    /// asignación (`f_frsize`).
    pub fn space(&self) -> Result<Space> {
        let meta = self
            .file
            .metadata()
            .map_err(|e| FsError::io(&self.path, "stat", &e))?;
        let st = nix::sys::statvfs::fstatvfs(&self.file)
            .map_err(|e| FsError::sys(&self.path, "statvfs", e))?;
        let block = to_u64(st.fragment_size()).max(1);
        Ok(Space {
            dev: meta.dev(),
            available: to_u64(st.blocks_available()).saturating_mul(block),
            block,
        })
    }

    /// Si el sistema de ficheros de este directorio está montado en solo lectura (`ST_RDONLY`).
    pub fn read_only(&self) -> Result<bool> {
        let st = nix::sys::statvfs::fstatvfs(&self.file)
            .map_err(|e| FsError::sys(&self.path, "statvfs", e))?;
        Ok(st.flags().contains(nix::sys::statvfs::FsFlags::ST_RDONLY))
    }

    /// Si hay algo, de cualquier tipo, con el nombre `name` (sin seguir enlaces).
    pub fn exists(&self, name: impl AsRef<OsStr>) -> Result<bool> {
        let name = component(name.as_ref())?;
        Ok(!matches!(self.kind(name)?, Kind::Absent))
    }

    /// Descripción de `name`: ausente, fichero regular (con su sha256) o enlace. Cualquier otro
    /// tipo es `Unsupported`.
    pub fn describe(&self, name: impl AsRef<OsStr>) -> Result<Object> {
        let name = component(name.as_ref())?;
        match self.kind(name)? {
            Kind::Absent => Ok(Object::Absent),
            Kind::Symlink => Ok(Object::Symlink {
                target: self.read_link(name)?,
            }),
            Kind::File => {
                let (mut file, meta) = self.open_regular(name)?;
                let mut hash = Sha256::new();
                io::copy(&mut file, &mut hash)
                    .map_err(|e| FsError::io(self.child(name), "read", &e))?;
                Ok(Object::file(hash, &meta))
            }
            Kind::Dir => Err(FsError::unsupported(self.child(name), "is a directory")),
            Kind::Other(what) => Err(FsError::unsupported(self.child(name), format!("is {what}"))),
        }
    }

    /// Contenido y descripción de un fichero regular, leídos del mismo descriptor; `None` si no
    /// existe. Más de `MAX_READ` bytes es `Unsupported`.
    pub fn read(&self, name: impl AsRef<OsStr>) -> Result<Option<(Vec<u8>, Object)>> {
        let name = component(name.as_ref())?;
        match self.kind(name)? {
            Kind::Absent => return Ok(None),
            Kind::File => {}
            Kind::Symlink => {
                return Err(FsError::unsupported(self.child(name), "is a symbolic link"));
            }
            Kind::Dir => return Err(FsError::unsupported(self.child(name), "is a directory")),
            Kind::Other(what) => {
                return Err(FsError::unsupported(self.child(name), format!("is {what}")));
            }
        }
        let (file, meta) = self.open_regular(name)?;
        if meta.size() > MAX_READ {
            return Err(FsError::unsupported(
                self.child(name),
                format!("is larger than {MAX_READ} bytes"),
            ));
        }
        let mut bytes = Vec::new();
        file.take(MAX_READ + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| FsError::io(self.child(name), "read", &e))?;
        if bytes.len() as u64 > MAX_READ {
            return Err(FsError::unsupported(
                self.child(name),
                format!("is larger than {MAX_READ} bytes"),
            ));
        }
        let object = Object::file(Sha256::new_with_prefix(&bytes), &meta);
        Ok(Some((bytes, object)))
    }

    /// Crea `name`, que no puede existir, con `O_EXCL` y modo 0600, y le pone propietario y modo.
    fn create_excl(&self, name: &OsStr, meta: Meta) -> Result<File> {
        let path = self.child(name);
        hit(Op::Create).map_err(|e| FsError::sys(&path, "create", e))?;
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc_flags(OFlag::O_NOFOLLOW))
            .open(self.via_proc(name))
            .map_err(|e| FsError::io(&path, "create", &e))?;
        let fd = file.as_raw_fd();
        hit(Op::Chown).map_err(|e| FsError::sys(&path, "chown", e))?;
        unistd::fchown(
            fd,
            Some(Uid::from_raw(meta.uid)),
            Some(Gid::from_raw(meta.gid)),
        )
        .map_err(|e| FsError::sys(&path, "chown", e))?;
        stat::fchmod(fd, Mode::from_bits_truncate(meta.mode & 0o7777))
            .map_err(|e| FsError::sys(&path, "chmod", e))?;
        Ok(file)
    }

    fn write_all(file: &mut File, bytes: &[u8], path: &Path) -> Result<()> {
        hit(Op::Write).map_err(|e| FsError::sys(path, "write", e))?;
        file.write_all(bytes)
            .map_err(|e| FsError::io(path, "write", &e))
    }

    fn fsync_file(file: &File, path: &Path) -> Result<()> {
        hit(Op::Fsync).map_err(|e| FsError::sys(path, "fsync", e))?;
        unistd::fsync(file.as_raw_fd()).map_err(|e| FsError::sys(path, "fsync", e))
    }

    /// `fsync` de este directorio: hace duraderas las entradas creadas, renombradas o borradas.
    pub fn sync(&self) -> Result<()> {
        Dir::fsync_file(&self.file, &self.path)
    }

    /// Borra un temporal tras un error; un fallo aquí no tapa el error original.
    fn discard(&self, name: &OsStr) {
        let _ = unistd::unlinkat(Some(self.fd()), name, UnlinkatFlags::NoRemoveDir);
    }

    /// Crea `name`, que no puede existir, con `bytes`, `meta` y `fsync` (del fichero y del
    /// directorio). Devuelve su descripción.
    pub fn create_file(&self, name: impl AsRef<OsStr>, bytes: &[u8], meta: Meta) -> Result<Object> {
        let name = component(name.as_ref())?;
        let path = self.child(name);
        let mut file = self.create_excl(name, meta).inspect_err(|e| {
            // Si lo creó y falló después (chown, chmod), no se deja a medias.
            if !matches!(e, FsError::Sys { op: "create", .. }) {
                self.discard(name);
            }
        })?;
        let done = Dir::write_all(&mut file, bytes, &path)
            .and_then(|()| Dir::fsync_file(&file, &path))
            .and_then(|()| self.sync());
        if let Err(e) = done {
            self.discard(name);
            return Err(e);
        }
        self.describe(name)
    }

    /// Nombre del temporal de `name` para la transacción o el intento `tag`.
    pub fn temp_name(name: &OsStr, tag: &str) -> OsString {
        let mut t = OsString::from(".");
        t.push(name);
        t.push(".debtune-");
        t.push(tag);
        t
    }

    /// Sustituye (o crea) `name` con `bytes` y `meta` de forma atómica: temporal en este
    /// directorio, `fsync`, `renameat` y `fsync` del directorio.
    pub fn write_file(
        &self,
        name: impl AsRef<OsStr>,
        bytes: &[u8],
        meta: Meta,
        tag: &str,
    ) -> Result<()> {
        let name = component(name.as_ref())?;
        let temp = Dir::temp_name(name, tag);
        component(&temp)?;
        self.create_file(&temp, bytes, meta)?;
        if let Err(e) = self.rename_entry(&temp, name, RenameFlags::empty()) {
            self.discard(&temp);
            return Err(e);
        }
        self.sync()
    }

    /// Sustituye (o crea) el enlace `name` con destino `target`: `symlinkat` al temporal y
    /// `renameat`.
    pub fn write_symlink(&self, name: impl AsRef<OsStr>, target: &str, tag: &str) -> Result<()> {
        let name = component(name.as_ref())?;
        let temp = Dir::temp_name(name, tag);
        component(&temp)?;
        self.create_symlink(&temp, target)?;
        if let Err(e) = self.rename_entry(&temp, name, RenameFlags::empty()) {
            self.discard(&temp);
            return Err(e);
        }
        self.sync()
    }

    /// Crea el enlace `name` con destino `target` sin reemplazar nada: `symlinkat` al temporal y
    /// `renameat` con `RENAME_NOREPLACE`, que falla con `EEXIST` si otro ocupa `name` (plan de P4,
    /// P4-4: los enlaces de `enable`).
    pub fn create_symlink_new(
        &self,
        name: impl AsRef<OsStr>,
        target: &str,
        tag: &str,
    ) -> Result<()> {
        let name = component(name.as_ref())?;
        let temp = Dir::temp_name(name, tag);
        component(&temp)?;
        self.create_symlink(&temp, target)?;
        if let Err(e) = self.rename_entry(&temp, name, RenameFlags::RENAME_NOREPLACE) {
            self.discard(&temp);
            return Err(e);
        }
        self.sync()
    }

    /// El subdirectorio `name`, que se crea con `mode` si no existe (y se sincroniza este
    /// directorio). Para los de systemd (`*.wants`), que no son de DebTune: sin comprobar el modo.
    pub fn ensure_subdir(&self, name: impl AsRef<OsStr>, mode: u32) -> Result<Dir> {
        let name = component(name.as_ref())?;
        if let Kind::Absent = self.kind(name)? {
            hit(Op::Create).map_err(|e| FsError::sys(self.child(name), "mkdir", e))?;
            match stat::mkdirat(Some(self.fd()), name, Mode::from_bits_truncate(mode)) {
                // Otro la creó entre las dos llamadas: vale igual.
                Ok(()) | Err(Errno::EEXIST) => {}
                Err(e) => return Err(FsError::sys(self.child(name), "mkdir", e)),
            }
            self.sync()?;
        }
        self.subdir(name)
    }

    fn create_symlink(&self, name: &OsStr, target: &str) -> Result<()> {
        let path = self.child(name);
        hit(Op::Create).map_err(|e| FsError::sys(&path, "symlink", e))?;
        unistd::symlinkat(target, Some(self.fd()), name)
            .map_err(|e| FsError::sys(&path, "symlink", e))
    }

    fn rename_entry(&self, from: &OsStr, to: &OsStr, flags: RenameFlags) -> Result<()> {
        let path = self.child(to);
        hit(Op::Rename).map_err(|e| FsError::sys(&path, "rename", e))?;
        if flags.is_empty() {
            fcntl::renameat(Some(self.fd()), from, Some(self.fd()), to)
        } else {
            fcntl::renameat2(Some(self.fd()), from, Some(self.fd()), to, flags)
        }
        .map_err(|e| FsError::sys(&path, "rename", e))
    }

    /// `renameat` dentro de este directorio y `fsync` de él. Con `replace = false`, falla si `to`
    /// existe (`RENAME_NOREPLACE`).
    pub fn rename(
        &self,
        from: impl AsRef<OsStr>,
        to: impl AsRef<OsStr>,
        replace: bool,
    ) -> Result<()> {
        self.rename_unsynced(from, to, replace)?;
        self.sync()
    }

    /// Intercambia `a` y `b`, que tienen que existir los dos (`RENAME_EXCHANGE`), y `fsync` del
    /// directorio: quien publica así conserva lo que desplaza, con el nombre de lo publicado.
    pub fn exchange(&self, a: impl AsRef<OsStr>, b: impl AsRef<OsStr>) -> Result<()> {
        let (a, b) = (component(a.as_ref())?, component(b.as_ref())?);
        self.rename_entry(a, b, RenameFlags::RENAME_EXCHANGE)?;
        self.sync()
    }

    /// `rename` sin el `fsync` del directorio, para el llamador que tiene que saber si el
    /// `renameat` se hizo aunque falle ese `fsync` (`Partial::publish`). El llamador sincroniza.
    pub fn rename_unsynced(
        &self,
        from: impl AsRef<OsStr>,
        to: impl AsRef<OsStr>,
        replace: bool,
    ) -> Result<()> {
        let from = component(from.as_ref())?;
        let to = component(to.as_ref())?;
        let flags = if replace {
            RenameFlags::empty()
        } else {
            RenameFlags::RENAME_NOREPLACE
        };
        self.rename_entry(from, to, flags)
    }

    /// Borra el fichero o enlace `name` y sincroniza el directorio. `false` si no existía.
    pub fn remove(&self, name: impl AsRef<OsStr>) -> Result<bool> {
        let name = component(name.as_ref())?;
        hit(Op::Unlink).map_err(|e| FsError::sys(self.child(name), "unlink", e))?;
        match unistd::unlinkat(Some(self.fd()), name, UnlinkatFlags::NoRemoveDir) {
            Ok(()) => {}
            Err(Errno::ENOENT) => return Ok(false),
            Err(e) => return Err(FsError::sys(self.child(name), "unlink", e)),
        }
        self.sync()?;
        Ok(true)
    }

    /// Borra el subdirectorio `name` con todo lo que contiene, sin seguir enlaces (se borran como
    /// enlaces). Para las preparaciones y los `.partial` huérfanos. `false` si no existía.
    pub fn remove_tree(&self, name: impl AsRef<OsStr>) -> Result<bool> {
        let name = component(name.as_ref())?;
        match self.kind(name)? {
            Kind::Absent => return Ok(false),
            Kind::Dir => {}
            _ => return Err(FsError::unsupported(self.child(name), "is not a directory")),
        }
        let sub = self.subdir(name)?;
        for entry in sub.entries()? {
            match sub.kind(&entry)? {
                Kind::Dir => {
                    sub.remove_tree(&entry)?;
                }
                Kind::Absent => {}
                _ => {
                    sub.remove(&entry)?;
                }
            }
        }
        hit(Op::Unlink).map_err(|e| FsError::sys(self.child(name), "rmdir", e))?;
        unistd::unlinkat(Some(self.fd()), name, UnlinkatFlags::RemoveDir)
            .map_err(|e| FsError::sys(self.child(name), "rmdir", e))?;
        self.sync()?;
        Ok(true)
    }

    /// Cada entrada de este directorio con su tipo (`file`, `symlink`, `dir` u `other`), ordenadas
    /// por nombre: lo que entra en una huella de un directorio de búsqueda (plan de P2, §2.8).
    pub fn listing(&self) -> Result<Vec<(OsString, &'static str)>> {
        let mut out = Vec::new();
        for name in self.entries()? {
            if let Some(kind) = self.entry_kind(&name)? {
                out.push((name, kind));
            }
        }
        Ok(out)
    }

    /// El tipo de la entrada `name`, sin seguir enlaces (`file`, `symlink`, `dir` u `other`);
    /// `None` si no existe.
    pub fn entry_kind(&self, name: impl AsRef<OsStr>) -> Result<Option<&'static str>> {
        let name = component(name.as_ref())?;
        Ok(match self.kind(name)? {
            Kind::Absent => None,
            Kind::File => Some("file"),
            Kind::Symlink => Some("symlink"),
            Kind::Dir => Some("dir"),
            Kind::Other(_) => Some("other"),
        })
    }

    /// Nombres de las entradas de este directorio, ordenados.
    pub fn entries(&self) -> Result<Vec<OsString>> {
        let mut names = std::fs::read_dir(self.proc_dir())
            .map_err(|e| FsError::io(&self.path, "readdir", &e))?
            .map(|entry| {
                entry
                    .map(|e| e.file_name())
                    .map_err(|e| FsError::io(&self.path, "readdir", &e))
            })
            .collect::<Result<Vec<_>>>()?;
        names.sort();
        Ok(names)
    }

    /// Copia el fichero regular `src_name` de `src` a `name` de este directorio (que no puede
    /// existir) con `meta`, sin cargarlo en memoria; `fsync` de la copia y del directorio.
    /// Devuelve la descripción de lo copiado (la sha256 de los bytes leídos y escritos).
    pub fn copy_into(
        &self,
        name: impl AsRef<OsStr>,
        src: &Dir,
        src_name: impl AsRef<OsStr>,
        meta: Meta,
    ) -> Result<Object> {
        Ok(self.copy_identified(name, src, src_name, meta)?.0)
    }

    /// `copy_into`, con la identidad de la copia leída de su descriptor antes de cerrarlo: su inodo
    /// no se puede reutilizar mientras está abierto (plan de P2, §2.9).
    fn copy_identified(
        &self,
        name: impl AsRef<OsStr>,
        src: &Dir,
        src_name: impl AsRef<OsStr>,
        meta: Meta,
    ) -> Result<(Object, Option<Identity>)> {
        let name = component(name.as_ref())?;
        let src_name = component(src_name.as_ref())?;
        let path = self.child(name);
        let (mut input, _) = src.open_regular(src_name)?;
        let mut output = self.create_excl(name, meta).inspect_err(|e| {
            if !matches!(e, FsError::Sys { op: "create", .. }) {
                self.discard(name);
            }
        })?;
        let copied = (|| {
            let mut hash = Sha256::new();
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                let n = input
                    .read(&mut buf)
                    .map_err(|e| FsError::io(src.child(src_name), "read", &e))?;
                if n == 0 {
                    break;
                }
                hash.update(&buf[..n]);
                Dir::write_all(&mut output, &buf[..n], &path)?;
            }
            Dir::fsync_file(&output, &path)?;
            self.sync()?;
            let meta = output
                .metadata()
                .map_err(|e| FsError::io(&path, "stat", &e))?;
            Ok((Object::file(hash, &meta), Identity::of(&meta)))
        })();
        if copied.is_err() {
            self.discard(name);
        }
        copied
    }

    /// Nombre de la copia de restauración de `name` (plan de P2, §2.5).
    pub fn restore_name(name: &OsStr, txid: &str) -> OsString {
        Dir::temp_name(name, &format!("{txid}-restore"))
    }

    /// Prepara la copia de restauración de `name`, del mismo tipo que es ahora: los bytes, el modo
    /// y el propietario de un fichero regular, o el destino de un enlace. De un objeto
    /// ausente no hay copia. Devuelve la descripción de la copia, que el llamador compara con su
    /// «antes», y su identidad (plan de P2, §2.9): la de un fichero, de su descriptor; la de un
    /// enlace, leída justo después de crearlo (límite declarado en §2.9).
    pub fn prepare_restore(
        &self,
        name: impl AsRef<OsStr>,
        txid: &str,
    ) -> Result<(Object, Option<Identity>)> {
        let name = component(name.as_ref())?;
        let copy = Dir::restore_name(name, txid);
        component(&copy)?;
        match self.describe(name)? {
            Object::Absent => Ok((Object::Absent, None)),
            Object::Symlink { target } => {
                self.create_symlink(&copy, &target)?;
                let identity = self.identity(&copy);
                if let Err(e) = self.sync() {
                    self.discard(&copy);
                    return Err(e);
                }
                Ok((self.describe(&copy)?, identity?))
            }
            Object::File { mode, uid, gid, .. } => {
                self.copy_identified(&copy, self, name, Meta { mode, uid, gid })
            }
        }
    }

    /// La identidad de la entrada `name`, sin seguir enlaces; `None` si no existe o si el sistema
    /// de ficheros no da la hora de creación.
    /// El dispositivo, el inodo y la fecha de modificación de `name`, sin seguir enlaces; `None` si
    /// no existe.
    pub fn stamp(&self, name: impl AsRef<OsStr>) -> Result<Option<Stamp>> {
        let name = component(name.as_ref())?;
        match std::fs::symlink_metadata(self.via_proc(name)) {
            Ok(meta) => Ok(Some(Stamp {
                dev: meta.dev(),
                ino: meta.ino(),
                mtime_sec: meta.mtime(),
                mtime_nsec: u32::try_from(meta.mtime_nsec()).unwrap_or(0),
            })),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(FsError::io(self.child(name), "stat", &e)),
        }
    }

    pub fn identity(&self, name: impl AsRef<OsStr>) -> Result<Option<Identity>> {
        let name = component(name.as_ref())?;
        match std::fs::symlink_metadata(self.via_proc(name)) {
            Ok(meta) => Ok(Identity::of(&meta)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(FsError::io(self.child(name), "stat", &e)),
        }
    }

    /// Borra `name` solo si es la entrada que DebTune creó: la misma identidad que `identity` y la
    /// descripción `expected` (plan de P2, §2.9). `false` si no la borra (no existe, otra
    /// identidad, otra descripción o sin `btime`): lo que no se puede probar como propio no se toca.
    pub fn remove_owned(
        &self,
        name: impl AsRef<OsStr>,
        identity: &Identity,
        expected: &Object,
    ) -> Result<bool> {
        let name = component(name.as_ref())?;
        if self.identity(name)?.as_ref() != Some(identity) {
            return Ok(false);
        }
        if &self.describe(name)? != expected {
            return Ok(false);
        }
        self.remove(name)
    }

    /// Borra el subdirectorio `name` con su contenido solo si es el que DebTune creó: un directorio
    /// del propietario esperado con la identidad anotada (plan de P2, §2.9, la preparación del
    /// archivo de locales). `false` si no lo borra (no existe, otro tipo, otro propietario u otra
    /// identidad).
    pub fn remove_owned_tree(&self, name: impl AsRef<OsStr>, identity: &Identity) -> Result<bool> {
        let name = component(name.as_ref())?;
        if !matches!(self.kind(name)?, Kind::Dir) {
            return Ok(false);
        }
        // La identidad y el propietario, del descriptor del directorio abierto sin seguir enlaces.
        let dir = self.open_subdir(name)?;
        let meta = dir
            .file
            .metadata()
            .map_err(|e| FsError::io(&dir.path, "stat", &e))?;
        if Identity::of(&meta).as_ref() != Some(identity) || meta.uid() != self.owner.as_raw() {
            return Ok(false);
        }
        drop(dir);
        self.remove_tree(name)
    }

    /// `fsync` del fichero regular `name`, abierto sin seguir enlaces: lo que otro proceso escribió
    /// en él (`localedef` en la preparación) queda en el disco antes de publicarlo.
    pub fn sync_entry(&self, name: impl AsRef<OsStr>) -> Result<()> {
        let name = component(name.as_ref())?;
        let (file, _) = self.open_regular(name)?;
        Dir::fsync_file(&file, &self.child(name))
    }

    /// Mueve `src_name` de `src` a `name` de este directorio, sustituyéndolo, con `renameat` (los dos
    /// en el mismo sistema de ficheros), y `fsync` de los dos directorios.
    pub fn move_into(
        &self,
        name: impl AsRef<OsStr>,
        src: &Dir,
        src_name: impl AsRef<OsStr>,
    ) -> Result<()> {
        let name = component(name.as_ref())?;
        let src_name = component(src_name.as_ref())?;
        let path = self.child(name);
        hit(Op::Rename).map_err(|e| FsError::sys(&path, "rename", e))?;
        fcntl::renameat(Some(src.fd()), src_name, Some(self.fd()), name)
            .map_err(|e| FsError::sys(&path, "rename", e))?;
        self.sync()?;
        src.sync()
    }

    /// Publica la copia de restauración de `name` sobre él con `renameat`, sin espacio nuevo.
    pub fn restore(&self, name: impl AsRef<OsStr>, txid: &str) -> Result<()> {
        let name = component(name.as_ref())?;
        let copy = Dir::restore_name(name, txid);
        self.rename(&copy, name, true)
    }

    /// Crea `name` (que no puede existir) con `bytes` de espacio reservado: `fallocate` o, si el
    /// sistema de ficheros no lo admite, ceros escritos. `fsync` del fichero y del directorio.
    pub fn reserve(&self, name: impl AsRef<OsStr>, bytes: u64, meta: Meta) -> Result<()> {
        let name = component(name.as_ref())?;
        let path = self.child(name);
        let len = i64::try_from(bytes)
            .map_err(|_| FsError::unsupported(&path, "reservation too large"))?;
        let mut file = self.create_excl(name, meta).inspect_err(|e| {
            if !matches!(e, FsError::Sys { op: "create", .. }) {
                self.discard(name);
            }
        })?;
        let done = (|| {
            let allocated = hit(Op::Allocate)
                .and_then(|()| fcntl::fallocate(file.as_raw_fd(), FallocateFlags::empty(), 0, len));
            match allocated {
                Ok(()) => {}
                Err(Errno::EOPNOTSUPP) => {
                    let zeros = vec![0u8; 64 * 1024];
                    let mut left = bytes;
                    while left > 0 {
                        let n =
                            usize::try_from(left.min(zeros.len() as u64)).unwrap_or(zeros.len());
                        Dir::write_all(&mut file, &zeros[..n], &path)?;
                        left -= n as u64;
                    }
                }
                Err(e) => return Err(FsError::sys(&path, "fallocate", e)),
            }
            Dir::fsync_file(&file, &path)?;
            self.sync()
        })();
        if done.is_err() {
            self.discard(name);
        }
        done
    }

    /// Abre (o crea con modo 0600) el fichero regular `name` para lectura y escritura, sin seguir
    /// enlaces; tiene que ser del propietario esperado y no legible por otros. Para el bloqueo.
    pub fn open_private_file(&self, name: impl AsRef<OsStr>) -> Result<File> {
        let name = component(name.as_ref())?;
        let path = self.child(name);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc_flags(OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK))
            .open(self.via_proc(name))
            .map_err(|e| match e.raw_os_error().map(Errno::from_raw) {
                Some(Errno::ELOOP) => FsError::unsupported(&path, "is a symbolic link"),
                _ => FsError::io(&path, "open", &e),
            })?;
        let meta = file
            .metadata()
            .map_err(|e| FsError::io(&path, "stat", &e))?;
        if !meta.is_file() {
            return Err(FsError::unsupported(&path, "is not a regular file"));
        }
        if meta.uid() != self.owner.as_raw() || meta.mode() & 0o077 != 0 {
            return Err(FsError::unsupported(
                &path,
                format!(
                    "is owned by uid {} with mode {:o}; expected uid {} and mode 600",
                    meta.uid(),
                    meta.mode() & 0o7777,
                    self.owner.as_raw()
                ),
            ));
        }
        Ok(file)
    }
}

/// Resuelve el nombre relativo `name` dentro de la fuente de solo lectura `base` (p. ej.
/// `/usr/share/zoneinfo`) siguiendo sus enlaces por componentes, con `MAX_HOPS` saltos como
/// mucho, mientras el destino quede dentro de `base`; uno que salga es `Escapes` (plan de P2,
/// §2.6). Devuelve la ruta del fichero regular al que llega, relativa a `base`.
pub fn resolve_confined(base: &Dir, name: &str) -> Result<String> {
    let escapes = |reason: String| FsError::Escapes {
        path: base.path.join(name),
        reason,
    };
    let mut pending: Vec<String> = name.split('/').rev().map(str::to_owned).collect();
    // Pila de directorios abiertos desde `base` y sus nombres.
    let mut stack: Vec<(Dir, String)> = Vec::new();
    let mut hops = 0;
    while let Some(part) = pending.pop() {
        let current = stack.last().map_or(base, |(d, _)| d);
        match part.as_str() {
            "" | "." => continue,
            ".." => {
                if stack.pop().is_none() {
                    return Err(escapes(format!("goes above {}", base.path.display())));
                }
                continue;
            }
            _ => {}
        }
        let os = OsStr::new(&part);
        component(os)?;
        match current.kind(os)? {
            Kind::Absent => {
                return Err(FsError::unsupported(current.child(os), "does not exist"));
            }
            Kind::Symlink => {
                hops += 1;
                if hops > MAX_HOPS {
                    return Err(escapes(format!("follows more than {MAX_HOPS} links")));
                }
                let target = current.read_link(os)?;
                let rest = if target.starts_with('/') {
                    // Un destino absoluto vuelve a empezar desde `base`, si está dentro de ella y
                    // no la abandona con `..`.
                    let link = Path::new(&target);
                    let inside = link
                        .strip_prefix(&base.path)
                        .ok()
                        .filter(|_| link.components().all(|c| c != Component::ParentDir))
                        .map(|p| p.to_string_lossy().into_owned());
                    let Some(rel) = inside else {
                        return Err(escapes(format!(
                            "{} links to {target}, outside {}",
                            current.child(os).display(),
                            base.path.display()
                        )));
                    };
                    stack.clear();
                    rel
                } else {
                    target
                };
                pending.extend(rest.split('/').rev().map(str::to_owned));
            }
            Kind::Dir => {
                let dir = current.subdir(os)?;
                stack.push((dir, part));
            }
            Kind::File => {
                if pending.iter().any(|p| !p.is_empty() && p != ".") {
                    return Err(FsError::unsupported(
                        current.child(os),
                        "is not a directory",
                    ));
                }
                let mut parts: Vec<&str> = stack.iter().map(|(_, n)| n.as_str()).collect();
                parts.push(&part);
                return Ok(parts.join("/"));
            }
            Kind::Other(what) => {
                return Err(FsError::unsupported(
                    current.child(os),
                    format!("is {what}"),
                ));
            }
        }
    }
    Err(FsError::unsupported(base.path.join(name), "is a directory"))
}
