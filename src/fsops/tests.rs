//! Pruebas de `fsops` en directorios temporales: fallos provocados en cada creación, `fsync` y
//! `rename` (`fault`), y las pruebas adversarias del plan de P2, §2.6.

use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use nix::errno::Errno;
use nix::sys::stat::Mode;
use nix::unistd::{self, Uid};

use super::fault::{self, Op};
use super::{Dir, FsError, Meta, Object, Root, mount_points, resolve_confined, sha256_hex};

/// Un árbol temporal que hace de raíz, con los directorios de la v1 (`etc`, `run`, `var/lib`,
/// `usr/lib/locale`, `usr/share/zoneinfo`) en modo 0755. Se borra al soltarlo.
///
/// Va bajo `std::env::temp_dir()`: en el build de referencia, que corre en un contenedor, es el
/// `/tmp` del contenedor, en el disco de su almacenamiento.
pub(crate) struct TempRoot {
    path: PathBuf,
}

static NEXT: AtomicU32 = AtomicU32::new(0);

impl TempRoot {
    pub(crate) fn new(name: &str) -> TempRoot {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("debtune-unit-{}-{name}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        let t = TempRoot { path };
        t.mkdir_mode("", 0o755);
        for d in [
            "etc",
            "run",
            "var",
            "var/lib",
            "usr",
            "usr/lib",
            "usr/lib/locale",
            "usr/share",
        ] {
            t.mkdir_mode(d, 0o755);
        }
        t.mkdir_mode("usr/share/zoneinfo", 0o755);
        t
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn abs(&self, rel: &str) -> PathBuf {
        if rel.is_empty() {
            self.path.clone()
        } else {
            self.path.join(rel)
        }
    }

    pub(crate) fn root(&self) -> Root {
        Root::open(&self.path, unistd::geteuid()).unwrap()
    }

    /// Crea (si hace falta) el directorio `rel` y le pone `mode`. Los antecesores que crea quedan
    /// en 0755: con `create_dir_all` saldrían con la umask del proceso, y con una umask 002 `Root`
    /// los rechaza por escribibles por el grupo.
    pub(crate) fn mkdir_mode(&self, rel: &str, mode: u32) {
        let p = self.abs(rel);
        let mut missing = Vec::new();
        let mut at = p.as_path();
        while fs::symlink_metadata(at).is_err() {
            missing.push(at.to_path_buf());
            let Some(parent) = at.parent() else { break };
            at = parent;
        }
        for dir in missing.iter().rev() {
            fs::create_dir(dir).unwrap();
            fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).unwrap();
        }
        fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
    }

    pub(crate) fn write(&self, rel: &str, bytes: &[u8], mode: u32) {
        let p = self.abs(rel);
        fs::write(&p, bytes).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
    }

    pub(crate) fn read(&self, rel: &str) -> Vec<u8> {
        fs::read(self.abs(rel)).unwrap()
    }

    pub(crate) fn exists(&self, rel: &str) -> bool {
        fs::symlink_metadata(self.abs(rel)).is_ok()
    }

    /// Nombres de un directorio, ordenados.
    pub(crate) fn names(&self, rel: &str) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(self.abs(rel))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    /// Modo, propietario y grupo de los ficheros que crean las pruebas.
    pub(crate) fn meta(mode: u32) -> Meta {
        Meta {
            mode,
            uid: unistd::geteuid().as_raw(),
            gid: unistd::getegid().as_raw(),
        }
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn etc(t: &TempRoot) -> Dir {
    t.root().dir(Path::new("etc")).unwrap()
}

#[test]
fn write_file_replaces_atomically_with_the_given_owner_and_mode() {
    let t = TempRoot::new("write");
    t.write("etc/hosts", b"old\n", 0o644);
    etc(&t)
        .write_file("hosts", b"new\n", TempRoot::meta(0o640), "TX")
        .unwrap();
    assert_eq!(t.read("etc/hosts"), b"new\n");
    let m = fs::metadata(t.abs("etc/hosts")).unwrap();
    assert_eq!(m.mode() & 0o7777, 0o640);
    assert_eq!(t.names("etc"), ["hosts"], "sin temporales");
}

/// Ejecuta `run` una vez contando cada operación; después lo repite haciendo fallar cada
/// llamada `i` de `n` de cada operación, con `check(op, i, n, error)` tras cada fallo. `setup`
/// deja el estado de partida.
pub(crate) fn each_failure<E: std::fmt::Debug>(
    ops: &[Op],
    setup: &dyn Fn(),
    run: &dyn Fn() -> Result<(), E>,
    check: &dyn Fn(Op, u32, u32, &E),
) -> u32 {
    setup();
    fault::reset();
    run().unwrap();
    let counts: Vec<(Op, u32)> = ops.iter().map(|op| (*op, fault::count(*op))).collect();
    let mut tried = 0;
    for (op, n) in counts {
        for i in 1..=n {
            setup();
            fault::fail_nth(op, i, Errno::EIO);
            let err = run().expect_err(&format!("{op:?} {i} debía fallar"));
            fault::reset();
            check(op, i, n, &err);
            tried += 1;
        }
    }
    tried
}

#[test]
fn a_failure_at_any_step_leaves_the_old_or_the_new_object_and_no_temp() {
    let t = TempRoot::new("write-faults");
    let setup = || t.write("etc/hosts", b"old\n", 0o644);
    let run = || etc(&t).write_file("hosts", b"new\n", TempRoot::meta(0o644), "TX");
    let ops = [Op::Create, Op::Chown, Op::Write, Op::Fsync, Op::Rename];
    let tried = each_failure(&ops, &setup, &run, &|op, i, n, err: &FsError| {
        let now = t.read("etc/hosts");
        // El único paso después del rename es el fsync del directorio, el último.
        let after_rename = op == Op::Fsync && i == n;
        let expected: &[u8] = if after_rename { b"new\n" } else { b"old\n" };
        assert_eq!(now, expected, "{op:?} {i}: {err}");
        assert_eq!(t.names("etc"), ["hosts"], "{op:?} {i}: temporal sin borrar");
    });
    assert!(tried >= 7, "pocas llamadas probadas: {tried}");
}

#[test]
fn create_file_never_replaces_an_existing_entry() {
    let t = TempRoot::new("create-excl");
    t.write("etc/hosts", b"keep\n", 0o644);
    let err = etc(&t)
        .create_file("hosts", b"x", TempRoot::meta(0o600))
        .unwrap_err();
    assert_eq!(err.errno(), Some(Errno::EEXIST), "{err}");
    assert_eq!(t.read("etc/hosts"), b"keep\n");
}

#[test]
fn a_stale_temp_is_neither_reused_nor_deleted() {
    let t = TempRoot::new("stale-temp");
    t.write("etc/hosts", b"old\n", 0o644);
    t.write("etc/.hosts.debtune-TX", b"someone else\n", 0o600);
    let err = etc(&t)
        .write_file("hosts", b"new\n", TempRoot::meta(0o644), "TX")
        .unwrap_err();
    assert_eq!(err.errno(), Some(Errno::EEXIST), "{err}");
    assert_eq!(t.read("etc/hosts"), b"old\n");
    assert_eq!(t.read("etc/.hosts.debtune-TX"), b"someone else\n");
}

#[test]
fn a_symbolic_link_in_a_parent_directory_is_refused() {
    let t = TempRoot::new("link-parent");
    let elsewhere = TempRoot::new("link-parent-target");
    fs::remove_dir_all(t.abs("etc")).unwrap();
    symlink(elsewhere.abs("etc"), t.abs("etc")).unwrap();
    let err = t.root().dir(Path::new("etc")).err().unwrap();
    assert!(matches!(err, FsError::Unsupported { .. }), "{err}");
}

#[test]
fn writing_over_a_symbolic_link_replaces_the_link_and_never_writes_through_it() {
    let t = TempRoot::new("link-object");
    let elsewhere = TempRoot::new("link-object-target");
    elsewhere.write("etc/passwd", b"untouched\n", 0o644);
    symlink(elsewhere.abs("etc/passwd"), t.abs("etc/hosts")).unwrap();
    let d = etc(&t);
    assert!(matches!(
        d.describe("hosts").unwrap(),
        Object::Symlink { .. }
    ));
    let err = d.read("hosts").unwrap_err();
    assert!(matches!(err, FsError::Unsupported { .. }), "{err}");
    d.write_file("hosts", b"new\n", TempRoot::meta(0o644), "TX")
        .unwrap();
    assert_eq!(elsewhere.read("etc/passwd"), b"untouched\n");
    assert!(fs::symlink_metadata(t.abs("etc/hosts")).unwrap().is_file());
}

#[test]
fn a_parent_writable_by_its_group_or_owned_by_another_user_is_refused() {
    let t = TempRoot::new("parent-mode");
    t.mkdir_mode("etc", 0o775);
    let err = t.root().dir(Path::new("etc")).err().unwrap();
    assert!(err.to_string().contains("writable by its group"), "{err}");

    let other = Uid::from_raw(unistd::geteuid().as_raw() + 1);
    let err = Root::open(t.path(), other).err().unwrap();
    assert!(err.to_string().contains("is owned by uid"), "{err}");
}

#[test]
fn a_fifo_is_refused_without_blocking() {
    let t = TempRoot::new("fifo");
    unistd::mkfifo(&t.abs("etc/hosts"), Mode::from_bits_truncate(0o644)).unwrap();
    let d = etc(&t);
    for err in [
        d.describe("hosts").unwrap_err(),
        d.read("hosts").unwrap_err(),
    ] {
        assert!(err.to_string().contains("a FIFO"), "{err}");
    }
}

#[test]
fn names_that_are_not_one_component_are_refused() {
    let t = TempRoot::new("names");
    let d = etc(&t);
    for bad in ["", ".", "..", "a/b", "../hosts"] {
        assert!(matches!(d.describe(bad), Err(FsError::BadName(_))), "{bad}");
    }
    assert!(matches!(
        t.root().dir(Path::new("../etc")),
        Err(FsError::BadName(_))
    ));
    assert!(matches!(
        t.root().dir(Path::new("/etc")),
        Err(FsError::BadName(_))
    ));
}

#[test]
fn private_directories_are_created_0700_and_must_stay_0700() {
    let t = TempRoot::new("private");
    let root = t.root();
    root.private_dir(Path::new("var/lib/debtune")).unwrap();
    let m = fs::metadata(t.abs("var/lib/debtune")).unwrap();
    assert_eq!(m.mode() & 0o7777, 0o700);
    root.private_dir(Path::new("var/lib/debtune")).unwrap();

    fs::set_permissions(t.abs("var/lib/debtune"), fs::Permissions::from_mode(0o750)).unwrap();
    let err = root
        .private_dir(Path::new("var/lib/debtune"))
        .err()
        .unwrap();
    assert!(err.to_string().contains("not 700"), "{err}");

    fs::remove_dir(t.abs("var/lib/debtune")).unwrap();
    let elsewhere = TempRoot::new("private-target");
    symlink(elsewhere.abs("var"), t.abs("var/lib/debtune")).unwrap();
    let err = root
        .private_dir(Path::new("var/lib/debtune"))
        .err()
        .unwrap();
    assert!(matches!(err, FsError::Unsupported { .. }), "{err}");
}

#[test]
fn restore_copies_have_the_type_bytes_mode_and_owner_of_the_original() {
    let t = TempRoot::new("restore");
    let d = etc(&t);

    // Fichero regular.
    t.write("etc/hosts", b"127.0.1.1 old\n", 0o640);
    let before = d.describe("hosts").unwrap();
    assert_eq!(d.prepare_restore("hosts", "TX").unwrap().0, before);
    d.write_file("hosts", b"127.0.1.1 new\n", TempRoot::meta(0o644), "TX")
        .unwrap();
    d.restore("hosts", "TX").unwrap();
    assert_eq!(d.describe("hosts").unwrap(), before);

    // Enlace (`/etc/localtime`): la copia es un enlace con el mismo destino.
    symlink("/usr/share/zoneinfo/Etc/UTC", t.abs("etc/localtime")).unwrap();
    let before = d.describe("localtime").unwrap();
    assert_eq!(d.prepare_restore("localtime", "TX").unwrap().0, before);
    d.write_file("localtime", b"TZif", TempRoot::meta(0o644), "TX")
        .unwrap();
    d.restore("localtime", "TX").unwrap();
    assert_eq!(d.describe("localtime").unwrap(), before);

    // Ausente: no hay copia.
    assert_eq!(
        d.prepare_restore("timezone", "TX").unwrap(),
        (Object::Absent, None)
    );
    assert_eq!(
        t.names("etc"),
        ["hosts", "localtime"],
        "sin copias sobrantes"
    );
}

#[test]
fn only_the_entry_that_was_created_is_removed_as_owned() {
    let t = TempRoot::new("owned");
    let d = etc(&t);
    t.write("etc/hosts", b"127.0.1.1 old\n", 0o644);
    symlink("/usr/share/zoneinfo/Etc/UTC", t.abs("etc/localtime")).unwrap();
    for name in ["hosts", "localtime"] {
        let copy = Dir::restore_name(OsStr::new(name), "TX");
        let (object, identity) = d.prepare_restore(name, "TX").unwrap();
        let identity = identity.expect("btime en el sistema de ficheros de las pruebas");
        assert_eq!(d.identity(&copy).unwrap(), Some(identity));
        // Otra descripción: no es lo que se creó.
        assert!(!d.remove_owned(&copy, &identity, &Object::Absent).unwrap());
        // La misma entrada, borrada y recreada idéntica: el inodo puede ser el mismo, pero la
        // hora de creación no. El reloj grueso del núcleo avanza a saltos de unos 4 ms (plan de
        // P2, §2.9): la espera separa las dos creaciones más que un salto.
        std::thread::sleep(std::time::Duration::from_millis(20));
        fs::remove_file(t.abs(&format!("etc/{}", copy.to_string_lossy()))).unwrap();
        let again = d.prepare_restore(name, "TX").unwrap();
        assert_eq!(again.0, object);
        assert_ne!(again.1, Some(identity), "{name}: recreada");
        assert!(
            !d.remove_owned(&copy, &identity, &object).unwrap(),
            "{name}"
        );
        assert!(t.exists(&format!("etc/{}", copy.to_string_lossy())));
        // La que sí se creó.
        let identity = again.1.unwrap();
        assert!(d.remove_owned(&copy, &identity, &object).unwrap(), "{name}");
        assert!(!t.exists(&format!("etc/{}", copy.to_string_lossy())));
    }
}

#[test]
fn without_btime_there_is_no_identity_and_nothing_is_removed_as_owned() {
    let t = TempRoot::new("owned-no-btime");
    let d = etc(&t);
    t.write("etc/hosts", b"a\n", 0o644);
    let (object, identity) = d.prepare_restore("hosts", "TX").unwrap();
    let identity = identity.unwrap();
    fault::fail_nth(Op::Btime, 1, Errno::ENOSYS);
    assert!(
        !d.remove_owned(".hosts.debtune-TX-restore", &identity, &object)
            .unwrap()
    );
    fault::reset();
    assert!(t.exists("etc/.hosts.debtune-TX-restore"));
    fault::fail_nth(Op::Btime, 1, Errno::ENOSYS);
    let (_, none) = d.prepare_restore("hosts", "TY").unwrap();
    fault::reset();
    assert_eq!(none, None);
}

#[test]
fn a_restore_copy_never_replaces_an_existing_one() {
    let t = TempRoot::new("restore-excl");
    t.write("etc/hosts", b"a\n", 0o644);
    t.write("etc/.hosts.debtune-TX-restore", b"older copy\n", 0o600);
    let err = etc(&t).prepare_restore("hosts", "TX").unwrap_err();
    assert_eq!(err.errno(), Some(Errno::EEXIST), "{err}");
    assert_eq!(t.read("etc/.hosts.debtune-TX-restore"), b"older copy\n");
}

#[test]
fn a_failed_copy_leaves_no_partial_file() {
    let t = TempRoot::new("copy-faults");
    t.write("etc/locale.gen", &vec![b'x'; 200 * 1024], 0o644);
    let setup = || {
        let _ = fs::remove_file(t.abs("etc/.locale.gen.debtune-TX-restore"));
    };
    let run = || etc(&t).prepare_restore("locale.gen", "TX").map(drop);
    let ops = [Op::Create, Op::Chown, Op::Write, Op::Fsync];
    each_failure(&ops, &setup, &run, &|op, i, _, err: &FsError| {
        assert_eq!(t.names("etc"), ["locale.gen"], "{op:?} {i}: {err}");
    });
}

#[test]
fn the_reserve_has_its_size_with_or_without_fallocate() {
    let t = TempRoot::new("reserve");
    let d = etc(&t);
    d.reserve("reserve", 1024 * 1024, TempRoot::meta(0o600))
        .unwrap();
    assert_eq!(
        fs::metadata(t.abs("etc/reserve")).unwrap().len(),
        1024 * 1024
    );
    d.remove("reserve").unwrap();

    fault::fail_nth(Op::Allocate, 1, Errno::EOPNOTSUPP);
    d.reserve("reserve", 1024 * 1024, TempRoot::meta(0o600))
        .unwrap();
    fault::reset();
    assert_eq!(
        fs::metadata(t.abs("etc/reserve")).unwrap().len(),
        1024 * 1024
    );
    d.remove("reserve").unwrap();

    fault::fail_nth(Op::Allocate, 1, Errno::ENOSPC);
    let err = d
        .reserve("reserve", 1024 * 1024, TempRoot::meta(0o600))
        .unwrap_err();
    fault::reset();
    assert_eq!(err.errno(), Some(Errno::ENOSPC));
    assert!(!t.exists("etc/reserve"), "sin reserva a medias");
}

#[test]
fn remove_tree_deletes_links_without_following_them() {
    let t = TempRoot::new("remove-tree");
    let elsewhere = TempRoot::new("remove-tree-target");
    elsewhere.write("etc/keep", b"keep\n", 0o644);
    t.mkdir_mode("var/lib/x", 0o700);
    t.mkdir_mode("var/lib/x/sub", 0o700);
    t.write("var/lib/x/sub/f", b"f", 0o600);
    symlink(elsewhere.abs("etc"), t.abs("var/lib/x/link")).unwrap();
    let lib = t.root().dir(Path::new("var/lib")).unwrap();
    assert!(lib.remove_tree("x").unwrap());
    assert!(!t.exists("var/lib/x"));
    assert_eq!(elsewhere.read("etc/keep"), b"keep\n");
    assert!(!lib.remove_tree("x").unwrap(), "ya no existe");
}

#[test]
fn a_private_subdir_is_created_exclusively_and_removed_only_as_owned() {
    let t = TempRoot::new("prep-dir");
    let lib = t.root().dir(Path::new("usr/lib/locale")).unwrap();
    let (prep, identity) = lib.create_private_subdir(".debtune-TX-prep").unwrap();
    let identity = identity.expect("btime en el sistema de ficheros de las pruebas");
    let m = fs::metadata(t.abs("usr/lib/locale/.debtune-TX-prep")).unwrap();
    assert_eq!(m.mode() & 0o7777, 0o700);
    assert_eq!(lib.identity(".debtune-TX-prep").unwrap(), Some(identity));
    prep.private_subdir("cwd").unwrap();
    t.write("usr/lib/locale/.debtune-TX-prep/cwd/f", b"f", 0o600);
    // Otro con el mismo nombre: EEXIST, sin tocarlo.
    let err = lib
        .create_private_subdir(".debtune-TX-prep")
        .map(drop)
        .unwrap_err();
    assert_eq!(err.errno(), Some(Errno::EEXIST), "{err}");
    assert!(t.exists("usr/lib/locale/.debtune-TX-prep/cwd/f"));
    // Borrado y recreado: otra identidad, no se toca.
    std::thread::sleep(std::time::Duration::from_millis(20));
    fs::remove_dir_all(t.abs("usr/lib/locale/.debtune-TX-prep")).unwrap();
    t.mkdir_mode("usr/lib/locale/.debtune-TX-prep", 0o700);
    assert!(
        !lib.remove_owned_tree(".debtune-TX-prep", &identity)
            .unwrap()
    );
    assert!(t.exists("usr/lib/locale/.debtune-TX-prep"));
    // Un fichero con ese nombre tampoco.
    fs::remove_dir(t.abs("usr/lib/locale/.debtune-TX-prep")).unwrap();
    t.write("usr/lib/locale/.debtune-TX-prep", b"x", 0o600);
    assert!(
        !lib.remove_owned_tree(".debtune-TX-prep", &identity)
            .unwrap()
    );
    fs::remove_file(t.abs("usr/lib/locale/.debtune-TX-prep")).unwrap();
    // El que se creó, con su contenido.
    let (prep, identity) = lib.create_private_subdir(".debtune-TX-prep").unwrap();
    prep.private_subdir("cwd").unwrap();
    t.write("usr/lib/locale/.debtune-TX-prep/cwd/f", b"f", 0o600);
    assert!(
        lib.remove_owned_tree(".debtune-TX-prep", &identity.unwrap())
            .unwrap()
    );
    assert_eq!(t.names("usr/lib/locale"), Vec::<String>::new());
    assert!(
        !lib.remove_owned_tree(".debtune-TX-prep", &identity.unwrap())
            .unwrap()
    );
}

#[test]
fn move_into_replaces_across_directories_and_sync_entry_refuses_links() {
    let t = TempRoot::new("move-into");
    t.mkdir_mode("usr/lib/locale/prep", 0o700);
    t.write("usr/lib/locale/prep/locale-archive", b"new", 0o644);
    t.write("usr/lib/locale/locale-archive", b"old", 0o644);
    let lib = t.root().dir(Path::new("usr/lib/locale")).unwrap();
    let prep = lib.subdir("prep").unwrap();
    prep.sync_entry("locale-archive").unwrap();
    lib.move_into("locale-archive", &prep, "locale-archive")
        .unwrap();
    assert_eq!(t.read("usr/lib/locale/locale-archive"), b"new");
    assert!(!t.exists("usr/lib/locale/prep/locale-archive"));
    symlink("/etc/passwd", t.abs("usr/lib/locale/prep/link")).unwrap();
    let err = prep.sync_entry("link").unwrap_err();
    assert!(matches!(err, FsError::Unsupported { .. }), "{err}");
    fault::fail_nth(Op::Rename, 1, Errno::EXDEV);
    let err = lib.move_into("x", &prep, "link").unwrap_err();
    fault::reset();
    assert_eq!(err.errno(), Some(Errno::EXDEV));
    assert!(t.exists("usr/lib/locale/prep/link"));
}

#[test]
fn rename_without_replace_refuses_an_existing_target() {
    let t = TempRoot::new("noreplace");
    t.write("etc/a", b"a", 0o644);
    t.write("etc/b", b"b", 0o644);
    let err = etc(&t).rename("a", "b", false).unwrap_err();
    assert_eq!(err.errno(), Some(Errno::EEXIST), "{err}");
    assert_eq!(t.read("etc/b"), b"b");
}

#[test]
fn read_returns_the_content_and_a_matching_description() {
    let t = TempRoot::new("read");
    t.write("etc/hostname", b"bd-gateway\n", 0o644);
    let (bytes, object) = etc(&t).read("hostname").unwrap().unwrap();
    assert_eq!(bytes, b"bd-gateway\n");
    assert_eq!(
        object,
        Object::File {
            sha256: sha256_hex(b"bd-gateway\n"),
            size: 11,
            mode: 0o644,
            uid: unistd::geteuid().as_raw(),
            gid: unistd::getegid().as_raw(),
        }
    );
    assert_eq!(etc(&t).describe("hostname").unwrap(), object);
    assert!(etc(&t).read("timezone").unwrap().is_none());
}

#[test]
fn mount_points_are_read_with_their_escapes() {
    let info = "22 1 0:21 / / rw - ext4 /dev/sda2 rw\n\
                36 22 0:5 /etc/hosts /etc/hosts rw - ext4 /dev/sda2 rw\n\
                37 22 0:5 / /mnt/with\\040space rw - tmpfs tmpfs rw\n";
    let points: Vec<PathBuf> = mount_points(info).collect();
    assert_eq!(
        points,
        [
            PathBuf::from("/"),
            PathBuf::from("/etc/hosts"),
            PathBuf::from("/mnt/with space")
        ]
    );
}

#[test]
fn the_live_root_sees_its_own_mounts() {
    let root = Root::live().unwrap();
    assert!(root.is_mount_root(Path::new("proc")).unwrap());
    assert!(!root.is_mount_root(Path::new("usr/share")).unwrap());
}

/// Un `/usr/share/zoneinfo` de prueba con los enlaces de tzdata que importan (P2-0, hecho 11).
fn zoneinfo(t: &TempRoot) -> Dir {
    t.mkdir_mode("usr/share/zoneinfo/Etc", 0o755);
    t.mkdir_mode("usr/share/zoneinfo/Europe", 0o755);
    t.mkdir_mode("usr/share/zoneinfo/Arctic", 0o755);
    t.write("usr/share/zoneinfo/Etc/UTC", b"TZif", 0o644);
    t.write("usr/share/zoneinfo/Europe/Oslo", b"TZif", 0o644);
    let z = |rel: &str| t.abs(&format!("usr/share/zoneinfo/{rel}"));
    symlink("Etc/UTC", z("UTC")).unwrap();
    symlink("../Europe/Oslo", z("Arctic/Longyearbyen")).unwrap();
    symlink("/etc/localtime", z("localtime")).unwrap();
    symlink(z("Etc/UTC"), z("Absolute")).unwrap();
    symlink("../../../etc/passwd", z("Up")).unwrap();
    symlink("Loop2", z("Loop1")).unwrap();
    symlink("Loop1", z("Loop2")).unwrap();
    // Chain0 -> Chain1 -> … -> Chain8 -> Etc/UTC: desde Chain1 son MAX_HOPS saltos; desde Chain0,
    // uno más.
    for i in 0..super::MAX_HOPS {
        symlink(format!("Chain{}", i + 1), z(&format!("Chain{i}"))).unwrap();
    }
    symlink("Etc/UTC", z(&format!("Chain{}", super::MAX_HOPS))).unwrap();
    t.root().dir(Path::new("usr/share/zoneinfo")).unwrap()
}

#[test]
fn zone_links_are_followed_only_inside_the_zone_base() {
    let t = TempRoot::new("confined");
    let base = zoneinfo(&t);
    assert_eq!(resolve_confined(&base, "Etc/UTC").unwrap(), "Etc/UTC");
    assert_eq!(resolve_confined(&base, "UTC").unwrap(), "Etc/UTC");
    assert_eq!(
        resolve_confined(&base, "Arctic/Longyearbyen").unwrap(),
        "Europe/Oslo"
    );
    assert_eq!(resolve_confined(&base, "Absolute").unwrap(), "Etc/UTC");
    assert_eq!(resolve_confined(&base, "Chain1").unwrap(), "Etc/UTC");
    for escaping in ["localtime", "Up", "Loop1", "Chain0"] {
        let err = resolve_confined(&base, escaping).unwrap_err();
        assert!(matches!(err, FsError::Escapes { .. }), "{escaping}: {err}");
    }
    for refused in ["Europe", "Nope/Nope", "Etc/UTC/x"] {
        let err = resolve_confined(&base, refused).unwrap_err();
        assert!(
            matches!(err, FsError::Unsupported { .. }),
            "{refused}: {err}"
        );
    }
}

#[test]
fn the_temp_name_keeps_the_object_and_the_transaction() {
    assert_eq!(
        Dir::temp_name(OsStr::new("hosts"), "20261105T093012Z-3f9a"),
        OsStr::new(".hosts.debtune-20261105T093012Z-3f9a")
    );
    assert_eq!(
        Dir::restore_name(OsStr::new("hosts"), "20261105T093012Z-3f9a"),
        OsStr::new(".hosts.debtune-20261105T093012Z-3f9a-restore")
    );
}

/// `exchange` intercambia dos entradas, así que quien publica conserva lo que desplaza; `stamp` da
/// el inodo y la fecha de modificación sin seguir enlaces (plan de P3, §2.10).
#[test]
fn exchange_swaps_two_entries_and_stamp_reads_the_inode() {
    let t = TempRoot::new("fsops-exchange");
    t.mkdir_mode("etc/netplan", 0o755);
    t.write("etc/netplan/a.yaml", b"a", 0o600);
    t.write("etc/netplan/.copy", b"b", 0o600);
    let dir = t.root().dir(Path::new("etc/netplan")).unwrap();
    let before = dir.stamp("a.yaml").unwrap().unwrap();
    let copy = dir.stamp(".copy").unwrap().unwrap();
    dir.exchange(".copy", "a.yaml").unwrap();
    assert_eq!(t.read("etc/netplan/a.yaml"), b"b");
    assert_eq!(t.read("etc/netplan/.copy"), b"a");
    assert_eq!(dir.stamp("a.yaml").unwrap().map(|s| s.ino), Some(copy.ino));
    assert_eq!(dir.stamp(".copy").unwrap().map(|s| s.ino), Some(before.ino));
    assert!(dir.exchange("missing", "a.yaml").is_err());
    assert_eq!(dir.stamp("missing").unwrap(), None);
    assert!(!dir.read_only().unwrap());
}

/// Los enlaces de `enable` (plan de P4, P4-4): se crean sin reemplazar nada, sin dejar el
/// temporal, y el `*.wants` que falta se crea.
#[test]
fn a_new_symlink_never_replaces_and_its_directory_is_made() {
    let t = TempRoot::new("fsops-symlink-new");
    t.mkdir_mode("etc/systemd/system", 0o755);
    let dir = t.root().dir(Path::new("etc/systemd/system")).unwrap();
    let wants = dir.ensure_subdir("multi-user.target.wants", 0o755).unwrap();
    assert!(t.exists("etc/systemd/system/multi-user.target.wants"));
    let again = dir.ensure_subdir("multi-user.target.wants", 0o755).unwrap();
    wants
        .create_symlink_new("ok.service", "/usr/lib/systemd/system/ok.service", "svc")
        .unwrap();
    assert_eq!(
        again.describe("ok.service").unwrap(),
        Object::Symlink {
            target: "/usr/lib/systemd/system/ok.service".to_owned()
        }
    );
    let err = wants
        .create_symlink_new("ok.service", "/elsewhere", "svc")
        .unwrap_err();
    assert_eq!(err.errno(), Some(Errno::EEXIST), "{err}");
    assert_eq!(
        t.names("etc/systemd/system/multi-user.target.wants"),
        ["ok.service"],
        "no temporary is left"
    );
}
