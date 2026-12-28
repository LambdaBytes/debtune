//! `rollback_armed` de un cambio de red (plan de P3, §2.8): lo que tiene que estar en el sistema
//! para que la reversión de arranque funcione, comprobado antes de escribir nada. Sin ello, un
//! cambio de red se bloquea con `ROLLBACK_UNAVAILABLE` (DA-02).
//!
//! - Las dos unidades de DebTune en `/usr/lib/systemd/system`, habilitadas, sin otra que las
//!   sustituya ni drop-ins, y que ejecutan `/usr/bin/debtune`.
//! - El binario que corre es `/usr/bin/debtune` (el mismo fichero): las unidades y el temporizador
//!   usan el que escribe el estado.
//! - `/var/lib/debtune` está en el sistema de ficheros raíz, o en un montaje local de `/etc/fstab`
//!   sin `nofail`, `noauto`, `_netdev` ni `x-systemd.automount`, que la unidad de arranque tiene
//!   antes de la red.

use std::os::unix::fs::MetadataExt;

use super::DEBTUNE_BIN;

/// Las unidades de la reversión de arranque (D17).
pub const UNITS: [&str; 2] = ["debtune-recover.service", "debtune-recover-verify.service"];
/// Donde las instala el paquete.
pub const UNIT_DIR: &str = "/usr/lib/systemd/system";
/// El estado, que la unidad de arranque lee antes de la red.
pub const STATE_PATH: &str = "/var/lib/debtune";

/// Sistemas de ficheros locales en los que el estado sobrevive a un reinicio.
const LOCAL: [&str; 7] = ["ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "jfs"];
/// Opciones de `/etc/fstab` que dejan el montaje para después, o sin él.
const LATE: [&str; 4] = ["nofail", "noauto", "_netdev", "x-systemd.automount"];

/// Por qué `unit` no vale, según `systemctl show -p FragmentPath,DropInPaths,UnitFileState,ExecStart`.
pub fn unit_problem(unit: &str, show: &str) -> Option<String> {
    let value = |key: &str| {
        show.lines()
            .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
            .unwrap_or("")
    };
    let fragment = value("FragmentPath");
    if fragment != format!("{UNIT_DIR}/{unit}") {
        return Some(if fragment.is_empty() {
            format!("{unit} is not installed")
        } else {
            format!("{unit} is {fragment}, not the one in {UNIT_DIR}")
        });
    }
    let dropins = value("DropInPaths");
    if !dropins.is_empty() {
        return Some(format!("{unit} has drop-ins that change it: {dropins}"));
    }
    let state = value("UnitFileState");
    if state != "enabled" {
        return Some(format!("{unit} is not enabled ({state})"));
    }
    if !value("ExecStart").contains(&format!("path={DEBTUNE_BIN} ")) {
        return Some(format!("{unit} does not run {DEBTUNE_BIN}"));
    }
    None
}

/// `\040` y los demás octales de `mountinfo` y `fstab`.
fn unescape(field: &str) -> String {
    let mut out = String::new();
    let mut rest = field;
    while let Some(i) = rest.find('\\') {
        out.push_str(&rest[..i]);
        let code = rest
            .get(i + 1..i + 4)
            .and_then(|o| u8::from_str_radix(o, 8).ok());
        match code {
            Some(c) => {
                out.push(char::from(c));
                rest = &rest[i + 4..];
            }
            None => {
                out.push('\\');
                rest = &rest[i + 1..];
            }
        }
    }
    out.push_str(rest);
    out
}

fn contains(mount_point: &str, path: &str) -> bool {
    mount_point == "/"
        || path == mount_point
        || path
            .strip_prefix(mount_point)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Por qué `path` no está en un montaje fiable al arrancar, según `/proc/self/mountinfo` y
/// `/etc/fstab`; `None` si está en la raíz o en un montaje local de `fstab` sin opciones que lo
/// dejen para después, y no hay nada montado dentro de él.
pub fn mount_problem(path: &str, mountinfo: &str, fstab: &str) -> Option<String> {
    // El montaje de `path` es el último de la lista con el punto de montaje más largo que lo
    // contiene (uno posterior sobre el mismo punto lo tapa).
    let mut found: Option<(String, String)> = None;
    for line in mountinfo.lines() {
        // Una línea que no se entiende podría ser la del montaje: no vale (fail-closed).
        let parsed = line.split_once(" - ").and_then(|(head, tail)| {
            Some((
                unescape(head.split_whitespace().nth(4)?),
                tail.split_whitespace().next()?.to_owned(),
            ))
        });
        let Some((point, fstype)) = parsed else {
            return Some(format!(
                "/proc/self/mountinfo has a line it cannot read: {line}"
            ));
        };
        // Un montaje dentro de `path` tapa parte de él (las transacciones en un `tmpfs`, p. ej.):
        // lo que se comprueba aquí tiene que ser todo el estado.
        if point != path && contains(path, &point) {
            return Some(format!(
                "{point} is mounted inside {path}: the recovery needs all of its state on the \
                 mount it checks"
            ));
        }
        if contains(&point, path)
            && found
                .as_ref()
                .is_none_or(|(best, _)| point.len() >= best.len())
        {
            found = Some((point, fstype));
        }
    }
    let Some((point, fstype)) = found else {
        return Some(format!("the mount of {path} cannot be found"));
    };
    if point == "/" {
        return None;
    }
    if !LOCAL.contains(&fstype.as_str()) {
        return Some(format!(
            "{path} is on {point}, a {fstype} mount that is not local"
        ));
    }
    let entry = fstab.lines().map(str::trim).find(|l| {
        !l.starts_with('#') && l.split_whitespace().nth(1).map(unescape).as_deref() == Some(&point)
    });
    let Some(entry) = entry else {
        return Some(format!(
            "{path} is on {point}, which /etc/fstab does not mount at boot"
        ));
    };
    // Lo que se monte al arrancar tiene que ser lo de ahora: una línea completa, de un sistema de
    // ficheros local y del mismo tipo que el montaje actual.
    let fields: Vec<&str> = entry.split_whitespace().collect();
    let (Some(boot_type), Some(options)) = (fields.get(2), fields.get(3)) else {
        return Some(format!(
            "the /etc/fstab line of {point} is incomplete: {entry}"
        ));
    };
    if *boot_type != fstype || !LOCAL.contains(boot_type) {
        return Some(format!(
            "{path} is on {point}, which is {fstype} now and /etc/fstab mounts as {boot_type} at \
             boot"
        ));
    }
    options.split(',').find(|o| LATE.contains(o)).map(|o| {
        format!(
            "{path} is on {point}, which /etc/fstab mounts with {o}: it may not be there before \
             the network"
        )
    })
}

/// Por qué no está armada la reversión de arranque en el sistema vivo; `None` si lo está.
pub fn live_problem() -> Option<String> {
    for unit in UNITS {
        let show = crate::inventory::command_output(
            "/usr/bin/systemctl",
            &[
                "show",
                "-p",
                "FragmentPath,DropInPaths,UnitFileState,ExecStart",
                unit,
            ],
        );
        match show {
            Ok(text) => {
                if let Some(why) = unit_problem(unit, &text) {
                    return Some(why);
                }
            }
            Err(e) => return Some(format!("cannot ask systemd about {unit}: {e}")),
        }
    }
    let same = std::fs::metadata("/proc/self/exe")
        .and_then(|me| std::fs::metadata(DEBTUNE_BIN).map(|bin| (me, bin)))
        .map(|(me, bin)| me.dev() == bin.dev() && me.ino() == bin.ino());
    match same {
        Ok(true) => {}
        Ok(false) => {
            return Some(format!(
                "this is not {DEBTUNE_BIN}, the binary the recovery runs"
            ));
        }
        Err(e) => {
            return Some(format!(
                "cannot compare this binary with {DEBTUNE_BIN}: {e}"
            ));
        }
    }
    let read =
        |path: &str| std::fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"));
    match (read("/proc/self/mountinfo"), read("/etc/fstab")) {
        (Ok(info), Ok(fstab)) => mount_problem(STATE_PATH, &info, &fstab),
        // Sin `fstab` solo vale la raíz.
        (Ok(info), Err(_)) => mount_problem(STATE_PATH, &info, ""),
        (Err(e), _) => Some(e),
    }
}

#[cfg(test)]
mod tests {
    use super::{mount_problem, unit_problem};

    const GOOD: &str = "FragmentPath=/usr/lib/systemd/system/debtune-recover.service\n\
                        DropInPaths=\n\
                        UnitFileState=enabled\n\
                        ExecStart={ path=/usr/bin/debtune ; argv[]=/usr/bin/debtune recover --boot ; ignore_errors=no }\n";

    #[test]
    fn the_units_have_to_be_installed_enabled_alone_and_run_usr_bin_debtune() {
        let unit = "debtune-recover.service";
        assert_eq!(unit_problem(unit, GOOD), None);
        let missing = "FragmentPath=\nDropInPaths=\nUnitFileState=\nExecStart=\n";
        assert!(
            unit_problem(unit, missing)
                .unwrap()
                .contains("not installed")
        );
        let etc = GOOD.replace("/usr/lib/systemd/system", "/etc/systemd/system");
        assert!(unit_problem(unit, &etc).unwrap().contains("not the one in"));
        let dropin = GOOD.replace(
            "DropInPaths=",
            "DropInPaths=/etc/systemd/system/debtune-recover.service.d/x.conf",
        );
        assert!(unit_problem(unit, &dropin).unwrap().contains("drop-ins"));
        let disabled = GOOD.replace("=enabled", "=disabled");
        assert!(
            unit_problem(unit, &disabled)
                .unwrap()
                .contains("not enabled")
        );
        let other = GOOD.replace("path=/usr/bin/debtune ", "path=/usr/local/bin/debtune ");
        assert!(unit_problem(unit, &other).unwrap().contains("does not run"));
    }

    const ROOT: &str = "22 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw\n";

    #[test]
    fn the_state_has_to_be_on_the_root_or_a_local_mount_of_fstab_at_boot() {
        let path = "/var/lib/debtune";
        assert_eq!(mount_problem(path, ROOT, ""), None);
        let var = format!("{ROOT}40 22 8:3 / /var rw,relatime shared:2 - xfs /dev/sda3 rw\n");
        let fstab = "# /var\nUUID=x /var xfs defaults 0 2\n";
        assert_eq!(mount_problem(path, &var, fstab), None);
        assert!(
            mount_problem(path, &var, "")
                .unwrap()
                .contains("does not mount at boot")
        );
        let nofail = "UUID=x /var xfs defaults,nofail 0 2\n";
        assert!(
            mount_problem(path, &var, nofail)
                .unwrap()
                .contains("with nofail")
        );
        let nfs = format!("{ROOT}41 22 0:50 / /var/lib rw - nfs4 srv:/x rw\n");
        assert!(
            mount_problem(path, &nfs, "srv:/x /var/lib nfs4 defaults 0 0")
                .unwrap()
                .contains("not local")
        );
        // `/var/library` no contiene `/var/lib/debtune`.
        assert!(mount_problem(path, &format!("{ROOT}garbage\n"), "").is_some());
        let near = format!("{ROOT}42 22 0:51 / /var/library rw - tmpfs tmpfs rw\n");
        assert_eq!(mount_problem(path, &near, ""), None);
        // Nada montado dentro del estado: un corte perdería lo que está en ese montaje.
        let inside =
            format!("{ROOT}44 22 0:52 / /var/lib/debtune/transactions rw - tmpfs tmpfs rw\n");
        assert!(
            mount_problem(path, &inside, "")
                .unwrap()
                .contains("/var/lib/debtune/transactions is mounted inside /var/lib/debtune")
        );
        let beside = format!("{ROOT}45 22 0:53 / /var/lib/debtunex rw - tmpfs tmpfs rw\n");
        assert_eq!(mount_problem(path, &beside, ""), None);
        // La línea de `fstab` tiene que estar completa y montar lo mismo, local, al arrancar.
        assert!(
            mount_problem(path, &var, "UUID=x /var")
                .unwrap()
                .contains("incomplete")
        );
        let other = "srv:/x /var nfs4 defaults 0 0\n";
        assert!(
            mount_problem(path, &var, other)
                .unwrap()
                .contains("mounts as nfs4")
        );
        let ram = "tmpfs /var tmpfs defaults 0 0\n";
        assert!(
            mount_problem(path, &var, ram)
                .unwrap()
                .contains("mounts as tmpfs")
        );
        let escaped = format!("{ROOT}43 22 8:4 / /var/lib\\040x rw - ext4 /dev/sda4 rw\n");
        assert_eq!(
            mount_problem(
                "/var/lib x/debtune",
                &escaped,
                "/dev/sda4 /var/lib\\040x ext4 defaults 0 2"
            ),
            None
        );
    }
}
