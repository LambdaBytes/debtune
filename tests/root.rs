//! Pruebas como root de `apply` y `rollback` reales sobre el `/etc` de un contenedor desechable,
//! con `sethostname`, `getaddrinfo` y `date` reales. Se ejecutan con `--ignored` y
//! `DEBTUNE_ROOT_TESTS=1`, como root en un contenedor podman sin red y con `--no-hosts
//! --no-hostname --cap-add SYS_ADMIN` (`sethostname` en su propio espacio UTS, y los
//! `/etc/hosts` y `/etc/hostname` de la imagen, que se pueden sustituir con `rename`). Fuera de un
//! contenedor así se niegan a empezar: cambian `/etc`, el nombre del sistema y `/var/lib/debtune`.

mod common;

use std::fs;
use std::os::unix::fs::symlink;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Command, Output};

use common::spawn;
use serde_json::Value;

const RECIPE: &str = "/tmp/debtune-root-recipe.yaml";
const HOSTS: &str = "127.0.0.1\tlocalhost\n# comentario ajeno\n127.0.1.1\told old.example alias-ajeno # al final\n10.0.0.5\tother.example\n";

fn guard() {
    let inside = Path::new("/run/.containerenv").exists();
    let asked = std::env::var("DEBTUNE_ROOT_TESTS").is_ok_and(|v| v == "1");
    let root = nix::unistd::geteuid().is_root();
    assert!(
        inside && asked && root,
        "solo como root en un contenedor desechable con DEBTUNE_ROOT_TESTS=1: estas pruebas \
         cambian /etc"
    );
}

/// El sistema de partida: hostname `old` (fichero y núcleo), `/etc/hosts` con líneas ajenas, la
/// zona Etc/UTC y sin estado de DebTune.
fn prepare(recipe: &str) {
    guard();
    let fail = |what: &str, e: &dyn std::fmt::Display| -> ! { panic!("{what}: {e}") };
    fs::write("/etc/hostname", "old\n").unwrap_or_else(|e| fail("/etc/hostname", &e));
    fs::write("/etc/hosts", HOSTS).unwrap_or_else(|e| fail("/etc/hosts", &e));
    nix::unistd::sethostname("old").unwrap_or_else(|e| fail("sethostname", &e));
    let _ = fs::remove_file("/etc/localtime");
    symlink("/usr/share/zoneinfo/Etc/UTC", "/etc/localtime")
        .unwrap_or_else(|e| fail("/etc/localtime", &e));
    let _ = fs::remove_dir_all("/var/lib/debtune");
    fs::write(RECIPE, format!("schema_version: 1\nsystem:\n{recipe}"))
        .unwrap_or_else(|e| fail(RECIPE, &e));
}

fn debtune(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_debtune"))
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("debtune {args:?}: {e}"))
}

/// Lo que se espera a que `apply` termine tras la respuesta. Solo corta un proceso colgado: no es
/// una medida de rendimiento. `apply` hace trabajo real en disco: compilar los dos locales de
/// `LOCALES` (unos 5,4 s de `localedef` aquí) y un `fsync` por cada efecto y cada cambio de estado.
/// Con el disco ocupado escribiendo, cada `fsync` espera: el 11-11-2026, el `apply` de locales
/// pasó de unos 7 s a 14,7 s con un `dd ... conv=fdatasync` en paralelo, por encima de los 10 s de
/// `common::LIMIT`, y con el `dd` fallaron dos de las cuatro pruebas de este fichero.
const APPLY_LIMIT: std::time::Duration = std::time::Duration::from_secs(60);

/// `debtune apply` en un terminal, respondiendo `answer` a la pregunta.
fn apply_in_terminal(answer: &str, env: &[(&str, &str)]) -> (std::process::ExitStatus, String) {
    let mut t = spawn(
        env!("CARGO_BIN_EXE_debtune"),
        &["apply", "-f", RECIPE],
        (120, 40),
        false,
        env,
    );
    let deadline = std::time::Instant::now() + common::LIMIT;
    while !t.text().contains("Type apply to authorize") {
        assert!(
            std::time::Instant::now() < deadline,
            "sin pregunta:\n{}",
            t.text()
        );
        t.pump(std::time::Duration::from_millis(50));
    }
    t.send(answer);
    let status = t.exit_within(APPLY_LIMIT);
    (status, t.text())
}

fn status_json() -> Value {
    let out = debtune(&["status", "--json"]);
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("status --json: {e}: {out:?}"))
}

#[test]
#[ignore = "como root en un contenedor desechable (DEBTUNE_ROOT_TESTS=1)"]
fn apply_changes_the_system_and_a_second_apply_has_no_changes() {
    prepare("  hostname: new\n  timezone: Europe/Madrid\n");
    let (status, text) = apply_in_terminal("apply\n", &[]);
    assert_eq!(status.code(), Some(0), "{text}");
    assert!(text.contains("committed"), "{text}");
    assert_eq!(fs::read_to_string("/etc/hostname").unwrap(), "new\n");
    // Solo cambia el nombre en la línea 127.0.1.1; lo ajeno queda byte a byte.
    assert_eq!(
        fs::read_to_string("/etc/hosts").unwrap(),
        HOSTS.replace(
            "127.0.1.1\told old.example alias-ajeno",
            "127.0.1.1\tnew new.example alias-ajeno"
        )
    );
    assert_eq!(nix::unistd::gethostname().unwrap(), "new");
    assert_eq!(
        fs::read_link("/etc/localtime").unwrap(),
        Path::new("/usr/share/zoneinfo/Europe/Madrid")
    );
    // `hostname_resolvable` pasó sin red, solo con `lo` (hecho 15): el `getaddrinfo` de `std` no
    // pide `AI_ADDRCONFIG`.
    use std::net::ToSocketAddrs;
    assert!(("new", 0).to_socket_addrs().unwrap().next().is_some());
    let status = status_json();
    assert_eq!(
        status["last_transaction"]["state"], "committed",
        "{status:#}"
    );
    assert!(status["transaction"].is_null());
    // Sin copias ni temporales en /etc.
    let leftovers: Vec<String> = fs::read_dir("/etc")
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains(".debtune-"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");

    // CFG-02: la misma receta otra vez.
    let out = debtune(&["plan", "-f", RECIPE]);
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("no changes"),
        "{out:?}"
    );

    // CFG-04: otro actor cambia lo gestionado; `apply` no lo pisa.
    fs::write("/etc/hostname", "manual\n").unwrap();
    let out = debtune(&["plan", "-f", RECIPE]);
    assert_eq!(out.status.code(), Some(4));
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("DRIFT_CONFLICT"),
        "{out:?}"
    );
}

#[test]
#[ignore = "como root en un contenedor desechable (DEBTUNE_ROOT_TESTS=1)"]
fn an_interrupted_apply_is_rolled_back_by_rollback() {
    prepare("  hostname: new\n  timezone: Europe/Madrid\n");
    let hosts = fs::read("/etc/hosts").unwrap();
    // `test-faults`: el proceso muere (abort) justo antes de verificar.
    let (status, text) = apply_in_terminal("apply\n", &[("DEBTUNE_TEST_CUT", "before-verify")]);
    assert_eq!(status.signal(), Some(6), "{text}");
    assert_eq!(nix::unistd::gethostname().unwrap(), "new");
    let state = status_json();
    let id = state["transaction"]["transaction_id"]
        .as_str()
        .unwrap_or_else(|| panic!("{state:#}"))
        .to_owned();

    let out = debtune(&["rollback", &id, "--json"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let result: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(result["state"], "rolled_back", "{result:#}");
    assert_eq!(fs::read_to_string("/etc/hostname").unwrap(), "old\n");
    assert_eq!(fs::read("/etc/hosts").unwrap(), hosts);
    assert_eq!(nix::unistd::gethostname().unwrap(), "old");
    assert_eq!(
        fs::read_link("/etc/localtime").unwrap(),
        Path::new("/usr/share/zoneinfo/Etc/UTC")
    );
    // Otra vez: ya es final.
    let out = debtune(&["rollback", &id]);
    assert_eq!(out.status.code(), Some(4), "{out:?}");
}

const LOCALES: &str =
    "  locale:\n    default: de_DE.UTF-8\n    generate: [en_US.UTF-8, de_DE.UTF-8]\n";

/// Lo que hay en `/usr/lib/locale` y `/etc` con `.debtune-` en el nombre (copias, temporales o
/// preparaciones que quedaran).
fn leftovers() -> Vec<String> {
    ["/usr/lib/locale", "/etc"]
        .iter()
        .flat_map(|d| fs::read_dir(d).unwrap_or_else(|e| panic!("{d}: {e}")))
        .filter_map(|e| e.ok())
        .map(|e| e.path().display().to_string())
        .filter(|n| n.contains(".debtune-"))
        .collect()
}

/// `localedef --list-archive` del archivo vivo, o nada si no existe.
fn archive_list() -> Vec<String> {
    if !Path::new("/usr/lib/locale/locale-archive").exists() {
        return Vec::new();
    }
    let out = Command::new("/usr/bin/localedef")
        .arg("--list-archive")
        .output()
        .unwrap_or_else(|e| panic!("localedef: {e}"));
    let mut names: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_owned)
        .collect();
    names.sort();
    names
}

/// Lo que lista `locale -a`.
fn locale_a() -> String {
    let out = Command::new("/usr/bin/locale")
        .arg("-a")
        .output()
        .unwrap_or_else(|e| panic!("locale -a: {e}"));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
#[ignore = "como root en un contenedor desechable (DEBTUNE_ROOT_TESTS=1)"]
fn locales_are_compiled_published_and_rolled_back_from_an_empty_or_absent_locale_gen() {
    for absent in [false, true] {
        prepare(LOCALES);
        // Sin archivo, con `/etc/locale.gen` vacío o ausente y el `LANG` de la imagen.
        let _ = fs::remove_file("/usr/lib/locale/locale-archive");
        if absent {
            let _ = fs::remove_file("/etc/locale.gen");
        } else {
            fs::write("/etc/locale.gen", "").unwrap();
        }
        fs::write("/etc/locale.conf", "LANG=C.UTF-8\n").unwrap();
        let conf = fs::read("/etc/locale.conf").unwrap();

        // `test-faults`: el proceso muere justo antes de verificar, con todo publicado.
        let (status, text) = apply_in_terminal("apply\n", &[("DEBTUNE_TEST_CUT", "before-verify")]);
        assert_eq!(status.signal(), Some(6), "{absent}: {text}");
        assert_eq!(archive_list(), ["de_DE.utf8", "en_US.utf8"], "{absent}");
        let state = status_json();
        let id = state["transaction"]["transaction_id"]
            .as_str()
            .unwrap_or_else(|| panic!("{state:#}"))
            .to_owned();
        let out = debtune(&["rollback", &id, "--json"]);
        assert_eq!(out.status.code(), Some(0), "{absent}: {out:?}");
        let result: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(result["state"], "rolled_back", "{result:#}");
        assert_eq!(Path::new("/etc/locale.gen").exists(), !absent);
        if !absent {
            assert_eq!(fs::read("/etc/locale.gen").unwrap(), b"");
        }
        assert!(!Path::new("/usr/lib/locale/locale-archive").exists());
        assert_eq!(fs::read("/etc/locale.conf").unwrap(), conf);
        assert!(!locale_a().contains("de_DE"), "{}", locale_a());
        assert!(leftovers().is_empty(), "{:?}", leftovers());

        // Autorizado y sin cortes: compilado, publicado, verificado y sin restos.
        let (status, text) = apply_in_terminal("apply\n", &[]);
        assert_eq!(status.code(), Some(0), "{absent}: {text}");
        assert!(text.contains("committed"), "{text}");
        assert_eq!(archive_list(), ["de_DE.utf8", "en_US.utf8"]);
        let listed = locale_a();
        assert!(
            listed.contains("de_DE.utf8") && listed.contains("en_US.utf8"),
            "{listed}"
        );
        let mode = fs::metadata("/usr/lib/locale/locale-archive")
            .unwrap()
            .permissions();
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(mode.mode() & 0o7777, 0o644, "legible por todos");
        assert!(
            fs::read_to_string("/etc/locale.conf")
                .unwrap()
                .contains("LANG=de_DE.UTF-8\n")
        );
        assert!(leftovers().is_empty(), "{:?}", leftovers());
        let out = debtune(&["plan", "-f", RECIPE]);
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("no changes"),
            "{out:?}"
        );
    }
}

#[test]
#[ignore = "como root en un contenedor desechable (DEBTUNE_ROOT_TESTS=1)"]
fn apply_needs_a_terminal_and_an_exact_authorization() {
    prepare("  hostname: new\n");
    let out = debtune(&["apply", "-f", RECIPE]);
    assert_eq!(out.status.code(), Some(4), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("APPROVAL_REQUIRED"),
        "{out:?}"
    );
    // Cualquier otra respuesta no autoriza: nada cambia.
    let (status, text) = apply_in_terminal("yes\n", &[]);
    assert_eq!(status.code(), Some(4), "{text}");
    assert!(text.contains("not authorized"), "{text}");
    assert_eq!(fs::read_to_string("/etc/hostname").unwrap(), "old\n");
    assert_eq!(nix::unistd::gethostname().unwrap(), "old");
}

/// `apply --json` en un terminal con stdout a `out` y, con `quiet`, stderr a /dev/null; responde
/// `answer` si pregunta.
fn apply_json_in_terminal(
    answer: &str,
    out: &str,
    quiet: bool,
) -> (std::process::ExitStatus, String) {
    let script = if quiet {
        r#"exec "$0" apply -f "$1" --json > "$2" 2>/dev/null"#
    } else {
        r#"exec "$0" apply -f "$1" --json > "$2""#
    };
    let bin = env!("CARGO_BIN_EXE_debtune");
    let mut t = spawn(
        "/bin/sh",
        &["-c", script, bin, RECIPE, out],
        (120, 40),
        false,
        &[],
    );
    if !quiet {
        let deadline = std::time::Instant::now() + common::LIMIT;
        while !t.text().contains("Type apply to authorize") {
            assert!(
                std::time::Instant::now() < deadline,
                "sin pregunta:\n{}",
                t.text()
            );
            t.pump(std::time::Duration::from_millis(50));
        }
        t.send(answer);
    }
    let status = t.exit_within(APPLY_LIMIT);
    (status, t.text())
}

/// Con `--json`, stdout lleva solo el resultado: el plan, la pregunta y el progreso salen por
/// stderr, que entonces tiene que ser el terminal (DA-08).
#[test]
#[ignore = "como root en un contenedor desechable (DEBTUNE_ROOT_TESTS=1)"]
fn apply_json_keeps_stdout_for_the_result() {
    let out = "/tmp/debtune-root-apply.json";
    prepare("  hostname: new\n");
    let (status, text) = apply_json_in_terminal("apply\n", out, false);
    assert_eq!(status.code(), Some(0), "{text}");
    assert!(
        text.contains("Transaction") && text.contains("Apply ") && text.contains("Verify "),
        "{text}"
    );
    let raw = fs::read_to_string(out).unwrap();
    let result: Value = serde_json::from_str(&raw).unwrap_or_else(|e| panic!("{e}: {raw}"));
    assert_eq!(result["state"], "committed", "{result:#}");
    assert!(!raw.contains("Type apply"), "{raw}");
    assert_eq!(fs::read_to_string("/etc/hostname").unwrap(), "new\n");
    // Sin el terminal en stderr no pregunta: el terminal que se exige sigue a `--json`.
    prepare("  hostname: other\n");
    let (status, text) = apply_json_in_terminal("", out, true);
    assert_eq!(status.code(), Some(4), "{text}");
    let raw = fs::read_to_string(out).unwrap();
    let refused: Value = serde_json::from_str(&raw).unwrap_or_else(|e| panic!("{e}: {raw}"));
    assert_eq!(refused["error"]["code"], "APPROVAL_REQUIRED", "{refused:#}");
    assert_eq!(fs::read_to_string("/etc/hostname").unwrap(), "old\n");
}

/// Un terminal abierto solo para leer pasa `isatty`, pero no muestra nada: sin el plan a la vista
/// no se autoriza, aunque llegue la respuesta exacta.
#[test]
#[ignore = "como root en un contenedor desechable (DEBTUNE_ROOT_TESTS=1)"]
fn apply_is_not_authorized_where_the_plan_cannot_be_written() {
    let out = "/tmp/debtune-root-apply.json";
    for script in [
        r#"exec "$0" apply -f "$1" --json > "$2" 2< "$(tty)""#,
        r#"exec "$0" apply -f "$1" 1< "$(tty)""#,
    ] {
        prepare("  hostname: new\n");
        let bin = env!("CARGO_BIN_EXE_debtune");
        let mut t = spawn(
            "/bin/sh",
            &["-c", script, bin, RECIPE, out],
            (120, 40),
            false,
            &[],
        );
        t.send("apply\n");
        let status = t.exit_within(APPLY_LIMIT);
        assert_eq!(status.code(), Some(4), "{script}: {}", t.text());
        assert_eq!(
            fs::read_to_string("/etc/hostname").unwrap(),
            "old\n",
            "{script}"
        );
    }
}

/// Dónde se aparta el `/etc/os-release` de la imagen (en Debian, un enlace a
/// `../usr/lib/os-release`) mientras vive `OtherPlatform`.
const SAVED_OS_RELEASE: &str = "/etc/os-release.debtune-root";

/// Un `/etc/os-release` de Ubuntu mientras vive; al soltarse, otra vez el de la imagen.
struct OtherPlatform;

impl OtherPlatform {
    fn new() -> OtherPlatform {
        fs::rename("/etc/os-release", SAVED_OS_RELEASE).unwrap_or_else(|e| panic!("apartar: {e}"));
        let platform = OtherPlatform;
        fs::write(
            "/etc/os-release",
            "ID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.04\"\n",
        )
        .unwrap_or_else(|e| panic!("/etc/os-release: {e}"));
        platform
    }
}

impl Drop for OtherPlatform {
    fn drop(&mut self) {
        let _ = fs::remove_file("/etc/os-release");
        if let Err(e) = fs::rename(SAVED_OS_RELEASE, "/etc/os-release") {
            eprintln!("no se pudo reponer /etc/os-release: {e}");
        }
    }
}

/// El rechazo de la plataforma en JSON: exit 4 y `UNSUPPORTED` con lo que dice os-release.
#[track_caller]
fn refused_off_platform(what: &str, status: std::process::ExitStatus, out: &str) {
    assert_eq!(status.code(), Some(4), "{what}: {out}");
    let refused: Value =
        serde_json::from_str(out.trim()).unwrap_or_else(|e| panic!("{what}: {e}: {out}"));
    assert_eq!(
        refused["error"]["code"], "UNSUPPORTED",
        "{what}: {refused:#}"
    );
    let message = refused["error"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("only on Debian 13") && message.contains(r#"ID="ubuntu""#),
        "{what}: {message}"
    );
}

/// Fuera de Debian 13 (glosario, DA-01), lo que cambia el sistema se niega antes de tomar el lock
/// o crear el estado, también en un terminal, donde preguntaría.
#[test]
#[ignore = "como root en un contenedor desechable (DEBTUNE_ROOT_TESTS=1)"]
fn outside_debian_13_nothing_that_changes_the_system_starts() {
    const LOCK: &str = "/run/debtune/live.lock";
    prepare("  hostname: new\n");
    let _ = fs::remove_file(LOCK);
    let platform = OtherPlatform::new();
    let bin = env!("CARGO_BIN_EXE_debtune");
    let in_terminal: [&[&str]; 3] = [
        &["apply", "-f", RECIPE, "--json"],
        &["updates", "apply", "--mode", "upgrade", "--json"],
        &["services", "stop", "cron.service", "--json"],
    ];
    for args in in_terminal {
        let mut t = spawn(bin, args, (120, 40), false, &[]);
        let status = t.exit_within(APPLY_LIMIT);
        refused_off_platform(&args.join(" "), status, &t.text());
    }
    let out = debtune(&["updates", "check", "--refresh", "--json"]);
    refused_off_platform(
        "updates check --refresh",
        out.status,
        &String::from_utf8_lossy(&out.stdout),
    );
    drop(platform);
    assert_eq!(fs::read_to_string("/etc/hostname").unwrap(), "old\n");
    assert_eq!(nix::unistd::gethostname().unwrap(), "old");
    assert!(!Path::new("/var/lib/debtune").exists());
    assert!(!Path::new(LOCK).exists());
}

/// La TUI como root en un terminal de 100×32.
fn tui(env: &[(&str, &str)]) -> common::Tui {
    spawn(env!("CARGO_BIN_EXE_debtune"), &[], (100, 32), false, env)
}

/// En la TUI: System, el foco en el hostname, `name` escrito y aceptado.
fn edit_hostname(t: &mut common::Tui, name: &str) {
    t.wait_for(" OVERVIEW ");
    t.send("\x1b[B\x1b[B\x1b[B");
    t.wait_for(" SYSTEM ");
    t.send("\t\r");
    t.wait_for("Enter Accept");
    t.send(&"\x7f".repeat(64));
    t.send(name);
    t.send("\r");
    t.wait_for("EDITED");
}

/// Review plan con la sesión abierta, y `Apply & verify...` aceptado en el modal `advisory`
/// (su foco empieza en Back: hace falta Tab).
fn review_and_apply(t: &mut common::Tui) {
    t.send("p");
    t.wait_for("Apply & verify...");
    t.send("\x1b[Z\r");
    t.wait_for("APPLY THIS PLAN?");
    t.send("\t\r");
}

/// Plan de P2, §2.11: la TUI como root edita el hostname, abre la sesión al revisar, pide la
/// aceptación del `advisory` y termina en `committed`; queda gestionado y la TUI sale sin preguntar
/// porque ya no hay nada sin aplicar.
#[test]
#[ignore = "como root en un contenedor desechable (DEBTUNE_ROOT_TESTS=1)"]
fn the_tui_applies_an_edited_hostname_after_the_advisory() {
    prepare("  hostname: old\n");
    let mut t = tui(&[]);
    edit_hostname(&mut t, "tui-new");
    review_and_apply(&mut t);
    // La pantalla del resultado, que se dibuja tras descartar lo tecleado durante `apply`; el
    // `COMMITTED` del progreso llega antes.
    t.wait_for_within("Enter closes this screen", APPLY_LIMIT);
    assert!(t.screen().contains("COMMITTED"), "{}", t.screen());
    t.send("\r");
    t.wait_for(" SYSTEM ");
    t.send("q");
    assert_eq!(t.exit().code(), Some(0), "{}", t.screen());
    t.assert_restored();
    assert_eq!(fs::read_to_string("/etc/hostname").unwrap(), "tui-new\n");
    assert_eq!(nix::unistd::gethostname().unwrap(), "tui-new");
    let state = status_json();
    assert_eq!(state["last_transaction"]["state"], "committed", "{state:#}");
    let managed = state["managed"].as_array().unwrap();
    assert!(
        managed
            .iter()
            .any(|m| m["field"] == "system.hostname" && m["value"] == "tui-new"),
        "{state:#}"
    );
}

/// D11: mientras Review plan tiene la sesión, otra escritura recibe `TARGET_LOCKED`; al cerrarla
/// se suelta el bloqueo (la misma orden llega a comprobar el identificador: `UNSUPPORTED`).
#[test]
#[ignore = "como root en un contenedor desechable (DEBTUNE_ROOT_TESTS=1)"]
fn while_the_tui_reviews_as_root_other_writers_are_locked_out() {
    prepare("  hostname: old\n");
    let mut t = tui(&[]);
    edit_hostname(&mut t, "locked");
    t.send("p");
    t.wait_for("Apply & verify...");
    let code = |out: &Output| {
        let v: Value =
            serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {out:?}"));
        v["error"]["code"].as_str().unwrap_or_default().to_owned()
    };
    let out = debtune(&["rollback", "20260101T000000Z-0000", "--json"]);
    assert_eq!(
        (out.status.code(), code(&out).as_str()),
        (Some(4), "TARGET_LOCKED")
    );
    t.send("\x1b");
    t.wait_for(" SYSTEM ");
    let out = debtune(&["rollback", "20260101T000000Z-0000", "--json"]);
    assert_eq!(
        (out.status.code(), code(&out).as_str()),
        (Some(4), "UNSUPPORTED")
    );
    t.send("q");
    t.wait_for("Discard the changes");
    t.send("y");
    assert_eq!(t.exit().code(), Some(0));
    assert_eq!(fs::read_to_string("/etc/hostname").unwrap(), "old\n");
}

/// Plan de P2, §2.11: un cambio entre la revisión y la aceptación da `PLAN_STALE`; no se aplica
/// nada, la edición sigue y hay que revisar de nuevo.
#[test]
#[ignore = "como root en un contenedor desechable (DEBTUNE_ROOT_TESTS=1)"]
fn a_change_between_review_and_apply_is_not_applied() {
    prepare("  hostname: old\n");
    let mut t = tui(&[]);
    edit_hostname(&mut t, "stale-new");
    t.send("p");
    t.wait_for("Apply & verify...");
    fs::write("/etc/hostname", "changed\n").unwrap();
    t.send("\x1b[Z\r");
    t.wait_for("APPLY THIS PLAN?");
    t.send("\t\r");
    t.wait_for("NOT APPLIED");
    t.wait_for("PLAN_STALE");
    assert_eq!(fs::read_to_string("/etc/hostname").unwrap(), "changed\n");
    t.send("\r");
    t.wait_for("PENDING CHANGES");
    t.send("q");
    t.wait_for("Discard the changes");
    t.send("y");
    assert_eq!(t.exit().code(), Some(0));
    t.assert_restored();
    assert!(status_json()["last_transaction"].is_null());
}

/// Plan de P2, §2.11: un corte con `DEBTUNE_TEST_CUT` hace `abort()`, así que
/// la TUI no muestra nada ni restaura el terminal; otro proceso ve la transacción interrumpida y
/// `debtune rollback` la recupera.
#[test]
#[ignore = "como root en un contenedor desechable (DEBTUNE_ROOT_TESTS=1)"]
fn a_tui_apply_cut_before_verify_is_recovered_by_rollback() {
    prepare("  hostname: old\n");
    let mut t = tui(&[("DEBTUNE_TEST_CUT", "before-verify")]);
    edit_hostname(&mut t, "cut-new");
    review_and_apply(&mut t);
    let status = t.exit_within(APPLY_LIMIT);
    assert_eq!(status.signal(), Some(6), "{}", t.screen());
    let state = status_json();
    let id = state["transaction"]["transaction_id"]
        .as_str()
        .unwrap_or_else(|| panic!("{state:#}"))
        .to_owned();
    let out = debtune(&["rollback", &id, "--json"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(fs::read_to_string("/etc/hostname").unwrap(), "old\n");
}

/// Plan de P2, §2.11: lo tecleado mientras la TUI aplica (aquí, compilando un
/// locale) se descarta al terminar: `q`, Ctrl+C, Enter e `y` no salen ni cierran el resultado.
#[test]
#[ignore = "como root en un contenedor desechable (DEBTUNE_ROOT_TESTS=1)"]
fn keys_typed_while_the_tui_applies_do_not_act_on_the_result() {
    no_locales();
    let mut t = tui(&[]);
    t.wait_for(" OVERVIEW ");
    t.send("\x1b[B\x1b[B");
    t.wait_for(" LOCALIZATION ");
    t.send("\t\t\r");
    t.wait_for("Choose the locales to generate");
    t.send("de_DE.UTF-8");
    t.wait_for("[ ] German (Germany)");
    t.send(" \r");
    t.wait_for("EDITED");
    review_and_apply(&mut t);
    t.wait_for("Keys are ignored");
    t.send("q\x03\ry");
    t.wait_for_within("Enter closes this screen", APPLY_LIMIT);
    assert!(t.screen().contains("COMMITTED"), "{}", t.screen());
    t.pump(std::time::Duration::from_secs(1));
    assert!(
        t.child.try_wait().unwrap().is_none(),
        "lo tecleado no actuó: sigue abierta"
    );
    assert!(t.screen().contains("RESULT"), "{}", t.screen());
    t.send("\r");
    t.wait_for(" LOCALIZATION ");
    t.send("q");
    assert_eq!(t.exit().code(), Some(0));
    t.assert_restored();
    assert!(locale_a().contains("de_DE.utf8"), "{}", locale_a());
}

/// Un sistema sin locales generados, preparado antes de arrancar la TUI: si no, la TUI leería el
/// inventario de la prueba anterior.
fn no_locales() {
    prepare("");
    let fail = |what: &str, e: &dyn std::fmt::Display| -> ! { panic!("{what}: {e}") };
    let _ = fs::remove_file("/usr/lib/locale/locale-archive");
    fs::write("/etc/locale.gen", "").unwrap_or_else(|e| fail("/etc/locale.gen", &e));
    fs::write("/etc/locale.conf", "LANG=C.UTF-8\n")
        .unwrap_or_else(|e| fail("/etc/locale.conf", &e));
}

/// Hasta Review plan con `de_DE.UTF-8` para generar, aceptado: `apply` queda compilando unos
/// segundos. El sistema, de `no_locales`.
fn start_locale_apply(t: &mut common::Tui) {
    t.wait_for(" OVERVIEW ");
    t.send("\x1b[B\x1b[B");
    t.wait_for(" LOCALIZATION ");
    t.send("\t\t\r");
    t.wait_for("Choose the locales to generate");
    t.send("de_DE.UTF-8");
    t.wait_for("[ ] German (Germany)");
    t.send(" \r");
    t.wait_for("EDITED");
    review_and_apply(t);
    t.wait_for("Keys are ignored");
}

/// Plan de P2, §2.11: SIGTERM durante `apply` no lo corta; se atiende al terminar, tras mostrar el
/// resultado, y la TUI sale con la transacción en `committed`.
#[test]
#[ignore = "como root en un contenedor desechable (DEBTUNE_ROOT_TESTS=1)"]
fn a_signal_while_the_tui_applies_is_handled_after_the_result() {
    no_locales();
    let mut t = tui(&[]);
    start_locale_apply(&mut t);
    t.signal(nix::sys::signal::Signal::SIGTERM);
    assert_eq!(t.exit_within(APPLY_LIMIT).code(), Some(0), "{}", t.screen());
    assert!(
        t.screen().contains("Enter closes this screen"),
        "{}",
        t.screen()
    );
    t.assert_restored();
    assert_eq!(status_json()["last_transaction"]["state"], "committed");
    assert!(locale_a().contains("de_DE.utf8"), "{}", locale_a());
}

/// Plan de P2, §2.11: si la sesión se corta mientras se aplica, la transacción llega igualmente a
/// su estado final, que otro proceso consulta, y la TUI termina.
#[test]
#[ignore = "como root en un contenedor desechable (DEBTUNE_ROOT_TESTS=1)"]
fn a_lost_session_while_the_tui_applies_still_ends_the_transaction() {
    no_locales();
    let mut t = tui(&[]);
    start_locale_apply(&mut t);
    drop(t.master.take());
    let status = t.exit_within(APPLY_LIMIT);
    assert!(status.code().is_some(), "terminó por sí misma: {status:?}");
    assert_eq!(status_json()["last_transaction"]["state"], "committed");
    assert!(locale_a().contains("de_DE.utf8"), "{}", locale_a());
}
