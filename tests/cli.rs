//! Contrato de la línea de órdenes: versión, uso incorrecto, `debtune validate`, `debtune inventory`
//! y `debtune status`, con sus exit codes.

use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use debtune::app::{CONFIRM_DEFAULT, CONFIRM_SECONDS, InventoryResponse, StatusResponse};
use debtune::model::recipe::MAX_BYTES;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

fn debtune(args: &[&str]) -> std::io::Result<Output> {
    Command::new(env!("CARGO_BIN_EXE_debtune"))
        .args(args)
        .output()
}

fn fixture(name: &str) -> String {
    format!(
        "{}/tests/fixtures/recipes/{name}",
        env!("CARGO_MANIFEST_DIR")
    )
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn version_prints_the_package_version_and_exits_0() {
    let out = debtune(&["--version"]).unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        format!("debtune {}\n", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn unknown_option_is_a_usage_error_with_exit_2() {
    let out = debtune(&["--no-such-option"]).unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
}

#[test]
fn validate_accepts_a_v1_recipe_with_exit_0() {
    let file = fixture("v1.yaml");
    let out = debtune(&["validate", "-f", &file]).unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(
        text(&out.stdout),
        format!(
            "{file}: valid for schema_version 1 \
             (its form only: debtune plan checks it against this system)\n"
        )
    );
    assert!(out.stderr.is_empty());
}

#[test]
fn validate_reports_an_invalid_recipe_with_position_and_exit_3() {
    let file = fixture("null-hostname.yaml");
    let out = debtune(&["validate", "-f", &file]).unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert!(out.stdout.is_empty());
    assert_eq!(
        text(&out.stderr),
        format!(
            "debtune: {file}:3:3: INVALID_RECIPE: system.hostname: \
             null is not allowed: omit the field to leave it unmanaged\n"
        )
    );
}

#[test]
fn validate_accepts_the_network_of_03_c2_with_exit_0() {
    let file = fixture("network-c2.yaml");
    let out = debtune(&["validate", "-f", &file]).unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(
        text(&out.stdout),
        format!(
            "{file}: valid for schema_version 1 \
             (its form only: debtune plan checks it against this system)\n"
        )
    );
}

#[test]
fn validate_rejects_two_default_routes_with_their_position_and_exit_3() {
    let file = fixture("network-two-defaults.yaml");
    let out = debtune(&["validate", "-f", &file]).unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert!(out.stdout.is_empty());
    assert_eq!(
        text(&out.stderr),
        format!(
            "debtune: {file}:10:7: INVALID_RECIPE: network.interfaces[1].ipv4: \
             network.interfaces[0] (internet), network.interfaces[1] (internal) would each give \
             a default route: declare at most one gateway, and dhcp.accept_default_route: false \
             on every other dhcp interface\n"
        )
    );
}

#[test]
fn validate_rejects_a_future_schema_version_with_exit_3() {
    let file = fixture("schema-v2.yaml");
    let out = debtune(&["validate", "-f", &file]).unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert!(
        text(&out.stderr).contains(": UNSUPPORTED_SCHEMA_VERSION: schema_version: "),
        "{}",
        text(&out.stderr)
    );
}

/// Como `debtune`, pero falla si el proceso no termina en `limit` (y lo mata).
fn debtune_within(args: &[&str], limit: Duration) -> Output {
    let mut child = match Command::new(env!("CARGO_BIN_EXE_debtune"))
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(e) => panic!("no se pudo lanzar debtune: {e}"),
    };
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if start.elapsed() < limit => thread::sleep(Duration::from_millis(20)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("debtune {args:?} no terminó en {limit:?}");
            }
            Err(e) => panic!("debtune {args:?}: {e}"),
        }
    }
    match child.wait_with_output() {
        Ok(out) => out,
        Err(e) => panic!("debtune {args:?}: {e}"),
    }
}

/// Directorio vacío propio de este test bajo el temporal de cargo.
fn scratch(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    if let Err(e) = std::fs::create_dir_all(&dir) {
        panic!("{}: {e}", dir.display());
    }
    dir
}

#[test]
fn validate_rejects_a_recipe_larger_than_the_bound_with_exit_3() {
    let file = scratch("cli-oversized").join("big.yaml");
    let mut content = b"schema_version: 1\n#".to_vec();
    content.resize(MAX_BYTES + 1, b'x');
    std::fs::write(&file, content).unwrap();
    let out = debtune(&["validate", "-f", file.to_str().unwrap()]).unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert!(
        text(&out.stderr).contains("larger than"),
        "{}",
        text(&out.stderr)
    );
}

#[test]
fn validate_only_reads_regular_files_and_never_waits() {
    // Una FIFO sin escritor bloquearía un `open` normal.
    let fifo = scratch("cli-fifo").join("recipe.fifo");
    nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRWXU).unwrap();
    let directory = fixture("");
    for target in [fifo.to_str().unwrap(), "/dev/zero", directory.as_str()] {
        let out = debtune_within(&["validate", "-f", target], Duration::from_secs(10));
        assert_eq!(out.status.code(), Some(4), "{target}");
        assert_eq!(
            text(&out.stderr),
            format!("debtune: {target}: cannot read the file: it is not a regular file\n")
        );
    }
}

#[test]
fn validate_of_an_unreadable_file_is_a_block_with_exit_4() {
    let missing = fixture("does-not-exist.yaml");
    let out = debtune(&["validate", "-f", &missing]).unwrap();
    assert_eq!(out.status.code(), Some(4));
    assert!(out.stdout.is_empty());
    let stderr = text(&out.stderr);
    assert!(
        stderr.starts_with(&format!("debtune: {missing}: cannot read the file: ")),
        "{stderr}"
    );
}

#[test]
fn validate_without_a_file_is_a_usage_error_with_exit_2() {
    let out = debtune(&["validate"]).unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
}

/// Ejecuta `debtune <command> --json`, exige exit 0 y devuelve la respuesta como JSON y como su
/// tipo de `app`.
fn json_answer<T: DeserializeOwned>(command: &str) -> (Value, T) {
    let out = debtune(&[command, "--json"]).unwrap_or_else(|e| panic!("{command}: {e}"));
    assert_eq!(
        out.status.code(),
        Some(0),
        "{command}: {}",
        text(&out.stderr)
    );
    let value: Value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("{command}: {e}: {}", text(&out.stdout)));
    let typed: T = serde_json::from_value(value.clone())
        .unwrap_or_else(|e| panic!("{command}: {e}: {value:#}"));
    (value, typed)
}

#[test]
fn inventory_and_status_answer_about_the_live_system_with_exit_0() {
    let (inventory, typed): (Value, InventoryResponse) = json_answer("inventory");
    assert_eq!(typed.api_version, 1);
    let (status, typed): (Value, StatusResponse) = json_answer("status");
    assert_eq!(typed.api_version, 1);
    for (command, value) in [("inventory", &inventory), ("status", &status)] {
        assert_eq!(
            value["target"],
            json!({"kind": "live", "root": "/"}),
            "{command}"
        );
        let mut capabilities = value["capabilities"].clone();
        let network = capabilities
            .as_object_mut()
            .and_then(|c| c.remove("network"))
            .unwrap_or_else(|| panic!("{command}: sin capabilities.network"));
        assert_eq!(
            capabilities,
            json!({"hostname": "read_only", "timezone": "read_only", "locale": "read_only"}),
            "{command}"
        );
        // Sin systemd como init, `systemctl is-active` no responde: ningún owner se puede
        // confirmar y la red de cada interfaz queda `unknown` (plan de P3, §2.7).
        let network = network.as_array().cloned().unwrap_or_default();
        assert!(!network.is_empty(), "{command}");
        for i in &network {
            assert_eq!(i["capability"], "unknown", "{command}: {i}");
        }
        let warnings = value["collection"]["warnings"].as_array().unwrap();
        let expected = if warnings.is_empty() {
            "complete"
        } else {
            "partial"
        };
        assert_eq!(value["collection"]["status"], expected, "{command}");

        let out = debtune(&[command]).unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "{command}: {}",
            text(&out.stderr)
        );
        let stdout = text(&out.stdout);
        assert!(
            stdout.starts_with("Target        live /\n"),
            "{command}: {stdout}"
        );
        assert!(out.stderr.is_empty(), "{command}: {}", text(&out.stderr));
    }
}

#[test]
fn plan_without_a_file_is_a_usage_error_with_exit_2() {
    let out = debtune(&["plan"]).unwrap();
    assert_eq!(out.status.code(), Some(2));
    let out = debtune(&[
        "plan",
        "-f",
        &fixture("zone-utc.yaml"),
        "--resolve-drift",
        "system.x",
    ])
    .unwrap();
    assert_eq!(out.status.code(), Some(2), "campo desconocido");
}

/// `--confirm-within` fuera de `CONFIRM_SECONDS` es un error de uso (plan de P3, §2.8). Los
/// límites de `args.rs` son literales (lo incluye `build.rs`): aquí se fijan contra las constantes.
#[test]
fn confirm_within_out_of_range_is_a_usage_error_with_exit_2() {
    let recipe = fixture("zone-utc.yaml");
    for command in ["plan", "apply"] {
        for seconds in [CONFIRM_SECONDS.start() - 1, CONFIRM_SECONDS.end() + 1] {
            let out = debtune(&[
                command,
                "-f",
                &recipe,
                "--confirm-within",
                &seconds.to_string(),
            ])
            .unwrap();
            assert_eq!(out.status.code(), Some(2), "{command} {seconds}");
        }
    }
    let help = text(&debtune(&["plan", "--help"]).unwrap().stdout);
    assert!(
        help.contains(&format!(
            "{} to {}",
            CONFIRM_SECONDS.start(),
            CONFIRM_SECONDS.end()
        )) && help.contains(&format!("[default: {CONFIRM_DEFAULT}]")),
        "{help}"
    );
}

/// `--resolve-drift` admite las rutas de red de la receta (plan de P3, §2.7), como `app`; un campo
/// que no existe sigue siendo un error de uso.
#[test]
fn resolve_drift_takes_network_fields() {
    let recipe = fixture("zone-utc.yaml");
    for command in ["plan", "apply"] {
        let usage = |field: &str| {
            let out = debtune(&[command, "-f", &recipe, "--resolve-drift", field]).unwrap();
            out.status.code() == Some(2)
        };
        assert!(
            !usage("network.interfaces.wan.ipv4.method"),
            "{command}: ruta de red"
        );
        assert!(
            usage("network.interfaces.wan.ipv4.nope"),
            "{command}: clave"
        );
        assert!(usage("network.interfaces.Wan.ipv4.method"), "{command}: id");
        assert!(usage("system.x"), "{command}: campo de sistema");
    }
}

#[test]
fn plan_reports_an_invalid_recipe_like_validate_with_exit_3() {
    let file = fixture("null-hostname.yaml");
    let out = debtune(&["plan", "-f", &file]).unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert!(
        text(&out.stderr).contains("INVALID_RECIPE"),
        "{}",
        text(&out.stderr)
    );
    let out = debtune(&["plan", "-f", &file, "--json"]).unwrap();
    assert_eq!(out.status.code(), Some(3));
    let error: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(error["error"]["code"], "INVALID_RECIPE");
}

#[test]
fn plan_of_a_zone_that_is_not_installed_is_blocked_with_exit_3() {
    let out = debtune(&["plan", "-f", &fixture("zone-missing.yaml")]).unwrap();
    assert_eq!(out.status.code(), Some(3), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    assert!(stdout.contains("blocked"), "{stdout}");
    assert!(
        stdout.contains("INVALID_RECIPE system.timezone"),
        "{stdout}"
    );
}

#[test]
fn plan_json_has_every_key_of_the_plan_contract() {
    let out = debtune(&["plan", "-f", &fixture("zone-utc.yaml"), "--json"]).unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stdout));
    let plan: Value = serde_json::from_slice(&out.stdout).unwrap();
    let keys: Vec<&str> = plan
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    let mut expected = vec![
        "api_version",
        "plan_id",
        "target",
        "recipe_fingerprint",
        "observed_revision",
        "status",
        "blocked",
        "risk",
        "changes",
        "effects",
        "drift",
        "space",
        "preconditions",
        "verification",
        "permissions",
        "activation",
        "recovery",
        "warnings",
    ];
    let mut got = keys.clone();
    got.sort_unstable();
    expected.sort_unstable();
    assert_eq!(got, expected);
    assert_eq!(plan["api_version"], 1);
    // Siempre presente: `null` sin `set` de red (plan de P3, §2.8).
    assert_eq!(plan["recovery"], Value::Null);
    assert!(["planned", "no_changes"].contains(&plan["status"].as_str().unwrap()));
    assert_eq!(
        plan["preconditions"],
        json!([
            "no_drift",
            "owner_confirmed",
            "dependencies_present",
            "rollback_armed"
        ])
    );
    assert_eq!(
        plan["permissions"],
        json!({"requires_root": true, "requires_explicit_confirmation": true})
    );
    for key in ["plan_id", "recipe_fingerprint", "observed_revision"] {
        let v = plan[key].as_str().unwrap();
        assert!(v.starts_with("sha256:") && v.len() == 71, "{key}: {v}");
    }
}

#[test]
fn apply_and_rollback_without_root_need_privileges_and_change_nothing() {
    // El build de referencia corre sin root (podman --userns=keep-id).
    assert!(!nix::unistd::geteuid().is_root(), "esta prueba es sin root");
    for args in [
        vec!["apply", "-f", &fixture("zone-utc.yaml")],
        vec!["rollback", "20261105T093012Z-3f9a"],
        vec!["confirm", "20261105T093012Z-3f9a"],
    ] {
        let out = debtune(&args).unwrap();
        assert_eq!(
            out.status.code(),
            Some(4),
            "{args:?}: {}",
            text(&out.stderr)
        );
        assert!(
            text(&out.stderr).contains("PRIVILEGE_REQUIRED"),
            "{args:?}: {}",
            text(&out.stderr)
        );
        let mut json = args.clone();
        json.push("--json");
        let out = debtune(&json).unwrap();
        assert_eq!(out.status.code(), Some(4));
        let error: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(error["error"]["code"], "PRIVILEGE_REQUIRED", "{error:#}");
    }
}

#[test]
fn recover_takes_one_id_or_boot_or_verify() {
    for args in [
        vec!["recover"],
        vec!["recover", "--boot", "--verify"],
        vec!["recover", "20261105T093012Z-3f9a", "--boot"],
    ] {
        let out = debtune(&args).unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "{args:?}: {}",
            text(&out.stderr)
        );
    }
    for args in [vec!["recover", "--boot"], vec!["recover", "--verify"]] {
        let out = debtune(&args).unwrap();
        assert_eq!(out.status.code(), Some(4), "{args:?}");
        assert!(text(&out.stderr).contains("PRIVILEGE_REQUIRED"), "{args:?}");
    }
}

#[test]
fn recover_is_internal_and_needs_privileges() {
    assert!(!nix::unistd::geteuid().is_root(), "esta prueba es sin root");
    // La ejecuta el temporizador de `apply`: no está en la ayuda.
    let help = text(&debtune(&["--help"]).unwrap().stdout);
    assert!(
        help.contains("rollback") && !help.contains("recover"),
        "{help}"
    );
    let out = debtune(&["recover", "20261105T093012Z-3f9a"]).unwrap();
    assert_eq!(out.status.code(), Some(4), "{}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains("debtune: recover: PRIVILEGE_REQUIRED"),
        "{}",
        text(&out.stderr)
    );
}

#[test]
fn apply_validates_the_recipe_before_asking_for_privileges() {
    // Paso 1 de apply: una receta inválida es validación fallida (3), también sin root.
    let out = debtune(&["apply", "-f", &fixture("schema-v2.yaml")]).unwrap();
    assert_eq!(out.status.code(), Some(3), "{}", text(&out.stderr));
}
