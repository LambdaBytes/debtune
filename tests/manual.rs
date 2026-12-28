//! El manual y las completions que genera `build.rs` existen y cubren la línea de órdenes.

use std::path::PathBuf;

/// Donde `build.rs` los dejó en este build: `DEBTUNE_ASSETS_DIR` si se dio al compilar, o
/// `$OUT_DIR/assets`.
fn assets() -> PathBuf {
    match option_env!("DEBTUNE_ASSETS_DIR") {
        Some(dir) => PathBuf::from(dir),
        None => PathBuf::from(env!("OUT_DIR")).join("assets"),
    }
}

fn read(path: PathBuf) -> String {
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

#[test]
fn the_man_page_documents_the_commands_and_the_theme_option() {
    let page = read(assets().join("man/debtune.1"));
    assert!(page.starts_with(".ie"), "no es roff:\n{page}");
    for word in ["debtune", "validate", "inventory", "status", "theme"] {
        assert!(page.contains(word), "{word} no está en el manual");
    }
}

/// Cada página a la que remite otra existe: una por subcomando visible, con sus opciones, y
/// ninguna para `help` ni para las órdenes ocultas.
#[test]
fn every_page_the_manual_names_exists_with_its_options() {
    let man = assets().join("man");
    let mut pending = vec!["debtune".to_owned()];
    let mut pages = std::collections::BTreeMap::new();
    while let Some(name) = pending.pop() {
        if pages.contains_key(&name) {
            continue;
        }
        let page = read(man.join(format!("{name}.1")));
        // roff escapa los guiones: `debtune\-updates\-apply(1)`, sola en su línea.
        for line in page.lines() {
            if let Some(reference) = line.strip_suffix("(1)") {
                if reference.starts_with("debtune\\-") {
                    pending.push(reference.replace("\\-", "-"));
                }
            }
        }
        pages.insert(name, page);
    }
    for (name, options) in [
        (
            "debtune-plan",
            &["resolve\\-drift", "confirm\\-within", "json"][..],
        ),
        ("debtune-apply", &["json"]),
        ("debtune-updates-apply", &["mode", "json"]),
        ("debtune-services-stop", &["json"]),
    ] {
        let page = pages
            .get(name)
            .unwrap_or_else(|| panic!("{name}(1) no se nombra"));
        for option in options {
            assert!(
                page.contains(&format!("\\-\\-{option}")),
                "{name}(1) sin --{option}"
            );
        }
    }
    for name in [
        "debtune-help",
        "debtune-recover",
        "debtune-updates-gate",
        "debtune-updates-worker",
    ] {
        assert!(!pages.contains_key(name), "{name}(1) se nombra");
        assert!(!man.join(format!("{name}.1")).exists(), "{name}.1 existe");
    }
}

#[test]
fn completions_exist_for_bash_zsh_and_fish() {
    for (file, word) in [
        ("debtune.bash", "inventory"),
        ("_debtune", "inventory"),
        ("debtune.fish", "inventory"),
    ] {
        let text = read(assets().join("completions").join(file));
        assert!(text.contains(word), "{file} sin {word}");
    }
}
