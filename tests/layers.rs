//! Frontera de capas (02 §3.1, DA-07): la CLI y la TUI solo llaman a `app`. Un uso directo de los
//! detectores (`inventory`) o del parser de receta (`model::recipe`) desde `src/cli` o `src/ui`
//! falla aquí. Es una comprobación textual: cubre las rutas escritas en el código, no los
//! reexportes. El directorio `src/ui/tests/` queda fuera: solo compila en las pruebas, y su
//! recorrido de la TUI sobre la red simulada usa el banco de `executor::tests` (plan de P3, §2.11);
//! `src/ui/tests.rs`, como el resto de la TUI, sí se comprueba.

use std::fs;
use std::path::Path;

const FORBIDDEN: [&str; 4] = ["inventory::", "recipe::", "model::recipe", "executor::"];

fn rust_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return; // `src/ui` aún no existe (M4).
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn cli_and_ui_only_use_app() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&root.join("cli"), &mut files);
    rust_files(&root.join("ui"), &mut files);
    files.retain(|f| !f.starts_with(root.join("ui").join("tests")));
    assert!(!files.is_empty(), "no hay fuentes en src/cli");
    let mut offenders = Vec::new();
    for file in files {
        let source = fs::read_to_string(&file).unwrap();
        for (n, line) in source.lines().enumerate() {
            if FORBIDDEN.iter().any(|f| line.contains(f)) {
                offenders.push(format!("{}:{}: {line}", file.display(), n + 1));
            }
        }
    }
    assert!(offenders.is_empty(), "{offenders:#?}");
}
