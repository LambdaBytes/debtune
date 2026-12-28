//! Manual (`debtune.1` y una página por subcomando visible, como `debtune-updates-apply.1`) y
//! completions de bash, zsh y fish, generados desde la definición de la línea de órdenes
//! (`src/cli/args.rs`) en `$OUT_DIR/assets/{man,completions}`, donde un build script
//! puede escribir aunque el código sea de solo lectura (`cargo install`). Quien empaqueta y los
//! quiere en una ruta fija pone `DEBTUNE_ASSETS_DIR`, absoluta, en lugar de `$OUT_DIR/assets`.

use std::env;
use std::fs;
use std::io::Error;
use std::path::{Path, PathBuf};

use clap::{Command, CommandFactory};
use clap_complete::{Shell, generate_to};

// Los campos solo se leen en el binario, no aquí.
#[allow(dead_code)]
mod args {
    include!("src/cli/args.rs");
}

fn main() -> Result<(), Error> {
    println!("cargo:rerun-if-changed=src/cli/args.rs");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=DEBTUNE_ASSETS_DIR");

    let assets = match env::var_os("DEBTUNE_ASSETS_DIR") {
        Some(dir) => {
            let dir = PathBuf::from(dir);
            if !dir.is_absolute() {
                return Err(Error::other(format!(
                    "DEBTUNE_ASSETS_DIR must be an absolute path, not '{}'",
                    dir.display()
                )));
            }
            dir
        }
        None => {
            PathBuf::from(env::var_os("OUT_DIR").ok_or_else(|| Error::other("OUT_DIR is not set"))?)
                .join("assets")
        }
    };
    let man = assets.join("man");
    let completions = assets.join("completions");
    fs::create_dir_all(&man)?;
    fs::create_dir_all(&completions)?;

    let mut command = args::Cli::command();
    // `build` da a cada subcomando el nombre al que remite la lista de la página de arriba
    // (`debtune-updates-apply`); `help` no tiene página, como en `clap_mangen::generate_to`.
    let mut pages = command.clone().disable_help_subcommand(true);
    pages.build();
    write_pages(&pages, &man)?;
    for shell in [Shell::Bash, Shell::Zsh, Shell::Fish] {
        generate_to(shell, &mut command, "debtune", &completions)?;
    }
    Ok(())
}

/// La página de `cmd` y las de sus subcomandos visibles, en `dir`.
fn write_pages(cmd: &Command, dir: &Path) -> Result<(), Error> {
    clap_mangen::Man::new(cmd.clone()).generate_to(dir)?;
    for sub in cmd.get_subcommands().filter(|s| !s.is_hide_set()) {
        write_pages(sub, dir)?;
    }
    Ok(())
}
