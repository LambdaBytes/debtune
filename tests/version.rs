//! `VERSION` es la fuente única de la versión: coincide con la del crate y tiene su sección en el
//! CHANGELOG (o la de lo aún no publicado).

fn read(name: &str) -> String {
    let path = format!("{}/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

#[test]
fn version_matches_the_crate_and_the_changelog() {
    let version = read("VERSION");
    let version = version.trim();
    assert_eq!(version, env!("CARGO_PKG_VERSION"));
    let changelog = read("CHANGELOG.md");
    assert!(
        changelog.contains(&format!("\n## v{version}\n"))
            || changelog.contains("\n## Unreleased\n"),
        "CHANGELOG.md sin `## v{version}` ni `## Unreleased`"
    );
}
