//! Pruebas del adaptador de locales sobre árboles temporales (plan de P2, §2.2 y §2.8).

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

use super::{
    ARCHIVE, LOCALE_CONF, LOCALE_GEN, LangFile, Named, activated, catalog, identification,
    lang_file, normalized, observe, propose_default, propose_generate, references, source_name,
    with_lang,
};
use crate::adapters::Effects;
use crate::adapters::Field;
use crate::adapters::hostname::tests::no_mounts;
use crate::fsops::tests::TempRoot;
use crate::model::ErrorCode;
use crate::state::{Description, Value};

/// El nombre del kernel y lo que listaría `localedef --list-archive`.
pub(crate) struct Fake(pub(crate) Vec<&'static str>);

impl Effects for Fake {
    fn kernel_hostname(&self) -> Result<String, String> {
        Ok("host".to_owned())
    }

    fn list_archive(&self, _archive: &Path) -> Result<Vec<String>, String> {
        Ok(self.0.iter().map(|s| (*s).to_owned()).collect())
    }

    fn network(&self) -> Result<crate::inventory::NetworkState, String> {
        Err("this test does not observe the network".to_owned())
    }

    fn recovery_problem(&self) -> Option<String> {
        Some("this test does not observe the recovery".to_owned())
    }
}

/// Un sistema con el paquete locales: localedef, gzip, SUPPORTED, alias, el charmap UTF-8.gz,
/// las fuentes de de_DE (que copia i18n, que copia i18n_ctype), el archivo con en_US y
/// `/etc/default/locale -> ../locale.conf`.
pub(crate) fn locales(name: &str) -> TempRoot {
    let t = TempRoot::new(name);
    for d in [
        "usr/bin",
        "usr/share/i18n/charmaps",
        "usr/share/i18n/locales",
        "usr/share/locale",
        "etc/default",
    ] {
        t.mkdir_mode(d, 0o755);
    }
    t.write("usr/bin/localedef", b"ELF localedef", 0o755);
    t.write("usr/bin/gzip", b"ELF gzip", 0o755);
    t.write(
        "usr/share/i18n/SUPPORTED",
        b"en_US.UTF-8 UTF-8\nde_DE.UTF-8 UTF-8\nes_ES.UTF-8 UTF-8\n",
        0o644,
    );
    t.write("usr/share/i18n/charmaps/UTF-8.gz", b"gz charmap", 0o644);
    t.write(
        "usr/share/i18n/locales/de_DE",
        b"comment_char %\n% copy \"nope\"\nLC_CTYPE\ncopy \"i18n\"\nEND LC_CTYPE\n",
        0o644,
    );
    t.write(
        "usr/share/i18n/locales/i18n",
        b"LC_CTYPE\ncopy \"i18n_ctype\"\nEND LC_CTYPE\n",
        0o644,
    );
    t.write(
        "usr/share/i18n/locales/i18n_ctype",
        b"LC_CTYPE\nEND LC_CTYPE\n",
        0o644,
    );
    t.write(
        "usr/share/i18n/locales/es_ES",
        b"LC_CTYPE\ncopy \"i18n\"\nEND LC_CTYPE\n",
        0o644,
    );
    t.write(
        "usr/share/locale/locale.alias",
        b"german de_DE.ISO-8859-1\n",
        0o644,
    );
    t.write(
        "etc/locale.gen",
        b"# de_DE.UTF-8 UTF-8\nen_US.UTF-8 UTF-8\n",
        0o644,
    );
    t.write("usr/lib/locale/locale-archive", &[7u8; 1000], 0o644);
    symlink("../locale.conf", t.abs("etc/default/locale")).unwrap();
    t.write(
        "etc/locale.conf",
        b"LANG=en_US.UTF-8\nLC_TIME=en_GB.UTF-8\n",
        0o644,
    );
    t
}

fn names(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn names_are_normalized_like_locale_a() {
    assert_eq!(normalized("en_US.UTF-8"), "en_US.utf8");
    assert_eq!(normalized("de_DE.ISO-8859-1"), "de_DE.iso88591");
    assert_eq!(normalized("ca_ES.UTF-8@valencia"), "ca_ES.utf8@valencia");
    assert_eq!(normalized("xx_XX.8859-1"), "xx_XX.iso88591");
    assert_eq!(normalized("eo"), "eo");
    assert_eq!(source_name("ca_ES.UTF-8@valencia"), "ca_ES@valencia");
    assert_eq!(source_name("en_US.UTF-8"), "en_US");
}

#[test]
fn copy_and_include_are_read_without_comments() {
    let names = |text: &str| references(text).unwrap();
    let text = "comment_char %\n% copy \"commented\"\nLC_CTYPE\n  copy \"i18n\"\ninclude \"translit_combining\";\"\"\nEND LC_CTYPE\n";
    assert_eq!(names(text), ["i18n", "translit_combining"]);
    let other = "comment_char #\n# copy \"x\"\ncopy \"y\"\n";
    assert_eq!(names(other), ["y"]);
}

#[test]
fn locale_gen_is_activated_by_uncommenting_or_appending() {
    let before = b"# de_DE.UTF-8 UTF-8\nen_US.UTF-8 UTF-8\n# fr_FR.UTF-8 UTF-8";
    let after = activated(
        before,
        &[
            ("de_DE.UTF-8".into(), "UTF-8".into()),
            ("es_ES.UTF-8".into(), "UTF-8".into()),
        ],
    );
    assert_eq!(
        String::from_utf8(after).unwrap(),
        "de_DE.UTF-8 UTF-8\nen_US.UTF-8 UTF-8\n# fr_FR.UTF-8 UTF-8\nes_ES.UTF-8 UTF-8\n"
    );
}

#[test]
fn a_directive_continued_with_the_escape_character_is_one_line() {
    let names = |text: &str| references(text).unwrap();
    // `\` por omisión; otro con `escape_char`, como en las fuentes de glibc (`/`).
    assert_eq!(names("copy \\\n\"i18n\"\n"), ["i18n"]);
    assert_eq!(
        names("escape_char /\nLC_CTYPE\ncopy /\n  \"i18n\"\nEND LC_CTYPE\n"),
        ["i18n"]
    );
    // Un comentario acaba en su línea física aunque termine en el escape (linereader de glibc).
    assert_eq!(names("% x \\\ncopy \"i18n\"\n"), ["i18n"]);
    // También el que empieza una pieza dentro de una línea continuada: la línea lógica sigue.
    assert_eq!(names("escape_char /\ncopy /\n% c /\n\"i18n\"\n"), ["i18n"]);
    assert_eq!(names("copy % c \\\n  \"i18n\"\n"), ["i18n"]);
    // Los caracteres siguen de una línea física a otra, dentro de una palabra o de una cadena, y
    // el escape toma el siguiente tal cual.
    assert_eq!(names("escape_char /\nco/\npy \"i18n\"\n"), ["i18n"]);
    assert_eq!(names("escape_char /\ncopy \"i1/\n8n\"\n"), ["i18n"]);
    assert_eq!(names("escape_char /\nc/opy \"i/18n\"\n"), ["i18n"]);
    // `comment_char %` con `%` ya como comentario: el carácter se toma tal cual.
    assert_eq!(names("comment_char %\nescape_char /\ncopy \"x\"\n"), ["x"]);
}

#[test]
fn a_copy_that_cannot_be_read_plainly_is_an_error() {
    // Sin continuar, el comentario acaba la línea lógica y `copy` se queda sin nombre.
    assert!(references("copy % c\n\"i18n\"\n").is_err());
    // Sin comillas, o con un nombre simbólico que traduciría el charmap.
    assert!(references("copy i18n\n").is_err());
    assert!(references("copy \"<U0069>18n\"\n").is_err());
    assert!(references("LC_CTYPE\ninclude\n").is_err());
}

#[test]
fn only_an_added_line_puts_a_line_break_after_the_last_one() {
    assert_eq!(
        with_lang(b"LANG=C\n# x", "de_DE.UTF-8"),
        b"LANG=de_DE.UTF-8\n# x".to_vec()
    );
    assert_eq!(
        activated(
            b"# de_DE.UTF-8 UTF-8\n# x",
            &[("de_DE.UTF-8".into(), "UTF-8".into())]
        ),
        b"de_DE.UTF-8 UTF-8\n# x".to_vec()
    );
}

#[test]
fn lang_replaces_the_last_assignment_and_keeps_the_rest() {
    let after = with_lang(
        b"# x\nLANG=C\nLC_TIME=en_GB.UTF-8\nLANG=en_US.UTF-8\n",
        "de_DE.UTF-8",
    );
    assert_eq!(
        String::from_utf8(after).unwrap(),
        "# x\nLANG=C\nLC_TIME=en_GB.UTF-8\nLANG=de_DE.UTF-8\n"
    );
    assert_eq!(
        with_lang(b"LC_TIME=x", "C.UTF-8"),
        b"LC_TIME=x\nLANG=C.UTF-8\n".to_vec()
    );
}

#[test]
fn bytes_that_are_not_utf8_are_kept_as_they_are() {
    // Un comentario en Latin-1 (0xe9, «é»): con `from_utf8_lossy` pasaría a U+FFFD.
    let locale_gen = b"# caf\xe9\n# de_DE.UTF-8 UTF-8\n";
    assert_eq!(
        activated(locale_gen, &[("de_DE.UTF-8".into(), "UTF-8".into())]),
        b"# caf\xe9\nde_DE.UTF-8 UTF-8\n".to_vec()
    );
    assert_eq!(
        with_lang(b"# caf\xe9\nLANG=C\n", "de_DE.UTF-8"),
        b"# caf\xe9\nLANG=de_DE.UTF-8\n".to_vec()
    );
}

#[test]
fn the_locale_file_follows_the_rule_of_the_plan() {
    let t = locales("locale-rule");
    let root = t.root();
    assert_eq!(lang_file(&root).unwrap(), LangFile::Conf);

    std::fs::remove_file(t.abs("etc/default/locale")).unwrap();
    assert!(
        matches!(lang_file(&root).unwrap(), LangFile::Blocked(_)),
        "ausente"
    );

    t.write("etc/default/locale", b"LANG=C.UTF-8\n", 0o644);
    assert_eq!(lang_file(&root).unwrap(), LangFile::Default, "sin tmpfiles");
    t.write("usr/bin/systemd-tmpfiles", b"ELF", 0o755);
    assert!(
        matches!(lang_file(&root).unwrap(), LangFile::Blocked(_)),
        "con tmpfiles"
    );

    std::fs::remove_file(t.abs("etc/default/locale")).unwrap();
    symlink("/etc/other.conf", t.abs("etc/default/locale")).unwrap();
    assert!(
        matches!(lang_file(&root).unwrap(), LangFile::Blocked(_)),
        "otro destino"
    );
}

#[test]
fn generate_activates_and_compiles_only_what_is_missing() {
    let t = locales("locale-generate");
    let root = t.root();
    let obs = observe(&root, &Fake(vec!["en_US.utf8"]), &no_mounts());
    let want = names(&["en_US.UTF-8", "de_DE.UTF-8"]);
    assert_eq!(obs.present(&want), Some(names(&["en_US.UTF-8"])));
    let p = propose_generate(&obs, &root, &want);
    assert!(p.causes.is_empty(), "{:?}", p.causes);
    let objects: Vec<&str> = p.effects.iter().map(|e| e.object.as_str()).collect();
    assert_eq!(objects, [LOCALE_GEN, ARCHIVE]);
    assert_eq!(
        p.effects[0].content.as_deref(),
        Some(&b"de_DE.UTF-8 UTF-8\nen_US.UTF-8 UTF-8\n"[..])
    );
    assert_eq!(p.effects[1].after, None, "se conoce al preparar el archivo");
    assert_eq!(p.effects[1].extra, 2 * 1000 + super::ADDED_ESTIMATE);
    let sources: Vec<&str> = p.sources.iter().map(|(s, _)| s.as_str()).collect();
    for expected in [
        "/usr/bin/localedef",
        "/usr/share/i18n/SUPPORTED",
        "/usr/share/locale/locale.alias",
        "/usr/sbin/gzip",
        "/usr/bin/gzip",
        "/usr/share/i18n/charmaps (listing)",
        "/usr/share/i18n/locales (listing)",
        "/usr/share/i18n/charmaps/UTF-8.gz",
        "/usr/share/i18n/locales/de_DE",
        "/usr/share/i18n/locales/i18n",
        "/usr/share/i18n/locales/i18n_ctype",
    ] {
        assert!(
            sources.contains(&expected),
            "falta {expected} en {sources:?}"
        );
    }
    assert!(
        !sources.contains(&"/usr/share/i18n/locales/nope"),
        "comentario"
    );

    t.write(
        "etc/locale.gen",
        b"de_DE.UTF-8 UTF-8\nen_US.UTF-8 UTF-8\n",
        0o644,
    );
    let all = observe(&root, &Fake(vec!["en_US.utf8", "de_DE.utf8"]), &no_mounts());
    assert_eq!(
        all.present(&want),
        Some(want.clone()),
        "activos y compilados"
    );
}

#[test]
fn an_indirect_source_or_a_new_plain_charmap_changes_the_fingerprint() {
    let t = locales("locale-fingerprint");
    let root = t.root();
    let want = names(&["de_DE.UTF-8"]);
    let sources = |t: &TempRoot| {
        let obs = observe(&t.root(), &Fake(vec![]), &no_mounts());
        propose_generate(&obs, &t.root(), &want).sources
    };
    let before = sources(&t);
    t.write(
        "usr/share/i18n/locales/i18n_ctype",
        b"LC_CTYPE\n% otro\nEND LC_CTYPE\n",
        0o644,
    );
    let indirect = sources(&t);
    assert_ne!(
        indirect, before,
        "una dependencia indirecta (copy de un copy)"
    );
    t.write("usr/share/i18n/charmaps/UTF-8", b"plain charmap", 0o644);
    let plain = sources(&t);
    assert!(
        plain
            .iter()
            .any(|(s, _)| s == "/usr/share/i18n/charmaps/UTF-8"),
        "{plain:?}"
    );
    assert_ne!(plain, indirect);
    drop(root);
}

#[test]
fn generate_blocks_with_its_causes() {
    let t = locales("locale-generate-causes");
    let root = t.root();
    let obs = observe(&root, &Fake(vec![]), &no_mounts());
    let p = propose_generate(&obs, &root, &names(&["en_US.UTF-8", "xx_XX.UTF-8"]));
    assert_eq!(p.causes.len(), 1, "{:?}", p.causes);
    assert_eq!(p.causes[0].code, Some(ErrorCode::InvalidRecipe));
    assert!(
        p.causes[0].message.contains("generate[1]"),
        "{}",
        p.causes[0].message
    );

    std::fs::remove_file(t.abs("usr/share/i18n/locales/i18n_ctype")).unwrap();
    let p = propose_generate(&obs, &root, &names(&["de_DE.UTF-8"]));
    assert_eq!(
        p.causes[0].code,
        Some(ErrorCode::MissingDependency),
        "{:?}",
        p.causes
    );
    assert!(p.effects.is_empty());

    std::fs::remove_file(t.abs("usr/bin/localedef")).unwrap();
    let obs = observe(&root, &Fake(vec![]), &no_mounts());
    let p = propose_generate(&obs, &root, &names(&["en_US.UTF-8"]));
    assert_eq!(p.causes[0].code, Some(ErrorCode::MissingDependency));
    // localedef es de libc-bin (`dpkg -S` en Debian 13), no de locales.
    assert_eq!(
        p.causes[0].message,
        "/usr/bin/localedef is missing: install the libc-bin package"
    );
}

#[test]
fn gzip_is_the_first_executable_in_the_fixed_path() {
    let t = locales("locale-gzip");
    let root = t.root();
    let want = names(&["de_DE.UTF-8"]);
    let sources = |t: &TempRoot| {
        let obs = observe(&t.root(), &Fake(vec![]), &no_mounts());
        propose_generate(&obs, &t.root(), &want)
    };
    // `/sbin` → `usr/sbin` (fusionado, ya mirado) y un `/bin` real con el único gzip.
    fs::remove_file(t.abs("usr/bin/gzip")).unwrap();
    symlink("usr/sbin", t.abs("sbin")).unwrap();
    t.mkdir_mode("bin", 0o755);
    t.write("bin/gzip", b"ELF gzip", 0o755);
    let p = sources(&t);
    assert!(p.causes.is_empty(), "{:?}", p.causes);
    let gzip: Vec<_> = p
        .sources
        .iter()
        .filter(|(s, _)| s.ends_with("/gzip"))
        .map(|(s, d)| (s.as_str(), matches!(d, Description::Absent)))
        .collect();
    assert_eq!(
        gzip,
        [
            ("/usr/sbin/gzip", true),
            ("/usr/bin/gzip", true),
            ("/bin/gzip", false)
        ]
    );
    // Un directorio o un enlace roto con ese nombre se salta, como en `execvp`.
    t.mkdir_mode("usr/sbin/gzip", 0o755);
    symlink("nowhere", t.abs("usr/bin/gzip")).unwrap();
    let p = sources(&t);
    assert!(p.causes.is_empty(), "{:?}", p.causes);
    assert!(
        p.sources.iter().any(|(s, _)| s == "/bin/gzip"),
        "{:?}",
        p.sources
    );
    fs::remove_dir(t.abs("usr/sbin/gzip")).unwrap();
    fs::remove_file(t.abs("usr/bin/gzip")).unwrap();
    // Un gzip ejecutable en un directorio del PATH que `fsops` no acepta (escribible por el grupo)
    // es el que se ejecutaría: bloquea, no se salta.
    t.write("usr/sbin/gzip", b"ELF gzip", 0o755);
    fs::set_permissions(t.abs("usr/sbin"), fs::Permissions::from_mode(0o775)).unwrap();
    let p = sources(&t);
    fs::set_permissions(t.abs("usr/sbin"), fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        p.causes[0].code,
        Some(ErrorCode::Unsupported),
        "{:?}",
        p.causes
    );
    assert!(p.causes[0].message.contains("writable"), "{:?}", p.causes);
    fs::remove_file(t.abs("usr/sbin/gzip")).unwrap();
    // Sin permiso de ejecución no es el que se ejecuta.
    fs::set_permissions(t.abs("bin/gzip"), fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        sources(&t).causes[0].code,
        Some(ErrorCode::MissingDependency)
    );
    // Un directorio del PATH que lleva a otro sitio.
    fs::remove_dir_all(t.abs("bin")).unwrap();
    symlink("opt/bin", t.abs("bin")).unwrap();
    assert_eq!(sources(&t).causes[0].code, Some(ErrorCode::Unsupported));
    drop(root);
}

#[test]
fn sources_and_charmaps_are_followed_only_inside_their_directory() {
    let t = locales("locale-confined");
    let want = names(&["de_DE.UTF-8"]);
    let generate = |t: &TempRoot| {
        let obs = observe(&t.root(), &Fake(vec![]), &no_mounts());
        propose_generate(&obs, &t.root(), &want)
    };
    // Enlaces dentro de su directorio: se siguen y entra el fichero al que llevan.
    fs::rename(
        t.abs("usr/share/i18n/locales/i18n"),
        t.abs("usr/share/i18n/locales/i18n.real"),
    )
    .unwrap();
    symlink("i18n.real", t.abs("usr/share/i18n/locales/i18n")).unwrap();
    fs::rename(
        t.abs("usr/share/i18n/charmaps/UTF-8.gz"),
        t.abs("usr/share/i18n/charmaps/UTF-8.real.gz"),
    )
    .unwrap();
    symlink("UTF-8.real.gz", t.abs("usr/share/i18n/charmaps/UTF-8.gz")).unwrap();
    let p = generate(&t);
    assert!(p.causes.is_empty(), "{:?}", p.causes);
    let sources: Vec<&str> = p.sources.iter().map(|(s, _)| s.as_str()).collect();
    for expected in [
        "/usr/share/i18n/locales/i18n",
        "/usr/share/i18n/locales/i18n.real",
        "/usr/share/i18n/charmaps/UTF-8.gz",
        "/usr/share/i18n/charmaps/UTF-8.real.gz",
        "/usr/share/i18n/locales/i18n_ctype",
    ] {
        assert!(
            sources.contains(&expected),
            "falta {expected} en {sources:?}"
        );
    }
    // Fuera de su directorio: bloquea.
    fs::remove_file(t.abs("usr/share/i18n/charmaps/UTF-8.gz")).unwrap();
    symlink("/etc/locale.gen", t.abs("usr/share/i18n/charmaps/UTF-8.gz")).unwrap();
    assert_eq!(generate(&t).causes[0].code, Some(ErrorCode::Unsupported));
    fs::remove_file(t.abs("usr/share/i18n/charmaps/UTF-8.gz")).unwrap();
    symlink("UTF-8.real.gz", t.abs("usr/share/i18n/charmaps/UTF-8.gz")).unwrap();
    fs::remove_file(t.abs("usr/share/i18n/locales/i18n")).unwrap();
    symlink(
        "../../../../etc/locale.gen",
        t.abs("usr/share/i18n/locales/i18n"),
    )
    .unwrap();
    assert_eq!(generate(&t).causes[0].code, Some(ErrorCode::Unsupported));
}

/// `<prefix>0` copia `<prefix>1`… hasta `<prefix><n-1>`; `locale` copia `<prefix>0`.
fn chain(t: &TempRoot, locale: &str, prefix: &str, n: usize) {
    let dir = "usr/share/i18n/locales";
    let copy = |name: String| format!("LC_CTYPE\ncopy \"{name}\"\nEND LC_CTYPE\n").into_bytes();
    t.write(
        &format!("{dir}/{locale}"),
        &copy(format!("{prefix}0")),
        0o644,
    );
    for i in 0..n {
        let body = if i + 1 < n {
            copy(format!("{prefix}{}", i + 1))
        } else {
            b"LC_CTYPE\nEND LC_CTYPE\n".to_vec()
        };
        t.write(&format!("{dir}/{prefix}{i}"), &body, 0o644);
    }
}

#[test]
fn the_closure_limit_is_per_locale() {
    let t = locales("locale-closure");
    let root = t.root();
    // 41 ficheros por locale, 82 entre los dos: cada clausura cabe.
    chain(&t, "de_DE", "a", 40);
    chain(&t, "es_ES", "b", 40);
    let want = names(&["de_DE.UTF-8", "es_ES.UTF-8"]);
    let obs = observe(&root, &Fake(vec![]), &no_mounts());
    let p = propose_generate(&obs, &root, &want);
    assert!(p.causes.is_empty(), "{:?}", p.causes);
    // 66 en la de de_DE: bloquea.
    chain(&t, "de_DE", "a", 65);
    let p = propose_generate(&obs, &root, &want);
    assert_eq!(
        p.causes[0].code,
        Some(ErrorCode::Unsupported),
        "{:?}",
        p.causes
    );
    assert!(
        p.causes[0].message.contains("more than 64"),
        "{:?}",
        p.causes
    );
}

#[test]
fn what_cannot_be_read_or_used_blocks_and_is_never_an_empty_list() {
    let t = locales("locale-unusable");
    let root = t.root();
    let want = names(&["en_US.UTF-8"]);
    // `locale.gen` ilegible: el valor actual es desconocido, no `[]`.
    fs::set_permissions(t.abs("etc/locale.gen"), fs::Permissions::from_mode(0o000)).unwrap();
    let obs = observe(&root, &Fake(vec!["en_US.utf8"]), &no_mounts());
    fs::set_permissions(t.abs("etc/locale.gen"), fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(obs.present(&want), None);
    assert_eq!(obs.unreadable(Field::LocaleGenerate).len(), 1);
    assert!(!propose_generate(&obs, &root, &want).causes.is_empty());
    assert!(
        !propose_default(&obs, &root, "en_US.UTF-8", &[])
            .causes
            .is_empty()
    );

    // Un archivo que es un enlace no es un archivo sin locales.
    fs::rename(
        t.abs("usr/lib/locale/locale-archive"),
        t.abs("usr/lib/locale/other"),
    )
    .unwrap();
    symlink("other", t.abs("usr/lib/locale/locale-archive")).unwrap();
    let obs = observe(&root, &Fake(vec!["en_US.utf8"]), &no_mounts());
    assert_eq!(obs.present(&want), None);
    let p = propose_generate(&obs, &root, &names(&["de_DE.UTF-8"]));
    assert_eq!(
        p.causes[0].code,
        Some(ErrorCode::Unsupported),
        "{:?}",
        p.causes
    );
    assert!(p.effects.is_empty());
    let p = propose_default(&obs, &root, "C.UTF-8", &[]);
    assert_eq!(
        p.causes[0].code,
        Some(ErrorCode::Unsupported),
        "{:?}",
        p.causes
    );
}

#[test]
fn supported_rules_each_name_and_its_absence_is_a_missing_dependency() {
    let t = locales("locale-supported");
    let root = t.root();
    // Un `SUPPORTED` sin filas rechaza cada nombre.
    t.write("usr/share/i18n/SUPPORTED", b"\n", 0o644);
    let obs = observe(&root, &Fake(vec![]), &no_mounts());
    let p = propose_generate(&obs, &root, &names(&["en_US.UTF-8", "de_DE.UTF-8"]));
    let codes: Vec<_> = p.causes.iter().map(|c| c.code).collect();
    assert_eq!(codes, [Some(ErrorCode::InvalidRecipe); 2]);
    // Sin `/usr/share/i18n` (sin el paquete locales): dependencia, en los dos campos.
    fs::remove_dir_all(t.abs("usr/share/i18n")).unwrap();
    let obs = observe(&root, &Fake(vec![]), &no_mounts());
    for causes in [
        propose_generate(&obs, &root, &names(&["en_US.UTF-8"])).causes,
        propose_default(&obs, &root, "C.UTF-8", &[]).causes,
    ] {
        let codes: Vec<_> = causes.iter().map(|c| c.code).collect();
        assert_eq!(codes, [Some(ErrorCode::MissingDependency)], "{causes:?}");
    }
}

#[test]
fn the_default_is_written_where_the_rule_says_and_must_be_generated() {
    let t = locales("locale-default");
    let root = t.root();
    let obs = observe(&root, &Fake(vec!["en_US.utf8"]), &no_mounts());
    assert_eq!(
        obs.current_default().value,
        Some(Value::Text("en_US.UTF-8".into()))
    );
    let p = propose_default(&obs, &root, "de_DE.UTF-8", &names(&["de_DE.UTF-8"]));
    assert!(p.causes.is_empty(), "{:?}", p.causes);
    assert_eq!(p.effects[0].object, LOCALE_CONF);
    assert_eq!(
        p.effects[0].content.as_deref(),
        Some(&b"LANG=de_DE.UTF-8\nLC_TIME=en_GB.UTF-8\n"[..])
    );
    assert!(
        propose_default(&obs, &root, "en_US.UTF-8", &[])
            .effects
            .is_empty()
    );
    assert!(
        propose_default(&obs, &root, "C.UTF-8", &[])
            .causes
            .is_empty()
    );
    let p = propose_default(&obs, &root, "de_DE.UTF-8", &[]);
    assert_eq!(
        p.causes[0].code,
        Some(ErrorCode::InvalidRecipe),
        "no generado"
    );
    // Compilado pero comentado en `locale.gen`: `locale-gen` lo quitaría, no está generado.
    let obs = observe(&root, &Fake(vec!["en_US.utf8", "de_DE.utf8"]), &no_mounts());
    let p = propose_default(&obs, &root, "de_DE.UTF-8", &[]);
    assert_eq!(
        p.causes[0].code,
        Some(ErrorCode::InvalidRecipe),
        "compilado sin estar activo"
    );

    t.write("usr/bin/systemd-tmpfiles", b"ELF", 0o755);
    std::fs::remove_file(t.abs("etc/default/locale")).unwrap();
    t.write("etc/default/locale", b"LANG=en_US.UTF-8\n", 0o644);
    let obs = observe(&root, &Fake(vec!["en_US.utf8"]), &no_mounts());
    let p = propose_default(&obs, &root, "C.UTF-8", &[]);
    assert_eq!(p.causes[0].code, Some(ErrorCode::Unsupported));
    assert!(p.effects.is_empty());
}

/// El nombre legible de una fuente (D12): `language` y `territory` del bloque
/// `LC_IDENTIFICATION`, con las reglas de líneas lógicas de glibc; nada fuera del bloque, ni con
/// nombres simbólicos, ni si el bloque solo copia otro.
#[test]
fn the_readable_name_comes_from_lc_identification() {
    let both = |l: &str, t: &str| (Some(l.to_owned()), Some(t.to_owned()));
    assert_eq!(
        identification(
            "comment_char %\nescape_char /\n% language \"Nope\"\nLC_IDENTIFICATION\ntitle \"x\"\n\
             language   \"German\"\nterritory  \"Ger/\nmany\"\nEND LC_IDENTIFICATION\n\
             LC_CTYPE\nlanguage \"Late\"\nEND LC_CTYPE\n"
        ),
        both("German", "Germany")
    );
    assert_eq!(
        identification(
            "language \"Outside\"\nLC_IDENTIFICATION\ncopy \"de_DE\"\nEND LC_IDENTIFICATION\n"
        ),
        (None, None)
    );
    assert_eq!(
        identification(
            "LC_IDENTIFICATION\nlanguage \"<U0047>erman\"\nterritory \"\"\nEND LC_IDENTIFICATION\n"
        ),
        (None, None)
    );
}

/// El catálogo de locales (D12 y D13): los de `SUPPORTED` en su orden, sin repetidos ni nombres
/// que la receta no admite, con el nombre de su fuente si se puede leer. Sin `SUPPORTED`, `None`.
#[test]
fn the_catalog_lists_supported_locales_with_their_readable_names() {
    let t = locales("locale-catalog");
    t.write(
        "usr/share/i18n/SUPPORTED",
        b"de_DE.UTF-8 UTF-8\nde_DE ISO-8859-1\nsr_RS@latin UTF-8\nnot-a-locale UTF-8\n\
          de_DE.UTF-8 UTF-8\n\nes_ES.UTF-8 UTF-8\n",
        0o644,
    );
    t.write(
        "usr/share/i18n/locales/de_DE",
        b"LC_IDENTIFICATION\nlanguage \"German\"\nterritory \"Germany\"\nEND LC_IDENTIFICATION\n",
        0o644,
    );
    let named = |name: &str, language: Option<&str>, territory: Option<&str>| Named {
        name: name.to_owned(),
        language: language.map(str::to_owned),
        territory: territory.map(str::to_owned),
    };
    assert_eq!(
        catalog(&t.root()).unwrap(),
        Some(vec![
            named("de_DE.UTF-8", Some("German"), Some("Germany")),
            named("de_DE", Some("German"), Some("Germany")),
            // Sin fuente, solo el identificador.
            named("sr_RS@latin", None, None),
            // Su fuente solo copia otra.
            named("es_ES.UTF-8", None, None),
        ])
    );
    fs::remove_file(t.abs("usr/share/i18n/SUPPORTED")).unwrap();
    assert_eq!(catalog(&t.root()).unwrap(), None);
}
