//! Corpus de la prueba de la capa YAML (DA-05) contra el parser de
//! producto: mismos fixtures y mismos resultados exigidos. Los casos de anidamiento profundo (R18)
//! van en `tests/recipe_depth.rs`, en su propio binario de test.

use serde::Deserialize;

use super::{Locale, Recipe, RecipeError, System, parse, present, render, yaml};
use crate::model::ErrorCode;

/// Struct de prueba para la resolución de escalares (casos S1–S6), sin `schema_version`.
#[derive(Debug, Deserialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
struct Probe {
    #[serde(default, deserialize_with = "present")]
    texto: Option<String>,
    #[serde(default, deserialize_with = "present")]
    flag: Option<bool>,
    #[serde(default, deserialize_with = "present")]
    numero: Option<u32>,
}

fn parse_probe(src: &str) -> Result<Probe, RecipeError> {
    yaml::load(src)?.deserialize()
}

enum Expect {
    Recipe(Recipe),
    Probe(Probe),
    /// Rechaza con este código; `line`, `path` y `contains` se exigen cuando se indican.
    Reject {
        code: ErrorCode,
        line: Option<usize>,
        path: Option<&'static str>,
        contains: &'static [&'static str],
    },
}

struct Case {
    id: String,
    src: String,
    expect: Expect,
}

const V1: &str = "# Receta v1 de prueba
schema_version: 1
system:
  hostname: bd-gateway   # nombre del equipo
  timezone: Europe/Madrid

  locale:
    default: \"en_US.UTF-8\"
    generate:
      - en_US.UTF-8
      - 'es_ES.UTF-8'
";

fn v1_recipe() -> Recipe {
    Recipe {
        schema_version: 1,
        system: Some(System {
            hostname: Some("bd-gateway".to_owned()),
            timezone: Some("Europe/Madrid".to_owned()),
            locale: Some(Locale {
                default: Some("en_US.UTF-8".to_owned()),
                generate: Some(vec!["en_US.UTF-8".to_owned(), "es_ES.UTF-8".to_owned()]),
            }),
        }),
        network: None,
    }
}

fn case(id: &str, src: &str, expect: Expect) -> Case {
    Case {
        id: id.to_owned(),
        src: src.to_owned(),
        expect,
    }
}

fn reject(line: Option<usize>) -> Expect {
    Expect::Reject {
        code: ErrorCode::InvalidRecipe,
        line,
        path: None,
        contains: &[],
    }
}

fn probe_text(text: &str) -> Expect {
    Expect::Probe(Probe {
        texto: Some(text.to_owned()),
        ..Probe::default()
    })
}

const H: &str = "schema_version: 1\nsystem:\n";

fn cases() -> Vec<Case> {
    let mut c = vec![
        case("V1", V1, Expect::Recipe(v1_recipe())),
        case(
            "V2",
            "schema_version: 1\n",
            Expect::Recipe(Recipe {
                schema_version: 1,
                system: None,
                network: None,
            }),
        ),
        case(
            "V3",
            &format!("{H}  hostname: bd-gateway\n"),
            Expect::Recipe(Recipe {
                schema_version: 1,
                system: Some(System {
                    hostname: Some("bd-gateway".into()),
                    timezone: None,
                    locale: None,
                }),
                network: None,
            }),
        ),
        // Indicadores dentro de un comentario o de una cadena no son anidamiento.
        case(
            "V4 comentario",
            &format!("# {}\n{V1}", "- ".repeat(200)),
            Expect::Recipe(v1_recipe()),
        ),
        case(
            "R1",
            &format!("{H}  hostname: &h bd-gateway\n"),
            reject(Some(3)),
        ),
        case(
            "R2",
            &format!("{H}  timezone: &t Europe/Madrid\n  hostname: *t\n"),
            reject(None),
        ),
        case(
            "R3",
            "schema_version: 1\nbase: &base\n  hostname: bd-gateway\nsystem:\n  <<: *base\n",
            reject(None),
        ),
        case(
            "R4",
            &format!("{H}  <<: {{hostname: bd-gateway}}\n"),
            Expect::Reject {
                code: ErrorCode::InvalidRecipe,
                line: None,
                path: None,
                contains: &["merge"],
            },
        ),
        case(
            "R5",
            &format!("{H}  hostname: !include x\n"),
            reject(Some(3)),
        ),
        case(
            "R6",
            &format!("{H}  hostname: !!str bd-gateway\n"),
            reject(Some(3)),
        ),
        case(
            "R7",
            &format!("{H}  hostname: a\n  hostname: a\n"),
            reject(Some(4)),
        ),
        case(
            "R8",
            &format!("{H}  hostname: a\n  hostname: b\n"),
            reject(Some(4)),
        ),
        case(
            "R9",
            &format!("{H}  hostname: a\nsystem:\n  timezone: UTC\n"),
            reject(Some(4)),
        ),
        case("R10a", &format!("{H}  hostname: null\n"), reject(Some(3))),
        case("R10b", &format!("{H}  hostname: ~\n"), reject(Some(3))),
        case("R10c", &format!("{H}  hostname:\n"), reject(Some(3))),
        case("R11a", "schema_version: 1\nsystem: null\n", reject(None)),
        case("R11b", &format!("{H}  locale: ~\n"), reject(None)),
        case(
            "R12",
            &format!("{H}  locale:\n    generate: [en_US.UTF-8, null]\n"),
            reject(Some(4)),
        ),
        case(
            "R13",
            &format!("{H}  hostnme: x\n"),
            Expect::Reject {
                code: ErrorCode::InvalidRecipe,
                line: Some(3),
                path: Some("system.hostnme"),
                contains: &["hostname", "timezone"],
            },
        ),
        case(
            "R14",
            "schema_version: 2\nsystem:\n  hostname: x\nnetwork_v2: {}\n",
            Expect::Reject {
                code: ErrorCode::UnsupportedSchemaVersion,
                line: None,
                path: None,
                contains: &[],
            },
        ),
        case("R15a", "system:\n  hostname: x\n", reject(None)),
        case("R15b", "schema_version: \"1\"\n", reject(None)),
        case("R15c", "schema_version: 1.0\n", reject(None)),
        case(
            "R16",
            "---\nschema_version: 1\n---\nschema_version: 1\n",
            reject(None),
        ),
        case("R17", &format!("{H}  ? [a, b]\n  : x\n"), reject(None)),
        case("E1a", "", reject(None)),
        case("E1b", "# solo comentarios\n", reject(None)),
    ];
    for v in ["no", "yes", "on", "off", "y"] {
        c.push(case(
            &format!("S1 {v}"),
            &format!("texto: {v}\n"),
            probe_text(v),
        ));
    }
    for v in ["0755", "0o755", "1e3", "true", "12"] {
        c.push(case(
            &format!("S2 {v}"),
            &format!("texto: {v}\n"),
            reject(Some(1)),
        ));
    }
    let quoted = "- ".repeat(200);
    c.push(case(
        "V5 cadena",
        &format!("texto: '{quoted}'\n"),
        probe_text(&quoted),
    ));
    c.push(case("S3 \"0755\"", "texto: \"0755\"\n", probe_text("0755")));
    c.push(case("S3 '1e3'", "texto: '1e3'\n", probe_text("1e3")));
    c.push(case(
        "S4 True",
        "flag: True\n",
        Expect::Probe(Probe {
            flag: Some(true),
            ..Probe::default()
        }),
    ));
    c.push(case(
        "S4 FALSE",
        "flag: FALSE\n",
        Expect::Probe(Probe {
            flag: Some(false),
            ..Probe::default()
        }),
    ));
    for v in ["yes", "no", "on", "\"true\""] {
        c.push(case(
            &format!("S5 {v}"),
            &format!("flag: {v}\n"),
            reject(Some(1)),
        ));
    }
    c.push(case(
        "S6 0o14",
        "numero: 0o14\n",
        Expect::Probe(Probe {
            numero: Some(12),
            ..Probe::default()
        }),
    ));
    c
}

/// `None` si el caso pasa; si no, la descripción del fallo.
fn check(case: &Case) -> Option<String> {
    let probe = case.id.starts_with('S');
    match &case.expect {
        Expect::Recipe(want) => match parse(case.src.as_bytes()) {
            Ok(got) if got == *want => None,
            other => Some(format!("{other:?}")),
        },
        Expect::Probe(want) => match parse_probe(&case.src) {
            Ok(got) if got == *want => None,
            other => Some(format!("{other:?}")),
        },
        Expect::Reject {
            code,
            line,
            path,
            contains,
        } => {
            let result = if probe {
                parse_probe(&case.src).map(|p| format!("{p:?}"))
            } else {
                parse(case.src.as_bytes()).map(|r| format!("{r:?}"))
            };
            match result {
                Ok(value) => Some(format!("ACEPTADO: {value}")),
                Err(err) => {
                    let message = err.message.to_lowercase();
                    let pass = err.code == *code
                        && line.is_none_or(|l| err.line == Some(l))
                        && path.is_none_or(|p| err.path.as_deref() == Some(p))
                        && contains.iter().all(|s| message.contains(s));
                    (!pass).then(|| err.to_string())
                }
            }
        }
    }
}

#[test]
fn corpus_of_the_da05_spike_passes() {
    let cases = cases();
    // 28 casos de receta y 20 de escalares: los 52 de DA-05 menos los 4 de anidamiento (R18).
    assert_eq!(cases.len(), 48);
    let failures: Vec<String> = cases
        .iter()
        .filter_map(|c| check(c).map(|detail| format!("{}: {detail}", c.id)))
        .collect();
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn error_positions_are_one_based() {
    // R9: la segunda `system` está en la línea 4, columna 1.
    let err = parse(format!("{H}  hostname: a\nsystem:\n  timezone: UTC\n").as_bytes())
        .expect_err("clave duplicada");
    assert_eq!((err.line, err.column), (Some(4), Some(1)));
    assert_eq!(err.path.as_deref(), Some("system"));
}

#[test]
fn null_message_says_how_to_leave_a_field_unmanaged() {
    let err = parse(format!("{H}  timezone: ~\n").as_bytes()).expect_err("null");
    assert_eq!(err.path.as_deref(), Some("system.timezone"));
    assert!(err.message.contains("omit the field"), "{}", err.message);
}

#[test]
fn oversized_and_non_utf8_input_is_an_invalid_recipe() {
    let big = vec![b'#'; super::MAX_BYTES + 1];
    let err = parse(&big).expect_err("demasiado grande");
    assert_eq!(err.code, ErrorCode::InvalidRecipe);
    assert!(err.message.contains("larger than"), "{}", err.message);

    let err = parse(b"schema_version: 1\nsystem:\n  hostname: \xff\n").expect_err("no UTF-8");
    assert_eq!(err.code, ErrorCode::InvalidRecipe);
    assert!(err.message.contains("UTF-8"), "{}", err.message);
}

#[test]
fn a_recipe_of_exactly_max_bytes_is_read() {
    let head = "schema_version: 1\n#";
    let mut src = head.as_bytes().to_vec();
    src.resize(super::MAX_BYTES, b'x');
    assert_eq!(
        parse(&src),
        Ok(Recipe {
            schema_version: 1,
            system: None,
            network: None,
        })
    );
}

#[test]
fn structs_are_only_read_from_mappings() {
    // El derive de serde aceptaría estas secuencias como campos posicionales.
    let cases = [
        ("system", 2, "schema_version: 1\nsystem: [host, UTC, {}]\n"),
        (
            "system.locale",
            3,
            "schema_version: 1\nsystem:\n  locale: [en_US.UTF-8, [en_US.UTF-8]]\n",
        ),
    ];
    for (path, line, src) in cases {
        let err = parse(src.as_bytes()).expect_err(src);
        assert_eq!(err.code, ErrorCode::InvalidRecipe, "{err}");
        assert_eq!(err.path.as_deref(), Some(path), "{err}");
        assert_eq!(err.line, Some(line), "{err}");
        assert!(err.message.contains("invalid type: sequence"), "{err}");
    }
}

#[test]
fn a_key_with_dots_is_not_a_nested_path() {
    // `system.hostname` como clave raíz no comparte posición con el campo anidado.
    let src = format!("{H}  hostname: null\nsystem.hostname: x\n");
    let err = parse(src.as_bytes()).expect_err("null");
    assert_eq!(err.path.as_deref(), Some("system.hostname"));
    assert_eq!((err.line, err.column), (Some(3), Some(3)), "{err}");
}

#[test]
fn invalid_values_carry_the_path_and_position_of_their_field() {
    // Como los errores de tipo y de `null`: un campo escalar señala su clave; un elemento de una
    // lista, el propio elemento.
    let cases = [
        (
            "system.hostname",
            3,
            3,
            format!("{H}  hostname: gw.example.com\n"),
        ),
        (
            "system.timezone",
            3,
            3,
            format!("{H}  timezone: ../etc/passwd\n"),
        ),
        (
            "system.locale.default",
            4,
            5,
            format!("{H}  locale:\n    default: english\n"),
        ),
        (
            "system.locale.generate[1]",
            4,
            29,
            format!("{H}  locale:\n    generate: [en_US.UTF-8, en_US.UTF 8]\n"),
        ),
    ];
    for (path, line, column, src) in cases {
        let err = parse(src.as_bytes()).expect_err(&src);
        assert_eq!(err.code, ErrorCode::InvalidRecipe, "{err}");
        assert_eq!(err.path.as_deref(), Some(path), "{err}");
        assert_eq!((err.line, err.column), (Some(line), Some(column)), "{err}");
        assert!(err.message.contains(" is not "), "{err}");
    }
}

#[test]
fn a_long_invalid_value_is_not_repeated_in_the_message() {
    let long = "A".repeat(100);
    let err = parse(format!("{H}  hostname: {long}\n").as_bytes()).expect_err("mayúsculas");
    assert!(!err.message.contains(&long), "{err}");
    assert!(
        err.message.starts_with("the value is not a hostname"),
        "{err}"
    );
}

/// `render` da un texto que `parse` lee como la misma receta (plan de P2, §2.11), también con
/// valores que sin comillas serían otro tipo (`null`, `true`) y con mapas sin campos.
#[test]
fn a_rendered_recipe_reads_back_as_itself() {
    for text in [
        "schema_version: 1\n",
        "schema_version: 1\nsystem: {}\n",
        "schema_version: 1\nsystem:\n  hostname: \"null\"\n  timezone: Etc/UTC\n",
        "schema_version: 1\nsystem:\n  hostname: \"true\"\n  locale: {}\n",
        "schema_version: 1\nsystem:\n  locale:\n    default: de_DE.UTF-8\n    generate: [en_US.UTF-8, \
         de_DE.UTF-8]\n",
        "schema_version: 1\nsystem:\n  locale:\n    generate: [sr_RS@latin]\n",
        // Con `network` (plan de P3, §2.11): la sección que arma `app` con las ediciones de la TUI.
        include_str!("../../../tests/fixtures/recipes/network-c2.yaml"),
        "schema_version: 1\nnetwork: {}\n",
        "schema_version: 1\nsystem:\n  locale: {}\nnetwork:\n  backend: NetworkManager\n",
        "schema_version: 1\nnetwork:\n  interfaces:\n    - id: wan\n      \
         match: { name: \"e#0\" }\n      backend: systemd-networkd\n      ipv4:\n        \
         method: dhcp\n        dhcp: {}\n      dns:\n        method: inherit\n        \
         search: [example.org, lab.example.org]\n",
        "schema_version: 1\nnetwork:\n  interfaces:\n    - id: lan\n      \
         match: { name: lan0 }\n      ipv4:\n        method: dhcp\n        \
         dhcp: { accept_default_route: false, use_dns: true }\n      routes:\n        \
         - destination: 10.0.0.0/8\n          via: 192.0.2.1\n",
    ] {
        let recipe = parse(text.as_bytes()).unwrap_or_else(|e| panic!("{text}: {e}"));
        let rendered = render(&recipe);
        let again = parse(rendered.as_bytes()).unwrap_or_else(|e| panic!("{rendered}: {e}"));
        assert_eq!(again, recipe, "{rendered}");
    }
}
