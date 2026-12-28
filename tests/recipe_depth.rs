//! Caso R18 de la prueba DA-05: anidamiento por encima de donde el parser de yaml-rust2 sin cota
//! desborda la pila y aborta el proceso. La guarda de `model::recipe` debe rechazarlo como receta
//! inválida antes de llegar al parser. Va en su propio binario de test: si la guarda fallara, el
//! aborto no ocultaría los demás tests.

use debtune::model::ErrorCode;
use debtune::model::recipe::{MAX_BYTES, parse};

const HEAD: &str = "schema_version: 1\nsystem:\n  hostname:\n";

/// `compact` = `- - - x`; `map` = mapas anidados por sangría de 1 columna; `seqmap` = secuencia a
/// la misma sangría que su clave (`k:\n- k:\n  - k:`). Mismas formas que `corpus::nested` de la
/// prueba.
fn nested(shape: &str, levels: usize) -> String {
    let mut src = String::from(HEAD);
    let mut line = |indent: usize, text: &str| {
        src.push_str(&" ".repeat(indent));
        src.push_str(text);
    };
    match shape {
        "compact" => line(4, &format!("{}x\n", "- ".repeat(levels))),
        "map" => {
            (0..levels).for_each(|i| line(4 + i, "k:\n"));
            line(4 + levels, "x\n");
        }
        "seqmap" => {
            (0..levels / 2).for_each(|i| line(4 + 2 * i, "- k:\n"));
            line(4 + levels, "- x\n");
        }
        other => panic!("forma desconocida {other}"),
    }
    src
}

#[test]
fn the_r18_inputs_of_the_spike_are_rejected() {
    // Las entradas de la prueba DA-05. Con sangría, 3000 y 6000 niveles ocupan varios MB: ahora
    // las rechaza antes la cota de tamaño (`MAX_BYTES`). El contrato de R18 es el mismo: receta
    // inválida, sin abortar.
    let cases = [
        ("R18a bloque compacto", nested("compact", 10_000)),
        ("R18c mapas por sangría", nested("map", 3_000)),
        ("R18d secuencia bajo clave", nested("seqmap", 6_000)),
    ];
    for (id, src) in cases {
        let err = parse(src.as_bytes()).expect_err(id);
        assert_eq!(err.code, ErrorCode::InvalidRecipe, "{id}: {err}");
    }
}

#[test]
fn deep_block_nesting_within_the_size_bound_is_rejected_by_the_guard() {
    // Las tres formas en bloque, por encima de la guarda (64) y por debajo de `MAX_BYTES`.
    let cases = [
        ("bloque compacto", nested("compact", 10_000)),
        ("mapas por sangría", nested("map", 1_400)),
        ("secuencia bajo clave", nested("seqmap", 1_800)),
    ];
    for (id, src) in cases {
        assert!(src.len() <= MAX_BYTES, "{id}: {} bytes", src.len());
        let err = parse(src.as_bytes()).expect_err(id);
        assert_eq!(err.code, ErrorCode::InvalidRecipe, "{id}: {err}");
        assert!(err.message.contains("nesting deeper than"), "{id}: {err}");
    }
}

#[test]
fn deep_flow_nesting_is_rejected() {
    // En flujo, el scanner de yaml-rust2 0.10.1 no entrega un token mientras pueda ser una clave
    // implícita (`fetch_more_tokens`), y su nivel de flujo corta con «recursion limit exceeded»
    // (`increase_flow_level`, `checked_add`; observado tras 256 `[`) antes de que la guarda vea 64.
    // El contrato de R18 es el mismo: receta inválida, sin abortar.
    let src = format!(
        "schema_version: 1\nsystem:\n  hostname: {}{}\n",
        "[".repeat(10_000),
        "]".repeat(10_000)
    );
    let err = parse(src.as_bytes()).expect_err("R18b flujo");
    assert_eq!(err.code, ErrorCode::InvalidRecipe, "{err}");
}
