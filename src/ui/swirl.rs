//! Espiral Debian en braille (DA-14). `swirl.txt` lo genera `tools/swirl/make-swirl.py` a partir
//! del logo oficial; su procedencia y su licencia (CC BY-SA 3.0, derivado del Debian Open Use
//! Logo) están en su cabecera y en `tools/swirl/README.md`. La atribución se muestra en Help/About.

const ASSET: &str = include_str!("swirl.txt");

/// Filas y columnas del dibujo.
pub const ROWS: u16 = 7;
pub const COLS: u16 = 13;

/// Filas del dibujo, sin la cabecera de licencia (líneas que empiezan por `#`).
pub fn lines() -> impl Iterator<Item = &'static str> {
    ASSET.lines().filter(|line| !line.starts_with('#'))
}
