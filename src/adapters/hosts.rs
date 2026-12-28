//! La línea `127.0.1.1` de `/etc/hosts` (plan de P2, §2.2; decisión D3 del usuario).
//!
//! Se edita la primera y única línea cuya dirección es `127.0.1.1`; lo que sigue a `#` es
//! comentario y no se toca, ni los separadores ni ninguna otra línea, que quedan byte a byte:
//! - cada nombre igual a uno anterior pasa a ser el nuevo, y cada `anterior.dominio`,
//!   `nuevo.dominio`; los demás (alias ajenos) se quedan en su sitio;
//! - si después no está el nombre nuevo, se añade como último nombre antes del comentario;
//! - sin esa línea, se añade `127.0.1.1<TAB>nuevo` tras la de `127.0.0.1`, o al final;
//! - con más de una, no se edita: `UNSUPPORTED`.

/// Dos o más líneas `127.0.1.1` (números de línea desde 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeveralLines(pub Vec<usize>);

const LOOPBACK_NAME: &[u8] = b"127.0.1.1";
const LOOPBACK: &[u8] = b"127.0.0.1";

/// Separadores de nombres; el fin de línea también, porque cada línea lo lleva incluido.
fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

/// Posiciones (inicio, fin) de los tokens de `line` antes de su comentario.
fn tokens(line: &[u8]) -> Vec<(usize, usize)> {
    let content = line
        .iter()
        .position(|b| *b == b'#')
        .map_or(line, |end| &line[..end]);
    let mut out = Vec::new();
    let mut i = 0;
    while i < content.len() {
        if is_space(content[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < content.len() && !is_space(content[i]) {
            i += 1;
        }
        out.push((start, i));
    }
    out
}

/// Las líneas de `bytes` con su fin de línea incluido (la última puede no tenerlo).
fn lines(bytes: &[u8]) -> Vec<&[u8]> {
    bytes.split_inclusive(|b| *b == b'\n').collect()
}

fn first_token<'a>(line: &'a [u8], toks: &[(usize, usize)]) -> Option<&'a [u8]> {
    toks.first().map(|&(s, e)| &line[s..e])
}

/// Si `name` es un nombre anterior, o `anterior.dominio`, su sustituto con `new`.
fn renamed(name: &[u8], old: &[&str], new: &str) -> Option<Vec<u8>> {
    old.iter().find_map(|o| {
        let o = o.as_bytes();
        if name.eq_ignore_ascii_case(o) {
            Some(new.as_bytes().to_vec())
        } else if name.len() > o.len()
            && name[..o.len()].eq_ignore_ascii_case(o)
            && name[o.len()] == b'.'
        {
            let mut v = new.as_bytes().to_vec();
            v.extend_from_slice(&name[o.len()..]);
            Some(v)
        } else {
            None
        }
    })
}

/// La línea `127.0.1.1` editada.
fn edit_line(line: &[u8], toks: &[(usize, usize)], old: &[&str], new: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(line.len() + new.len() + 1);
    let mut last = 0;
    let mut has_new = false;
    for (i, &(s, e)) in toks.iter().enumerate() {
        out.extend_from_slice(&line[last..s]);
        let name = &line[s..e];
        let replaced = if i == 0 {
            None
        } else {
            renamed(name, old, new)
        };
        let written = replaced.as_deref().unwrap_or(name);
        has_new |= i > 0 && written == new.as_bytes();
        out.extend_from_slice(written);
        last = e;
    }
    if !has_new {
        out.push(b' ');
        out.extend_from_slice(new.as_bytes());
    }
    out.extend_from_slice(&line[last..]);
    out
}

/// `/etc/hosts` con la línea `127.0.1.1` de `new`, sustituyendo los nombres de `old` (el nombre
/// persistido y el efectivo anteriores). Devuelve los mismos bytes si ya está bien.
pub fn with_hostname(bytes: &[u8], old: &[&str], new: &str) -> Result<Vec<u8>, SeveralLines> {
    let all = lines(bytes);
    let matching: Vec<usize> = all
        .iter()
        .enumerate()
        .filter(|(_, l)| first_token(l, &tokens(l)) == Some(LOOPBACK_NAME))
        .map(|(i, _)| i)
        .collect();
    if matching.len() > 1 {
        return Err(SeveralLines(matching.iter().map(|i| i + 1).collect()));
    }
    let mut out = Vec::with_capacity(bytes.len() + new.len() + 12);
    if let Some(&at) = matching.first() {
        for (i, l) in all.iter().enumerate() {
            if i == at {
                out.extend_from_slice(&edit_line(l, &tokens(l), old, new));
            } else {
                out.extend_from_slice(l);
            }
        }
        return Ok(out);
    }
    let new_line = [LOOPBACK_NAME, b"\t", new.as_bytes(), b"\n"].concat();
    let after = all
        .iter()
        .position(|l| first_token(l, &tokens(l)) == Some(LOOPBACK));
    for (i, l) in all.iter().enumerate() {
        out.extend_from_slice(l);
        if Some(i) == after {
            if !l.ends_with(b"\n") {
                out.push(b'\n');
            }
            out.extend_from_slice(&new_line);
        }
    }
    if after.is_none() {
        if !out.is_empty() && !out.ends_with(b"\n") {
            out.push(b'\n');
        }
        out.extend_from_slice(&new_line);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{SeveralLines, with_hostname};

    fn edit(before: &str, old: &[&str], new: &str) -> String {
        String::from_utf8(with_hostname(before.as_bytes(), old, new).unwrap()).unwrap()
    }

    const HEAD: &str = "127.0.0.1\tlocalhost\n";
    const TAIL: &str = "\n# IPv6\n::1     localhost ip6-localhost ip6-loopback\n";

    #[test]
    fn the_short_name_and_its_domain_form_are_renamed_in_place() {
        let before = format!("{HEAD}127.0.1.1\told.example.com\told{TAIL}");
        let after = format!("{HEAD}127.0.1.1\tnew.example.com\tnew{TAIL}");
        assert_eq!(edit(&before, &["old"], "new"), after);
    }

    #[test]
    fn without_the_short_alias_it_is_added_as_the_last_name_before_the_comment() {
        assert_eq!(
            edit("127.0.1.1 old.example\n", &["old"], "new"),
            "127.0.1.1 new.example new\n"
        );
        assert_eq!(
            edit("127.0.1.1 old.example   # gateway\n", &["old"], "new"),
            "127.0.1.1 new.example new   # gateway\n"
        );
        assert_eq!(edit("127.0.1.1\n", &["old"], "new"), "127.0.1.1 new\n");
    }

    #[test]
    fn foreign_aliases_comments_and_separators_are_kept() {
        let before = "127.0.1.1  old  mail.local\told-printer  # old stays here\n";
        assert_eq!(
            edit(before, &["old"], "new"),
            "127.0.1.1  new  mail.local\told-printer  # old stays here\n"
        );
    }

    #[test]
    fn the_kernel_name_is_renamed_too_and_case_is_ignored() {
        assert_eq!(
            edit("127.0.1.1 OLD transient\n", &["old", "transient"], "new"),
            "127.0.1.1 new new\n"
        );
    }

    #[test]
    fn without_the_line_it_is_added_after_localhost_or_at_the_end() {
        assert_eq!(
            edit(&format!("{HEAD}{TAIL}"), &["old"], "new"),
            format!("{HEAD}127.0.1.1\tnew\n{TAIL}")
        );
        assert_eq!(
            edit("::1 localhost", &["old"], "new"),
            "::1 localhost\n127.0.1.1\tnew\n"
        );
        assert_eq!(edit("", &[], "new"), "127.0.1.1\tnew\n");
        assert_eq!(
            edit("127.0.0.1 localhost", &[], "new"),
            "127.0.0.1 localhost\n127.0.1.1\tnew\n"
        );
    }

    #[test]
    fn a_file_that_is_already_right_is_returned_unchanged() {
        let ok = format!("{HEAD}127.0.1.1\tnew.example\tnew # c{TAIL}");
        assert_eq!(edit(&ok, &["new"], "new"), ok);
        assert_eq!(edit(&ok, &["old"], "new"), ok);
    }

    #[test]
    fn a_commented_line_does_not_count_and_two_lines_are_refused() {
        assert_eq!(
            edit("#127.0.1.1 old\n127.0.0.1 localhost\n", &["old"], "new"),
            "#127.0.1.1 old\n127.0.0.1 localhost\n127.0.1.1\tnew\n"
        );
        let two = "127.0.1.1 a\n127.0.0.1 localhost\n  127.0.1.1 b\n";
        assert_eq!(
            with_hostname(two.as_bytes(), &["a"], "new"),
            Err(SeveralLines(vec![1, 3]))
        );
    }

    #[test]
    fn bytes_outside_the_edited_line_are_kept_even_if_not_utf8() {
        let before = b"\xff\xfe raw\n127.0.1.1 old\n\x80 tail".to_vec();
        let after = with_hostname(&before, &["old"], "new").unwrap();
        assert_eq!(after, b"\xff\xfe raw\n127.0.1.1 new\n\x80 tail".to_vec());
    }
}
