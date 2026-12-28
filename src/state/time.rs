//! Fecha y hora UTC sin dependencias nuevas (plan de P2, §2.1): de segundos desde 1970 a fecha
//! civil con el algoritmo `civil_from_days` de Howard Hinnant, válido para todo el calendario
//! gregoriano proléptico.

/// Segundos por día.
const DAY: i64 = 86_400;

/// Fecha civil y hora de un instante UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Utc {
    pub(super) year: i64,
    pub(super) month: u32,
    pub(super) day: u32,
    pub(super) hour: u32,
    pub(super) minute: u32,
    pub(super) second: u32,
}

pub(super) fn utc(secs: i64) -> Utc {
    let days = secs.div_euclid(DAY);
    let rest = secs.rem_euclid(DAY);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097); // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11], desde marzo
    let day = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let month = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = yoe + era * 400 + i64::from(month <= 2);
    // Todos los valores están acotados por los comentarios de arriba, así que caben en u32.
    let small = |v: i64| u32::try_from(v).unwrap_or(0);
    Utc {
        year,
        month: small(month),
        day: small(day),
        hour: small(rest / 3_600),
        minute: small(rest % 3_600 / 60),
        second: small(rest % 60),
    }
}

/// Días desde 1970-01-01 de una fecha civil (`days_from_civil`, el inverso de `utc`).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let (m, d) = (i64::from(month), i64::from(day));
    let y = if m <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400); // [0, 399]
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era * 146_097 + doe - 719_468
}

/// Segundos de una marca `20261105T093012Z`; `None` si no lo es o si la fecha no existe.
pub(super) fn parse_compact(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 16 || b[8] != b'T' || b[15] != b'Z' {
        return None;
    }
    let num = |from: usize, to: usize| s.get(from..to)?.parse::<u32>().ok();
    let (year, month, day) = (num(0, 4)?, num(4, 6)?, num(6, 8)?);
    let (hour, minute, second) = (num(9, 11)?, num(11, 13)?, num(13, 15)?);
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let secs = days_from_civil(i64::from(year), month, day) * DAY
        + i64::from(hour * 3_600 + minute * 60 + second);
    // Una fecha que no existe (el 31 de febrero) no vuelve a dar la misma marca.
    (compact(secs) == s).then_some(secs)
}

/// `20261105T093012Z`: la marca de `transaction_id` (DA-03).
pub(super) fn compact(secs: i64) -> String {
    let t = utc(secs);
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        t.year, t.month, t.day, t.hour, t.minute, t.second
    )
}

/// `2026-11-05T09:30:12Z`: la hora del historial de una transacción.
pub(crate) fn rfc3339(secs: i64) -> String {
    let t = utc(secs);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        t.year, t.month, t.day, t.hour, t.minute, t.second
    )
}

/// Segundos de una fecha de un `Release` de APT (`Date`, `Valid-Until`): RFC 2822 en UTC, como
/// la escribe APT, `Wed, 09 Dec 2026 03:17:19 UTC` (el día de la semana y la zona `UTC`, `GMT`,
/// `Z` o `+0000`). `None` si no lo es o la fecha no existe.
pub(crate) fn parse_release_date(s: &str) -> Option<i64> {
    let s = s.trim();
    let s = s.split_once(", ").map_or(s, |(_, rest)| rest);
    let mut f = s.split_whitespace();
    let (day, month, year, clock, zone) = (f.next()?, f.next()?, f.next()?, f.next()?, f.next()?);
    if f.next().is_some() || !matches!(zone, "UTC" | "GMT" | "Z" | "+0000") {
        return None;
    }
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let month = u32::try_from(MONTHS.iter().position(|m| *m == month)? + 1).ok()?;
    let day: u32 = day.parse().ok()?;
    // Acotado como en `parse_compact`: un año desmesurado desbordaría el cálculo.
    let year: i64 = year.parse().ok().filter(|y| (1..=9999).contains(y))?;
    let mut hms = clock.split(':').map(|v| v.parse::<u32>().ok());
    let (hour, minute, second) = (hms.next()??, hms.next()??, hms.next()??);
    if hms.next().is_some() || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let secs = days_from_civil(year, month, day) * DAY
        + i64::from(hour * 3_600 + minute * 60 + second.min(59));
    // Una fecha que no existe (el 31 de febrero) no vuelve a dar el mismo día.
    let back = utc(secs);
    (back.year == year && back.month == month && back.day == day).then_some(secs)
}

#[cfg(test)]
mod tests {
    use super::{compact, parse_compact, parse_release_date, rfc3339};

    #[test]
    fn release_dates_are_read_as_apt_writes_them() {
        // `Date` y `Valid-Until` del InRelease de trixie-security (VM `nm`, 9-12-2026).
        let date = parse_release_date("Wed, 09 Dec 2026 03:17:19 UTC").unwrap();
        assert_eq!(rfc3339(date), "2026-12-09T03:17:19Z");
        assert_eq!(
            parse_release_date("Sat, 6 Dec 2026 20:12:33 +0000").map(rfc3339),
            Some("2026-12-06T20:12:33Z".to_owned())
        );
        assert_eq!(
            parse_release_date("16 Dec 2026 03:17:19 GMT").map(rfc3339),
            Some("2026-12-16T03:17:19Z".to_owned())
        );
        for bad in [
            "",
            "Wed, 31 Feb 2026 03:17:19 UTC",
            "Wed, 09 Dez 2026 03:17:19 UTC",
            "Wed, 09 Dec 2026 03:17 UTC",
            "Wed, 09 Dec 2026 03:17:19 +0100",
            "Wed, 09 Dec 2026 03:17:19 UTC extra",
            "Wed, 09 Dec 999999999999 03:17:19 UTC",
        ] {
            assert_eq!(parse_release_date(bad), None, "{bad}");
        }
    }

    #[test]
    fn fixed_instants_have_their_civil_date() {
        // Valores de `date -u -d @<segundos>` (coreutils 9.7, Debian 13).
        let cases = [
            (0, "1970-01-01T00:00:00Z"),
            (-1, "1969-12-31T23:59:59Z"),
            (951_868_799, "2000-02-29T23:59:59Z"),
            (1_793_785_812, "2026-11-04T09:50:12Z"),
            (4_107_542_400, "2100-03-01T00:00:00Z"),
        ];
        for (secs, expected) in cases {
            assert_eq!(rfc3339(secs), expected, "{secs}");
        }
        assert_eq!(compact(1_793_785_812), "20261104T095012Z");
    }

    #[test]
    fn compact_stamps_read_back_to_their_instant() {
        for secs in [0, -1, 951_868_799, 1_793_785_812, 4_107_542_400] {
            assert_eq!(parse_compact(&compact(secs)), Some(secs), "{secs}");
        }
        for bad in [
            "20260231T000000Z",
            "20261305T093012Z",
            "20261105T243012Z",
            "20261105T093012",
            "2026-11-05T09:30",
        ] {
            assert_eq!(parse_compact(bad), None, "{bad}");
        }
    }
}
