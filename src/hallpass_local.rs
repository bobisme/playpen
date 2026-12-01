//! Local copies of small hallpass helpers that hallpass 0.2.0 made private.
//!
//! Each is copied from the published hallpass 0.2.0 crate (commit
//! c49daca22181193d5b0299a6767336c96d3707f8); the source file is named on
//! each item. Keep them identical to hallpass's, so playpen's replies keep
//! mirroring `hallpass --format json`.

use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// `instant` in UTC, when its UTC form is a year from 0001 to 9999.
///
/// Copied from hallpass 0.2.0 `src/decision.rs` (`in_utc`).
fn in_utc(instant: OffsetDateTime) -> Option<OffsetDateTime> {
    instant
        .checked_to_offset(time::UtcOffset::UTC)
        .filter(|utc| (1..=9999).contains(&utc.year()))
}

/// `2026-11-20T08:00:00Z`: UTC, whole seconds. An instant whose UTC form
/// is outside the years 0001 to 9999 is written with its own offset.
///
/// Copied from hallpass 0.2.0 `src/decision.rs` (`stamp`, which calls
/// `render` without the fraction).
#[must_use]
pub fn stamp(instant: OffsetDateTime) -> String {
    let Some(utc) = in_utc(instant) else {
        let (h, m, _) = instant.offset().as_hms();
        return format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}{}{:02}:{:02}",
            instant.year(),
            u8::from(instant.month()),
            instant.day(),
            instant.hour(),
            instant.minute(),
            instant.second(),
            if instant.offset().is_negative() {
                '-'
            } else {
                '+'
            },
            h.unsigned_abs(),
            m.unsigned_abs()
        );
    };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        utc.year(),
        u8::from(utc.month()),
        utc.day(),
        utc.hour(),
        utc.minute(),
        utc.second()
    )
}

/// A recorded time exactly as the ledger writes it (UTC, full precision).
///
/// Copied from hallpass 0.2.0 `src/ledger/spend.rs` (`rfc3339`).
#[must_use]
pub fn rfc3339(now: OffsetDateTime) -> String {
    in_utc(now)
        .and_then(|utc| utc.format(&Rfc3339).ok())
        .unwrap_or_else(|| stamp(now))
}

/// Whole seconds in `duration`, rounded up, never negative.
///
/// Copied from hallpass 0.2.0 `src/decision.rs` (`whole_seconds_up`).
#[must_use]
pub fn whole_seconds_up(duration: time::Duration) -> i64 {
    let s = duration.whole_seconds();
    if duration.subsec_nanoseconds() > 0 {
        s.saturating_add(1).max(0)
    } else {
        s.max(0)
    }
}

/// A counter name: `[a-z][a-z0-9_-]{0,31}`.
///
/// Copied from hallpass 0.2.0 `src/pass.rs` (`is_counter_name`).
#[must_use]
pub fn is_counter_name(text: &str) -> bool {
    let mut chars = text.chars();
    chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && text.len() <= 32
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-'))
}

/// The IPv4 address an IPv6 transition address (6to4, Teredo, SIIT
/// translated, ISATAP) carries. Only the unit tests use it, as hallpass's
/// predicate to check playpen's own range test against.
///
/// Copied from hallpass 0.2.0 `src/address.rs` (`ipv6_transition`), without
/// the mechanism enum the caller does not need.
#[cfg(test)]
#[must_use]
pub fn ipv6_transition(ip: std::net::Ipv6Addr) -> Option<std::net::Ipv4Addr> {
    use std::net::Ipv4Addr;
    let s = ip.segments();
    let low = Ipv4Addr::from(u32::from(s[6]) << 16 | u32::from(s[7]));
    if s[0] == 0x2002 {
        return Some(Ipv4Addr::from(u32::from(s[1]) << 16 | u32::from(s[2])));
    }
    if s[0] == 0x2001 && s[1] == 0 {
        return Some(Ipv4Addr::from(!u32::from(low)));
    }
    if s[..6] == [0, 0, 0, 0, 0xffff, 0] {
        return Some(low);
    }
    // ISATAP: `0000:5efe` or `0200:5efe` before the IPv4 address.
    if s[4] & !0x0300 == 0 && s[5] == 0x5efe {
        return Some(low);
    }
    None
}

/// The IPv4 address an IPv6 address embeds: IPv4-mapped, IPv4-compatible
/// (other than `::` and `::1`), and the NAT64 prefixes `64:ff9b::/96` and
/// `64:ff9b:1::/48`. Only the unit tests use it.
///
/// Copied from hallpass 0.2.0 `src/address.rs` (`embedded_ipv4`).
#[cfg(test)]
#[must_use]
pub fn embedded_ipv4(ip: std::net::Ipv6Addr) -> Option<std::net::Ipv4Addr> {
    use std::net::Ipv4Addr;
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return Some(mapped);
    }
    let s = ip.segments();
    let low = Ipv4Addr::from(u32::from(s[6]) << 16 | u32::from(s[7]));
    let bits = u128::from(ip);
    if s[..6] == [0; 6] && bits > 1 {
        return Some(low);
    }
    if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] || (s[0] == 0x64 && s[1] == 0xff9b && s[2] == 1) {
        return Some(low);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    #[test]
    fn stamp_and_rfc3339_match_hallpass() {
        let t = datetime!(2026-11-20 08:00:00.5 UTC);
        assert_eq!(stamp(t), "2026-11-20T08:00:00Z");
        assert_eq!(rfc3339(t), "2026-11-20T08:00:00.5Z");
        let east = datetime!(2026-11-20 09:00:00 +01:00);
        assert_eq!(stamp(east), "2026-11-20T08:00:00Z");
    }

    #[test]
    fn whole_seconds_round_up_and_never_go_negative() {
        assert_eq!(whole_seconds_up(time::Duration::milliseconds(1)), 1);
        assert_eq!(whole_seconds_up(time::Duration::seconds(3)), 3);
        assert_eq!(whole_seconds_up(time::Duration::seconds(-3)), 0);
    }

    #[test]
    fn counter_names() {
        assert!(is_counter_name("calls"));
        assert!(is_counter_name("a-1_b"));
        assert!(!is_counter_name("Calls"));
        assert!(!is_counter_name("1calls"));
        assert!(!is_counter_name(&"a".repeat(33)));
    }
}
