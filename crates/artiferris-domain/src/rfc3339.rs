//! The one text form a date takes outside PostgreSQL: RFC 3339, in UTC, ending in `Z`.
//!
//! `time`'s own serde support is deliberately not enabled. Its default form is not RFC 3339, so a field that forgot
//! to ask for it would silently change the API; without it, a date in a serialized struct does not compile until it
//! names this module: `#[serde(with = "artiferris_domain::rfc3339")]`, or `rfc3339::option` for an `Option`.

use serde::{Deserialize, Deserializer, Serializer, de::Error as _};
use time::{OffsetDateTime, UtcOffset, format_description::well_known::Rfc3339};

/// Fractional digits come in groups of three, and only as many groups as the value needs: `Z`, `.120Z`, `.123456Z`.
/// This is what every earlier release returned, and clients may compare these strings.
pub fn format(at: OffsetDateTime) -> String {
    let nanos = at.nanosecond();
    let seconds = format_seconds(at);
    let whole = seconds.trim_end_matches('Z');
    if nanos == 0 {
        seconds
    } else if nanos.is_multiple_of(1_000_000) {
        format!("{whole}.{:03}Z", nanos / 1_000_000)
    } else if nanos.is_multiple_of(1_000) {
        format!("{whole}.{:06}Z", nanos / 1_000)
    } else {
        format!("{whole}.{nanos:09}Z")
    }
}

/// To the second, fraction dropped: `2026-12-24T07:04:58Z`.
pub fn format_seconds(at: OffsetDateTime) -> String {
    let at = at.to_offset(UtcOffset::UTC);
    let (year, month, day) = at.to_calendar_date();
    let (hour, minute, second) = at.to_hms();
    format!("{year:04}-{:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z", u8::from(month))
}

/// Accepts any offset and returns the same instant in UTC. An offset without its colon, `+0200`, is not RFC 3339 but is
/// what `date +%FT%T%z` prints, and earlier releases read it.
pub fn parse(text: &str) -> Result<OffsetDateTime, time::error::Parse> {
    OffsetDateTime::parse(text, &Rfc3339)
        .or_else(|error| with_offset_colon(text).and_then(|text| OffsetDateTime::parse(&text, &Rfc3339).ok()).ok_or(error))
        .map(|at| at.to_offset(UtcOffset::UTC))
}

fn with_offset_colon(text: &str) -> Option<String> {
    let (rest, minutes) = text.split_at_checked(text.len().checked_sub(2)?)?;
    let hours = rest.get(rest.len().checked_sub(3)?..)?;
    (hours.starts_with(['+', '-']) && !hours.contains(':')).then(|| format!("{rest}:{minutes}"))
}

pub fn serialize<S: Serializer>(at: &OffsetDateTime, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&format(*at))
}

pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<OffsetDateTime, D::Error> {
    parse(&String::deserialize(deserializer)?).map_err(D::Error::custom)
}

/// For an `Option`. When deserializing, add `default` so that a missing field reads as `None`.
pub mod option {
    use super::*;

    pub fn serialize<S: Serializer>(at: &Option<OffsetDateTime>, serializer: S) -> Result<S::Ok, S::Error> {
        match at {
            Some(at) => super::serialize(at, serializer),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<OffsetDateTime>, D::Error> {
        Option::<String>::deserialize(deserializer)?.map(|text| parse(&text).map_err(D::Error::custom)).transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    #[derive(serde::Serialize, serde::Deserialize, PartialEq, Debug)]
    struct Dated {
        #[serde(with = "crate::rfc3339")]
        at: OffsetDateTime,
        #[serde(with = "crate::rfc3339::option", default)]
        until: Option<OffsetDateTime>,
    }

    /// The strings on the right were produced by chrono 0.4.46, which releases up to 0.7.0 used.
    #[test]
    fn dates_keep_the_text_earlier_releases_gave_them() {
        for (at, text) in [
            (datetime!(2026-12-24 07:04:58 UTC), "2026-12-24T07:04:58Z"),
            (datetime!(2026-12-24 07:04:58.1 UTC), "2026-12-24T07:04:58.100Z"),
            (datetime!(2026-12-24 07:04:58.12345 UTC), "2026-12-24T07:04:58.123450Z"),
            (datetime!(2026-12-24 07:04:58.123456789 UTC), "2026-12-24T07:04:58.123456789Z"),
            (datetime!(1969-01-02 03:04:05.006 UTC), "1969-01-02T03:04:05.006Z"),
        ] {
            assert_eq!(format(at), text);
            assert_eq!(parse(text).unwrap(), at);
        }
    }

    #[test]
    fn another_offset_is_read_and_written_as_the_same_instant_in_utc() {
        let at = parse("2026-01-01T01:30:00.5+02:00").unwrap();

        assert_eq!(at.offset(), UtcOffset::UTC);
        assert_eq!(format(at), "2025-12-31T23:30:00.500Z");
        assert_eq!(format(datetime!(2026-01-01 01:30 +2)), "2025-12-31T23:30:00Z");
    }

    #[test]
    fn an_offset_without_its_colon_is_still_read() {
        assert_eq!(parse("2026-01-01T01:30:00+0200").unwrap(), datetime!(2025-12-31 23:30 UTC));
        assert_eq!(parse("2026-01-01T01:30:00.5-0330").unwrap(), datetime!(2026-01-01 05:00:00.5 UTC));
        assert!(parse("2026-01-01T01:30:00+02").is_err());
        assert!(parse("2026-01-01T01:30:00+é00").is_err());
    }

    #[test]
    fn to_the_second_drops_the_fraction_without_rounding() {
        assert_eq!(format_seconds(datetime!(2026-12-24 07:04:58.999999 UTC)), "2026-12-24T07:04:58Z");
    }

    #[test]
    fn a_date_without_an_offset_is_refused() {
        for text in ["2026-12-24T07:04:58", "2026-12-24", "", "yesterday"] {
            assert!(parse(text).is_err(), "{text:?}");
        }
    }

    #[test]
    fn serialized_fields_round_trip_and_a_missing_option_is_none() {
        let dated = Dated { at: datetime!(2026-12-24 07:04:58 UTC), until: Some(datetime!(2027-01-01 00:00 UTC)) };
        let json = serde_json::to_string(&dated).unwrap();

        assert_eq!(json, r#"{"at":"2026-12-24T07:04:58Z","until":"2027-01-01T00:00:00Z"}"#);
        assert_eq!(serde_json::from_str::<Dated>(&json).unwrap(), dated);
        assert_eq!(serde_json::from_str::<Dated>(r#"{"at":"2026-12-24T07:04:58Z"}"#).unwrap().until, None);
        assert!(serde_json::from_str::<Dated>(r#"{"at":"2026-12-24"}"#).is_err());
    }
}
