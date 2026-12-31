//! RFC 3339 formatting of timestamps in UTC. Fractional seconds have 3, 6 or 9 digits, whichever
//! is the fewest that represent the timestamp exactly, and are omitted when they are zero.

use serde::{Deserialize, Deserializer, Serializer, de::Error};
use time::{
    OffsetDateTime, UtcOffset, format_description::well_known::Rfc3339, macros::format_description,
};

/// Formats `timestamp` with a `+00:00` offset, e.g. `2024-02-29T01:02:03.123+00:00`.
pub fn to_rfc3339(timestamp: OffsetDateTime) -> String {
    format!("{}+00:00", utc_date_time(timestamp))
}

/// Formats `timestamp` with a `Z` offset, e.g. `2024-02-29T01:02:03.123Z`.
pub fn to_rfc3339_zulu(timestamp: OffsetDateTime) -> String {
    format!("{}Z", utc_date_time(timestamp))
}

/// The date and time of `timestamp` in UTC, without the offset.
fn utc_date_time(timestamp: OffsetDateTime) -> String {
    let timestamp = timestamp.to_offset(UtcOffset::UTC);
    let seconds = timestamp
        .format(format_description!(
            "[year]-[month]-[day]T[hour]:[minute]:[second]"
        ))
        .expect("a date-time in the supported range can be formatted");
    match timestamp.nanosecond() {
        0 => seconds,
        nanos if nanos % 1_000_000 == 0 => format!("{seconds}.{:03}", nanos / 1_000_000),
        nanos if nanos % 1_000 == 0 => format!("{seconds}.{:06}", nanos / 1_000),
        nanos => format!("{seconds}.{nanos:09}"),
    }
}

/// Parses an RFC 3339 timestamp with any offset into UTC.
fn parse(timestamp: &str) -> Result<OffsetDateTime, String> {
    OffsetDateTime::parse(timestamp, &Rfc3339)
        .map_err(|err| err.to_string())?
        .checked_to_offset(UtcOffset::UTC)
        .ok_or_else(|| format!("{timestamp} is out of range in UTC"))
}

/// Serializes an [`OffsetDateTime`] with [`to_rfc3339_zulu`] and deserializes it into UTC from
/// RFC 3339 with any offset. For use with `#[serde(with = "...")]`.
pub mod zulu {
    use super::*;

    pub fn serialize<S: Serializer>(
        timestamp: &OffsetDateTime,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&to_rfc3339_zulu(*timestamp))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<OffsetDateTime, D::Error> {
        parse(&String::deserialize(deserializer)?).map_err(D::Error::custom)
    }

    /// The same for an `Option<OffsetDateTime>`, with `None` as `null`.
    pub mod option {
        use super::*;

        pub fn serialize<S: Serializer>(
            timestamp: &Option<OffsetDateTime>,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            match timestamp {
                Some(timestamp) => super::serialize(timestamp, serializer),
                None => serializer.serialize_none(),
            }
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Option<OffsetDateTime>, D::Error> {
            Option::<String>::deserialize(deserializer)?
                .map(|timestamp| parse(&timestamp).map_err(D::Error::custom))
                .transpose()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_with_the_fewest_fraction_digits() {
        for (nanos, rfc3339, zulu) in [
            (0, "1970-01-01T00:00:00+00:00", "1970-01-01T00:00:00Z"),
            (
                1_709_168_523_100_000_000,
                "2024-02-29T01:02:03.100+00:00",
                "2024-02-29T01:02:03.100Z",
            ),
            (
                1_709_168_523_123_400_000,
                "2024-02-29T01:02:03.123400+00:00",
                "2024-02-29T01:02:03.123400Z",
            ),
            (
                1_709_168_523_000_000_001,
                "2024-02-29T01:02:03.000000001+00:00",
                "2024-02-29T01:02:03.000000001Z",
            ),
            (
                -1_000_000,
                "1969-12-31T23:59:59.999+00:00",
                "1969-12-31T23:59:59.999Z",
            ),
        ] {
            let timestamp = OffsetDateTime::from_unix_timestamp_nanos(nanos).unwrap();
            assert_eq!(to_rfc3339(timestamp), rfc3339);
            assert_eq!(to_rfc3339_zulu(timestamp), zulu);
        }
    }

    #[test]
    fn formats_in_utc() {
        let timestamp = OffsetDateTime::parse("2024-02-29T03:02:03.5+02:00", &Rfc3339).unwrap();
        assert_eq!(to_rfc3339_zulu(timestamp), "2024-02-29T01:02:03.500Z");
    }

    #[test]
    fn parses_into_utc() {
        let timestamp = parse("9999-12-31T22:59:59.5-01:00").unwrap();
        assert_eq!(timestamp.offset(), UtcOffset::UTC);
        assert_eq!(to_rfc3339_zulu(timestamp), "9999-12-31T23:59:59.500Z");
        assert!(parse("9999-12-31T23:00:00-01:00").is_err());
    }
}
