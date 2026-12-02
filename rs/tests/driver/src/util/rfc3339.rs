//! RFC 3339 formatting of timestamps in UTC. Fractional seconds have 3, 6 or 9 digits, whichever
//! is the fewest that represent the timestamp exactly, and are omitted when they are zero.

use jiff::{Timestamp, tz::Offset};
use serde::{Deserialize, Deserializer, Serializer, de::Error};

/// Formats `timestamp` with a `+00:00` offset, e.g. `2024-02-29T01:02:03.123+00:00`.
pub fn to_rfc3339(timestamp: Timestamp) -> String {
    format!(
        "{:.*}",
        fraction_digits(timestamp),
        timestamp.display_with_offset(Offset::UTC)
    )
}

/// Formats `timestamp` with a `Z` offset, e.g. `2024-02-29T01:02:03.123Z`.
pub fn to_rfc3339_zulu(timestamp: Timestamp) -> String {
    format!("{:.*}", fraction_digits(timestamp), timestamp)
}

fn fraction_digits(timestamp: Timestamp) -> usize {
    match timestamp.as_nanosecond().rem_euclid(1_000_000_000) {
        0 => 0,
        nanos if nanos % 1_000_000 == 0 => 3,
        nanos if nanos % 1_000 == 0 => 6,
        _ => 9,
    }
}

/// Serializes a [`Timestamp`] with [`to_rfc3339_zulu`] and deserializes it from RFC 3339 with
/// any offset. For use with `#[serde(with = "...")]`.
pub mod zulu {
    use super::*;

    pub fn serialize<S: Serializer>(
        timestamp: &Timestamp,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&to_rfc3339_zulu(*timestamp))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Timestamp, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(D::Error::custom)
    }

    /// The same for an `Option<Timestamp>`, with `None` as `null`.
    pub mod option {
        use super::*;

        pub fn serialize<S: Serializer>(
            timestamp: &Option<Timestamp>,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            match timestamp {
                Some(timestamp) => super::serialize(timestamp, serializer),
                None => serializer.serialize_none(),
            }
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Option<Timestamp>, D::Error> {
            Option::<String>::deserialize(deserializer)?
                .map(|timestamp| timestamp.parse().map_err(D::Error::custom))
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
            let timestamp = Timestamp::from_nanosecond(nanos).unwrap();
            assert_eq!(to_rfc3339(timestamp), rfc3339);
            assert_eq!(to_rfc3339_zulu(timestamp), zulu);
        }
    }
}
