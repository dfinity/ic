pub mod monthly_rewards;
pub mod provider_rewards_calculation;
pub mod providers_rewards;

mod api_native_conversion;

use rewards_calculation::AlgorithmVersion;
use rewards_calculation::performance_based_algorithm::v2::RewardsCalculationV2;
use std::fmt::Display;
use time::{Date, Month, OffsetDateTime};

// This is the version of the rewards calculation algorithm that is used to calculate rewards.
#[derive(candid::CandidType, candid::Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct RewardsCalculationAlgorithmVersion {
    pub version: u32,
}

impl Default for RewardsCalculationAlgorithmVersion {
    fn default() -> Self {
        Self {
            version: RewardsCalculationV2::VERSION,
        }
    }
}

// These are API-facing types with all fields wrapped in `Option`
// to ensure deserialization always works
// in the future without breaking clients that consume the API.
#[derive(
    PartialOrd, Ord, Eq, candid::CandidType, candid::Deserialize, Clone, Copy, PartialEq, Debug,
)]
pub struct DateUtc {
    pub year: Option<u32>,
    pub month: Option<u32>,
    pub day: Option<u32>,
}

impl Display for DateUtc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}-{}-{} UTC",
            self.year.expect("Year is missing"),
            self.month.expect("Month is missing"),
            self.day.expect("Day is missing")
        )
    }
}

impl From<Date> for DateUtc {
    fn from(value: Date) -> Self {
        Self {
            day: Some(value.day().into()),
            month: Some(u8::from(value.month()).into()),
            year: Some(value.year() as u32),
        }
    }
}

impl TryFrom<DateUtc> for Date {
    type Error = String;

    fn try_from(value: DateUtc) -> Result<Self, Self::Error> {
        let year = value.year.expect("Year is missing") as i32;
        let month = value.month.expect("Month is missing");
        let day = value.day.expect("Day is missing");
        u8::try_from(month)
            .ok()
            .and_then(|month| Month::try_from(month).ok())
            .zip(u8::try_from(day).ok())
            .and_then(|(month, day)| Date::from_calendar_date(year, month, day).ok())
            .ok_or(format!("Invalid date: {:?}", value))
    }
}

impl DateUtc {
    /// The UTC date of `value` nanoseconds since the Unix epoch. Values above `i64::MAX` wrap
    /// around to dates before the epoch.
    pub fn from_unix_timestamp_nanoseconds(value: u64) -> Self {
        let date = OffsetDateTime::from_unix_timestamp_nanos((value as i64).into())
            .expect("every i64 nanosecond timestamp is a valid date")
            .date();
        Self::from(date)
    }
    pub fn from_unix_timestamp_seconds(value: u64) -> Self {
        let date = OffsetDateTime::from_unix_timestamp(value as i64)
            .unwrap()
            .date();
        Self::from(date)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn date_utc(year: u32, month: u32, day: u32) -> DateUtc {
        DateUtc {
            year: Some(year),
            month: Some(month),
            day: Some(day),
        }
    }

    #[test]
    fn date_utc_from_unix_timestamp() {
        for (seconds, expected) in [
            (0, date_utc(1970, 1, 1)),
            (86_399, date_utc(1970, 1, 1)),
            (86_400, date_utc(1970, 1, 2)),
            (1_709_164_800, date_utc(2024, 2, 29)),
            (1_767_225_599, date_utc(2025, 12, 31)),
            (253_402_300_799, date_utc(9999, 12, 31)),
        ] {
            assert_eq!(
                DateUtc::from_unix_timestamp_seconds(seconds),
                expected,
                "seconds: {seconds}"
            );
        }
        for (nanos, expected) in [
            (0, date_utc(1970, 1, 1)),
            (86_399_999_999_999, date_utc(1970, 1, 1)),
            (86_400_000_000_000, date_utc(1970, 1, 2)),
            (1_709_164_800_000_000_000, date_utc(2024, 2, 29)),
            (i64::MAX as u64, date_utc(2262, 4, 11)),
            // Values above `i64::MAX` wrap around to before the Unix epoch.
            (i64::MAX as u64 + 1, date_utc(1677, 9, 21)),
            (u64::MAX, date_utc(1969, 12, 31)),
        ] {
            assert_eq!(
                DateUtc::from_unix_timestamp_nanoseconds(nanos),
                expected,
                "nanos: {nanos}"
            );
        }
    }

    #[test]
    fn date_utc_to_and_from_date() {
        for (year, month, day) in [
            (1970, 1, 1),
            (2024, 2, 29),
            (2025, 12, 31),
            (1, 1, 1),
            (9999, 12, 31),
        ] {
            let date = Date::from_calendar_date(
                year as i32,
                Month::try_from(month as u8).unwrap(),
                day as u8,
            )
            .unwrap();
            assert_eq!(DateUtc::from(date), date_utc(year, month, day));
            assert_eq!(Date::try_from(date_utc(year, month, day)), Ok(date));
        }
        for invalid in [
            date_utc(2023, 2, 29),
            date_utc(2024, 0, 1),
            date_utc(2024, 13, 1),
            date_utc(2024, 1, 0),
            date_utc(2024, 1, 32),
            date_utc(2024, 257, 1),
            date_utc(2024, 1, 257),
        ] {
            assert_eq!(
                Date::try_from(invalid),
                Err(format!("Invalid date: {invalid:?}"))
            );
        }
    }

    #[test]
    fn date_utc_display() {
        assert_eq!(date_utc(2024, 2, 9).to_string(), "2024-2-9 UTC");
    }
}
