use time::{Date, Month, OffsetDateTime};

const NANOS_PER_DAY: i128 = 86_400_000_000_000;

/// The date with the given year, month (1 to 12) and day of the month, if it exists.
pub fn date_from_ymd(year: i32, month: u32, day: u32) -> Option<Date> {
    let month = Month::try_from(u8::try_from(month).ok()?).ok()?;
    Date::from_calendar_date(year, month, u8::try_from(day).ok()?).ok()
}

/// The UTC date of a Unix timestamp in nanoseconds. Timestamps above `i64::MAX` wrap around to
/// dates before the Unix epoch.
pub fn date_from_unix_timestamp_nanoseconds(timestamp_nanos: u64) -> Date {
    OffsetDateTime::from_unix_timestamp_nanos((timestamp_nanos as i64).into())
        .expect("every i64 nanosecond timestamp is a valid date")
        .date()
}

/// The days from `from` on, in order.
pub fn days_from(from: Date) -> impl Iterator<Item = Date> {
    std::iter::successors(Some(from), |day| day.next_day())
}

pub fn first_unix_timestamp_nanoseconds(date: &Date) -> u64 {
    i64::try_from(start_of_day_unix_timestamp_nanoseconds(date) + 1).unwrap() as u64
}

pub fn last_unix_timestamp_nanoseconds(date: &Date) -> u64 {
    i64::try_from(start_of_day_unix_timestamp_nanoseconds(date) + NANOS_PER_DAY - 1).unwrap() as u64
}

fn start_of_day_unix_timestamp_nanoseconds(date: &Date) -> i128 {
    date.midnight().assume_utc().unix_timestamp_nanos()
}

#[cfg(test)]
pub fn to_native_date(date: &str) -> Date {
    let [year, month, day] = date
        .split('-')
        .map(|part| part.parse().unwrap())
        .collect::<Vec<i32>>()
        .try_into()
        .unwrap();
    date_from_ymd(year, month as u32, day as u32).unwrap()
}
