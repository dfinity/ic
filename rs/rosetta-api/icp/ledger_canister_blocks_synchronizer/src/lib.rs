use icp_ledger::TimeStamp;
use time::{OffsetDateTime, format_description::well_known::Rfc3339, macros::format_description};

pub mod balance_book;
pub mod blocks;
pub mod blocks_access;
pub mod canister_access;
pub mod certification;
pub mod errors;
pub mod ledger_blocks_sync;
pub mod rosetta_block;

/// Formats `ts` as RFC 3339 with a `+00:00` offset and 0, 3, 6 or 9 fractional digits, whichever
/// is the fewest that represent it exactly, e.g. `2021-05-06T19:17:10.123+00:00`.
pub fn timestamp_to_iso8601(ts: TimeStamp) -> String {
    let nanos = ts.as_nanos_since_unix_epoch();
    let seconds = OffsetDateTime::from_unix_timestamp_nanos(nanos.into())
        .unwrap()
        .format(format_description!(
            "[year]-[month]-[day]T[hour]:[minute]:[second]"
        ))
        .unwrap();
    let fraction = match nanos % 1_000_000_000 {
        0 => String::new(),
        nanos if nanos % 1_000_000 == 0 => format!(".{:03}", nanos / 1_000_000),
        nanos if nanos % 1_000 == 0 => format!(".{:06}", nanos / 1_000),
        nanos => format!(".{nanos:09}"),
    };
    format!("{seconds}{fraction}+00:00")
}

pub fn iso8601_to_timestamp(s: String) -> TimeStamp {
    let nanos = OffsetDateTime::parse(&s, &Rfc3339)
        .unwrap_or_else(|e| panic!("Unable to parse timestamp from rfc3339 {s}: {e}"))
        .unix_timestamp_nanos();
    TimeStamp::from_nanos_since_unix_epoch(i64::try_from(nanos).unwrap() as u64)
}

// The ISO 8601 strings are persisted in the blocks database, so their format must not change.
#[test]
fn test_iso8601_format() {
    for (nanos, iso8601) in [
        (0, "1970-01-01T00:00:00+00:00"),
        (1, "1970-01-01T00:00:00.000000001+00:00"),
        (1_620_328_630_000_000_000, "2021-05-06T19:17:10+00:00"),
        (1_620_328_630_100_000_000, "2021-05-06T19:17:10.100+00:00"),
        (1_620_328_630_123_000_000, "2021-05-06T19:17:10.123+00:00"),
        (
            1_620_328_630_123_400_000,
            "2021-05-06T19:17:10.123400+00:00",
        ),
        (
            1_620_328_630_000_120_000,
            "2021-05-06T19:17:10.000120+00:00",
        ),
        (
            1_620_328_630_123_456_780,
            "2021-05-06T19:17:10.123456780+00:00",
        ),
        (
            1_620_328_630_123_456_789,
            "2021-05-06T19:17:10.123456789+00:00",
        ),
        (1_709_164_800_000_000_000, "2024-02-29T00:00:00+00:00"),
        (u64::MAX, "2554-07-21T23:34:33.709551615+00:00"),
    ] {
        let timestamp = TimeStamp::from_nanos_since_unix_epoch(nanos);
        assert_eq!(timestamp_to_iso8601(timestamp), iso8601);
        if nanos <= i64::MAX as u64 {
            assert_eq!(iso8601_to_timestamp(iso8601.to_string()), timestamp);
        }
    }

    for (iso8601, nanos) in [
        ("2021-05-06T19:17:10Z", 1_620_328_630_000_000_000),
        ("2021-05-06T21:17:10.5+02:00", 1_620_328_630_500_000_000),
        ("2021-05-06T14:17:10-05:00", 1_620_328_630_000_000_000),
        ("2021-05-06 19:17:10+00:00", 1_620_328_630_000_000_000),
        ("2021-05-06t19:17:10z", 1_620_328_630_000_000_000),
    ] {
        assert_eq!(
            iso8601_to_timestamp(iso8601.to_string()),
            TimeStamp::from_nanos_since_unix_epoch(nanos),
            "{iso8601}"
        );
    }
}

#[test]
#[should_panic(expected = "Unable to parse timestamp from rfc3339 2021-05-06T19:17:10")]
fn test_iso8601_without_offset() {
    iso8601_to_timestamp("2021-05-06T19:17:10".to_string());
}

#[test]
fn test_iso8601_roundstrip() {
    // limit the test over a period that makes sense
    const MAX: u64 = 3000000000000000000;
    proptest::proptest!(|(nsecs in 0..MAX)| {
        let expected = TimeStamp::from_nanos_since_unix_epoch(nsecs);
        let iso8601_datetime = timestamp_to_iso8601(expected);
        let actual = iso8601_to_timestamp(iso8601_datetime.clone());
        proptest::prop_assert_eq!(expected, actual, "{}", iso8601_datetime)
    })
}
