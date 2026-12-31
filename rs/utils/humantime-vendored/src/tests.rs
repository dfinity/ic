use super::{format_duration, parse_duration};
use std::time::Duration;

const OVERFLOW: &str = "number is too large or cannot be represented without a lack of precision \
    (values below 1ns are not supported)";

/// A parsed duration as `(seconds, nanoseconds)`, or the error's message.
type Parsed = Result<(u64, u32), &'static str>;

/// Inputs and how they parse.
const PARSED: &[(&str, Parsed)] = &[
    // Values used in this repository.
    ("1 hour", Ok((3600, 0))),
    ("1h 2m 3s", Ok((3723, 0))),
    ("2 weeks", Ok((1_209_600, 0))),
    ("8 years", Ok((252_460_800, 0))),
    ("1 day", Ok((86_400, 0))),
    ("1 year 1 second", Ok((31_557_601, 0))),
    ("1 years", Ok((31_557_600, 0))),
    ("12 years", Ok((378_691_200, 0))),
    ("17 days", Ok((1_468_800, 0))),
    ("26 weeks", Ok((15_724_800, 0))),
    ("4 years", Ok((126_230_400, 0))),
    ("4d", Ok((345_600, 0))),
    ("52 weeks", Ok((31_449_600, 0))),
    ("53 weeks", Ok((32_054_400, 0))),
    ("7 days", Ok((604_800, 0))),
    ("2 seconds", Ok((2, 0))),
    ("52w", Ok((31_449_600, 0))),
    ("104w", Ok((62_899_200, 0))),
    ("26w", Ok((15_724_800, 0))),
    ("6w", Ok((3_628_800, 0))),
    ("1d", Ok((86_400, 0))),
    ("1h", Ok((3600, 0))),
    ("4w", Ok((2_419_200, 0))),
    ("1461d", Ok((126_230_400, 0))),
    ("2922d", Ok((252_460_800, 0))),
    ("4383d", Ok((378_691_200, 0))),
    ("1s", Ok((1, 0))),
    ("1m", Ok((60, 0))),
    ("1h 1s", Ok((3601, 0))),
    ("10s", Ok((10, 0))),
    ("1min", Ok((60, 0))),
    ("30s", Ok((30, 0))),
    ("0s", Ok((0, 0))),
    ("5s", Ok((5, 0))),
    ("4s", Ok((4, 0))),
    ("10m", Ok((600, 0))),
    ("60s", Ok((60, 0))),
    ("3s", Ok((3, 0))),
    // Units.
    ("17nsec", Ok((0, 17))),
    ("17nanos", Ok((0, 17))),
    ("33ns", Ok((0, 33))),
    ("3usec", Ok((0, 3000))),
    ("78us", Ok((0, 78_000))),
    ("163µs", Ok((0, 163_000))),
    ("31msec", Ok((0, 31_000_000))),
    ("31millis", Ok((0, 31_000_000))),
    ("6ms", Ok((0, 6_000_000))),
    ("3000s", Ok((3000, 0))),
    ("300sec", Ok((300, 0))),
    ("300secs", Ok((300, 0))),
    ("50seconds", Ok((50, 0))),
    ("1second", Ok((1, 0))),
    ("100m", Ok((6000, 0))),
    ("12min", Ok((720, 0))),
    ("12mins", Ok((720, 0))),
    ("1minute", Ok((60, 0))),
    ("7minutes", Ok((420, 0))),
    ("2h", Ok((7200, 0))),
    ("7hr", Ok((25_200, 0))),
    ("7hrs", Ok((25_200, 0))),
    ("1hour", Ok((3600, 0))),
    ("24hours", Ok((86_400, 0))),
    ("1day", Ok((86_400, 0))),
    ("2days", Ok((172_800, 0))),
    ("365d", Ok((31_536_000, 0))),
    ("1week", Ok((604_800, 0))),
    ("7weeks", Ok((4_233_600, 0))),
    ("104wks", Ok((62_899_200, 0))),
    ("100wk", Ok((60_480_000, 0))),
    ("1month", Ok((2_630_016, 0))),
    ("3months", Ok((7_890_048, 0))),
    ("12M", Ok((31_560_192, 0))),
    ("1year", Ok((31_557_600, 0))),
    ("7years", Ok((220_903_200, 0))),
    ("15yrs", Ok((473_364_000, 0))),
    ("10yr", Ok((315_576_000, 0))),
    ("17y", Ok((536_479_200, 0))),
    // Unknown units.
    (
        "1H",
        Err(
            "unknown time unit \"H\", supported units: ns, us/µs, ms, sec, min, hours, days, weeks, months, years (and few variations)",
        ),
    ),
    (
        "1S",
        Err(
            "unknown time unit \"S\", supported units: ns, us/µs, ms, sec, min, hours, days, weeks, months, years (and few variations)",
        ),
    ),
    (
        "1Min",
        Err(
            "unknown time unit \"Min\", supported units: ns, us/µs, ms, sec, min, hours, days, weeks, months, years (and few variations)",
        ),
    ),
    (
        "1mo",
        Err(
            "unknown time unit \"mo\", supported units: ns, us/µs, ms, sec, min, hours, days, weeks, months, years (and few variations)",
        ),
    ),
    ("1μs", Err("invalid character at 1")),
    (
        "10nights",
        Err(
            "unknown time unit \"nights\", supported units: ns, us/µs, ms, sec, min, hours, days, weeks, months, years (and few variations)",
        ),
    ),
    ("1sec_", Err("invalid character at 4")),
    ("1 m s", Err("expected number at 4")),
    // Whitespace.
    (" 1s", Ok((1, 0))),
    ("1s ", Ok((1, 0))),
    ("1 s", Ok((1, 0))),
    ("1h 30m", Ok((5400, 0))),
    ("1h30m", Ok((5400, 0))),
    ("  1h   30m  ", Ok((5400, 0))),
    ("1\ts", Ok((1, 0))),
    ("1\ns", Ok((1, 0))),
    ("2h 37min", Ok((9420, 0))),
    ("20 min 17 nsec ", Ok((1200, 17))),
    ("1 0s", Ok((10, 0))),
    ("1h, 30m", Err("invalid character at 2")),
    ("1 hour 1 second", Ok((3601, 0))),
    ("1\u{a0}s", Ok((1, 0))),
    // Zero.
    ("0", Ok((0, 0))),
    ("00", Err("time unit needed, for example 0sec or 0ms")),
    (" 0", Err("time unit needed, for example 0sec or 0ms")),
    ("0 ", Err("time unit needed, for example 0sec or 0ms")),
    ("0.0s", Ok((0, 0))),
    ("0ns", Ok((0, 0))),
    ("0 days", Ok((0, 0))),
    // Fractions.
    ("1.5s", Ok((1, 500_000_000))),
    ("0.5h", Ok((1800, 0))),
    ("2.5h", Ok((9000, 0))),
    ("1.5d", Ok((129_600, 0))),
    ("4.2s", Ok((4, 200_000_000))),
    ("1.123456789s", Ok((1, 123_456_789))),
    ("1.000000000s", Ok((1, 0))),
    ("1.0000000000s", Ok((1, 0))),
    ("1.0000000002s", Err(OVERFLOW)),
    ("0.000123456789s", Err(OVERFLOW)),
    ("1.s", Err("invalid character at 1")),
    ("1..s", Err("invalid character at 1")),
    (".1s", Err("expected number at 0")),
    (".", Err("expected number at 0")),
    ("17.5nsec", Err(OVERFLOW)),
    ("3.1us", Ok((0, 3100))),
    ("3.0001us", Err(OVERFLOW)),
    ("31.000001ms", Ok((0, 31_000_001))),
    ("31.0000001ms", Err(OVERFLOW)),
    ("12.1min", Ok((726, 0))),
    ("1.5h 30m", Ok((7200, 0))),
    ("1,5s", Err("invalid character at 1")),
    ("7.120us 3ns", Ok((0, 7123))),
    ("1.234s0.345ms0.678us0ns", Ok((1, 234_345_678))),
    ("1.5M", Ok((3_945_024, 0))),
    ("1.5y", Ok((47_336_400, 0))),
    ("0.00000005d", Err(OVERFLOW)),
    // Units in any order, repeated units.
    ("1s 1m", Ok((61, 0))),
    ("1m 1m", Ok((120, 0))),
    ("1h 1h", Ok((7200, 0))),
    // Overflow.
    ("18446744073709551615s", Ok((u64::MAX, 0))),
    ("18446744073709551616s", Err(OVERFLOW)),
    ("18446744073709551615s 1s", Err(OVERFLOW)),
    (
        "18446744073709551615s 999999999ns",
        Ok((u64::MAX, 999_999_999)),
    ),
    ("18446744073709551615s 1000000000ns", Err(OVERFLOW)),
    ("100000000000000000000ns", Err(OVERFLOW)),
    ("100000000000000000us", Err(OVERFLOW)),
    ("100000000000000ms", Err(OVERFLOW)),
    ("100000000000000000000s", Err(OVERFLOW)),
    ("10000000000000000000m", Err(OVERFLOW)),
    ("1000000000000000000h", Err(OVERFLOW)),
    ("100000000000000000d", Err(OVERFLOW)),
    ("10000000000000000w", Err(OVERFLOW)),
    ("1000000000000000M", Err(OVERFLOW)),
    ("10000000000000y", Err(OVERFLOW)),
    ("584542046090y", Ok((18_446_744_073_689_784_000, 0))),
    ("584542046091y", Err(OVERFLOW)),
    // Errors.
    ("", Err("value was empty")),
    (" ", Err("value was empty")),
    ("\r", Err("value was empty")),
    ("\0", Err("expected number at 0")),
    ("abc", Err("expected number at 0")),
    ("s", Err("expected number at 0")),
    ("1", Err("time unit needed, for example 1sec or 1ms")),
    ("123", Err("time unit needed, for example 123sec or 123ms")),
    (
        "10 months 1",
        Err("time unit needed, for example 1sec or 1ms"),
    ),
    ("-1s", Err("expected number at 0")),
    ("+1s", Err("expected number at 0")),
    ("1s-", Err("invalid character at 2")),
    ("1~", Err("invalid character at 1")),
    ("1Nå", Err("invalid character at 2")),
    ("1s 1", Err("time unit needed, for example 1sec or 1ms")),
    (
        "222nsec221nanosmsec7s5msec572s",
        Err(
            "unknown time unit \"nanosmsec\", supported units: ns, us/µs, ms, sec, min, hours, days, weeks, months, years (and few variations)",
        ),
    ),
];

/// Durations as `(seconds, nanoseconds)` and their formatted strings.
const FORMATTED: &[((u64, u32), &str)] = &[
    ((0, 0), "0s"),
    ((0, 1), "1ns"),
    ((0, 999), "999ns"),
    ((0, 1000), "1us"),
    ((0, 1_000_000), "1ms"),
    ((0, 123_456_789), "123ms 456us 789ns"),
    ((1, 0), "1s"),
    ((1, 500_000_000), "1s 500ms"),
    ((59, 0), "59s"),
    ((60, 0), "1m"),
    ((61, 0), "1m 1s"),
    ((3599, 0), "59m 59s"),
    ((3600, 0), "1h"),
    ((3601, 0), "1h 1s"),
    ((3723, 0), "1h 2m 3s"),
    ((86_399, 0), "23h 59m 59s"),
    ((86_400, 0), "1day"),
    ((86_401, 0), "1day 1s"),
    ((172_800, 0), "2days"),
    ((604_800, 0), "7days"),
    ((1_209_600, 0), "14days"),
    ((2_630_015, 0), "30days 10h 33m 35s"),
    ((2_630_016, 0), "1month"),
    ((5_260_032, 0), "2months"),
    ((31_449_600, 0), "11months 29days 3h 50m 24s"),
    ((31_557_599, 0), "11months 30days 9h 50m 23s"),
    ((31_557_600, 0), "1year"),
    ((31_557_601, 0), "1year 1s"),
    ((63_115_200, 0), "2years"),
    ((126_230_400, 0), "4years"),
    ((252_460_800, 0), "8years"),
    ((378_691_200, 0), "12years"),
    ((68_400_000, 0), "2years 2months 6h 52m 48s"),
    (
        (67_062_757, 123_456_789),
        "2years 1month 15days 5h 59m 1s 123ms 456us 789ns",
    ),
    ((u64::MAX, 0), "584542046090years 7months 15days 17h 5m 3s"),
    (
        (u64::MAX, 999_999_999),
        "584542046090years 7months 15days 17h 5m 3s 999ms 999us 999ns",
    ),
];

#[test]
fn test_parse_duration() {
    for (input, expected) in PARSED {
        let parsed = parse_duration(input)
            .map(|duration| (duration.as_secs(), duration.subsec_nanos()))
            .map_err(|err| err.to_string());
        assert_eq!(parsed, expected.map_err(String::from), "input: {input:?}");
    }
}

#[test]
fn test_format_duration() {
    for ((secs, nanos), expected) in FORMATTED {
        let duration = Duration::new(*secs, *nanos);
        assert_eq!(
            format_duration(duration).to_string(),
            *expected,
            "{duration:?}"
        );
        assert_eq!(parse_duration(expected), Ok(duration), "{expected:?}");
    }
}
