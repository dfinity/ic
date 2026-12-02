use super::*;

#[test]
fn test_parse_tokens() {
    assert_eq!(
        parse_tokens("1e8s"),
        Ok(nervous_system_pb::Tokens { e8s: Some(1) }),
    );
    assert_eq!(
        parse_tokens("1 token"),
        Ok(nervous_system_pb::Tokens {
            e8s: Some(100_000_000)
        }),
    );
    assert_eq!(
        parse_tokens("1_.23_4_tokens"),
        Ok(nervous_system_pb::Tokens {
            e8s: Some(123_400_000)
        }),
    );
    assert_eq!(
        parse_tokens("_123_456_789_e8s"),
        Ok(nervous_system_pb::Tokens {
            e8s: Some(123456789)
        }),
    );
}

#[test]
fn test_parse_percentage() {
    assert_eq!(
        parse_percentage("0%"),
        Ok(nervous_system_pb::Percentage {
            basis_points: Some(0)
        }),
    );
    assert_eq!(
        parse_percentage("1%"),
        Ok(nervous_system_pb::Percentage {
            basis_points: Some(100)
        }),
    );
    assert_eq!(
        parse_percentage("1.0%"),
        Ok(nervous_system_pb::Percentage {
            basis_points: Some(100)
        }),
    );
    assert_eq!(
        parse_percentage("1.00%"),
        Ok(nervous_system_pb::Percentage {
            basis_points: Some(100)
        }),
    );
    assert_eq!(
        parse_percentage("1.2%"),
        Ok(nervous_system_pb::Percentage {
            basis_points: Some(120)
        }),
    );
    assert_eq!(
        parse_percentage("1.23%"),
        Ok(nervous_system_pb::Percentage {
            basis_points: Some(123)
        }),
    );
    assert_eq!(
        parse_percentage("0.1%"),
        Ok(nervous_system_pb::Percentage {
            basis_points: Some(10)
        }),
    );
    assert_eq!(
        parse_percentage("0.12%"),
        Ok(nervous_system_pb::Percentage {
            basis_points: Some(12)
        }),
    );
    assert_eq!(
        parse_percentage("0.07%"),
        Ok(nervous_system_pb::Percentage {
            basis_points: Some(7)
        }),
    );

    // Dot must be surrounded.
    let result = parse_percentage("0.%");
    assert!(result.is_err(), "{result:?}");

    let result = parse_percentage(".1%");
    assert!(result.is_err(), "{result:?}");

    // Too many decimal places.
    let result = parse_percentage("0.009%");
    assert!(result.is_err(), "{result:?}");

    // Percent sign required.
    let result = parse_percentage("1.0");
    assert!(result.is_err(), "{result:?}");
}

#[test]
fn test_shift_decimal_right() {
    assert_eq!(shift_decimal_right(0, 0).unwrap(), 0,);
    assert_eq!(shift_decimal_right(0, 5).unwrap(), 0,);

    assert_eq!(shift_decimal_right(1, 0).unwrap(), 1,);
    assert_eq!(shift_decimal_right(1, 1).unwrap(), 10,);
    assert_eq!(shift_decimal_right(1, 2).unwrap(), 100,);

    assert_eq!(shift_decimal_right(23, 2).unwrap(), 2300,);
}

#[test]
fn test_group_digits() {
    assert_eq!(group_digits(0), "0".to_string());
    assert_eq!(group_digits(1), "1".to_string());
    assert_eq!(group_digits(99), "99".to_string());
    assert_eq!(group_digits(999), "999".to_string());
    assert_eq!(group_digits(1_000), "1_000".to_string());
    assert_eq!(group_digits(123_456), "123_456".to_string());
    assert_eq!(group_digits(1_234_567), "1_234_567".to_string());
}

const OVERFLOW: &str = "number is too large or cannot be represented without a lack of precision \
    (values below 1ns are not supported)";

/// Inputs and their parsed numbers of seconds, or the errors' messages.
const PARSED_DURATIONS: &[(&str, Result<u64, &str>)] = &[
    // Values used in this repository.
    ("1 hour", Ok(3600)),
    ("1h 2m 3s", Ok(3723)),
    ("2 weeks", Ok(1_209_600)),
    ("8 years", Ok(252_460_800)),
    ("1 day", Ok(86_400)),
    ("1 year 1 second", Ok(31_557_601)),
    ("1 years", Ok(31_557_600)),
    ("12 years", Ok(378_691_200)),
    ("17 days", Ok(1_468_800)),
    ("26 weeks", Ok(15_724_800)),
    ("4 years", Ok(126_230_400)),
    ("4d", Ok(345_600)),
    ("52 weeks", Ok(31_449_600)),
    ("53 weeks", Ok(32_054_400)),
    ("7 days", Ok(604_800)),
    ("2 seconds", Ok(2)),
    ("52w", Ok(31_449_600)),
    ("104w", Ok(62_899_200)),
    ("26w", Ok(15_724_800)),
    ("6w", Ok(3_628_800)),
    ("1d", Ok(86_400)),
    ("1h", Ok(3600)),
    ("4w", Ok(2_419_200)),
    ("1461d", Ok(126_230_400)),
    ("2922d", Ok(252_460_800)),
    ("4383d", Ok(378_691_200)),
    ("1s", Ok(1)),
    ("1m", Ok(60)),
    ("1h 1s", Ok(3601)),
    ("10s", Ok(10)),
    ("1min", Ok(60)),
    ("30s", Ok(30)),
    ("0s", Ok(0)),
    ("5s", Ok(5)),
    ("4s", Ok(4)),
    ("10m", Ok(600)),
    ("60s", Ok(60)),
    ("3s", Ok(3)),
    // Units.
    ("17nsec", Ok(0)),
    ("17nanos", Ok(0)),
    ("33ns", Ok(0)),
    ("3usec", Ok(0)),
    ("78us", Ok(0)),
    ("163µs", Ok(0)),
    ("31msec", Ok(0)),
    ("31millis", Ok(0)),
    ("6ms", Ok(0)),
    ("3000s", Ok(3000)),
    ("300sec", Ok(300)),
    ("300secs", Ok(300)),
    ("50seconds", Ok(50)),
    ("1second", Ok(1)),
    ("100m", Ok(6000)),
    ("12min", Ok(720)),
    ("12mins", Ok(720)),
    ("1minute", Ok(60)),
    ("7minutes", Ok(420)),
    ("2h", Ok(7200)),
    ("7hr", Ok(25_200)),
    ("7hrs", Ok(25_200)),
    ("1hour", Ok(3600)),
    ("24hours", Ok(86_400)),
    ("1day", Ok(86_400)),
    ("2days", Ok(172_800)),
    ("365d", Ok(31_536_000)),
    ("1week", Ok(604_800)),
    ("7weeks", Ok(4_233_600)),
    ("104wks", Ok(62_899_200)),
    ("100wk", Ok(60_480_000)),
    ("1month", Ok(2_630_016)),
    ("3months", Ok(7_890_048)),
    ("12M", Ok(31_560_192)),
    ("1year", Ok(31_557_600)),
    ("7years", Ok(220_903_200)),
    ("15yrs", Ok(473_364_000)),
    ("10yr", Ok(315_576_000)),
    ("17y", Ok(536_479_200)),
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
    (" 1s", Ok(1)),
    ("1s ", Ok(1)),
    ("1 s", Ok(1)),
    ("1h 30m", Ok(5400)),
    ("1h30m", Ok(5400)),
    ("  1h   30m  ", Ok(5400)),
    ("1\ts", Ok(1)),
    ("1\ns", Ok(1)),
    ("2h 37min", Ok(9420)),
    ("20 min 17 nsec ", Ok(1200)),
    ("1 0s", Ok(10)),
    ("1h, 30m", Err("invalid character at 2")),
    ("1 hour 1 second", Ok(3601)),
    ("1\u{a0}s", Ok(1)),
    // Zero.
    ("0", Ok(0)),
    ("00", Err("time unit needed, for example 0sec or 0ms")),
    (" 0", Err("time unit needed, for example 0sec or 0ms")),
    ("0 ", Err("time unit needed, for example 0sec or 0ms")),
    ("0.0s", Ok(0)),
    ("0ns", Ok(0)),
    ("0 days", Ok(0)),
    // Fractions.
    ("1.5s", Ok(1)),
    ("0.5h", Ok(1800)),
    ("2.5h", Ok(9000)),
    ("1.5d", Ok(129_600)),
    ("4.2s", Ok(4)),
    ("1.123456789s", Ok(1)),
    ("1.000000000s", Ok(1)),
    ("1.0000000000s", Ok(1)),
    ("1.0000000002s", Err(OVERFLOW)),
    ("0.000123456789s", Err(OVERFLOW)),
    ("1.s", Err("invalid character at 1")),
    ("1..s", Err("invalid character at 1")),
    (".1s", Err("expected number at 0")),
    (".", Err("expected number at 0")),
    ("17.5nsec", Err(OVERFLOW)),
    ("3.1us", Ok(0)),
    ("3.0001us", Err(OVERFLOW)),
    ("31.000001ms", Ok(0)),
    ("31.0000001ms", Err(OVERFLOW)),
    ("12.1min", Ok(726)),
    ("1.5h 30m", Ok(7200)),
    ("1,5s", Err("invalid character at 1")),
    ("7.120us 3ns", Ok(0)),
    ("1.234s0.345ms0.678us0ns", Ok(1)),
    ("1.5M", Ok(3_945_024)),
    ("1.5y", Ok(47_336_400)),
    ("0.00000005d", Err(OVERFLOW)),
    // Units in any order, repeated units.
    ("1s 1m", Ok(61)),
    ("1m 1m", Ok(120)),
    ("1h 1h", Ok(7200)),
    // Overflow.
    ("18446744073709551615s", Ok(u64::MAX)),
    ("18446744073709551616s", Err(OVERFLOW)),
    ("18446744073709551615s 1s", Err(OVERFLOW)),
    ("18446744073709551615s 999999999ns", Ok(u64::MAX)),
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
    ("584542046090y", Ok(18_446_744_073_689_784_000)),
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

/// Numbers of seconds and their formatted durations.
const FORMATTED_DURATIONS: &[(u64, &str)] = &[
    (0, "0s"),
    (1, "1s"),
    (59, "59s"),
    (60, "1m"),
    (61, "1m 1s"),
    (3599, "59m 59s"),
    (3600, "1h"),
    (3601, "1h 1s"),
    (3723, "1h 2m 3s"),
    (86_399, "23h 59m 59s"),
    (86_400, "1day"),
    (86_401, "1day 1s"),
    (172_800, "2days"),
    (604_800, "7days"),
    (1_209_600, "14days"),
    (2_630_015, "30days 10h 33m 35s"),
    (2_630_016, "1month"),
    (5_260_032, "2months"),
    (31_449_600, "11months 29days 3h 50m 24s"),
    (31_557_599, "11months 30days 9h 50m 23s"),
    (31_557_600, "1year"),
    (31_557_601, "1year 1s"),
    (63_115_200, "2years"),
    (126_230_400, "4years"),
    (252_460_800, "8years"),
    (378_691_200, "12years"),
    (68_400_000, "2years 2months 6h 52m 48s"),
    (u64::MAX, "584542046090years 7months 15days 17h 5m 3s"),
];

#[test]
fn test_parse_duration() {
    for (input, expected) in PARSED_DURATIONS {
        let parsed = parse_duration(input).map(|duration| duration.seconds.unwrap());
        assert_eq!(parsed, expected.map_err(String::from), "input: {input:?}");
    }
}

#[test]
fn test_format_duration() {
    for (seconds, expected) in FORMATTED_DURATIONS {
        let duration = nervous_system_pb::Duration {
            seconds: Some(*seconds),
        };
        assert_eq!(format_duration(&duration), *expected, "seconds: {seconds}");
        assert_eq!(parse_duration(expected), Ok(duration), "{expected:?}");
    }

    assert_eq!(
        format_duration(&nervous_system_pb::Duration { seconds: None }),
        "0s"
    );
}
