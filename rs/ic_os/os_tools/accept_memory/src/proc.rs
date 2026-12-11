//! Reading the `/proc` files that this service samples.

use anyhow::{Context, Result, bail};

const MEMINFO: &str = "/proc/meminfo";
const MEMORY_PRESSURE: &str = "/proc/pressure/memory";
const UPTIME: &str = "/proc/uptime";
const VMSTAT: &str = "/proc/vmstat";

/// The `/proc/meminfo` fields that this service uses, in bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemInfo {
    /// `MemFree`, which includes unaccepted memory.
    pub free: u64,
    /// `Unaccepted`, which the kernel reports only if it supports unaccepted memory.
    pub unaccepted: Option<u64>,
}

impl MemInfo {
    /// Free memory that the kernel has already accepted.
    pub fn accepted_free(&self) -> u64 {
        self.free.saturating_sub(self.unaccepted.unwrap_or(0))
    }
}

pub fn read_meminfo() -> Result<MemInfo> {
    let text =
        std::fs::read_to_string(MEMINFO).with_context(|| format!("failed to read {MEMINFO}"))?;
    parse_meminfo(&text).with_context(|| format!("failed to parse {MEMINFO}"))
}

fn parse_meminfo(text: &str) -> Result<MemInfo> {
    let mut free = None;
    let mut unaccepted = None;
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let field = match key {
            "MemFree" => &mut free,
            "Unaccepted" => &mut unaccepted,
            _ => continue,
        };
        *field = Some(parse_kib(value).with_context(|| format!("invalid line {line:?}"))?);
    }
    Ok(MemInfo {
        free: free.context("no MemFree")?,
        unaccepted,
    })
}

/// Parses a `/proc` memory size such as `   1234 kB` into bytes.
pub fn parse_kib(value: &str) -> Result<u64> {
    let mut words = value.split_ascii_whitespace();
    let (Some(number), Some("kB"), None) = (words.next(), words.next(), words.next()) else {
        bail!("expected `<number> kB`, got {value:?}");
    };
    let kib: u64 = number.parse()?;
    kib.checked_mul(1024).context("size overflows u64")
}

/// Reads the total time, in microseconds, during which at least one task stalled on memory.
pub fn read_memory_stall_us() -> Result<u64> {
    let text = std::fs::read_to_string(MEMORY_PRESSURE)
        .with_context(|| format!("failed to read {MEMORY_PRESSURE}"))?;
    parse_memory_stall_us(&text).with_context(|| format!("failed to parse {MEMORY_PRESSURE}"))
}

/// Parses the `total` of the `some` line, e.g. `some avg10=0.00 avg60=0.00 avg300=0.00 total=1234`.
fn parse_memory_stall_us(text: &str) -> Result<u64> {
    let some = text
        .lines()
        .find_map(|line| line.strip_prefix("some "))
        .context("no `some` line")?;
    let total = some
        .split_ascii_whitespace()
        .find_map(|field| field.strip_prefix("total="))
        .context("no `total` field")?;
    Ok(total.parse()?)
}

/// Reads how much memory the kernel has reclaimed since boot, in bytes: the page cache it evicted
/// and the anonymous memory it swapped out.
pub fn read_reclaimed() -> Result<u64> {
    let text =
        std::fs::read_to_string(VMSTAT).with_context(|| format!("failed to read {VMSTAT}"))?;
    let pages =
        parse_reclaimed_pages(&text).with_context(|| format!("failed to parse {VMSTAT}"))?;
    pages
        .checked_mul(page_size()?)
        .context("size overflows u64")
}

/// Parses the pages reclaimed since boot, which `/proc/vmstat` counts apart for anonymous and
/// file-backed memory, in `pgsteal_anon` and `pgsteal_file`.
fn parse_reclaimed_pages(text: &str) -> Result<u64> {
    let mut anon = None;
    let mut file = None;
    for line in text.lines() {
        let Some((key, value)) = line.split_once(' ') else {
            continue;
        };
        let field = match key {
            "pgsteal_anon" => &mut anon,
            "pgsteal_file" => &mut file,
            _ => continue,
        };
        *field = Some(
            value
                .parse::<u64>()
                .with_context(|| format!("invalid line {line:?}"))?,
        );
    }
    let anon = anon.context("no pgsteal_anon")?;
    let file = file.context("no pgsteal_file")?;
    anon.checked_add(file).context("count overflows u64")
}

/// The size of the pages that `/proc/vmstat` counts, in bytes.
fn page_size() -> Result<u64> {
    // SAFETY: `sysconf` only reads a system setting.
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    u64::try_from(size)
        .ok()
        .filter(|&size| size > 0)
        .context("failed to read the page size")
}

/// Seconds since boot, if `/proc/uptime` can be read.
pub fn uptime_secs() -> Option<f64> {
    let text = std::fs::read_to_string(UPTIME).ok()?;
    text.split_ascii_whitespace().next()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const MEMINFO_SNP: &str = "\
MemTotal:       489619456 kB
MemFree:        472117248 kB
MemAvailable:   475561984 kB
Unaccepted:     469762048 kB
HugePages_Total:       0
";

    #[test]
    fn parses_meminfo_with_unaccepted_memory() {
        let meminfo = parse_meminfo(MEMINFO_SNP).unwrap();
        assert_eq!(
            meminfo,
            MemInfo {
                free: 472117248 * 1024,
                unaccepted: Some(469762048 * 1024),
            }
        );
        assert_eq!(meminfo.accepted_free(), (472117248 - 469762048) * 1024);
    }

    #[test]
    fn parses_meminfo_without_unaccepted_memory() {
        let meminfo = parse_meminfo("MemTotal: 2048 kB\nMemFree: 1024 kB\n").unwrap();
        assert_eq!(
            meminfo,
            MemInfo {
                free: 1024 * 1024,
                unaccepted: None,
            }
        );
        assert_eq!(meminfo.accepted_free(), 1024 * 1024);
    }

    #[test]
    fn rejects_malformed_meminfo() {
        assert!(parse_meminfo("MemTotal: 2048 kB\n").is_err());
        assert!(parse_meminfo("MemFree: 1024 kB\nUnaccepted: lots kB\n").is_err());
        assert!(parse_meminfo("MemFree: 1024 MB\n").is_err());
        assert!(parse_meminfo("MemFree: 1024\n").is_err());
        assert!(parse_meminfo(&format!("MemFree: {} kB\n", u64::MAX)).is_err());
    }

    #[test]
    fn parses_memory_pressure() {
        let text = "\
some avg10=1.50 avg60=0.40 avg300=0.10 total=123456
full avg10=0.20 avg60=0.05 avg300=0.01 total=7890
";
        assert_eq!(parse_memory_stall_us(text).unwrap(), 123456);
    }

    #[test]
    fn rejects_malformed_memory_pressure() {
        assert!(parse_memory_stall_us("").is_err());
        assert!(parse_memory_stall_us("full avg10=0.00 total=1\n").is_err());
        assert!(parse_memory_stall_us("some avg10=0.00\n").is_err());
        assert!(parse_memory_stall_us("some total=x\n").is_err());
    }

    #[test]
    fn parses_reclaimed_pages() {
        let text = "\
pgsteal_kswapd 300
pgsteal_direct 20
pgsteal_khugepaged 0
pgsteal_anon 70
pgsteal_file 250
pgscan_anon 900
";
        assert_eq!(parse_reclaimed_pages(text).unwrap(), 320);
    }

    #[test]
    fn rejects_malformed_vmstat() {
        assert!(parse_reclaimed_pages("pgsteal_anon 1\n").is_err());
        assert!(parse_reclaimed_pages("pgsteal_file 1\n").is_err());
        assert!(parse_reclaimed_pages("pgsteal_anon x\npgsteal_file 1\n").is_err());
        assert!(
            parse_reclaimed_pages(&format!("pgsteal_anon {}\npgsteal_file 1\n", u64::MAX)).is_err()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reads_reclaimed() {
        read_reclaimed().unwrap();
    }
}
