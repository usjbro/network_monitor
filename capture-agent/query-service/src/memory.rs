//! KAN-447 stage 5: memory self-accounting. launchd can't enforce a memory
//! cap on current macOS, so `netmon-query` checks its own resident memory
//! and exits when it's over its tier's budget; launchd (or systemd, where
//! `MemoryMax=` also applies) restarts it.

use crate::config::Tier;

/// The exit code for "over the memory budget".
pub const EXIT_OVER_BUDGET: u8 = 3;

/// Each tier's memory budget (baseline, "Limits by tier").
pub fn budget_bytes(tier: Tier) -> u64 {
    const MIB: u64 = 1024 * 1024;
    match tier {
        Tier::Home => 256 * MIB,
        Tier::Office => 512 * MIB,
        Tier::Datacenter => 1024 * MIB,
    }
}

/// Strictly over: a process exactly at its budget keeps running.
pub fn over_budget(resident: u64, budget: u64) -> bool {
    resident > budget
}

/// This process's resident memory in bytes, or `None` where it can't be read.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn resident_bytes() -> Option<u64> {
    // SAFETY: proc_taskinfo is plain data, so all zeroes is a valid value.
    let mut info: libc::proc_taskinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_taskinfo>() as libc::c_int;
    // SAFETY: the buffer is a live proc_taskinfo of exactly `size` bytes,
    // and getpid has no preconditions.
    let written = unsafe {
        libc::proc_pidinfo(
            libc::getpid(),
            libc::PROC_PIDTASKINFO,
            0,
            (&mut info as *mut libc::proc_taskinfo).cast(),
            size,
        )
    };
    (written == size).then_some(info.pti_resident_size)
}

/// This process's resident memory in bytes, or `None` where it can't be read.
#[cfg(target_os = "linux")]
pub fn resident_bytes() -> Option<u64> {
    parse_vmrss(&std::fs::read_to_string("/proc/self/status").ok()?)
}

/// The `VmRSS:` line of `/proc/<pid>/status`, which is in kB, in bytes.
pub fn parse_vmrss(status: &str) -> Option<u64> {
    let line = status.lines().find_map(|l| l.strip_prefix("VmRSS:"))?;
    let kib: u64 = line.trim().strip_suffix("kB")?.trim().parse().ok()?;
    kib.checked_mul(1024)
}

/// This process's resident memory in bytes, or `None` where it can't be read.
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn resident_bytes() -> Option<u64> {
    None
}

/// How often the watchdog reads resident memory.
pub const CHECK_EVERY: std::time::Duration = std::time::Duration::from_secs(5);

/// Starts the watchdog thread: it checks at once, then every
/// [`CHECK_EVERY`], and exits the process with [`EXIT_OVER_BUDGET`] when
/// resident memory is over the budget. `NETMON_QUERY_MEMORY_BUDGET_BYTES`
/// replaces the tier's budget for tests; no installer sets it.
pub fn spawn_watchdog(tier: Tier) {
    let budget = std::env::var("NETMON_QUERY_MEMORY_BUDGET_BYTES")
        .ok()
        .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or_else(|| budget_bytes(tier));
    let tier_name = format!("{tier:?}").to_lowercase();
    std::thread::spawn(move || loop {
        let Some(resident) = resident_bytes() else {
            eprintln!("netmon-query: resident memory unreadable; not checking the memory budget");
            return;
        };
        if over_budget(resident, budget) {
            const MIB: u64 = 1024 * 1024;
            eprintln!(
                "netmon-query: resident memory {} MiB is over the {tier_name} budget of {} MiB; exiting",
                resident / MIB,
                budget / MIB
            );
            std::process::exit(i32::from(EXIT_OVER_BUDGET));
        }
        std::thread::sleep(CHECK_EVERY);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budgets_match_the_tiers() {
        assert_eq!(budget_bytes(Tier::Home), 268_435_456);
        assert_eq!(budget_bytes(Tier::Office), 536_870_912);
        assert_eq!(budget_bytes(Tier::Datacenter), 1_073_741_824);
    }

    #[test]
    fn at_the_budget_is_not_over() {
        assert!(!over_budget(10, 10));
        assert!(over_budget(11, 10));
    }

    #[test]
    fn vmrss_is_read_from_proc_status() {
        let status = "Name:\tnetmon-query\nVmPeak:\t  20000 kB\nVmRSS:\t   12345 kB\nThreads:\t4\n";
        assert_eq!(parse_vmrss(status), Some(12_345 * 1024));
        assert_eq!(parse_vmrss("Name:\tx\n"), None);
        assert_eq!(parse_vmrss("VmRSS:\t  lots kB\n"), None);
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn resident_memory_is_readable() {
        let n = resident_bytes().expect("resident memory");
        assert!(n > 1_000_000, "{n}");
    }
}
