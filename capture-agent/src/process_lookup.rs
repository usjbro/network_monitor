use std::collections::HashMap;
use std::io;
use std::process::Command;

pub struct ProcessInfo {
    pub name: String,
    pub pid: u32,
}

/// KAN-313: the longest process name the agent sends, in bytes, applied
/// where names enter (`parse_lsof_output`) so no event carries a longer one.
/// macOS keeps 32 bytes of a process name (2 * MAXCOMLEN) and Linux 15, so a
/// real name fits. Sized so the worst JSON escape (six bytes per control
/// byte) keeps every rollup line below 4 MiB; see
/// `tests/rollup_rank_fixture.rs` `worst_case_line_length`.
pub const MAX_PROCESS_NAME_BYTES: usize = 32;

/// Cuts `name` to at most `MAX_PROCESS_NAME_BYTES`, at a UTF-8 character
/// boundary. A name within the limit is returned unchanged.
pub fn cap_process_name(name: &str) -> String {
    if name.len() <= MAX_PROCESS_NAME_BYTES {
        return name.to_string();
    }
    let mut end = MAX_PROCESS_NAME_BYTES;
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    name[..end].to_string()
}

/// Parses `lsof -i -n -P` output. Lines look like:
///   Safari   1234 jamesb   45u  IPv4 0x123   0t0  TCP 192.168.1.10:51000->93.184.216.34:443 (ESTABLISHED)
/// Keyed by the *local* port (the number before "->").
pub fn parse_lsof_output(output: &str) -> HashMap<u16, ProcessInfo> {
    let mut map = HashMap::new();
    for line in output.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 9 {
            continue;
        }
        let name = cap_process_name(fields[0]);
        let Ok(pid) = fields[1].parse::<u32>() else {
            continue;
        };
        let name_field = fields[8];
        let Some(local_part) = name_field.split("->").next() else {
            continue;
        };
        let Some(port_str) = local_part.rsplit(':').next() else {
            continue;
        };
        let Ok(port) = port_str.parse::<u16>() else {
            continue;
        };
        map.insert(port, ProcessInfo { name, pid });
    }
    map
}

/// Runs `lsof -i -n -P` and returns its stdout as text — the real command
/// invocation `refresh()` uses by default. `Err` covers the command failing
/// to even spawn (binary missing, permission denied, etc.), as opposed to
/// spawning successfully but producing output `parse_lsof_output` can't
/// make sense of.
fn run_lsof() -> io::Result<String> {
    let output = Command::new("lsof").args(["-i", "-n", "-P"]).output()?;
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

pub fn refresh() -> HashMap<u16, ProcessInfo> {
    refresh_with(run_lsof)
}

/// Same as `refresh()`, but with the `lsof` invocation itself injected —
/// lets a test simulate the binary being missing/erroring entirely, not
/// just producing unparseable output, without needing an actually-broken
/// `lsof` on the test machine. Mirrors `ring.rs`'s `free_space_bytes`
/// injection pattern.
fn refresh_with(run: impl Fn() -> io::Result<String>) -> HashMap<u16, ProcessInfo> {
    match run() {
        Ok(text) => parse_lsof_output(&text),
        Err(_) => HashMap::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_lsof_output_into_port_map() {
        let sample = "\
COMMAND   PID   USER   FD   TYPE DEVICE SIZE/OFF NODE NAME
Safari   1234 jamesb   45u  IPv4 0x123      0t0  TCP 192.168.1.10:51000->93.184.216.34:443 (ESTABLISHED)
Slack    5678 jamesb   12u  IPv4 0x456      0t0  UDP 192.168.1.10:60123->8.8.8.8:53
";
        let map = parse_lsof_output(sample);
        assert_eq!(map.get(&51000).unwrap().name, "Safari");
        assert_eq!(map.get(&51000).unwrap().pid, 1234);
        assert_eq!(map.get(&60123).unwrap().name, "Slack");
        assert_eq!(map.get(&60123).unwrap().pid, 5678);
    }

    // KAN-313: the process name is capped here, before any event is built.
    fn lsof_line(name: &str) -> String {
        format!(
            "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n{name} 1234 jamesb 45u IPv4 0x123 0t0 TCP 192.168.1.10:51000->93.184.216.34:443 (ESTABLISHED)\n"
        )
    }

    #[test]
    fn caps_a_long_process_name_at_the_limit() {
        let map = parse_lsof_output(&lsof_line(&"a".repeat(MAX_PROCESS_NAME_BYTES + 40)));
        assert_eq!(
            map.get(&51000).unwrap().name,
            "a".repeat(MAX_PROCESS_NAME_BYTES)
        );
    }

    #[test]
    fn keeps_a_name_within_the_limit_unchanged() {
        let name = "b".repeat(MAX_PROCESS_NAME_BYTES);
        assert_eq!(
            parse_lsof_output(&lsof_line(&name))
                .get(&51000)
                .unwrap()
                .name,
            name
        );
        assert_eq!(cap_process_name("Safari"), "Safari");
    }

    #[test]
    fn cuts_on_a_utf8_character_boundary() {
        // 2-byte characters land exactly on the limit; an odd prefix moves
        // the cut back by one byte rather than splitting a character.
        assert_eq!(
            cap_process_name(&"é".repeat(40)),
            "é".repeat(MAX_PROCESS_NAME_BYTES / 2)
        );
        let odd = format!("a{}", "é".repeat(40));
        let capped = cap_process_name(&odd);
        assert_eq!(
            capped,
            format!("a{}", "é".repeat(MAX_PROCESS_NAME_BYTES / 2 - 1))
        );
        assert_eq!(capped.len(), MAX_PROCESS_NAME_BYTES - 1);
        // 4-byte characters, and every cut point from 0 to the limit + 4.
        assert_eq!(
            cap_process_name(&"🦀".repeat(20)),
            "🦀".repeat(MAX_PROCESS_NAME_BYTES / 4)
        );
        for prefix in 0..=MAX_PROCESS_NAME_BYTES + 4 {
            let name = format!("{}{}", "x".repeat(prefix), "🦀".repeat(10));
            let capped = cap_process_name(&name);
            assert!(capped.len() <= MAX_PROCESS_NAME_BYTES);
            assert!(name.starts_with(&capped));
        }
    }

    #[test]
    fn caps_names_that_json_escapes_widely() {
        // Control bytes escape to six bytes each (\u0001), backslashes and
        // quotes to two; the cap counts raw bytes, and the rollup size test
        // (tests/rollup_rank_fixture.rs) sizes the worst case at this limit.
        for ch in ['\u{1}', '\\', '"'] {
            let long: String = std::iter::repeat_n(ch, MAX_PROCESS_NAME_BYTES + 10).collect();
            assert_eq!(cap_process_name(&long).len(), MAX_PROCESS_NAME_BYTES);
        }
        let map = parse_lsof_output(&lsof_line(&"\\".repeat(MAX_PROCESS_NAME_BYTES * 2)));
        assert_eq!(
            map.get(&51000).unwrap().name,
            "\\".repeat(MAX_PROCESS_NAME_BYTES)
        );
    }

    #[test]
    fn ignores_unparseable_lines() {
        let sample = "COMMAND   PID   USER   FD   TYPE\nnot a real line at all\n";
        let map = parse_lsof_output(sample);
        assert!(map.is_empty());
    }

    #[test]
    fn refresh_returns_an_empty_map_when_the_lsof_command_fails_entirely() {
        let map = refresh_with(|| {
            Err(io::Error::new(
                io::ErrorKind::NotFound,
                "lsof: command not found",
            ))
        });
        assert!(map.is_empty());
    }

    #[test]
    fn refresh_still_parses_normally_when_the_command_succeeds() {
        let sample = "\
COMMAND   PID   USER   FD   TYPE DEVICE SIZE/OFF NODE NAME
Safari   1234 jamesb   45u  IPv4 0x123      0t0  TCP 192.168.1.10:51000->93.184.216.34:443 (ESTABLISHED)
";
        let map = refresh_with(|| Ok(sample.to_string()));
        assert_eq!(map.get(&51000).unwrap().name, "Safari");
    }
}
