//! KAN-327: recording names. A recording is `<runId>-<segment>`, where
//! `runId` is the agent's lowercase hyphenated UUID and `segment` a
//! decimal `u32` with no sign or leading zero; its inbox copy is that name
//! plus `.pcapng`. Both parsers are strict, so no other string can name a
//! file this process opens.

fn is_run_id(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => matches!(c, b'0'..=b'9' | b'a'..=b'f'),
        })
}

fn parse_segment(s: &str) -> Option<u32> {
    let ok = !s.is_empty()
        && s.len() <= 10
        && s.bytes().all(|c| c.is_ascii_digit())
        && (s == "0" || !s.starts_with('0'));
    ok.then(|| s.parse().ok()).flatten()
}

/// The recording name for a finalized event, or `None` if its `runId`
/// isn't a canonical UUID.
pub fn recording_id(run_id: &str, segment: u32) -> Option<String> {
    is_run_id(run_id).then(|| format!("{run_id}-{segment}"))
}

/// A recording name's parts.
pub fn parse_recording_id(id: &str) -> Option<(&str, u32)> {
    if id.len() < 38 || !id.is_char_boundary(36) {
        return None;
    }
    let (run, rest) = id.split_at(36);
    let segment = rest.strip_prefix('-')?;
    (is_run_id(run)).then_some(())?;
    Some((run, parse_segment(segment)?))
}

/// The recording name an inbox file holds, or `None` for any other name
/// (`.part` files included).
pub fn parse_inbox_name(name: &str) -> Option<String> {
    let id = name.strip_suffix(".pcapng")?;
    parse_recording_id(id).map(|_| id.to_string())
}

/// An inbox file's name for a recording.
pub fn inbox_name(recording_id: &str) -> String {
    format!("{recording_id}.pcapng")
}

#[cfg(test)]
mod tests {
    use super::*;

    const RUN: &str = "0f1e2d3c-4b5a-4968-8776-a5b4c3d2e1f0";

    #[test]
    fn canonical_names_round_trip() {
        let id = recording_id(RUN, 3).unwrap();
        assert_eq!(id, format!("{RUN}-3"));
        assert_eq!(parse_recording_id(&id), Some((RUN, 3)));
        assert_eq!(parse_inbox_name(&inbox_name(&id)), Some(id));
        assert_eq!(parse_recording_id(&format!("{RUN}-0")), Some((RUN, 0)));
        assert_eq!(
            parse_recording_id(&format!("{RUN}-4294967295")),
            Some((RUN, u32::MAX))
        );
    }

    #[test]
    fn anything_else_is_refused() {
        assert_eq!(recording_id(&RUN.to_uppercase(), 1), None);
        assert_eq!(recording_id("../etc/passwd", 1), None);
        assert_eq!(recording_id(&RUN.replace('-', ""), 1), None);
        for bad in [
            format!("{RUN}-01.pcapng"),
            format!("{RUN}-+1.pcapng"),
            format!("{RUN}--1.pcapng"),
            format!("{RUN}-4294967296.pcapng"),
            format!("{RUN}-.pcapng"),
            format!("{RUN}-1.pcapng.part"),
            format!("{RUN}-1.PCAPNG"),
            format!("{RUN}-1"),
            format!("{RUN}-1.pcapng/x"),
            format!("../{RUN}-1.pcapng"),
            format!("{RUN}x1.pcapng"),
            format!("é{RUN}-1.pcapng"),
            ".pcapng".to_string(),
            String::new(),
        ] {
            assert_eq!(parse_inbox_name(&bad), None, "{bad:?}");
        }
    }
}
