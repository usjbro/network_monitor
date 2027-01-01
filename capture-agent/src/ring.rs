//! Ring-buffer rotation, autostop, and a disk-space guard for
//! capture-to-file (epic #55, JAM-5/GitHub #72). This module owns *when*
//! the pcapng writer's output file changes or stops; it never touches
//! block-level writing itself (`pcapng.rs`).
//!
//! Mirrors this repo's own established atomic-write pattern
//! (`lib/enrichment/cache.ts`'s `atomicWriteJson`: write to a temp path,
//! `rename()` onto the final name only once fully flushed) — restated here
//! in Rust for a binary format instead of JSON, same guarantee: the file
//! visible under its real name is always complete. Applied universally
//! (both ring and single-file captures), not only on rotation: a crash
//! mid-write must never leave a half-written file under its final name,
//! whether or not ring mode is even configured.

use crate::pcapng::{FileSummary, InterfaceDescriptionBlock, Writer};
use crate::wire::{AutostopConfigJson, CaptureFileStatusJson, RingConfigJson};
use std::io;
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Default floor below which `start`/`on_tick` refuse to begin, or cleanly
/// stop, a capture (spec Components §3). Not yet operator-configurable —
/// `start_capture_file`'s wire shape has no field for it and none is added
/// here; a fixed, documented default matching the design spec is this
/// task's whole scope.
const DEFAULT_LOW_DISK_FLOOR_BYTES: u64 = 500 * 1024 * 1024;

/// All state for one active capture-to-file run, spanning however many
/// files ring rotation produces. Lives only inside the dedicated writer
/// thread (`main.rs`) — nothing else ever touches an open file handle.
pub struct RingState {
    writer: Writer,
    /// KAN-327: one UUID per run, shared by every segment it writes, so a
    /// finalized file can be named without its path.
    run_id: String,
    base_path: PathBuf,
    idb: InterfaceDescriptionBlock,
    hostname: String,
    agent_version: String,
    ring: Option<RingConfigJson>,
    autostop: Option<AutostopConfigJson>,
    /// 1-based, matches the UI's "file N" framing. Only meaningful (and
    /// only ever surfaced on the wire) when `ring` is `Some` — a
    /// non-rotating capture always writes directly to `base_path` with no
    /// numbered suffix.
    current_index: u32,
    /// When the whole run started — what `autostop.mode == "duration"`
    /// measures, since a run-length limit spans every rotated file.
    started_at: Instant,
    /// When the *current* file was opened — what `ring.mode == "duration"`
    /// measures (JAM-180). Reset on every rotation, like
    /// `packets_this_file`.
    file_started_at: Instant,
    /// Packets written to the *current* file since it was opened — the
    /// counter `ring.mode == "count"` rotation checks. Reset to 0 on every
    /// rotation; NOT the same as a cumulative total.
    packets_this_file: u64,
    /// Sum of `bytes_written()` for every file already rotated out of this
    /// run, so `total observed` in `capture_file_status` and a `totalSize`
    /// autostop threshold both account for the whole run, not just
    /// whatever's in the currently-open file.
    bytes_before_current_file: u64,
}

/// KAN-327: a capture file the writer closed, flushed and renamed to its
/// final name. Reported once, the moment it's complete; a file whose close
/// fails is never reported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finalized {
    pub path: PathBuf,
    pub run_id: String,
    /// `0` for a plain recording; the ring file number (from 1) otherwise.
    pub segment: u32,
    pub summary: FileSummary,
    /// `stopped`, `rotated`, `autostop` or `lowDisk`.
    pub reason: &'static str,
}

/// What one periodic tick produced: the status to publish, if a run is
/// active or just ended, the file that tick closed, if any, and whether a
/// new ring segment opened (true even when the outgoing file fails to close
/// cleanly and so isn't reported).
#[derive(Debug, Default)]
pub struct Tick {
    pub status: Option<CaptureFileStatusJson>,
    pub finalized: Option<Finalized>,
    pub rotated: bool,
}

/// A random version-4 UUID, from the same OS randomness the control token
/// uses. `None` only if the OS refuses randomness.
fn new_run_id() -> Option<String> {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut b = [0u8; 16];
    SystemRandom::new().fill(&mut b).ok()?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = hex::encode(b);
    Some(format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    ))
}

/// Real free-space query for `path`'s filesystem — `std::fs` has no
/// cross-platform equivalent, and this repo already limits itself to
/// macOS/Linux (`CLAUDE.md`), so a small `libc::statvfs` wrapper is used
/// rather than a new crate dependency, consistent with `pcapng.rs`'s own
/// zero-new-dependency call. Kept separate from `start`/`on_tick` (which
/// take a `free_space_bytes` function parameter instead of calling this
/// directly) so a disk-space-guard test can inject a fake low-space answer
/// rather than requiring an actually-nearly-full filesystem in CI.
pub fn real_free_space_bytes(path: &Path) -> io::Result<u64> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c_path = CString::new(path.as_os_str().as_bytes())?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // libc::statvfs's f_bavail/f_frsize field widths vary by platform (e.g.
    // already u64 on Linux, narrower on macOS) — the `as u64` is a no-op on
    // some targets and a real widening cast on others, so it can't be
    // dropped just because this platform's clippy flags it as redundant.
    #[allow(clippy::unnecessary_cast)]
    Ok(stat.f_bavail as u64 * stat.f_frsize as u64)
}

/// `capture-0007.pcapng` for base path `capture.pcapng`, index 7, only when
/// `ring` is configured — a fixed-width numbered sequence, wrapping is the
/// operator's `ring.threshold` (count mode) or simply growing otherwise
/// (size/duration mode rings have no fixed file count). When `ring` is
/// `None`, the base path is used completely unmodified: a plain
/// `capture <path>` with no ring option writes exactly the file the
/// operator named, nothing appended.
fn member_path(base_path: &Path, ring: &Option<RingConfigJson>, index: u32) -> PathBuf {
    if ring.is_none() {
        return base_path.to_path_buf();
    }
    let stem = base_path
        .file_stem()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();
    let ext = base_path
        .extension()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();
    if ext.is_empty() {
        base_path.with_file_name(format!("{stem}-{index:04}"))
    } else {
        base_path.with_file_name(format!("{stem}-{index:04}.{ext}"))
    }
}

fn partial_path(final_path: &Path) -> PathBuf {
    let mut p = final_path.as_os_str().to_owned();
    p.push(".partial");
    PathBuf::from(p)
}

/// Opens the next file in sequence at its `.partial` name. The caller is
/// responsible for renaming the *previous* file's `.partial` to its final
/// name only after this new file has successfully opened, so a failure
/// here never leaves the run in a state where neither the old nor the new
/// file is valid.
fn open_next(
    base_path: &Path,
    ring: &Option<RingConfigJson>,
    index: u32,
    idb: &InterfaceDescriptionBlock,
    hostname: &str,
    agent_version: &str,
) -> io::Result<Writer> {
    let final_path = member_path(base_path, ring, index);
    let partial = partial_path(&final_path);
    Writer::create(&partial, idb, hostname, agent_version)
}

/// Flushes, fsyncs, and closes `writer` (via `Writer::finish`), then
/// atomically renames its `.partial` path to `final_path` — the one moment
/// a file becomes visible under its real name, and therefore the one
/// moment it's guaranteed complete.
fn finish_and_rename(writer: Writer, final_path: &Path) -> io::Result<FileSummary> {
    let partial = partial_path(final_path);
    let summary = writer.finish()?;
    std::fs::rename(&partial, final_path)?;
    Ok(summary)
}

/// Closes `writer` under `final_path` and reports it, or logs the failure
/// and reports nothing (KAN-327: only a cleanly closed file is finalized).
fn finalize(
    writer: Writer,
    final_path: PathBuf,
    run_id: &str,
    segment: u32,
    reason: &'static str,
) -> Option<Finalized> {
    match finish_and_rename(writer, &final_path) {
        Ok(summary) if summary.torn => {
            // Kept for the operator, but never announced as cleanly closed.
            eprintln!(
                "capture-agent: capture file {} had a failed write; not reported as finalized",
                final_path.display()
            );
            None
        }
        Ok(summary) => Some(Finalized {
            path: final_path,
            run_id: run_id.to_string(),
            segment,
            summary,
            reason,
        }),
        Err(e) => {
            eprintln!(
                "capture-agent: error finalizing capture file {}: {e}",
                final_path.display()
            );
            None
        }
    }
}

impl RingState {
    /// The segment number a finalized file from this run reports.
    fn segment(&self) -> u32 {
        if self.ring.is_some() {
            self.current_index
        } else {
            0
        }
    }

    pub fn run_id(&self) -> &str {
        &self.run_id
    }
}

/// Starts a new capture-to-file run. Refuses to begin if free space at
/// `base_path`'s parent is already below the floor (spec Components §3) —
/// same rejection shape as an over-length capture filter (issue #68).
/// `state` must be `None` on entry; the caller (`main.rs`'s writer thread)
/// already guarantees only one run is ever active at a time.
#[allow(clippy::too_many_arguments)]
pub fn start(
    state: &mut Option<RingState>,
    base_path: &Path,
    ring: Option<RingConfigJson>,
    autostop: Option<AutostopConfigJson>,
    idb: &InterfaceDescriptionBlock,
    hostname: &str,
    agent_version: &str,
    free_space_bytes: impl Fn(&Path) -> io::Result<u64>,
) -> Result<(), String> {
    let parent = base_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let free = free_space_bytes(parent)
        .map_err(|e| format!("could not check free space at {}: {e}", parent.display()))?;
    if free < DEFAULT_LOW_DISK_FLOOR_BYTES {
        return Err(format!(
            "refused: only {free} bytes free at {} — below the {DEFAULT_LOW_DISK_FLOOR_BYTES}-byte floor",
            parent.display()
        ));
    }

    let run_id = new_run_id().ok_or("could not generate a run id")?;
    let writer = open_next(base_path, &ring, 1, idb, hostname, agent_version)
        .map_err(|e| format!("could not open capture file: {e}"))?;

    // Wall-clock monotonic instants drive operator-requested duration limits
    // for the whole capture and for each individual ring member.
    *state = Some(RingState {
        writer,
        run_id,
        base_path: base_path.to_path_buf(),
        idb: idb.clone(),
        hostname: hostname.to_string(),
        agent_version: agent_version.to_string(),
        ring,
        autostop,
        current_index: 1,
        started_at: Instant::now(),
        file_started_at: Instant::now(),
        packets_this_file: 0,
        bytes_before_current_file: 0,
    });
    Ok(())
}

/// Operator-requested stop: closes and finalizes whatever file is
/// currently open, and reports it (KAN-327). A no-op, matching
/// `pause`/`resume`'s existing tolerance for a redundant call, if no run is
/// active.
pub fn stop(state: &mut Option<RingState>) -> Option<Finalized> {
    let ring_state = state.take()?;
    let final_path = member_path(
        &ring_state.base_path,
        &ring_state.ring,
        ring_state.current_index,
    );
    let segment = ring_state.segment();
    finalize(
        ring_state.writer,
        final_path,
        &ring_state.run_id,
        segment,
        "stopped",
    )
}

impl RingState {
    /// Writes one packet to the currently-open file and records it toward
    /// `ring.mode == "count"` rotation — bytes-as-a-stand-in-for-count
    /// would be wrong (see `should_rotate`), so this is a real, dedicated
    /// counter incremented only on a successful write.
    pub fn write_packet(
        &mut self,
        timestamp: std::time::SystemTime,
        direction: crate::pcapng::Direction,
        data: &[u8],
    ) -> io::Result<()> {
        self.writer.write_packet(timestamp, direction, data)?;
        self.packets_this_file += 1;
        Ok(())
    }

    /// Total bytes written across this whole run so far, including every
    /// already-rotated file — not just the currently-open one.
    pub fn bytes_written(&self) -> u64 {
        self.bytes_before_current_file + self.writer.bytes_written()
    }
}

fn should_rotate(ring_state: &RingState) -> bool {
    match &ring_state.ring {
        Some(cfg) if cfg.mode == "size" => ring_state.writer.bytes_written() >= cfg.threshold,
        Some(cfg) if cfg.mode == "duration" => {
            ring_state.file_started_at.elapsed().as_secs() >= cfg.threshold
        }
        Some(cfg) if cfg.mode == "count" => ring_state.packets_this_file >= cfg.threshold,
        _ => false,
    }
}

fn autostop_reason(ring_state: &RingState) -> Option<&'static str> {
    match &ring_state.autostop {
        Some(cfg)
            if cfg.mode == "duration"
                && ring_state.started_at.elapsed().as_secs() >= cfg.threshold =>
        {
            Some("duration")
        }
        Some(cfg) if cfg.mode == "totalSize" => {
            let total = ring_state.bytes_before_current_file + ring_state.writer.bytes_written();
            if total >= cfg.threshold {
                Some("totalSize")
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Called once per periodic tick (the same ~1s cadence `capture_stats`
/// already runs on) while a run is active: writes an Interface Statistics
/// block, then checks rotation, autostop, and the disk-space guard, in
/// that order. Returns `None` if no run is active (the writer thread's
/// caller should skip emitting `capture_file_status` from this call in
/// that case — the periodic emitter already has its own "no active run"
/// default). A firing autostop or low-disk condition closes the file
/// cleanly and clears `state` — the *last* file in the run is therefore
/// always complete, never truncated.
pub fn on_tick(
    state: &mut Option<RingState>,
    received: u64,
    dropped: u64,
    free_space_bytes: impl Fn(&Path) -> io::Result<u64>,
) -> Tick {
    let Some(ring_state) = state.as_mut() else {
        return Tick::default();
    };
    let _ = ring_state.writer.write_interface_stats(received, dropped);

    let reason = autostop_reason(ring_state);
    let parent = ring_state
        .base_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let low_disk = free_space_bytes(parent)
        .map(|free| free < DEFAULT_LOW_DISK_FLOOR_BYTES)
        .unwrap_or(false);

    if reason.is_some() || low_disk {
        let reason = reason.unwrap_or("lowDisk").to_string();
        let ring_state = state.take().unwrap();
        let final_path = member_path(
            &ring_state.base_path,
            &ring_state.ring,
            ring_state.current_index,
        );
        let bytes_written = ring_state.bytes_written();
        let path_str = final_path.display().to_string();
        let segment = ring_state.segment();
        let cause = if reason == "lowDisk" {
            "lowDisk"
        } else {
            "autostop"
        };
        let finalized = finalize(
            ring_state.writer,
            final_path,
            &ring_state.run_id,
            segment,
            cause,
        );
        return Tick {
            status: Some(CaptureFileStatusJson {
                writing: false,
                path: Some(path_str),
                bytes_written,
                ring_file: None,
                ring_total: None,
                autostop_reason: Some(reason),
                backpressure_drops: 0, // caller (main.rs) overwrites from its own atomic counter
            }),
            finalized,
            rotated: false,
        };
    }

    let mut finalized = None;
    let mut rotated = false;

    if should_rotate(ring_state) {
        let old_index = ring_state.current_index;
        let old_final = member_path(&ring_state.base_path, &ring_state.ring, old_index);
        let next_index = old_index + 1;
        match open_next(
            &ring_state.base_path,
            &ring_state.ring,
            next_index,
            &ring_state.idb,
            &ring_state.hostname,
            &ring_state.agent_version,
        ) {
            Ok(new_writer) => {
                let old_writer = std::mem::replace(&mut ring_state.writer, new_writer);
                ring_state.bytes_before_current_file += old_writer.bytes_written();
                ring_state.packets_this_file = 0;
                // Wall-clock monotonic start of the newly opened ring member.
                ring_state.file_started_at = Instant::now();
                finalized = finalize(
                    old_writer,
                    old_final,
                    &ring_state.run_id,
                    old_index,
                    "rotated",
                );
                ring_state.current_index = next_index;
                rotated = true;
            }
            // A failed rotation is not a reason to stop capturing — leave
            // the current (over-threshold) file open and keep writing to
            // it; the next tick will simply try to rotate again.
            Err(e) => {
                eprintln!("capture-agent: rotation failed, continuing with current file: {e}")
            }
        }
    }

    let ring_state = state.as_ref().unwrap();
    let status = Some(CaptureFileStatusJson {
        writing: true,
        path: Some(
            member_path(
                &ring_state.base_path,
                &ring_state.ring,
                ring_state.current_index,
            )
            .display()
            .to_string(),
        ),
        bytes_written: ring_state.bytes_written(),
        ring_file: ring_state.ring.as_ref().map(|_| ring_state.current_index),
        ring_total: None, // no fixed member count for size/duration/count-mode rings — every mode here rotates indefinitely, not into a fixed-size ring that wraps
        autostop_reason: None,
        backpressure_drops: 0,
    });
    Tick {
        status,
        finalized,
        rotated,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::LinkType;

    fn test_idb() -> InterfaceDescriptionBlock {
        InterfaceDescriptionBlock {
            interface_name: "lo".into(),
            link_type: LinkType::NullLoopback,
            snaplen: 65535,
        }
    }

    fn unique_base(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!("ring-test-{label}-{}.pcapng", std::process::id()))
    }

    fn ample_free_space(_: &Path) -> io::Result<u64> {
        Ok(u64::MAX / 2)
    }

    fn no_free_space(_: &Path) -> io::Result<u64> {
        Ok(0)
    }

    #[test]
    fn a_non_ring_capture_writes_directly_to_the_named_path_with_no_suffix() {
        let base = unique_base("no-ring");
        let mut state: Option<RingState> = None;
        start(
            &mut state,
            &base,
            None,
            None,
            &test_idb(),
            "host",
            "0.1.0",
            ample_free_space,
        )
        .unwrap();
        assert!(
            partial_path(&base).exists(),
            "before stop(), the file must exist only under its .partial name"
        );
        stop(&mut state);
        assert!(
            base.exists(),
            "the operator-named path itself must exist, no numbered suffix"
        );
        std::fs::remove_file(&base).ok();
    }

    #[test]
    fn a_size_triggered_rotation_produces_a_complete_openable_file_and_starts_a_fresh_one() {
        let base = unique_base("size-rotate");
        let mut state: Option<RingState> = None;
        start(
            &mut state,
            &base,
            Some(RingConfigJson {
                mode: "size".into(),
                threshold: 100,
            }),
            None,
            &test_idb(),
            "host",
            "0.1.0",
            ample_free_space,
        )
        .unwrap();

        for _ in 0..5 {
            state
                .as_mut()
                .unwrap()
                .write_packet(
                    std::time::SystemTime::now(),
                    crate::pcapng::Direction::Inbound,
                    &[0u8; 64],
                )
                .unwrap();
        }

        let status = on_tick(&mut state, 5, 0, ample_free_space).status.unwrap();
        assert!(status.writing);
        assert_eq!(status.ring_file, Some(2), "should have rotated into file 2");

        let first_final = member_path(
            &base,
            &Some(RingConfigJson {
                mode: "size".into(),
                threshold: 100,
            }),
            1,
        );
        assert!(
            first_final.exists(),
            "rotated-out file should be visible under its final name"
        );
        assert!(
            !partial_path(&first_final).exists(),
            "no .partial should remain for a completed rotation"
        );

        stop(&mut state);
        let second_final = member_path(
            &base,
            &Some(RingConfigJson {
                mode: "size".into(),
                threshold: 100,
            }),
            2,
        );
        assert!(second_final.exists());

        std::fs::remove_file(&first_final).ok();
        std::fs::remove_file(&second_final).ok();
    }

    #[test]
    fn a_count_triggered_rotation_fires_after_the_configured_packet_count() {
        let base = unique_base("count-rotate");
        let mut state: Option<RingState> = None;
        start(
            &mut state,
            &base,
            Some(RingConfigJson {
                mode: "count".into(),
                threshold: 3,
            }),
            None,
            &test_idb(),
            "host",
            "0.1.0",
            ample_free_space,
        )
        .unwrap();

        for _ in 0..3 {
            state
                .as_mut()
                .unwrap()
                .write_packet(
                    std::time::SystemTime::now(),
                    crate::pcapng::Direction::Outbound,
                    &[1, 2, 3],
                )
                .unwrap();
        }
        let status = on_tick(&mut state, 3, 0, ample_free_space).status.unwrap();
        assert_eq!(
            status.ring_file,
            Some(2),
            "3 packets at threshold 3 should trigger rotation"
        );

        let first_final = member_path(
            &base,
            &Some(RingConfigJson {
                mode: "count".into(),
                threshold: 3,
            }),
            1,
        );
        let second_final = member_path(
            &base,
            &Some(RingConfigJson {
                mode: "count".into(),
                threshold: 3,
            }),
            2,
        );
        stop(&mut state);
        std::fs::remove_file(&first_final).ok();
        std::fs::remove_file(&second_final).ok();
    }

    /// Moves every clock this run's duration checks read back by `secs`,
    /// as if that much time had already passed in the current file.
    fn backdate_current_file(state: &mut Option<RingState>, secs: u64) {
        let ring_state = state.as_mut().unwrap();
        let earlier = Instant::now() - std::time::Duration::from_secs(secs);
        ring_state.started_at = earlier;
        ring_state.file_started_at = earlier;
    }

    #[test]
    fn a_duration_triggered_rotation_waits_a_full_period_before_rotating_again() {
        // JAM-180: the duration threshold must be measured from when the
        // *current* file opened. Measured from run start, it stays exceeded
        // after the first rotation and every later ~1s tick rotates again.
        let base = unique_base("duration-rotate");
        let ring = || {
            Some(RingConfigJson {
                mode: "duration".into(),
                threshold: 60,
            })
        };
        let mut state: Option<RingState> = None;
        start(
            &mut state,
            &base,
            ring(),
            None,
            &test_idb(),
            "host",
            "0.1.0",
            ample_free_space,
        )
        .unwrap();

        backdate_current_file(&mut state, 61);
        let status = on_tick(&mut state, 0, 0, ample_free_space).status.unwrap();
        assert_eq!(
            status.ring_file,
            Some(2),
            "a file older than the threshold should rotate"
        );

        // The next ticks happen well inside the new file's 60s window.
        for _ in 0..3 {
            let status = on_tick(&mut state, 0, 0, ample_free_space).status.unwrap();
            assert_eq!(
                status.ring_file,
                Some(2),
                "a freshly opened file must not rotate again before its own 60s"
            );
        }

        stop(&mut state);
        for index in 1..=5 {
            std::fs::remove_file(member_path(&base, &ring(), index)).ok();
        }
    }

    #[test]
    fn autostop_by_duration_is_still_measured_from_the_start_of_the_run() {
        // JAM-180 must not change autostop: a run-length limit spans every
        // rotated file, so it stays measured from run start.
        let base = unique_base("duration-autostop-span");
        let ring = || {
            Some(RingConfigJson {
                mode: "duration".into(),
                threshold: 60,
            })
        };
        let mut state: Option<RingState> = None;
        start(
            &mut state,
            &base,
            ring(),
            Some(AutostopConfigJson {
                mode: "duration".into(),
                threshold: 90,
            }),
            &test_idb(),
            "host",
            "0.1.0",
            ample_free_space,
        )
        .unwrap();

        backdate_current_file(&mut state, 61);
        assert_eq!(
            on_tick(&mut state, 0, 0, ample_free_space)
                .status
                .unwrap()
                .ring_file,
            Some(2)
        );
        // 91s since the run started, but file 2 has only just opened (its
        // own clock is ~0s): autostop must fire anyway.
        state.as_mut().unwrap().started_at = Instant::now() - std::time::Duration::from_secs(91);
        let status = on_tick(&mut state, 0, 0, ample_free_space).status.unwrap();
        assert_eq!(status.autostop_reason.as_deref(), Some("duration"));

        for index in 1..=3 {
            std::fs::remove_file(member_path(&base, &ring(), index)).ok();
        }
    }

    #[test]
    fn autostop_by_duration_closes_the_file_cleanly_and_reports_the_reason() {
        let base = unique_base("autostop-duration");
        let mut state: Option<RingState> = None;
        start(
            &mut state,
            &base,
            None,
            Some(AutostopConfigJson {
                mode: "duration".into(),
                threshold: 0,
            }),
            &test_idb(),
            "host",
            "0.1.0",
            ample_free_space,
        )
        .unwrap();

        let status = on_tick(&mut state, 0, 0, ample_free_space).status.unwrap(); // threshold 0 fires immediately
        assert_eq!(status.autostop_reason.as_deref(), Some("duration"));
        assert!(!status.writing);
        assert!(state.is_none(), "autostop must clear the active run");
        assert!(
            base.exists(),
            "the last file in the run must still be complete and visible"
        );

        std::fs::remove_file(&base).ok();
    }

    #[test]
    fn autostop_by_total_size_accounts_for_bytes_across_a_prior_rotation() {
        let base = unique_base("autostop-totalsize");
        let mut state: Option<RingState> = None;
        start(
            &mut state,
            &base,
            // Threshold 50: even a single 64-byte-payload EPB (~100+ bytes
            // once framed) already exceeds it, so one packet is guaranteed
            // to trigger rotation on the very next tick.
            Some(RingConfigJson {
                mode: "size".into(),
                threshold: 50,
            }),
            // Threshold 1000: comfortably more than one packet's framed
            // size, so it can't fire after just the first rotation below —
            // only after enough further packets in the *second* file push
            // the running total (first file + second file) past it.
            Some(AutostopConfigJson {
                mode: "totalSize".into(),
                threshold: 1000,
            }),
            &test_idb(),
            "host",
            "0.1.0",
            ample_free_space,
        )
        .unwrap();

        // First file: exactly one packet, comfortably over the 50-byte
        // rotation threshold but nowhere near the 1000-byte totalSize floor.
        state
            .as_mut()
            .unwrap()
            .write_packet(
                std::time::SystemTime::now(),
                crate::pcapng::Direction::Inbound,
                &[0u8; 64],
            )
            .unwrap();
        let status = on_tick(&mut state, 1, 0, ample_free_space).status.unwrap();
        assert!(
            status.writing,
            "1000-byte totalSize floor must not fire after a single ~100-byte packet"
        );
        assert_eq!(
            status.ring_file,
            Some(2),
            "the 50-byte size threshold must have already rotated into file 2"
        );
        let bytes_after_rotation = status.bytes_written;
        assert!(bytes_after_rotation > 0 && bytes_after_rotation < 1000);

        // Second file: enough further packets that the RUNNING total (first
        // file + this one) clears the 1000-byte totalSize floor.
        for _ in 0..15 {
            state
                .as_mut()
                .unwrap()
                .write_packet(
                    std::time::SystemTime::now(),
                    crate::pcapng::Direction::Inbound,
                    &[0u8; 64],
                )
                .unwrap();
        }
        let status = on_tick(&mut state, 16, 0, ample_free_space).status.unwrap();
        assert_eq!(status.autostop_reason.as_deref(), Some("totalSize"));
        assert!(status.bytes_written >= 1000);

        let first_final = member_path(
            &base,
            &Some(RingConfigJson {
                mode: "size".into(),
                threshold: 50,
            }),
            1,
        );
        let second_final = member_path(
            &base,
            &Some(RingConfigJson {
                mode: "size".into(),
                threshold: 50,
            }),
            2,
        );
        std::fs::remove_file(&first_final).ok();
        std::fs::remove_file(&second_final).ok();
    }

    #[test]
    fn start_refuses_below_the_disk_space_floor() {
        let base = unique_base("low-disk-start");
        let mut state: Option<RingState> = None;
        let err = start(
            &mut state,
            &base,
            None,
            None,
            &test_idb(),
            "host",
            "0.1.0",
            no_free_space,
        )
        .unwrap_err();
        assert!(err.contains("below"), "got: {err}");
        assert!(state.is_none());
        assert!(!base.exists());
    }

    #[test]
    fn on_tick_stops_cleanly_when_free_space_drops_below_the_floor_mid_run() {
        let base = unique_base("low-disk-mid-run");
        let mut state: Option<RingState> = None;
        start(
            &mut state,
            &base,
            None,
            None,
            &test_idb(),
            "host",
            "0.1.0",
            ample_free_space,
        )
        .unwrap();

        let status = on_tick(&mut state, 0, 0, no_free_space).status.unwrap();
        assert_eq!(status.autostop_reason.as_deref(), Some("lowDisk"));
        assert!(state.is_none());
        assert!(
            base.exists(),
            "the file must still be finalized, not abandoned as .partial"
        );

        std::fs::remove_file(&base).ok();
    }

    fn size_ring(threshold: u64) -> Option<RingConfigJson> {
        Some(RingConfigJson {
            mode: "size".into(),
            threshold,
        })
    }

    fn write_packets(state: &mut Option<RingState>, n: usize) {
        for _ in 0..n {
            state
                .as_mut()
                .unwrap()
                .write_packet(
                    std::time::SystemTime::now(),
                    crate::pcapng::Direction::Inbound,
                    &[0u8; 64],
                )
                .unwrap();
        }
    }

    fn sha256_of(path: &Path) -> [u8; 32] {
        let digest = ring::digest::digest(&ring::digest::SHA256, &std::fs::read(path).unwrap());
        digest.as_ref().try_into().unwrap()
    }

    #[test]
    fn stop_reports_the_finished_file_as_segment_zero_of_a_plain_run() {
        // KAN-327: a plain (non-ring) recording is segment 0; the report
        // names the final path and matches the file on disk.
        let base = unique_base("finalized-stop");
        let mut state: Option<RingState> = None;
        start(
            &mut state,
            &base,
            None,
            None,
            &test_idb(),
            "host",
            "0.1.0",
            ample_free_space,
        )
        .unwrap();
        let run_id = state.as_ref().unwrap().run_id().to_string();
        write_packets(&mut state, 3);

        let finalized = stop(&mut state).expect("a closed file is reported");
        assert_eq!(finalized.path, base);
        assert_eq!(finalized.run_id, run_id);
        assert_eq!(finalized.segment, 0);
        assert_eq!(finalized.reason, "stopped");
        assert_eq!(finalized.summary.packets, 3);
        assert_eq!(
            finalized.summary.file_bytes,
            std::fs::metadata(&base).unwrap().len()
        );
        assert_eq!(finalized.summary.sha256, sha256_of(&base));
        assert!(stop(&mut state).is_none(), "nothing open, nothing reported");
        std::fs::remove_file(&base).ok();
    }

    #[test]
    fn a_rotation_reports_the_rotated_out_segment_and_stop_the_last_one() {
        let base = unique_base("finalized-rotate");
        let mut state: Option<RingState> = None;
        start(
            &mut state,
            &base,
            size_ring(100),
            None,
            &test_idb(),
            "host",
            "0.1.0",
            ample_free_space,
        )
        .unwrap();
        let run_id = state.as_ref().unwrap().run_id().to_string();
        write_packets(&mut state, 5);

        let tick = on_tick(&mut state, 5, 0, ample_free_space);
        let first = tick.finalized.expect("the rotated-out file is reported");
        let first_path = member_path(&base, &size_ring(100), 1);
        assert_eq!(first.path, first_path);
        assert_eq!(first.segment, 1);
        assert_eq!(first.reason, "rotated");
        assert_eq!(first.run_id, run_id);
        assert_eq!(first.summary.packets, 5);
        assert_eq!(first.summary.sha256, sha256_of(&first_path));

        write_packets(&mut state, 1);
        let last = stop(&mut state).unwrap();
        let second_path = member_path(&base, &size_ring(100), 2);
        assert_eq!(last.path, second_path);
        assert_eq!(last.segment, 2);
        assert_eq!(last.reason, "stopped");
        assert_eq!(last.run_id, run_id, "every segment shares the run id");
        assert_eq!(last.summary.packets, 1);
        std::fs::remove_file(&first_path).ok();
        std::fs::remove_file(&second_path).ok();
    }

    #[test]
    fn a_file_with_a_failed_write_is_kept_but_not_reported() {
        // KAN-327 review: the operator keeps the file under its final name,
        // but it isn't announced as cleanly closed.
        let base = unique_base("finalized-torn");
        let mut state: Option<RingState> = None;
        start(
            &mut state,
            &base,
            None,
            None,
            &test_idb(),
            "host",
            "0.1.0",
            ample_free_space,
        )
        .unwrap();
        write_packets(&mut state, 2);
        state.as_mut().unwrap().writer.mark_failed_for_test();
        assert!(stop(&mut state).is_none());
        assert!(base.exists(), "the file is still closed and kept");
        std::fs::remove_file(&base).ok();
    }

    #[test]
    fn a_rotation_whose_old_file_is_not_reported_still_says_it_rotated() {
        // KAN-327 review (Codex, #451): the next file is open either way, so
        // the caller must move its per-file drop baseline on even when the
        // outgoing file sends no event.
        let base = unique_base("rotate-torn");
        let mut state: Option<RingState> = None;
        start(
            &mut state,
            &base,
            size_ring(100),
            None,
            &test_idb(),
            "host",
            "0.1.0",
            ample_free_space,
        )
        .unwrap();
        write_packets(&mut state, 5);
        state.as_mut().unwrap().writer.mark_failed_for_test();

        let tick = on_tick(&mut state, 5, 0, ample_free_space);
        assert!(tick.finalized.is_none(), "a torn file is not announced");
        assert!(tick.rotated, "the next segment is open regardless");
        assert_eq!(state.as_ref().unwrap().current_index, 2);

        let quiet = on_tick(&mut state, 5, 0, ample_free_space);
        assert!(!quiet.rotated);
        stop(&mut state);
        std::fs::remove_file(member_path(&base, &size_ring(100), 1)).ok();
        std::fs::remove_file(member_path(&base, &size_ring(100), 2)).ok();
    }

    #[test]
    fn a_tick_that_neither_rotates_nor_stops_reports_no_file() {
        let base = unique_base("finalized-none");
        let mut state: Option<RingState> = None;
        start(
            &mut state,
            &base,
            size_ring(1_000_000),
            None,
            &test_idb(),
            "host",
            "0.1.0",
            ample_free_space,
        )
        .unwrap();
        write_packets(&mut state, 1);
        assert!(on_tick(&mut state, 1, 0, ample_free_space)
            .finalized
            .is_none());
        let last = stop(&mut state).unwrap();
        std::fs::remove_file(&last.path).ok();
    }

    #[test]
    fn autostop_and_low_disk_report_the_closed_file_with_their_reason() {
        for (label, autostop, free, reason) in [
            (
                "finalized-autostop",
                Some(AutostopConfigJson {
                    mode: "duration".into(),
                    threshold: 0,
                }),
                ample_free_space as fn(&Path) -> io::Result<u64>,
                "autostop",
            ),
            ("finalized-lowdisk", None, no_free_space, "lowDisk"),
        ] {
            let base = unique_base(label);
            let mut state: Option<RingState> = None;
            start(
                &mut state,
                &base,
                None,
                autostop,
                &test_idb(),
                "host",
                "0.1.0",
                ample_free_space,
            )
            .unwrap();
            write_packets(&mut state, 2);
            let tick = on_tick(&mut state, 2, 0, free);
            let finalized = tick.finalized.expect(label);
            assert_eq!(finalized.reason, reason, "{label}");
            assert_eq!(finalized.segment, 0, "{label}");
            assert_eq!(finalized.summary.sha256, sha256_of(&base), "{label}");
            assert!(state.is_none(), "{label}: the run ended");
            std::fs::remove_file(&base).ok();
        }
    }

    #[test]
    fn each_run_gets_a_fresh_uuid_shaped_id() {
        let mut ids = Vec::new();
        for label in ["run-id-a", "run-id-b"] {
            let base = unique_base(label);
            let mut state: Option<RingState> = None;
            start(
                &mut state,
                &base,
                None,
                None,
                &test_idb(),
                "host",
                "0.1.0",
                ample_free_space,
            )
            .unwrap();
            ids.push(state.as_ref().unwrap().run_id().to_string());
            stop(&mut state);
            std::fs::remove_file(&base).ok();
        }
        for id in &ids {
            let parts: Vec<&str> = id.split('-').collect();
            assert_eq!(
                parts.iter().map(|p| p.len()).collect::<Vec<_>>(),
                [8, 4, 4, 4, 12],
                "{id}"
            );
            assert!(id
                .chars()
                .all(|c| c == '-' || c.is_ascii_digit() || ('a'..='f').contains(&c)));
        }
        assert_ne!(ids[0], ids[1]);
    }

    #[test]
    fn a_crash_mid_write_leaves_every_already_rotated_file_valid() {
        let base = unique_base("crash-simulation");
        let mut state: Option<RingState> = None;
        start(
            &mut state,
            &base,
            Some(RingConfigJson {
                mode: "size".into(),
                threshold: 100,
            }),
            None,
            &test_idb(),
            "host",
            "0.1.0",
            ample_free_space,
        )
        .unwrap();
        for _ in 0..5 {
            state
                .as_mut()
                .unwrap()
                .write_packet(
                    std::time::SystemTime::now(),
                    crate::pcapng::Direction::Inbound,
                    &[0u8; 64],
                )
                .unwrap();
        }
        on_tick(&mut state, 5, 0, ample_free_space); // rotates — file 1 is now complete and renamed
        let first_final = member_path(
            &base,
            &Some(RingConfigJson {
                mode: "size".into(),
                threshold: 100,
            }),
            1,
        );
        assert!(first_final.exists());

        // Simulate a crash: drop `state` without calling stop(), so file 2
        // is abandoned as a .partial. File 1 must remain valid regardless.
        drop(state);
        assert!(
            first_final.exists(),
            "already-rotated file must survive an unclean shutdown of a later file"
        );
        let second_partial = partial_path(&member_path(
            &base,
            &Some(RingConfigJson {
                mode: "size".into(),
                threshold: 100,
            }),
            2,
        ));
        assert!(second_partial.exists(), "the in-flight file is expected to remain a .partial — that's the crash's honest footprint, not a bug");

        std::fs::remove_file(&first_final).ok();
        std::fs::remove_file(&second_partial).ok();
    }

    #[test]
    fn member_path_leaves_a_non_ring_base_path_completely_unmodified() {
        let base = Path::new("/tmp/mycapture.pcapng");
        assert_eq!(member_path(base, &None, 1), base);
        assert_eq!(member_path(base, &None, 7), base);
    }

    #[test]
    fn member_path_appends_a_fixed_width_index_only_when_ring_is_configured() {
        let base = Path::new("/tmp/mycapture.pcapng");
        let ring = Some(RingConfigJson {
            mode: "size".into(),
            threshold: 1,
        });
        assert_eq!(
            member_path(base, &ring, 7),
            Path::new("/tmp/mycapture-0007.pcapng")
        );
    }
}
