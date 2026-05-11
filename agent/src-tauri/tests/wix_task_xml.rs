//! Phase A.6 PR-2 of the TDD retrofit — regression test for Task Scheduler
//! XML schema constraints that bit us during the PR-7c install smoke.
//!
//! The bug: `agent/installer/wix/Hawcx-DesktopAgent.xml` had
//! `<RestartOnFailure><Interval>PT30S</Interval></RestartOnFailure>`
//! which schtasks /Create /XML rejected with
//! "The task XML contains a value which is incorrectly formatted or out
//! of range. (87,25):Interval:PT30S". The PR-7c /code-review accepted
//! `PT30S` thinking it satisfied spec §8.1's "30s delay, 3 retries
//! within 1 hour" — but Task Scheduler's XML schema rejects
//! `RestartOnFailure/Interval` values shorter than PT1M (1 minute). The
//! 30-second figure in the spec was conflated with the EventTrigger's
//! own `<Delay>PT30S</Delay>` which IS allowed because it's a different
//! schema element with no minimum-duration constraint.
//!
//! Scope: these tests cover the two `RestartOnFailure` constraints we
//! actually hit (Interval lower bound from the TS 1.4 schema, Interval
//! upper bound from the spec's 1-hour retry budget computed against the
//! Count field as read from the XML). The TS 1.4 schema has other
//! numeric fields (ExecutionTimeLimit, Priority, ...) that are NOT
//! covered here — add tests as needed when those fields gain
//! constraints we want to enforce. A future maintainer "helpfully"
//! lowering Interval to PT30S again, or bumping Count without
//! recomputing the retry window, gets caught at `cargo test` time
//! instead of `msiexec /i` time.
//!
//! Tests live in `agent/src-tauri/tests/` (not under
//! `agent/installer/wix/`) because the existing CI rust job has
//! `working-directory: agent/src-tauri` and runs `cargo test
//! --all-targets`. Integration tests there get picked up automatically.

use std::path::PathBuf;

/// Resolve the canonical Hawcx-DesktopAgent.xml path from this test's
/// crate root. `CARGO_MANIFEST_DIR` is set by cargo at compile time to
/// the path of the Cargo.toml owning the test — `agent/src-tauri/` for
/// us. The XML sits at `agent/installer/wix/Hawcx-DesktopAgent.xml`.
fn task_xml_path() -> PathBuf {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    PathBuf::from(manifest_dir)
        .join("..")
        .join("installer")
        .join("wix")
        .join("Hawcx-DesktopAgent.xml")
}

/// Read the XML once per test; cheap (it's a few KB) and keeps each
/// test self-contained.
fn load_xml() -> String {
    let path = task_xml_path();
    std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("could not read {}: {e}", path.display()))
}

/// Extract the inner text of a single XML element by tag name, scoped
/// to a starting offset (so callers can scope a child element to its
/// parent's substring). Returns the trimmed contents. Panics with an
/// actionable message if the open or close tag is missing — these
/// tests run against a tracked file in the repo, so a missing element
/// is itself a regression worth a loud failure.
fn element_text<'a>(xml: &'a str, tag: &str) -> &'a str {
    let open_marker = format!("<{tag}>");
    let close_marker = format!("</{tag}>");
    let open = xml
        .find(&open_marker)
        .unwrap_or_else(|| panic!("XML missing <{tag}> element"));
    let close = xml[open..]
        .find(&close_marker)
        .map(|i| open + i)
        .unwrap_or_else(|| panic!("XML missing </{tag}> element"));
    xml[open + open_marker.len()..close].trim()
}

/// Find the textual content of the first `<RestartOnFailure>...</RestartOnFailure>`
/// block's `<Interval>...</Interval>` child. Returns the literal ISO 8601
/// duration string (e.g., `"PT1M"`, `"PT30S"`).
fn restart_on_failure_interval(xml: &str) -> &str {
    let block_open = xml
        .find("<RestartOnFailure>")
        .expect("XML missing <RestartOnFailure> block");
    let block_close = xml[block_open..]
        .find("</RestartOnFailure>")
        .map(|i| block_open + i)
        .expect("XML missing </RestartOnFailure>");
    element_text(&xml[block_open..block_close], "Interval")
}

/// Find the textual content of `<RestartOnFailure>/<Count>`. Returns
/// the literal integer string (e.g., `"3"`). The upper-bound test reads
/// this dynamically so changing `<Count>` in the XML doesn't silently
/// invalidate the "3 retries within 1 hour" computation.
fn restart_on_failure_count(xml: &str) -> u64 {
    let block_open = xml
        .find("<RestartOnFailure>")
        .expect("XML missing <RestartOnFailure> block");
    let block_close = xml[block_open..]
        .find("</RestartOnFailure>")
        .map(|i| block_open + i)
        .expect("XML missing </RestartOnFailure>");
    let text = element_text(&xml[block_open..block_close], "Count");
    text.parse()
        .unwrap_or_else(|e| panic!("RestartOnFailure/Count {text:?} not a u64: {e}"))
}

/// Parse a single-unit ISO 8601 duration of the form `PT<n>S`, `PT<n>M`,
/// or `PT<n>H` into total seconds. Combined-unit shapes (e.g.,
/// `PT1M30S`) ARE valid per the Task Scheduler 1.4 XSD but the shipped
/// task XML doesn't use them, so this parser intentionally rejects
/// them as `None` — the call site converts that into a panic with a
/// "single-unit shapes only" message. If a future task-XML revision
/// needs combined durations, lift the parser to a regex- or
/// state-machine-based form; until then, simple is better.
fn duration_to_seconds(d: &str) -> Option<u64> {
    let rest = d.strip_prefix("PT")?;
    let last = rest.chars().last()?;
    let num: u64 = rest[..rest.len() - 1].parse().ok()?;
    match last {
        'S' => Some(num),
        'M' => Some(num * 60),
        'H' => Some(num * 3600),
        _ => None,
    }
}

/// Task Scheduler 1.4 `RestartOnFailure/Interval` minimum (PT1M = 60s).
/// Documented at <https://learn.microsoft.com/windows/win32/taskschd/restartonfailure-interval-element>.
const RESTART_INTERVAL_MIN_SECONDS: u64 = 60;

/// Spec §8.1's recovery budget: all retries must land within 1 hour
/// of the original failure. With `Count` retries and `Interval`
/// between each, the final retry fires at `Count * Interval` seconds,
/// so `Count * Interval <= 3600` is the constraint.
const SPEC_RECOVERY_BUDGET_SECONDS: u64 = 3600;

#[test]
fn restart_on_failure_interval_meets_task_scheduler_minimum() {
    // Task Scheduler 1.4's RestartOnFailure/Interval schema rejects
    // values shorter than PT1M (60 seconds). schtasks /Create /XML
    // surfaces this as "The task XML contains a value which is
    // incorrectly formatted or out of range" — the install fails
    // and MSI rolls back. Catching this at `cargo test` time saves a
    // 5-minute MSI build + install round-trip per regression.
    let xml = load_xml();
    let interval = restart_on_failure_interval(&xml);
    let seconds = duration_to_seconds(interval).unwrap_or_else(|| {
        panic!(
            "Unable to parse RestartOnFailure/Interval as a single-unit \
             ISO 8601 duration (PT<n>S, PT<n>M, or PT<n>H): {interval:?}. \
             If you intentionally introduced a combined-unit duration like \
             PT1M30S, lift `duration_to_seconds` to a full parser."
        )
    });

    let count = restart_on_failure_count(&xml);
    let max_seconds = SPEC_RECOVERY_BUDGET_SECONDS / count;

    assert!(
        seconds >= RESTART_INTERVAL_MIN_SECONDS,
        "RestartOnFailure/Interval is {interval} ({seconds}s) but Task \
         Scheduler's XML schema rejects values shorter than PT1M ({}s). \
         schtasks /Create /XML will fail with 'incorrectly formatted or \
         out of range'. Pick a value between PT1M and {max_seconds}s \
         to stay within spec §8.1's '{count} retries within 1 hour' \
         budget.",
        RESTART_INTERVAL_MIN_SECONDS
    );
}

#[test]
fn restart_on_failure_interval_fits_within_one_hour_spec_budget() {
    // Spec §8.1: "Restart-on-failure enabled: 30s delay, 3 retries
    // within 1 hour." Task Scheduler does `Count` retries with `Interval`
    // gap between each. The final retry fires at `Count * Interval`.
    // To stay within the 1-hour spec budget, `Count * Interval <= 3600`.
    //
    // `Count` is read from the XML rather than hardcoded as 3, so a
    // future maintainer who bumps Count to 4 (and accidentally leaves
    // Interval at PT15M, pushing the 4th retry to T+60min — at the
    // boundary) gets a sharper signal than a silent pass against a
    // frozen constant.
    let xml = load_xml();
    let interval = restart_on_failure_interval(&xml);
    let seconds = duration_to_seconds(interval).unwrap_or_else(|| {
        panic!("Unable to parse Interval as single-unit duration: {interval:?}")
    });
    let count = restart_on_failure_count(&xml);
    let max_seconds_per_retry = SPEC_RECOVERY_BUDGET_SECONDS / count;
    let final_retry_at = seconds.saturating_mul(count);

    assert!(
        final_retry_at <= SPEC_RECOVERY_BUDGET_SECONDS,
        "RestartOnFailure/Interval is {interval} ({seconds}s) with Count={count}, \
         which would push the final retry to T+{final_retry_at}s > 3600s — \
         past spec §8.1's 1-hour budget. Pick an Interval <= {max_seconds_per_retry}s \
         OR lower Count."
    );
}

#[test]
fn restart_on_failure_count_is_a_positive_integer() {
    // Guard against Count going to 0 (Task Scheduler accepts 0 but
    // it disables retries entirely — likely never the intent) or a
    // typo'd non-numeric value.
    let xml = load_xml();
    let count = restart_on_failure_count(&xml);
    assert!(
        count > 0,
        "RestartOnFailure/Count is {count} — must be positive or the \
         restart-on-failure recovery path is effectively disabled."
    );
}

#[test]
fn duration_parser_handles_seconds_minutes_hours() {
    // Smoke test for the inline parser, so a future maintainer can
    // refactor it confidently. PT0S is a degenerate but well-formed
    // input; the schema-minimum guard would catch it later.
    assert_eq!(duration_to_seconds("PT30S"), Some(30));
    assert_eq!(duration_to_seconds("PT1M"), Some(60));
    assert_eq!(duration_to_seconds("PT15M"), Some(900));
    assert_eq!(duration_to_seconds("PT1H"), Some(3600));
    assert_eq!(duration_to_seconds("PT0S"), Some(0));
    // Unsupported units return None — caller treats as parse failure.
    assert_eq!(duration_to_seconds("PT1D"), None);
    assert_eq!(duration_to_seconds("P1Y"), None);
    assert_eq!(duration_to_seconds("not a duration"), None);
}
