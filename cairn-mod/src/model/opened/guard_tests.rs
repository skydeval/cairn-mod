//! What reads a stored version, a record's live state or a source. Each is
//! a place a closed post could show or be fetched, so a new one is looked at
//! here first: does it ask [`super::may_read`] before it reads, or is it a
//! worker's, which shows nothing?

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// For each term, the files that name it and how many lines of each do
/// (tests, stubs, the command line and the import left out).
const READERS: &[(&str, &[(&str, usize)])] = &[
    (
        "decode::decode(",
        &[
            ("media/kryphocron.rs", 1),
            ("ui/context.rs", 1),
            ("ui/preview.rs", 1),
        ],
    ),
    (
        "value_cbor",
        &[
            ("clients/hydration.rs", 1),
            ("decode/mod.rs", 2),
            ("media/gate.rs", 1),
            ("media/kryphocron.rs", 1),
            ("media/umbrae_blobs.rs", 1),
            ("model/autotag.rs", 2),
            ("model/opened.rs", 2),
            ("model/snapshot.rs", 4),
            ("outbox/rows.rs", 1),
            ("ui/actions.rs", 3),
            ("ui/context.rs", 2),
            ("ui/inbox.rs", 1),
            ("ui/preview.rs", 1),
            ("ui/reports.rs", 1),
            ("ui/subject.rs", 1),
            ("umbrae_labeler/posts.rs", 1),
            ("xrpc/compat.rs", 3),
            ("xrpc/inbox/record.rs", 1),
            ("xrpc/report/views.rs", 1),
        ],
    ),
    (
        "covered_set(",
        &[
            ("intake/emit.rs", 2),
            ("intake/emit/divert.rs", 1),
            ("outbox/rows.rs", 2),
            ("ui/actions.rs", 3),
            ("ui/outbox.rs", 1),
        ],
    ),
    (
        "current_version(",
        &[
            ("clients/hydration.rs", 1),
            ("model/autotag.rs", 1),
            ("model/opened.rs", 1),
            ("model/snapshot.rs", 1),
            ("xrpc/compat.rs", 1),
        ],
    ),
    (
        "current_cid",
        &[
            ("model/snapshot.rs", 7),
            ("relay/backfill.rs", 2),
            ("ui/actions.rs", 1),
            ("ui/custom_actions.rs", 1),
            ("ui/preview.rs", 1),
            ("ui/report.rs", 1),
            ("ui/reports.rs", 1),
            ("ui/subject.rs", 1),
            ("workers/e5_reread.rs", 2),
            ("xrpc/inbox/record.rs", 1),
        ],
    ),
    (
        "subject_record_state",
        &[
            ("intake/capture.rs", 4),
            ("model/snapshot.rs", 9),
            ("model/snapshot/chain.rs", 8),
            ("model/snapshot/e5.rs", 4),
            ("model/snapshot/takedown_reread.rs", 9),
            ("outbox/own_takedown.rs", 2),
            ("purge/mod.rs", 2),
            ("reindex/worker.rs", 4),
            ("relay/apply.rs", 2),
            ("relay/backfill.rs", 2),
            ("relay/followup.rs", 4),
            ("relay/outcome.rs", 3),
            ("ui/actions.rs", 2),
            ("ui/custom_actions.rs", 1),
            ("ui/manual.rs", 1),
            ("ui/preview.rs", 2),
            ("ui/report.rs", 1),
            ("ui/reports.rs", 1),
            ("ui/subject.rs", 1),
            ("workers/e5_reread.rs", 9),
            ("workers/snapshot.rs", 1),
            ("workers/takedown_reread.rs", 4),
            ("xrpc/inbox/record.rs", 1),
        ],
    ),
    (
        " live_state(",
        &[
            ("model/snapshot.rs", 2),
            ("ui/capture.rs", 1),
            ("workers/e5_reread.rs", 2),
        ],
    ),
    (
        "reveal_read(",
        &[
            ("intake/reveal_fetch.rs", 1),
            ("ui/capture.rs", 1),
            ("ui/service.rs", 1),
        ],
    ),
    (
        "manual_reread(",
        &[
            ("ui/actions.rs", 2),
            ("ui/service.rs", 1),
            ("workers/e5_reread.rs", 1),
        ],
    ),
    (".refresh(&subject)", &[("ui/subject.rs", 1)]),
    (
        ".reads_for(",
        &[
            ("intake/emit.rs", 3),
            ("intake/emit/revoke.rs", 1),
            ("intake/flag.rs", 1),
            ("intake/mod.rs", 1),
        ],
    ),
    (
        ".reread(",
        &[("workers/e5_reread.rs", 1), ("workers/snapshot.rs", 2)],
    ),
    (
        "get_record_versions(",
        &[
            ("clients/prism/e5.rs", 1),
            ("intake/capture.rs", 1),
            ("model/snapshot/chain.rs", 3),
            ("model/snapshot/e5.rs", 1),
            ("reindex/worker.rs", 1),
        ],
    ),
    (
        "get_umbrae_versions(",
        &[("clients/prism/e5.rs", 1), ("model/snapshot/chain.rs", 2)],
    ),
    (
        "blob_cids",
        &[
            ("db/audit.rs", 8),
            ("decode/mod.rs", 2),
            ("intake/emit.rs", 5),
            ("intake/emit/divert.rs", 5),
            ("model/cid.rs", 1),
            ("model/events.rs", 2),
            ("model/events/fold.rs", 4),
            ("model/events/write.rs", 7),
            ("model/record.rs", 2),
            ("outbox/release.rs", 1),
            ("outbox/restore.rs", 2),
            ("outbox/rows.rs", 5),
            ("ui/actions.rs", 3),
            ("ui/outbox.rs", 2),
            ("ui/work/similar.rs", 2),
            ("xrpc/compat.rs", 3),
            ("xrpc/direct_moderation.rs", 2),
            ("xrpc/emit_event.rs", 4),
            ("xrpc/emit_events.rs", 2),
            ("xrpc/moderation.rs", 3),
        ],
    ),
    (
        "subject_snapshot",
        &[
            ("media/gate.rs", 1),
            ("media/kryphocron.rs", 2),
            ("media/umbrae_blobs.rs", 2),
            ("model/autotag.rs", 1),
            ("model/opened.rs", 7),
            ("model/snapshot.rs", 15),
            ("model/snapshot/takedown_reread.rs", 1),
            ("outbox/rows.rs", 1),
            ("purge/mod.rs", 2),
            ("relay/backfill.rs", 2),
            ("relay/outcome.rs", 4),
            ("ui/actions.rs", 4),
            ("ui/context.rs", 2),
            ("ui/custom_actions.rs", 1),
            ("ui/inbox.rs", 1),
            ("ui/manual.rs", 1),
            ("ui/preview.rs", 1),
            ("ui/report.rs", 1),
            ("ui/reports.rs", 1),
            ("ui/subject.rs", 4),
            ("umbrae_labeler/posts.rs", 1),
            ("xrpc/compat.rs", 1),
            ("xrpc/inbox/record.rs", 1),
        ],
    ),
];

/// The functions that build what a screen shows of a post, read as
/// [`READERS`] is. A screen that draws the content of a kryphocron or Umbrae
/// post writes an entry of the openings log ([`crate::model::openings`]), so a
/// new caller is looked at here first and added to [`LOGGED`]. The list cannot
/// see a template that starts drawing what its screen already read.
const DRAWERS: &[(&str, &[(&str, usize)])] = &[
    (
        "compact(",
        &[
            ("ui/case.rs", 3),
            ("ui/context.rs", 1),
            ("ui/preview.rs", 4),
            ("ui/work/similar.rs", 1),
            ("ui/work/thread.rs", 1),
        ],
    ),
    (
        "compact_by(",
        &[
            ("ui/case.rs", 1),
            ("ui/context.rs", 1),
            ("ui/preview.rs", 2),
        ],
    ),
    (
        "thread_above(",
        &[("ui/context.rs", 2), ("ui/preview.rs", 2)],
    ),
    ("preview::gather(", &[("ui/case.rs", 1)]),
    (
        "case::content(",
        &[("ui/activity.rs", 1), ("ui/subject_cards.rs", 1)],
    ),
    (
        "Case::load(",
        &[
            ("ui/work/board.rs", 1),
            ("ui/work/focus.rs", 3),
            ("ui/work/inbox.rs", 2),
            ("ui/work/rows.rs", 1),
            ("ui/work/stack.rs", 2),
            ("ui/work/thread.rs", 2),
            ("ui/work/wall.rs", 1),
        ],
    ),
    (
        "CaseView::of",
        &[
            ("ui/work/focus.rs", 1),
            ("ui/work/inbox.rs", 1),
            ("ui/work/stack.rs", 1),
            ("ui/work/thread.rs", 1),
            ("ui/work/thumb.rs", 1),
        ],
    ),
    ("CaseView::summary", &[("ui/work/stack.rs", 1)]),
    (
        "scan_list(",
        &[
            ("ui/work/focus.rs", 3),
            ("ui/work/stack.rs", 2),
            ("ui/work/thread.rs", 1),
        ],
    ),
    (
        "CaseQueue::gather(",
        &[
            ("ui/work/focus.rs", 1),
            ("ui/work/inbox.rs", 1),
            ("ui/work/rows.rs", 1),
            ("ui/work/wall.rs", 1),
        ],
    ),
    (".summaries(", &[("ui/home.rs", 1), ("ui/work/board.rs", 1)]),
    (
        "closed_today(",
        &[("ui/case.rs", 1), ("ui/work/board.rs", 1)],
    ),
    (
        "kryphocron_refs(",
        &[("media/gate.rs", 1), ("media/kryphocron.rs", 1)],
    ),
    (
        "umbrae_refs(",
        &[
            ("media/gate.rs", 1),
            ("media/umbrae_blobs.rs", 1),
            ("ui/context.rs", 2),
        ],
    ),
];

/// A file that logs what it draws.
const RECORDS: &str = "records";

/// Each file of [`DRAWERS`]: that it [`RECORDS`], or why it does not.
const LOGGED: &[(&str, &str)] = &[
    ("media/gate.rs", RECORDS),
    ("media/kryphocron.rs", "defines the refs; the gate serves"),
    ("media/umbrae_blobs.rs", "defines the refs; the gate serves"),
    // The shared readers, which leave it to the screens, and what the screens
    // call: `Case::log`, `log_rows`. A list's scan and a POST's case load draw
    // nothing.
    ("ui/case.rs", RECORDS),
    ("ui/activity.rs", RECORDS),
    ("ui/context.rs", RECORDS),
    ("ui/home.rs", RECORDS),
    ("ui/preview.rs", RECORDS),
    ("ui/subject_cards.rs", RECORDS),
    ("ui/work/board.rs", RECORDS),
    ("ui/work/focus.rs", RECORDS),
    ("ui/work/inbox.rs", RECORDS),
    ("ui/work/rows.rs", RECORDS),
    (
        "ui/work/similar.rs",
        "compares links and images; the wall draws the cases",
    ),
    ("ui/work/stack.rs", RECORDS),
    ("ui/work/thread.rs", RECORDS),
    ("ui/work/thumb.rs", RECORDS),
    ("ui/work/wall.rs", RECORDS),
];

/// The calls that write an entry.
const LOG_CALLS: [&str; 4] = ["openings::show(", "openings::image(", ".log(&", "log_rows("];

fn walk(dir: &Path, root: &Path, out: &mut Vec<(String, String)>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            walk(&p, root, out);
            continue;
        }
        if p.extension().is_none_or(|x| x != "rs") {
            continue;
        }
        let name = p.strip_prefix(root).unwrap().to_str().unwrap();
        let skipped = name.trim_end_matches(".rs").split('/').any(|part| {
            part.contains("tests") || matches!(part, "testing" | "stubs" | "import" | "cli")
        });
        if !skipped {
            out.push((name.to_owned(), std::fs::read_to_string(&p).unwrap()));
        }
    }
}

/// Every source file read here, by its path under `src`.
fn sources() -> Vec<(String, String)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    walk(&root, &root, &mut files);
    files
}

/// The files naming `term` outside a comment or a test module, with how many
/// lines do.
fn naming<'a>(files: &'a [(String, String)], term: &str) -> BTreeMap<&'a str, usize> {
    let mut found = BTreeMap::new();
    for (name, text) in files {
        let n = text
            .lines()
            .take_while(|l| l.trim() != "mod tests {")
            .filter(|l| !l.trim_start().starts_with("//") && l.contains(term))
            .count();
        if n > 0 {
            found.insert(name.as_str(), n);
        }
    }
    found
}

#[test]
fn every_reader_of_a_stored_post_is_known() {
    let files = sources();
    for (term, known) in READERS {
        let known: BTreeMap<&str, usize> = known.iter().copied().collect();
        assert_eq!(
            naming(&files, term),
            known,
            "`{term}`: a new reader asks `opened::may_read` first, then is listed here"
        );
    }
}

#[test]
fn every_screen_that_draws_a_post_is_known() {
    let files = sources();
    let mut drawers = BTreeSet::new();
    for (term, known) in DRAWERS {
        let known: BTreeMap<&str, usize> = known.iter().copied().collect();
        assert_eq!(
            naming(&files, term),
            known,
            "`{term}`: a screen that draws a post logs it, then is listed here"
        );
        drawers.extend(known.into_keys());
    }
    let listed: BTreeSet<&str> = LOGGED.iter().map(|(f, _)| *f).collect();
    assert_eq!(drawers, listed, "each file says whether it logs");
    let logging: BTreeSet<&str> = LOG_CALLS
        .iter()
        .flat_map(|c| naming(&files, c).into_keys())
        .collect();
    for (file, why) in LOGGED {
        assert_eq!(logging.contains(file), *why == RECORDS, "{file}: {why}");
    }
}
