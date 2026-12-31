//! The source test: the compiler cannot see inside query strings, so this
//! test parses the crate's non-test code with `syn` and checks the shapes
//! that tell an account from another subject by absence, compare a path
//! without its partner, test a raw path or a stored kind as a string, or
//! compare a prefix-keyed column without its prefix.
//!
//! It walks the module tree from `src/lib.rs` and `src/main.rs`, following
//! every `mod x;` to its file and carrying `#[cfg(test)]` down; it skips
//! items that carry `#[cfg(test)]`, files named `*tests*.rs`, `tests/`
//! directories and `src/testing/`. A **unit** is one function body (its
//! closures and nested items included) or one `const` or `static` item.
//! Every string literal of a unit, those inside macro invocations
//! included, is compared with its whitespace collapsed and its case folded.
//! A unit fails a rule unless [`ALLOW`] names it with that rule ([`ALLOW_S8`]
//! for S8, per column):
//!
//! - **S1**, account by absence: `subject_uri IS NULL`, `IS NOT NULL`, `IS
//!   NOT DISTINCT FROM`, and an empty-string comparison of a path column.
//! - **S2**, a path without its partner: `record_path` named and `convo_id`
//!   never; `subject_record_path` named and `subject_type` never; the
//!   `report` table and `record_path` named and `subject_message_id` never.
//! - **S3**, a raw path tested for emptiness in Rust.
//! - **S4**, a stored kind compared as a string.
//! - **S5**, a file naming `SubjectKind` or `SubjectType` without
//!   `#![deny(clippy::wildcard_enum_match_arm)]`, or glob-importing either's
//!   variants.
//! - **S6**, `Enforceable::from_enforcement_row` outside the units that read
//!   back an enforcement table.
//! - **S7**, a second status writer; **S9**, a second outbox record writer.
//! - **S8**, a prefix-keyed column compared without its prefix (and digest,
//!   where its key has one), with aliases resolved to their tables; and a
//!   unit stating a later free-text column of a digest-carrying key without
//!   every earlier one's prefix and digest.

// syn's syntax enums are `#[non_exhaustive]`, so their matches keep a
// wildcard arm.
#![allow(clippy::wildcard_enum_match_arm)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use proc_macro2::{TokenStream, TokenTree};
use quote::ToTokens;
use regex::Regex;
use syn::visit::Visit;

/// `(file, unit, rule)`: a unit that keeps a rule's pattern on purpose.
const ALLOW: &[(&str, &str, &str)] = &[
    // The helpers and the keys write the patterns they exist for.
    ("src/model/subject/keys.rs", "pre_empty", "S1"),
    ("src/model/subject/sql.rs", "account_status_sql", "S1"),
    ("src/model/subject/sql.rs", "record_status_sql", "S1"),
    ("src/model/subject/sql.rs", "non_account_status_sql", "S1"),
    ("src/model/subject/sql.rs", "chat_status_sql", "S1"),
    ("src/model/subject/sql.rs", "account_event_sql", "S1"),
    (
        "src/model/subject/sql.rs",
        "account_status_events_sql",
        "S1",
    ),
    ("src/model/subject/sql.rs", "status_event_join", "S1"),
    ("src/model/subject/sql.rs", "event_status_parts", "S1"),
    ("src/model/subject/sql.rs", "status_report_join", "S1"),
    ("src/model/subject/sql.rs", "account_kind_report_sql", "S1"),
    ("src/model/subject/sql.rs", "record_report_sql", "S1"),
    ("src/model/subject/sql.rs", "status_collections_sql", "S2"),
    (
        "src/model/subject/sql.rs",
        "status_ignore_subjects_sql",
        "S2",
    ),
    ("src/model/subject/sql.rs", "record_status_sql", "S2"),
    ("src/model/subject/sql.rs", "chat_status_sql", "S2"),
    ("src/model/subject/sql.rs", "inbox_ticket_join", "S2"),
    ("src/model/subject/sql.rs", "account_kind_report_sql", "S2"),
    ("src/model/subject/sql.rs", "account_report_sql", "S2"),
    ("src/model/subject/sql.rs", "message_report_sql", "S2"),
    ("src/model/subject/sql.rs", "convo_report_sql", "S2"),
    ("src/model/subject/sql.rs", "record_report_sql", "S2"),
    ("src/model/subject/sql.rs", "umbrae_report_sql", "S2"),
    ("src/model/subject/sql.rs", "report_collections_sql", "S2"),
    ("src/model/subject/sql.rs", "Rows::push_where", "S2"),
    ("src/model/subject/sql.rs", "account_event_sql", "S2"),
    (
        "src/model/subject/sql.rs",
        "account_status_events_sql",
        "S2",
    ),
    ("src/model/subject/sql.rs", "status_report_join", "S2"),
    // The keys decode and bind their own columns, and tell a row's kind
    // from them.
    ("src/model/subject/keys.rs", "StatusKey::kind", "S3"),
    ("src/model/subject/keys.rs", "ReportKey::from_columns", "S3"),
    ("src/model/subject.rs", "Subject::from_stored", "S3"),
    (
        "src/model/subject/sql.rs",
        "account_or_record_status_sql",
        "S2",
    ),
    // Record events only: a record event's URI is set.
    (
        "src/intake/capture.rs",
        "Intake::account_capture_uris",
        "S1",
    ),
    ("src/model/subject/keys.rs", "StatusKey::from_row", "S2"),
    ("src/model/subject/keys.rs", "StatusKey::pred", "S2"),
    ("src/model/subject/keys.rs", "STATUS_KEY_COLUMNS", "S2"),
    ("src/model/subject/keys.rs", "EventKey::from_row", "S2"),
    // The path part of an event match: every caller states the type beside
    // it (`EventMatch::pred`, `events_by_param_sql`).
    ("src/model/subject/keys.rs", "EventMatch::path_pred", "S2"),
    ("src/model/subject/keys.rs", "ReportKey::from_row", "S2"),
    ("src/model/subject/keys.rs", "ReportKey::pred", "S2"),
    ("src/model/subject/keys.rs", "REPORT_KEY_COLUMNS", "S2"),
    // The status writer: the fold's one writer of the table.
    ("src/model/events/write.rs", "upsert_status", "S7"),
    // The outbox's record writers.
    ("src/outbox/rows.rs", "upsert_subject_row", "S9"),
    ("src/outbox/rows.rs", "add_parent", "S9"),
    ("src/outbox/rename.rs", "rewrite_target", "S9"),
    // The index step's DDL names the key columns it indexes, not a query.
    ("src/db/indexes.rs", "LABELER_INDEXES", "S2"),
    // The second Enforceable constructor's readers of enforcement tables.
    ("src/outbox/release.rs", "release", "S6"),
    ("src/reindex/worker.rs", "Row::subject", "S6"),
    ("src/ui/outbox.rs", "subject_of", "S6"),
    // The timeline's summary type, a display string the stats timeline
    // computes from the stored kind.
    ("src/ui/analytics.rs", "account_panels", "S4"),
    // Record URIs only: an account's or a chat subject's event has none.
    ("src/purge/mod.rs", "uris_of", "S1"),
    ("src/relay/followup.rs", "tracked_uris_of", "S1"),
    ("src/relay/tracked.rs", "TrackedSet::refresh", "S1"),
    // The notes table holds enforceable subjects only: no URI is the
    // account.
    ("src/reindex/mod.rs", "hide_by_e5", "S1"),
    // A record's own takedown keeps its flag: record URIs compared, which a
    // message's path never spells.
    (
        "src/model/snapshot/takedown_reread.rs",
        "clear_account",
        "S1",
    ),
    // Ozone's getReporterStats query, column for column: it groups by
    // (reporter, did, recordPath) and splits account from record by
    // recordPath = ''.
    ("src/stats/reporter.rs", "SQL", "S1"),
    ("src/stats/reporter.rs", "SQL", "S2"),
    // The import's list of derivation names: a record path is derived from
    // Ozone's subject columns, which carry the kind.
    ("src/import/nulls.rs", "TOTAL_DERIVATIONS", "S2"),
];

/// `(file, unit, "table.column")`: a unit that compares a prefix-keyed
/// column without its prefix on purpose (a `LIKE` filter no index serves,
/// or a `NOT` filter).
const ALLOW_S8: &[(&str, &str, &str)] = &[
    // A frozen blob row's parents: the outer record row's URI correlates a
    // read of the reversal's event, not a lookup of the outbox.
    (
        "src/ui/outbox.rs",
        "OutboxView::gather",
        "enforcement_outbox.uri",
    ),
    // queryLabels' prefix patterns: a LIKE filter, the page served by
    // (src, seq).
    ("src/model/labels/store.rs", "query_labels", "label.uri"),
    // The import reads Ozone's own `label` table on the source, keyed by
    // Ozone's `(src, uri, cid, val)`, never cairn's prefix keys.
    ("src/import/map/labels.rs", "stream_sql", "label.uri"),
    (
        "src/import/map/statuses.rs",
        "actively_taken_down",
        "label.uri",
    ),
    (
        "src/model/snapshot/takedown_reread.rs",
        "clear_account",
        "moderation_subject_status.record_path",
    ),
    (
        "src/model/snapshot/takedown_reread.rs",
        "clear_account",
        "moderation_subject_status.convo_id",
    ),
    ("src/stats/reporter.rs", "SQL", "report.record_path"),
    (
        "src/model/subject/sql.rs",
        "status_collections_sql",
        "moderation_subject_status.record_path",
    ),
    (
        "src/model/subject/sql.rs",
        "status_ignore_subjects_sql",
        "moderation_subject_status.record_path",
    ),
];

/// The prefix-keyed columns: `(table, column, whether its key carries the
/// digest)`.
const PREFIX_KEYED: &[(&str, &str, bool)] = &[
    ("label", "uri", true),
    ("moderation_event", "subject_record_path", true),
    ("moderation_event", "external_id", false),
    ("moderation_event", "report_type", false),
    ("moderation_event", "subject_message_id", true),
    ("moderation_event", "mod_tool_batch_id", false),
    ("moderation_subject_status", "record_path", true),
    ("moderation_subject_status", "convo_id", true),
    ("expiring_tag", "record_path", true),
    ("report", "record_path", true),
    ("enforcement_outbox", "uri", true),
];

/// The digest-carrying keys whose free-text columns come in order: a unit
/// stating a later one must state every earlier one's prefix and digest.
const ORDERED_KEYS: &[(&str, &[&str])] = &[
    ("moderation_subject_status", &["record_path", "convo_id"]),
    ("label", &["uri", "cid", "val"]),
];

const TABLES: &[&str] = &[
    "label",
    "moderation_event",
    "moderation_subject_status",
    "expiring_tag",
    "report",
    "enforcement_outbox",
];

/// One unit's text and Rust findings.
#[derive(Debug, Default)]
struct Unit {
    file: String,
    name: String,
    /// The unit's string literals, whitespace collapsed, case folded.
    lits: Vec<String>,
    /// Rust-level findings: (rule, what).
    rust: Vec<(&'static str, String)>,
}

fn src_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src")
}

fn rel(p: &Path) -> String {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.strip_prefix(&root)
        .unwrap_or(p)
        .to_string_lossy()
        .replace('\\', "/")
}

fn is_cfg_test(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|a| {
        a.path().is_ident("cfg") && {
            let t = a.meta.to_token_stream().to_string().replace(' ', "");
            t == "cfg(test)" || t.starts_with("cfg(all(test") || t.starts_with("cfg(any(test")
        }
    })
}

fn path_attr(attrs: &[syn::Attribute]) -> Option<String> {
    attrs.iter().find_map(|a| {
        if !a.path().is_ident("path") {
            return None;
        }
        match &a.meta {
            syn::Meta::NameValue(nv) => match &nv.value {
                syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Str(s),
                    ..
                }) => Some(s.value()),
                _ => None,
            },
            _ => None,
        }
    })
}

fn skipped_file(p: &Path) -> bool {
    let r = rel(p);
    let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
    name.contains("tests") || r.contains("/tests/") || r.starts_with("src/testing/")
}

/// Every non-test file of the module tree, parsed.
fn files() -> Vec<(PathBuf, syn::File)> {
    let mut out = Vec::new();
    for root in ["lib.rs", "main.rs"] {
        let p = src_dir().join(root);
        walk_file(&p, &src_dir(), &mut out);
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out.dedup_by(|a, b| a.0 == b.0);
    out
}

fn walk_file(p: &Path, dir: &Path, out: &mut Vec<(PathBuf, syn::File)>) {
    if skipped_file(p) {
        return;
    }
    let text = std::fs::read_to_string(p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    let file = syn::parse_file(&text).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    walk_items(&file.items, dir, p, out);
    out.push((p.to_owned(), file));
}

fn walk_items(items: &[syn::Item], dir: &Path, file: &Path, out: &mut Vec<(PathBuf, syn::File)>) {
    for item in items {
        let syn::Item::Mod(m) = item else { continue };
        if is_cfg_test(&m.attrs) {
            continue;
        }
        let name = m.ident.to_string();
        match &m.content {
            Some((_, inner)) => walk_items(inner, &dir.join(&name), file, out),
            None => {
                let child = if let Some(p) = path_attr(&m.attrs) {
                    file.parent().unwrap().join(p)
                } else {
                    let a = dir.join(format!("{name}.rs"));
                    if a.exists() {
                        a
                    } else {
                        dir.join(&name).join("mod.rs")
                    }
                };
                let child_dir = match child.file_name().and_then(|n| n.to_str()) {
                    Some("mod.rs") => child.parent().unwrap().to_owned(),
                    _ => child.with_extension(""),
                };
                walk_file(&child, &child_dir, out);
            }
        }
    }
}

fn normalize(s: &str) -> String {
    s.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

fn literals(ts: TokenStream, out: &mut Vec<String>) {
    for t in ts {
        match t {
            // A doc comment (`#[doc = "…"]`) is prose, not SQL.
            TokenTree::Group(g)
                if g.delimiter() == proc_macro2::Delimiter::Bracket
                    && matches!(g.stream().into_iter().next(),
                        Some(TokenTree::Ident(i)) if i == "doc") => {}
            TokenTree::Group(g) => literals(g.stream(), out),
            TokenTree::Literal(l) => {
                if let Ok(s) = syn::parse_str::<syn::LitStr>(&l.to_string()) {
                    out.push(normalize(&s.value()));
                }
            }
            TokenTree::Ident(_) | TokenTree::Punct(_) => {}
        }
    }
}

/// The last path segment or field name of an expression.
fn last_name(e: &syn::Expr) -> Option<String> {
    match e {
        syn::Expr::Path(p) => p.path.segments.last().map(|s| s.ident.to_string()),
        syn::Expr::Field(f) => match &f.member {
            syn::Member::Named(i) => Some(i.to_string()),
            syn::Member::Unnamed(_) => None,
        },
        syn::Expr::Reference(r) => last_name(&r.expr),
        syn::Expr::Paren(p) => last_name(&p.expr),
        syn::Expr::MethodCall(m) if m.method == "as_str" => last_name(&m.receiver),
        _ => None,
    }
}

fn is_empty_str(e: &syn::Expr) -> bool {
    matches!(e, syn::Expr::Lit(syn::ExprLit { lit: syn::Lit::Str(s), .. }) if s.value().is_empty())
}

const KIND_WORDS: &[&str] = &["account", "record", "message", "convo", "conversation"];

fn kind_str(e: &syn::Expr) -> bool {
    matches!(e, syn::Expr::Lit(syn::ExprLit { lit: syn::Lit::Str(s), .. }) if KIND_WORDS.contains(&s.value().as_str()))
}

fn names_subject_type(e: &syn::Expr) -> bool {
    e.to_token_stream().to_string().contains("subject_type")
}

struct RustRules<'a> {
    out: &'a mut Vec<(&'static str, String)>,
}

impl<'ast> Visit<'ast> for RustRules<'_> {
    fn visit_expr_method_call(&mut self, m: &'ast syn::ExprMethodCall) {
        if m.method == "is_empty"
            && let Some(n) = last_name(&m.receiver)
            && (n == "record_path" || n == "subject_record_path" || n == "path")
        {
            self.out.push(("S3", n));
        }
        syn::visit::visit_expr_method_call(self, m);
    }

    fn visit_expr_binary(&mut self, b: &'ast syn::ExprBinary) {
        if matches!(b.op, syn::BinOp::Eq(_) | syn::BinOp::Ne(_)) {
            for (x, y) in [(&*b.left, &*b.right), (&*b.right, &*b.left)] {
                if is_empty_str(y)
                    && let Some(n) = last_name(x)
                    && (n == "record_path" || n == "subject_record_path" || n == "path")
                {
                    self.out.push(("S3", n));
                }
                if kind_str(y) && names_subject_type(x) {
                    self.out.push(("S4", x.to_token_stream().to_string()));
                }
            }
        }
        syn::visit::visit_expr_binary(self, b);
    }

    fn visit_expr_match(&mut self, m: &'ast syn::ExprMatch) {
        if names_subject_type(&m.expr) {
            for arm in &m.arms {
                let pat = arm.pat.to_token_stream().to_string();
                if KIND_WORDS.iter().any(|w| pat.contains(&format!("\"{w}\""))) {
                    self.out.push(("S4", pat));
                }
            }
        }
        syn::visit::visit_expr_match(self, m);
    }

    fn visit_expr_path(&mut self, p: &'ast syn::ExprPath) {
        let segs: Vec<String> = p
            .path
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect();
        if segs.ends_with(&["Enforceable".to_owned(), "from_enforcement_row".to_owned()]) {
            self.out
                .push(("S6", "Enforceable::from_enforcement_row".into()));
        }
        syn::visit::visit_expr_path(self, p);
    }
}

fn unit_of(
    file: &str,
    name: String,
    tokens: TokenStream,
    body: Option<&dyn Fn(&mut RustRules<'_>)>,
) -> Unit {
    let mut lits = Vec::new();
    literals(tokens, &mut lits);
    let mut rust = Vec::new();
    if let Some(visit) = body {
        visit(&mut RustRules { out: &mut rust });
    }
    Unit {
        file: file.to_owned(),
        name,
        lits,
        rust,
    }
}

fn type_name(ty: &syn::Type) -> String {
    match ty {
        syn::Type::Path(p) => p
            .path
            .segments
            .last()
            .map_or_else(String::new, |s| s.ident.to_string()),
        _ => ty.to_token_stream().to_string(),
    }
}

fn units_of(file: &str, items: &[syn::Item], out: &mut Vec<Unit>) {
    for item in items {
        match item {
            syn::Item::Fn(f) if !is_cfg_test(&f.attrs) => out.push(unit_of(
                file,
                f.sig.ident.to_string(),
                f.to_token_stream(),
                Some(&|v: &mut RustRules<'_>| v.visit_item_fn(f)),
            )),
            syn::Item::Const(c) if !is_cfg_test(&c.attrs) => out.push(unit_of(
                file,
                c.ident.to_string(),
                c.to_token_stream(),
                Some(&|v: &mut RustRules<'_>| v.visit_item_const(c)),
            )),
            syn::Item::Static(s) if !is_cfg_test(&s.attrs) => out.push(unit_of(
                file,
                s.ident.to_string(),
                s.to_token_stream(),
                Some(&|v: &mut RustRules<'_>| v.visit_item_static(s)),
            )),
            syn::Item::Impl(i) if !is_cfg_test(&i.attrs) => {
                let ty = type_name(&i.self_ty);
                for it in &i.items {
                    match it {
                        syn::ImplItem::Fn(f) if !is_cfg_test(&f.attrs) => out.push(unit_of(
                            file,
                            format!("{ty}::{}", f.sig.ident),
                            f.to_token_stream(),
                            Some(&|v: &mut RustRules<'_>| v.visit_impl_item_fn(f)),
                        )),
                        syn::ImplItem::Const(c) if !is_cfg_test(&c.attrs) => out.push(unit_of(
                            file,
                            format!("{ty}::{}", c.ident),
                            c.to_token_stream(),
                            None,
                        )),
                        _ => {}
                    }
                }
            }
            syn::Item::Trait(t) if !is_cfg_test(&t.attrs) => {
                for it in &t.items {
                    if let syn::TraitItem::Fn(f) = it
                        && f.default.is_some()
                    {
                        out.push(unit_of(
                            file,
                            format!("{}::{}", t.ident, f.sig.ident),
                            f.to_token_stream(),
                            Some(&|v: &mut RustRules<'_>| v.visit_trait_item_fn(f)),
                        ));
                    }
                }
            }
            syn::Item::Mod(m) if !is_cfg_test(&m.attrs) => {
                if let Some((_, inner)) = &m.content {
                    units_of(file, inner, out);
                }
            }
            _ => {}
        }
    }
}

fn all_units() -> (Vec<Unit>, Vec<(String, syn::File)>) {
    let mut units = Vec::new();
    let mut parsed = Vec::new();
    for (p, f) in files() {
        let r = rel(&p);
        units_of(&r, &f.items, &mut units);
        parsed.push((r, f));
    }
    (units, parsed)
}

fn allowed(u: &Unit, rule: &str) -> bool {
    ALLOW
        .iter()
        .any(|(f, n, r)| *f == u.file && *n == u.name && *r == rule)
}

/// The crate-level constants whose literal names one of [`TABLES`] after
/// `FROM`, `JOIN`, `UPDATE`, `INTO` or `COPY`: their names, lower-cased, and
/// texts.
fn table_constants(units: &[Unit]) -> BTreeMap<String, String> {
    units
        .iter()
        .filter(|u| {
            u.name
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        })
        .filter(|u| u.lits.iter().any(|l| !tables_named(l).is_empty()))
        .map(|u| (u.name.to_lowercase(), u.lits.join(" ")))
        .collect()
}

fn table_re() -> Regex {
    Regex::new(&format!(
        r"\b(?:from|join|update|into|copy)\s+(?:only\s+)?({})\b(?:\s+(?:as\s+)?([a-z_][a-z0-9_]*))?",
        TABLES.join("|")
    ))
    .unwrap()
}

const NOT_ALIAS: &[&str] = &[
    "where",
    "join",
    "left",
    "inner",
    "on",
    "set",
    "group",
    "order",
    "limit",
    "using",
    "values",
    "select",
    "and",
    "or",
    "for",
    "returning",
    "natural",
    "cross",
    "full",
    "right",
    "union",
    "having",
    "window",
    "offset",
    "default",
    "as",
];

fn tables_named(text: &str) -> BTreeSet<String> {
    table_re()
        .captures_iter(text)
        .map(|c| c[1].to_owned())
        .collect()
}

/// The unit's text, with each named table constant's text added for table
/// naming and alias mapping.
fn table_text(u: &Unit, consts: &BTreeMap<String, String>) -> String {
    // In place, so `FROM {REPORT_FROM}` reads `FROM report r JOIN …` and the
    // constant's first table keeps its alias.
    let mut text = u.lits.join(" ");
    for (name, ctext) in consts {
        let placeholder = format!("{{{name}}}");
        if text.contains(&placeholder) {
            text = text.replace(&placeholder, ctext);
        }
    }
    text
}

fn aliases(text: &str) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    for c in table_re().captures_iter(text) {
        let table = c[1].to_owned();
        m.insert(table.clone(), table.clone());
        if let Some(a) = c.get(2)
            && !NOT_ALIAS.contains(&a.as_str())
        {
            m.insert(a.as_str().to_owned(), table);
        }
    }
    m
}

fn check_s1(u: &Unit, fails: &mut Vec<String>) {
    let pats = [
        "subject_uri is null",
        "subject_uri is not null",
        "is not distinct from",
        "record_path = ''",
        "record_path <> ''",
        "record_path != ''",
    ];
    for l in &u.lits {
        for p in pats {
            if l.contains(p) && !allowed(u, "S1") {
                fails.push(format!("S1 {}::{}: `{p}`", u.file, u.name));
                return;
            }
        }
    }
}

fn check_s2(u: &Unit, consts: &BTreeMap<String, String>, fails: &mut Vec<String>) {
    if allowed(u, "S2") {
        return;
    }
    let text = u.lits.join(" ");
    let word = |w: &str| {
        Regex::new(&format!(r"(?:^|[^a-z0-9_]){w}(?:$|[^a-z0-9_])"))
            .unwrap()
            .is_match(&text)
    };
    if word("record_path") && !word("convo_id") {
        fails.push(format!(
            "S2 {}::{}: record_path without convo_id",
            u.file, u.name
        ));
    }
    if word("subject_record_path") && !word("subject_type") {
        fails.push(format!(
            "S2 {}::{}: subject_record_path without subject_type",
            u.file, u.name
        ));
    }
    let tt = table_text(u, consts);
    if tables_named(&tt).contains("report") && word("record_path") && !word("subject_message_id") {
        fails.push(format!(
            "S2 {}::{}: report record_path without subject_message_id",
            u.file, u.name
        ));
    }
}

fn check_rust(u: &Unit, fails: &mut Vec<String>) {
    let s2_unit = u.lits.iter().any(|l| l.contains("record_path"));
    for (rule, what) in &u.rust {
        if *rule == "S3" && what == "path" && !s2_unit {
            continue;
        }
        if !allowed(u, rule) {
            fails.push(format!("{rule} {}::{}: {what}", u.file, u.name));
        }
    }
}

fn check_writers(u: &Unit, fails: &mut Vec<String>) {
    let text = u.lits.join(" ");
    let status_set =
        Regex::new(r"update moderation_subject_status\s+set\s+(.*?)(?:\swhere\s|$)").unwrap();
    let s7 = text.contains("insert into moderation_subject_status")
        || text.contains("copy moderation_subject_status")
        || status_set.captures_iter(&text).any(|c| {
            Regex::new(r"(?:^|[ ,])(did|record_path|convo_id|labeler_id)\s*=")
                .unwrap()
                .is_match(&c[1])
        });
    if s7 && !allowed(u, "S7") {
        fails.push(format!("S7 {}::{}: a second status writer", u.file, u.name));
    }
    let outbox_set = Regex::new(r"update enforcement_outbox\s+set\s+(.*?)(?:\swhere\s|$)").unwrap();
    let s9 = text.contains("insert into enforcement_outbox")
        || text.contains("copy enforcement_outbox")
        || outbox_set.captures_iter(&text).any(|c| {
            Regex::new(r"(?:^|[ ,])(uri|target_did)\s*=")
                .unwrap()
                .is_match(&c[1])
        });
    if s9 && !allowed(u, "S9") {
        fails.push(format!(
            "S9 {}::{}: a second outbox record writer",
            u.file, u.name
        ));
    }
}

fn check_s8(u: &Unit, consts: &BTreeMap<String, String>, fails: &mut Vec<String>) {
    let text = u.lits.join(" ");
    let tt = table_text(u, consts);
    let named = tables_named(&tt);
    let alias = aliases(&tt);
    for (table, col, digest) in PREFIX_KEYED {
        if !named.contains(*table) {
            continue;
        }
        if ALLOW_S8
            .iter()
            .any(|(f, n, c)| *f == u.file && *n == u.name && *c == format!("{table}.{col}"))
        {
            continue;
        }
        let occ = Regex::new(&format!(
            r"(left\(|cairn_key_digest\()?\s*(?:([a-z_][a-z0-9_]*)\.)?\b{col}\b"
        ))
        .unwrap();
        let mut bare = false;
        for c in occ.captures_iter(&text) {
            if c.get(1).is_some() {
                continue;
            }
            let m = c.get(0).unwrap();
            // An alias of another table does not count for this one.
            if let Some(a) = c.get(2)
                && let Some(t) = alias.get(a.as_str())
                && t != table
            {
                continue;
            }
            let before = text[..m.start()].trim_end();
            let after = text[m.end()..].trim_start();
            // An `UPDATE … SET col = …` assignment is no comparison.
            if before.ends_with(" set") || before.ends_with(',') {
                continue;
            }
            let cmp_after = after.starts_with("= any")
                || (after.starts_with('=') && !after.starts_with("= ''"))
                || after.starts_with("in (")
                || after.starts_with("in(")
                || after.starts_with("like")
                || (after.starts_with("<>") && !after.starts_with("<> ''"))
                || (after.starts_with("!=") && !after.starts_with("!= ''"));
            let empty_after = after.starts_with("= ''");
            let cmp_before =
                (before.ends_with('=') && !before.ends_with("<=") && !before.ends_with(">="))
                    || before.ends_with("<>");
            if empty_after && *digest {
                let stated =
                    Regex::new(&format!(r"left\((?:[a-z_][a-z0-9_]*\.)?{col}, *\d+\) = ''"))
                        .unwrap()
                        .is_match(&text)
                        && text.contains("cairn_key_digest(")
                        && Regex::new(&format!(
                            r"cairn_key_digest\((?:[a-z_][a-z0-9_]*\.)?{col}\)"
                        ))
                        .unwrap()
                        .is_match(&text);
                if !stated {
                    bare = true;
                }
            } else if cmp_after || cmp_before {
                bare = true;
            }
        }
        if !bare {
            continue;
        }
        let left = Regex::new(&format!(r"left\(\s*(?:[a-z_][a-z0-9_]*\.)?{col}\b")).unwrap();
        let dig = Regex::new(&format!(
            r"cairn_key_digest\(\s*(?:[a-z_][a-z0-9_]*\.)?{col}\b"
        ))
        .unwrap();
        let stated = left.is_match(&text) && (!digest || dig.is_match(&text));
        if !stated {
            fails.push(format!(
                "S8 {}::{}: {table}.{col} compared without its prefix{}",
                u.file,
                u.name,
                if *digest { " and digest" } else { "" }
            ));
        }
    }
    for (table, cols) in ORDERED_KEYS {
        let names_any = TABLES.iter().any(|t| named.contains(*t));
        if names_any && !named.contains(*table) {
            continue;
        }
        for (i, col) in cols.iter().enumerate().skip(1) {
            let states = Regex::new(&format!(
                r"(?:left|cairn_key_digest)\(\s*(?:[a-z_][a-z0-9_]*\.)?{col}\b"
            ))
            .unwrap()
            .is_match(&text);
            if !states {
                continue;
            }
            for earlier in &cols[..i] {
                let l =
                    Regex::new(&format!(r"left\(\s*(?:[a-z_][a-z0-9_]*\.)?{earlier}\b")).unwrap();
                let d = Regex::new(&format!(
                    r"cairn_key_digest\(\s*(?:[a-z_][a-z0-9_]*\.)?{earlier}\b"
                ))
                .unwrap();
                // The label key's later columns carry no digest of their
                // own, but the URI before them does.
                if !l.is_match(&text) || !d.is_match(&text) && *earlier != "cid" {
                    fails.push(format!(
                        "S8 {}::{}: {table}.{col} stated without {earlier}'s prefix and digest",
                        u.file, u.name
                    ));
                }
            }
        }
    }
}

fn check_s5(file: &str, f: &syn::File, fails: &mut Vec<String>) {
    let tokens = f.to_token_stream().to_string();
    // As identifiers, not inside a string literal.
    let names = Regex::new(r#"(?:^|[^A-Za-z0-9_"])(SubjectKind|SubjectType)(?:$|[^A-Za-z0-9_"])"#)
        .unwrap()
        .is_match(&tokens);
    if !names {
        return;
    }
    let attr = f.attrs.iter().any(|a| {
        matches!(a.style, syn::AttrStyle::Inner(_))
            && a.to_token_stream()
                .to_string()
                .replace(' ', "")
                .contains("deny(clippy::wildcard_enum_match_arm)")
    });
    if !attr {
        fails.push(format!(
            "S5 {file}: names the kind types without #![deny(clippy::wildcard_enum_match_arm)]"
        ));
    }
    let squashed = tokens.replace(' ', "");
    if squashed.contains("SubjectKind::*") || squashed.contains("SubjectType::*") {
        fails.push(format!("S5 {file}: glob-imports the kind types' variants"));
    }
}

#[test]
fn no_unit_tells_subjects_apart_by_absence_or_compares_a_prefix_key_bare() {
    let (units, parsed) = all_units();
    assert!(
        units.len() > 1000,
        "the walk found only {} units",
        units.len()
    );
    let consts = table_constants(&units);
    let mut fails = Vec::new();
    for u in &units {
        check_s1(u, &mut fails);
        check_s2(u, &consts, &mut fails);
        check_rust(u, &mut fails);
        check_writers(u, &mut fails);
        check_s8(u, &consts, &mut fails);
    }
    for (file, f) in &parsed {
        check_s5(file, f, &mut fails);
    }
    assert!(
        fails.is_empty(),
        "{} finding(s):\n{}",
        fails.len(),
        fails.join("\n")
    );
}

#[test]
fn every_allowlist_entry_names_a_unit_that_exists() {
    let (units, _) = all_units();
    let have: BTreeSet<(String, String)> = units
        .iter()
        .map(|u| (u.file.clone(), u.name.clone()))
        .collect();
    for (f, n, _) in ALLOW.iter().chain(ALLOW_S8) {
        assert!(
            have.contains(&((*f).to_owned(), (*n).to_owned())),
            "{f} {n}"
        );
    }
}

#[test]
fn the_walk_follows_the_module_tree_and_skips_test_code() {
    let (_, parsed) = all_units();
    let files: BTreeSet<&str> = parsed.iter().map(|(f, _)| f.as_str()).collect();
    assert!(files.contains("src/model/subject.rs"));
    assert!(files.contains("src/model/events/write.rs"));
    // Loaded by `#[cfg(test)] mod …;`, whatever their names.
    assert!(!files.contains("src/stats/testkit.rs"));
    assert!(!files.contains("src/communication/send/fake.rs"));
    assert!(!files.iter().any(|f| f.contains("tests")));
}

/// The rules catch the shapes they are for.
#[test]
fn the_rules_catch_their_shapes() {
    let unit = |lits: &[&str]| Unit {
        file: "x.rs".into(),
        name: "f".into(),
        lits: lits.iter().map(|l| normalize(l)).collect(),
        rust: Vec::new(),
    };
    let consts = BTreeMap::new();
    let run = |u: &Unit| {
        let mut f = Vec::new();
        check_s1(u, &mut f);
        check_s2(u, &consts, &mut f);
        check_writers(u, &mut f);
        check_s8(u, &consts, &mut f);
        f
    };
    // Account by absence, and a path without its partner.
    assert!(
        !run(&unit(&[
            "SELECT 1 FROM moderation_event WHERE subject_uri IS NULL"
        ]))
        .is_empty()
    );
    assert!(!run(&unit(&[" AND r.record_path = "])).is_empty());
    // The status key bare, and the account constant without its digest.
    let bare = run(&unit(&[
        "SELECT 1 FROM moderation_subject_status WHERE did = $1 AND record_path = $2 AND convo_id = $3",
    ]));
    assert!(bare.iter().any(|f| f.starts_with("S8")), "{bare:?}");
    let no_digest = run(&unit(&[
        "SELECT 1 FROM moderation_subject_status WHERE left(record_path, 64) = '' AND left(convo_id, 64) = ''",
    ]));
    assert!(
        no_digest
            .iter()
            .any(|f| f.contains("convo_id stated without record_path")),
        "{no_digest:?}"
    );
    let with_digest = run(&unit(&[
        "SELECT 1 FROM moderation_subject_status WHERE left(record_path, 64) = '' \
         AND cairn_key_digest(record_path) = cairn_key_digest('') AND left(convo_id, 64) = '' \
         AND cairn_key_digest(convo_id) = cairn_key_digest('')",
    ]));
    assert!(
        with_digest.iter().all(|f| !f.starts_with("S8")),
        "{with_digest:?}"
    );
    // An alias of another table does not stand for this one.
    let other = run(&unit(&[
        "SELECT 1 FROM report r JOIN moderation_event e ON e.id = r.event_id WHERE e.report_type = $1 \
         AND r.subject_message_id IS NULL AND r.convo_id IS NULL",
    ]));
    assert!(
        other
            .iter()
            .any(|f| f.contains("moderation_event.report_type")),
        "{other:?}"
    );
    // An assignment is no comparison.
    let set = run(&unit(&[
        "UPDATE moderation_event SET mod_tool_name = $1, mod_tool_batch_id = $2 WHERE id = $3",
    ]));
    assert!(set.iter().all(|f| !f.starts_with("S8")), "{set:?}");
    // The writers.
    assert!(
        !run(&unit(&[
            "INSERT INTO moderation_subject_status (did) VALUES ($1)"
        ]))
        .is_empty()
    );
    assert!(
        !run(&unit(&[
            "UPDATE enforcement_outbox SET uri = $1 WHERE id = $2"
        ]))
        .is_empty()
    );
    assert!(
        run(&unit(&[
            "UPDATE enforcement_outbox SET attempts = 0 WHERE id = $2"
        ]))
        .iter()
        .all(|f| !f.starts_with("S9"))
    );
}
