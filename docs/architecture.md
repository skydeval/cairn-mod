# Architecture

This page is for contributors, and for anyone who wants to know how
cairn-mod works before trusting it. It covers the shape of the program,
how a report and an action flow through it, the background workers, who
trusts whom, and where things are in the source. It calls cairn-mod cairn
for short, as its command and crate are named.

To run cairn, read [Running cairn-mod](running.md). To use it, read
[Moderating](moderating.md).

## What cairn is

cairn-mod is a moderation platform for the AT Protocol, written in Rust,
for operators at any scale: a small community or a large network. One
instance runs as many labelers as you need, moderation labelers and
labels-only ones, each with its own DID, key, definitions and team. It
takes reports, keeps a case history, signs and serves labels, pushes
takedowns to the PDSes connected to it, and has its own web UI.

One moderation labeler works on three layers: public records, kryphocron
posts (which only their audience can read) and Umbrae posts (which only a
group's or community's members can read).

The kryphocron and Umbrae layers need **prism**, the appview that serves
that content. prism tells cairn who its members are and how much it
indexes, serves the records cairn captures, and enforces cairn's labels.
Public moderation works without prism.

For compatibility, each moderation labeler also serves Ozone's moderation
API, so the stock Ozone UI and tools written for Ozone work against it,
and an Ozone database can be imported. cairn is not a fork of Ozone and
does not depend on it.

## One process, one database

```
        reports (createReport, through the reporter's PDS)   moderators (browser)
                    │                                              │
                    ▼                                              ▼
 ┌──────────────────────────────── cairn serve ───────────────────────────────┐
 │ XRPC: com.atproto.moderation / com.atproto.label, tools.ozone.*,          │
 │       tools.cairn.*                           web UI (server-rendered)    │
 │ ─────────────────────────────────────────────────────────────────────────  │
 │ auth (service tokens, OAuth sessions, roles)  labeler registry (by Host)  │
 │ intake + captures    event log → subject status   report tickets, queues  │
 │ label signers + per-labeler label streams     enforcement outbox          │
 │ relay log (firehose, verified)   workers   audit chains   notifications   │
 └─────────────────────────────────────┬──────────────────────────────────────┘
                                       │ Postgres (direct connection)
  outbound: prism (membership, scope, records, restore checks, profiles)
            author PDSes and record caches (capture fallbacks)
            public relays (subscribeRepos)
            PDS targets (updateSubjectStatus, sendEmail)
            DID resolution, a fallback appview
  inbound label consumers: prism, other appviews, any client (public
            labelers); prism only, authenticated (kryphocron twins)
```

One binary, `cairn`, with the subcommands `serve`, `migrate`, `admin`,
`import` and `publish-service-record` (test builds add `probe` and
`stubs`). Exactly one `cairn serve` runs per database: it holds a Postgres
session lock for as long as it runs, and a second process waits for it to
exit. Media tokens, the label sequencer and
the background workers all assume that one process.

## Labelers and identities

One `cairn serve` runs one or more **labelers**, and tells them apart by
the request's `Host`.

- **The primary labeler** comes from the configuration file. Its public
  DID is also cairn's service identity: it signs every request cairn makes
  to other services.
- **Further labelers** are added in the UI and live in the database.
- A labeler is either **moderation** (reports, cases, takedowns, labels;
  an Ozone-compatible API of its own) or **labels-only**.
- A moderation labeler works on up to three layers. Its public identity
  handles public subjects. Its **kryphocron twin** is a second identity
  with its own DID, host and key, which signs labels on kryphocron posts
  and serves them to prism alone. Its **Umbrae twin** has no identity of
  its own: it labels Umbrae posts under the labeler's public DID, and its
  labels are Umbrae records that prism pulls from cairn.
- An **Umbrae labeler** has no identity, host or key at all, and exists
  only on the Umbrae layer.

cairn picks the layer for every label, case and report from the subject
alone: a `tools.kryphocron.*` record goes to the kryphocron twin, an
Umbrae post or repost to the Umbrae twin, and anything else to the public
identity. See [Labelers](labelers.md).

In the database an Umbrae twin is a labeler row of its own, linked to its
labeler. That keeps everything about Umbrae subjects off the tables the
public API reads. No screen lists it as a labeler.

## Modes

prism reports how much public content it indexes (`kryphocron_only`,
`community` or `full`), and cairn takes that as its **mode**. The mode
only describes what prism can serve. It does not change moderation policy:

- The public labeler takes reports, labels and takedowns on any account
  and any public record, member or not, in every mode.
- A kryphocron post's author must be one of prism's members (checked with
  prism), in every mode.
- cairn skips prism-side steps (such as asking prism to re-read a record)
  for public records prism doesn't index.

`[service] mode` can set a lower ceiling. A ceiling wider than prism's
scope runs at prism's scope, with a warning and a banner.

## How data flows

**A report.** A client sends `createReport` through the reporter's PDS to
a labeler's public DID. cairn verifies the service token, resolves the
subject, and **captures** it: it fetches the record as it is now from
prism, the author's PDS or a configured cache or appview, recomputes its
content hash, and stores the version with where it came from. The report
becomes an event in the subject's log and, within a minute, a ticket in a
queue. Reports about Umbrae content arrive on a separate path that no PDS
proxies (see [Integrations](integrations.md#umbrae)).

**An action.** A moderator acts in cairn's UI or through
`tools.ozone.moderation.emitEvent`. cairn captures the subject once more,
writes the event, folds it into the subject's status and, in the same
transaction:

- writes the label rows (signed, with the labeler's next sequence number)
  that its `subscribeLabels` stream then serves;
- for a takedown on a configured PDS target, writes **outbox** rows
  that a worker pushes to that PDS with
  `com.atproto.admin.updateSubjectStatus` (the account, the record, and
  each blob the record names);
- queues the author's notification and any strike.

A takedown on any other PDS is label-only: apps and
appviews that follow the labeler hide the subject, and the PDS still
serves it.

**Enforcement.** prism subscribes to every moderation labeler and its
kryphocron twin, and pulls Umbrae labels from cairn. It hides what cairn
takes down and fetches it again when the takedown ends. After a reversal
cairn asks prism how the re-index went, and flags subjects prism gave up
on.

**Edits under a takedown.** While cairn's takedown stands, neither prism
nor a PDS target serves the record. cairn keeps its own log of
tracked subjects from public relays, checks each change against the
author's signed repo, and stores it. See
[Running cairn](running.md#relays).

## Workers

All run inside `cairn serve`, in every mode:

| Worker | Does |
|---|---|
| queue router | turns new reports into tickets, every 60 seconds, up to 100 a run |
| outbox pusher | delivers PDS takedowns and reversals, with retries |
| timed reverser | ends suspensions and timed labels and mutes, expires tags, every minute |
| scheduler | fires scheduled takedowns, every minute |
| strike expiry | recomputes strike totals hourly |
| stats computer | report statistics, every 15 minutes by default |
| relay readers | one per configured relay |
| hosting events | turns relay changes into hosting events |
| re-index checker | asks prism how each restore after a reversal went |
| read-back | re-reads every published labeler record hourly and reports drift |
| DID-document check | checks each labeler identity's document hourly |
| prism probe | asks prism hourly whether it accepts each labeler identity |
| CDN invalidation | sends queued purges |
| verification index | follows a jetstream, and reconciles daily |
| community label writer | writes Umbrae labels into community posts, every 15 seconds |
| purge | removes a deleted account's data after `[retention] deleted_account_days` |

After a database restore, the label-writing workers are held until the
runbook releases them. See [Restoring the database](restoring.md).

## The web UI

Server-rendered HTML with htmx and a strict content security policy; no
JavaScript framework. A saved change updates its section in place.
Moderators sign in with ATProto OAuth (cairn is a confidential client) and
then need a role. Each member can choose a case layout, reorder the cards
on a case, and pick an appearance; those are stored per member.

## Trust model

- **Inbound XRPC** is authenticated by service token: its signature is
  checked against the issuer's DID document, its audience must be the
  labeler's public DID and its method the one called, with a short expiry
  and a single use. Accounts that aren't team members may call only
  `createReport` and the inbox. A kryphocron twin's label routes take only
  prism's token.
- **UI sessions** use ATProto OAuth. cairn uses only the identity and
  revokes the tokens after sign-in. Sessions are server-side rows behind a
  `Strict`, `HttpOnly` cookie, with CSRF tokens on every change.
- **Roles** are checked by permission on every request, in the UI and the
  API alike. See [Moderating](moderating.md#roles-and-permissions).
- **The operator** works through `cairn admin` on the host, against the
  database. There is no password-based admin channel. Moderation itself
  always carries a moderator's DID.
- **Labels are signed** by their labeler's key. Moderation events, label
  actions and configuration changes are linked into a tamper-evident hash
  chain, one per labeler; `cairn admin audit verify` checks it.
- **The openings log** (`post_opening`) says which member opened which
  kryphocron or Umbrae post, on a team of two or more. The entry is written
  before the post is shown, and if it can't be, the post isn't shown. The log
  is outside the hash chains: the owner may edit and clear it.
- **Kryphocron and Umbrae posts.** The moderation team can read such a
  post once a report opens it: the reported post and the posts above it in
  its thread. Any other stays closed on every screen, media path and API
  answer, whether or not cairn holds a copy. cairn stores the encoded
  record and decodes it in memory when it shows it. Decoded content and media
  bytes never reach disk: swap must be off or encrypted, cairn disables
  its own core dumps, and the proxy must not buffer the UI to disk.
- **prism** is trusted to enforce labels and to answer membership and
  scope truthfully. Kryphocron labels are served to prism alone, and
  Umbrae records are handed to prism alone.
- **Umbrae labelers** are kept off every public surface and away from team
  members without a role on them. They are not kept from the operator or
  the infrastructure. See
  [Labelers](labelers.md#what-umbrae-does-and-doesnt-keep-from-whom).
- **PDS targets** trust cairn's public labeler DID for takedowns and
  email. cairn trusts them to report the account status they hold.
- **Relays** are not trusted: every change is checked against the
  author's signature before it is stored.
- **Keys** are files with mode `0600`, owned by cairn's user. cairn
  refuses a key passed through the environment.

## The source

The crate is in [`cairn-mod/`](../cairn-mod): Rust, with Postgres through
sqlx and HTML templates compiled into the binary.

| Path | Holds |
|---|---|
| `src/cli/` | the command line: `serve`, `migrate`, `admin`, `import`, `publish-service-record` |
| `src/config/` | the configuration file's loader |
| `src/xrpc/` | every XRPC route: Ozone's API, cairn's own, the `/direct/` methods |
| `src/ui/` | the web UI's handlers; `src/ui/work/` is the case layouts |
| `src/auth/` | service tokens, keys, roles and permissions |
| `src/intake/` | taking a report or an event: capture, checks, the write |
| `src/model/` | the domain: events, subjects, labels, reports, queues, strikes, labelers, the inbox |
| `src/umbrae_labeler/` | the Umbrae layer: Umbrae labelers, twins, community labels |
| `src/outbox/` | pushing takedowns to PDSes |
| `src/relay/` | the relay log and commit verification |
| `src/workers/` | the background workers |
| `src/clients/` | calls to prism, PDSes, DID resolution, appviews |
| `src/media/` | streaming and checking media for the UI |
| `src/verification/` | the verifier and the verification index |
| `src/cdn/`, `src/stats/`, `src/purge/`, `src/reindex/` | CDN invalidation, statistics, the deleted-account purge, re-index checks |
| `src/import/` | the Ozone importer |
| `src/stubs/`, `src/testing/` | stand-ins for outside services, and test support |
| `migrations/` | the database schema; never edit one that has shipped |
| `templates/`, `static/` | the UI's HTML, CSS and scripts |
| `lexicons/` | the `tools.cairn.*` lexicons |
| `deploy/` | the Dockerfile, compose file and proxy templates |

The module `src/umbrae_labeler/` holds the Umbrae labelers; the
`[kryphocron_labeler]` table configures the kryphocron twin.

Cargo features: `umbrae` (the Umbrae layer, from the Umbrae crates on
crates.io; the published image turns it on, see
[Running cairn](running.md#umbrae-support-in-the-build)), and `stubs`,
`probe` and `ozone-sandbox` (test tooling), all off by default.

## Building and testing

You need Rust 1.90 or later and a scratch Postgres for the tests.

```sh
cd cairn-mod
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

- `DATABASE_URL` names the scratch Postgres. Give it
  `max_connections=400`: each test gets a database of its own.
- The tests that run with a skewed clock need `CAIRN_FAKETIME_LIB`
  pointing at `libfaketimeMT.so.1`.
