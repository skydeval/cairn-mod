# Architecture

cairn is a moderation service for atproto communities that use kryphocron
kryphocron posts alongside public `app.bsky.*` content. It takes reports,
keeps a case history, signs and serves labels, pushes takedowns to the
community's PDSes, and ships its own web UI. It reproduces Ozone's
moderation semantics and serves Ozone's API, so the stock Ozone UI and
Ozone-aware clients work against it. It is not a fork of Ozone and does not
depend on it.

cairn always runs beside **prism**, the appview that indexes kryphocron
posts. prism tells cairn who the community's members are and how much it
indexes, serves the records cairn snapshots, and enforces cairn's labels.
There is no prism-less mode.

## One process, one database

```
        reports (PDS-proxied createReport)            moderators (browser)
                    │                                         │
                    ▼                                         ▼
 ┌──────────────────────────────── cairn serve ───────────────────────────────┐
 │ XRPC: com.atproto.moderation / com.atproto.label, tools.ozone.*,          │
 │       tools.cairn.*                           web UI (server-rendered)    │
 │ ─────────────────────────────────────────────────────────────────────────  │
 │ auth (service JWT, OAuth sessions, roles)     labeler registry (by Host)  │
 │ intake + snapshots   event log → subject status   report tickets, queues  │
 │ label signers + per-labeler label streams     enforcement outbox          │
 │ relay log (firehose, verified)   workers   audit chains   notifications   │
 └─────────────────────────────────────┬──────────────────────────────────────┘
                                       │ Postgres (direct connection)
  outbound: prism (membership, scope, records, restore checks, hydration)
            author PDSes and record caches (snapshot fallbacks)
            public relays (subscribeRepos)
            community PDSes (updateSubjectStatus, sendEmail)
            DID / PLC resolution, a fallback appview
  inbound label consumers: prism, Bluesky's appview, any client (public
            labelers); prism only, authenticated (kryphocron twins)
```

A single binary, `cairn`, with the subcommands `serve`, `migrate`,
`admin …` and `publish-service-record`. Exactly one `cairn serve` runs per
database: it holds a Postgres session lock for as long as it runs, and a
second process waits for it to exit. Media tokens, the label sequencer and
the background workers all assume that one process.

## Labelers and kryphocron twins

One `cairn serve` runs one or more **labelers**. Each is its own atproto
labeler, with its own DID, signing key, label stream and hostname. cairn
tells them apart by the request's `Host`.

- **The primary labeler** comes from the configuration file. Its public
  DID is also cairn's service identity: it signs every request cairn makes
  to other services.
- **Further labelers** are added in the UI and live in the database.
- A labeler is either **moderation** (reports, cases, takedowns, labels;
  an Ozone instance of its own) or **labels-only** (publishes labels,
  nothing else).
- A moderation labeler may have a **kryphocron twin**: a second identity that
  signs labels on kryphocron posts and serves them only to prism.
  The primary always has one.
- An **Umbrae labeler**, in a build with Umbrae support, has no
  identity, host or key at all. Its labels are Umbrae records that prism
  pulls from cairn and shows to Horizon members only, and inside cairn only
  members with a role on it see it.

cairn picks the identity for every label from its subject alone: a
`tools.kryphocron.*` record goes to the labeler's twin, anything else to its
public identity. See [Labelers](labelers.md).

## Modes

prism reports how much public content it indexes (`kryphocron_only`,
`community` or `full`), and cairn takes that as its **mode**. The mode
only describes what prism can serve. It does not change moderation policy:

- The public labeler takes reports, labels and takedowns on any account and
  any `app.bsky.*` record, member or not, in every mode.
- A kryphocron post's author must be a community member (checked with prism),
  in every mode.
- cairn skips prism-side steps (such as asking prism to re-read a record)
  for public records prism doesn't index.

`[service] mode` can set a lower ceiling. A ceiling wider than prism's
scope runs at prism's scope, with a warning and a banner.

## Data flow

**A report.** A client (Horizon, the Bluesky app) sends `createReport`
through the reporter's PDS to a labeler's public DID. cairn verifies the
service JWT, resolves the subject, and **snapshots** it: it fetches the
record as it is now from prism, the author's PDS or a configured cache or
appview, recomputes its CID, and stores the version with where it came
from. The report becomes an event in the subject's log and, within a
minute, a ticket in a queue.

**An action.** A moderator acts in cairn's UI or through
`tools.ozone.moderation.emitEvent`. cairn captures the subject once more,
writes the event, folds it into the subject's status, and, in the same
transaction:

- writes the label rows (signed, with the labeler's next sequence number)
  that its `subscribeLabels` stream then serves;
- for a takedown on a configured community PDS, writes **outbox** rows that
  a worker pushes to that PDS with `com.atproto.admin.updateSubjectStatus`
  (account, record and each blob the record names);
- queues the author's notification and any strike.

A takedown on any other PDS (`bsky.social` included) is label-only, as in
Ozone: apps and appviews that follow the labeler hide it, and the PDS still
serves it.

**Enforcement.** prism subscribes to every moderation labeler and its twin.
It hides what cairn takes down and fetches it again when the takedown ends.
After a reversal cairn asks prism how the re-index went, and flags subjects
prism gave up on.

**Edits under a takedown.** While cairn's takedown stands, neither prism nor
the community PDS serves the record. cairn keeps its own log of tracked
subjects from public relays, checks each change against the author's
signed repo, and stores it. See [Relays](relays.md).

## APIs

| Surface | Served on | For |
|---|---|---|
| `com.atproto.moderation.createReport` | each moderation labeler's public host | reports from any app |
| `com.atproto.label.queryLabels`, `subscribeLabels` | every labeler host | label consumers; a twin's answer only prism |
| `tools.ozone.*` | each moderation labeler's public host | the stock Ozone UI, Horizon's inbox, link services, scripts |
| `tools.cairn.team.*` | the primary's public host | cairn's roles and permissions |
| `tools.cairn.team.getRevealHolders` | each moderation labeler's public host | prism, for Reveal in Horizon |
| `tools.cairn.verification.getTrustedVerifier` | each moderation labeler's public host | prism, for the verifier it trusts (Horizon's badges) |
| `tools.cairn.labeler.*` | labeler hosts | the Locus trust link's notifications; kryphocron twins' profiles for prism |
| `tools.cairn.instance.getPrimaryLabeler` | every host | the primary's public DID, for clients that need to find it |
| `tools.cairn.report.reasonSet` | a record in each moderation labeler's repo | the report reasons, with groups and translations |
| `/direct/xrpc/tools.cairn.umbrae.*`, `tools.cairn.team.getHiddenPostReaders` | the primary's public host only, never PDS-proxied | prism: Umbrae labelers' records and holder lists |
| `/direct/xrpc/tools.cairn.report.createDirectReport`, `getMyDirectReports` | the primary's public host only, never PDS-proxied | Horizon: reports to Umbrae labelers and about Umbrae posts |
| `/ui/` | the primary's public host | cairn's web UI |
| `/metrics` | the primary's public host | Prometheus metrics (the shipped proxy templates pass it through; restrict it there if it shouldn't be public) |

cairn also calls `tools.cairn.appview.*` methods that prism implements:
`getMemberships`, `getRecordVersions`, `listPrivatePosts`,
`getRestoreStates` and, for Umbrae posts, `getHiddenBlob`. Every `tools.cairn.*` lexicon is in
`cairn-mod/lexicons/`.

## Workers

All run inside `cairn serve`, in every mode:

| Worker | Does |
|---|---|
| queue router | turns new reports into tickets, every 60 s |
| outbox pusher | delivers PDS takedowns and reversals, with retries |
| timed reverser | ends suspensions and timed labels and mutes, expires tags, every minute |
| scheduler | fires scheduled takedowns, every minute |
| strike expiry | recomputes strike totals hourly |
| stats computer | report statistics, every 15 minutes by default |
| relay readers | one per configured relay |
| re-index checker | asks prism how each restore after a reversal went |
| read-back | re-reads every published labeler record hourly and reports drift |
| DID-document check | checks each labeler identity's document hourly |
| prism probe | asks prism hourly whether it accepts each labeler identity |
| purge | removes a deleted account's data after `[retention] deleted_account_days` |

A restore's holds stop the label-writing workers until the runbook releases
them. See [Restoring the database](restore.md).

## The web UI

Server-rendered HTML with htmx and a strict CSP. A saved change updates its
section in place. Moderators sign in with atproto OAuth (cairn is a
confidential client) and then need a role. Main screens: the review queue,
Reports and Queues, Events, Scheduled actions, the Workspace (batch
actions), Analytics, Communication templates, Team, Roles, the current
labeler's pages, the Outbox, and Configure (labelers, policies, protected
tags, severity and priority levels, sets, strike thresholds, link safety).
Subject and report screens show the post as a client would, its labels by
labeler, its history, standing, captured versions, and the action panel.

## Trust model

- **Inbound XRPC** is authenticated by service JWT: signature against the
  issuer's DID document, `aud` the labeler's public DID, `lxm` the method,
  a short expiry and a single-use `jti`. Non-members may call only
  `createReport` and the inbox. A twin's label routes take only prism's
  token.
- **UI sessions** use atproto OAuth. cairn uses only the identity and
  revokes the tokens after sign-in. Sessions are server-side rows behind a
  `Strict`, `HttpOnly` cookie, with CSRF tokens on every change.
- **Roles** are checked by permission on every request, in the UI and the
  API alike. See [Roles and permissions](roles-and-permissions.md).
- **The operator** works through `cairn admin` on the host, against the
  database. There is no password-based admin channel. Moderation itself
  always carries a moderator's DID.
- **Labels are signed** by their labeler's key. Moderation events, label
  actions and configuration changes are linked into a tamper-evident hash
  chain, one per labeler; `cairn admin audit verify` checks it.
- **Kryphocron posts.** Every member of the moderation team can read every
  kryphocron post cairn has captured, decoded. cairn stores the encoded record
  and decodes it in memory when it shows it. Decoded content and media
  bytes never reach disk: swap must be off or encrypted, cairn disables its
  own core dumps, and the proxy must not buffer the UI to disk. See
  [Kryphocron posts](kryphocron-posts.md).
- **prism** is trusted to enforce labels and to answer membership and
  scope truthfully. Kryphocron labels are served to prism alone.
- **Umbrae labelers** are kept off every public surface and away from team
  members without a role on them. They are not hidden from the operator or
  the infrastructure: the database, the CLI, logs, backups and the proxy
  see them. See
  [Labelers](labelers.md#what-it-does-and-doesnt-protect-against).
- **Community PDSes** trust cairn's public labeler DID for takedowns and
  email. cairn trusts them to report the account status they hold.
- **Keys** are files with mode `0600`, owned by cairn's user. cairn refuses
  a key passed through the environment.
