# Integrations

cairn works with three neighbours: **prism**, the appview that indexes
kryphocron posts and enforces cairn's labels; **community PDSes** such as
Aurora Locus, which host the community's accounts and carry out its
takedowns; and **Horizon**, the client that sends reports and shows labels.
Each has its own operator, so much of this page is what to ask them for.

**Umbrae** labelers and Umbrae posts (see
[Labelers](labelers.md#umbrae-labelers)) use a fourth surface,
`/direct/xrpc/` on the primary's public host, which only prism and
Horizon call. Nothing under it is reachable through a PDS proxy.

An image CDN (Bunny or CloudFront) and a video invalidation service can be
told to drop a taken-down record's media; see
[CDN invalidation](cdn-invalidation.md).

## prism

prism tells cairn who the community's members are and which scope applies,
serves the records cairn snapshots, and enforces cairn's labels: it hides
what cairn takes down and restores it when the takedown ends.

```toml
[prism]
did = "did:web:prism.example.com"
# url = "https://prism.example.com"
restore_grace_hours = 25
```

- `did` is required.
- `url` is optional. If set, it must equal the `#bsky_appview` endpoint in
  prism's DID document, or every read from prism fails.
- `restore_grace_hours` must stay one hour above prism's
  `restore_wait_hours` (24 h by default), and cover the lag of prism's
  slowest label subscription. **Whenever prism's operator raises
  `restore_wait_hours`, raise this to match, plus one.** Don't set it far
  above that: it's also how long cairn waits before checking a restore
  itself.

### What prism's operator configures

| prism setting | Holds |
|---|---|
| `moderation.services` | each moderation labeler's **public** DID |
| `moderation.kryphocron_services` | each **twin's** DID |

Never the other way round. Labels-only labelers go in neither. A twin's
place in `moderation.kryphocron_services` is also what lets it ask prism
how a restore went (`getRestoreStates`). Until prism accepts a new
identity, cairn doesn't rely on prism for that labeler's takedowns; check
with `cairn admin labeler probe <did>`.

**Check prism's Labels card.** It should show every subscription,
connected, with no dropped labels. A subscription fails there if a twin's
host isn't reachable, or if the proxy rewrites `Host`.

### What to watch at prism

- **The kryphocron label subscriptions' "behind since".** See
  [Kryphocron posts](kryphocron-posts.md#enforcement).
- **`restore_states_unavailable`** in cairn's log: a call to prism's
  `getRestoreStates` failed after one succeeded. For a twin, the usual
  cause is that its DID is missing from `moderation.kryphocron_services`.
  cairn keeps retrying, backing off up to an hour.
- **Rate limits.** prism allows each labeler DID 20 requests a second.
  cairn keeps its calls as the public labeler under 15 a second, with
  bursts of 60; twins have a bucket of their own.

### Snapshot sources

- **Keep `prism` in `[snapshot] public_sources`.** Consider a record cache
  (`record_cache:<https URL>`) or an appview (`appview:<https URL>`) too.
  While cairn's takedown stands prism holds nothing of the record, so an
  edit made under a takedown can only come from another source or the
  relay log.
- **`[snapshot] e5 = "absent"`** tells cairn that prism's record endpoint
  isn't deployed. Remove it as soon as prism ships it.

### Re-index checks

Reversing a `!takedown` makes prism fetch the subject again from its PDS,
and that fetch can give up (for example, if the PDS still refuses it).
After every such reversal cairn asks prism how it went. If prism gave up,
or finished without the subject while its PDS serves it, cairn shows a
**re-index note** on the subject and Outbox screens. The fix it suggests:
once no takedown of cairn's stands at the PDS, take the subject down
**without a duration** (`!takedown`; a `!suspend` doesn't make prism fetch
again) and reverse it again.

Where prism gives no answer, cairn checks kryphocron posts and accounts
itself, through prism's record endpoint and the author's PDS:

- it gives up after 7 days of failed reads and writes the note
  **unverified**;
- it waits, with no deadline, while `e5 = "absent"`;
- it waits while a takedown of cairn's may still apply at the PDS, and for
  `restore_grace_hours` after that;
- public records have no fallback: if prism can't be asked at all, a public
  record whose restore prism abandoned isn't flagged.

When prism answers: `found` for an account means its re-index is queued,
not done. If prism keeps the subject down for another moderation service,
cairn's check ends without a note. An answer counts only if prism dates it
at most 30 s before cairn's reversal, so keep both clocks in sync. prism
keeps a finished restore's state for 7 days. A note clears itself once
prism serves the subject again; otherwise resolve it on the subject or
Outbox screen, or with `cairn admin reindex-note resolve`.

### Reveal in Horizon

prism's Reveal, which shows a moderator a kryphocron post's placeholder in
Horizon, is granted per labeler by the `horizon.reveal` permission. prism
reads the holders from each moderation labeler
(`tools.cairn.team.getRevealHolders`, prism's token only) and keeps a copy.
Nothing to configure in cairn beyond `[prism] did`. See
[Roles and permissions](roles-and-permissions.md#kryphocron-content).

### The trusted verifier

prism reads the verifier it should trust from its label service cairn
(`tools.cairn.verification.getTrustedVerifier`, prism's token only, on each
moderation labeler's public host, with an `ETag`), when it starts and with
its Reveal polling. The answer names `[verification] did` unless
`publish_to_prism = false`. Configure → Verification shows whether prism has
read the current value. See [Verification](verification.md#prism-and-horizon).

### Umbrae labelers and Umbrae posts

prism pulls Umbrae labelers from cairn, and serves them to Horizon's
members only. There is no prism setting listing them: prism learns them
from `listLabelers`. The methods are on the primary's public host
(`[service] public_url`) under `/direct/xrpc/`, and on no other host.

| Method | Answers |
|---|---|
| `GET tools.cairn.umbrae.listLabelers` | `{labelers: [{id, kind, state}]}`: every active Umbrae labeler, and every disabled one that was once active. Drafts and deleted labelers are left out. A [community labeler](labelers.md#community-labelers) also carries `community` (`{app, key}`) and `policy`, its labeler Umbrae's managedspace policy. |
| `POST tools.cairn.umbrae.pullRecords` `{cursor?, limit?}` | The listed labelers' records changed after `cursor`, in order, deletions as `deleted: true`, and the next `cursor`. `limit` is 1 to 1000 (default 500). No cursor is a full pull. A cursor ahead of cairn's own is `400 CursorAhead`: the database was restored, and prism starts a full pull. |
| `POST tools.cairn.umbrae.getImage` `{labeler, cid}` | A profile image's bytes and type, or `400 ImageNotFound`. |
| `POST tools.cairn.umbrae.getRevealHolders` `{labeler}` | `{labeler, holders, updatedAt}`: the members holding `horizon.reveal` on an Umbrae moderation labeler. Anything else is `400 InvalidRequest` "labeler not available". |
| `GET tools.cairn.team.getHiddenPostReaders` | `{holders, updatedAt}`: every member holding `horizon.hidden_posts` on any moderation labeler, public or Umbrae, through a labeler role or an instance role. |

- **Auth.** prism's service JWT: `iss` exactly `[prism] did`, `aud`
  exactly `[service] did` (the bare DID, no `#fragment`), `lxm` the method.
  Anything else is `401 AuthenticationRequired`. Every answer is
  `Cache-Control: no-store`; the two holder lists carry an `ETag`.
- **Off.** Without Umbrae support in the build, or with `[umbrae] enabled =
  false`, the methods answer as if no Umbrae labeler exists: no labelers,
  an empty pull, no images, and no Umbrae roles among the Umbrae-post
  readers.
- **The proxy** must pass `/direct/` on the primary's host through to
  cairn. The shipped templates do.

**Umbrae posts.** cairn reads Umbrae posts from prism alone, over cairn's
usual service-auth calls to prism, and only with:

```toml
[prism]
hidden_posts = "read"
```

Set it once prism serves Umbrae posts to cairn. Until then leave it at
`"off"` (the default): cairn makes no request about an Umbrae post, and
refuses every report, flag or event that names one
(`400 HiddenPostsUnavailable`). With `"read"`, cairn sends an Umbrae post's
URI to prism only in `POST` bodies (`getRecordVersions`,
`listPrivatePosts`) and fetches its media only with
`tools.cairn.appview.getHiddenBlob`.

**What prism's operator does:** pull on prism's own schedule, take
`getRevealHolders` from each Umbrae moderation labeler as well as from the
public labelers, take Umbrae-post readers from `getHiddenPostReaders`, and
show Umbrae labels and profiles to member viewers only, on calls Horizon
makes to prism directly. A label on an Umbrae repost is shown only through
Umbrae's `can_view_repost_label`, with the repost's Umbrae and the
reposted post's (in a community, two members' Umbrae of it); without
either, to nobody.

**Community labelers.** A labeler listed with `community` is for that
community's members only, never every Horizon member. prism, as the
community's app, checks that `policy` is a published managedspace policy
naming its own app (`check_labeler_policy`, then `managingApp`), maps the
labeler to the communities that name it, and shows its labels only to
their members, through `can_view_label` and `can_view_repost_label`,
label audiences included. The labeler's records reach prism only through
the direct methods above. See
[Labelers](labelers.md#community-labelers).

## Community PDSes

A community PDS hosts the community's accounts. List each one as a target,
and cairn pushes its takedowns there: the PDS stops serving the account or
record, as well as prism hiding it.

```toml
[[enforcement.pds]]
url = "https://locus.example.com"
did = "did:web:locus.example.com"
# previous = [{ url = "https://old.example.com", did = "did:web:old.example.com" }]
```

- **The same in every mode.** cairn pushes takedowns and reversals of a
  target's accounts and records whatever prism indexes.
- **Any other PDS gets the label only.** A subject on a PDS that isn't a
  target, `bsky.social` included, is banned or suspended by its
  `!takedown` / `!suspend` label alone, as Ozone does. The subject screen
  says so.
- **Adding a target later doesn't reach back.** A takedown made before its
  PDS became a target stays label-only until it is reversed and made again.
- **The PDS must trust cairn.** Each target must accept cairn's **public**
  labeler DID as a moderation service for
  `com.atproto.admin.updateSubjectStatus` and `getSubjectStatus` (and
  `sendEmail`, for email). Before relying on one, take down a test record
  and a test account and check that the Outbox screen shows each push
  confirmed and the PDS refusing the subject.
- **Sessions aren't restored.** An account takedown at the PDS ends the
  author's sessions there; after a reversal they sign in again.
- **Pushes are retried** with backoff, a `401` included. A row that keeps
  failing goes `dead`; retry it with `cairn admin retry`.
- **`[enforcement] reversal_settle_secs`** (default 120, 30 to 3600) is how
  long after a PDS confirms a reversal its refusals are still read as
  cairn's own takedown. Raise it only if your PDS takes longer to serve a
  subject again.

cairn tells its own takedown apart from an author deleting their post: a
refusal from a target while cairn's takedown stands isn't recorded as a
deletion.

### Setting up Locus

Locus's operator sets, in its environment:

- `PDS_MOD_SERVICE_DID`: cairn's public labeler DID (`[service] did`);
- `PDS_MOD_SERVICE_URL`: its origin (`[service] public_url`).

Locus's log confirms each at boot ("applied env value").

**If cairn's host is served by Locus's own proxy** (cairn on a subdomain of
the PDS's domain, under a wildcard), add a site block for cairn's exact
hostname **ahead of** the wildcard, or Locus can't resolve cairn's DID.

**The first push after setup can be refused** with
`401 AuthenticationRequired`, if cairn's DID document wasn't reachable yet:
Locus doesn't cache a failed resolution. cairn retries it. A `401` that
persists means Locus can't resolve cairn's DID or isn't configured with it.

Locus serves a subject again as soon as a reversal is confirmed, so
`reversal_settle_secs` can stay at 120.

### The Locus trust link

A Locus can register a cairn so that cairn creates and manages its
labelers' accounts there without passwords:

- **Register:** on Locus, `aurora-locus cairn add <cairn's public labeler
  DID> [--max-accounts N]` (default cap 5). `cairn list`, `set-cap` and
  `remove` manage it; the console's Moderation page has the same list.
- **Pin cairn's key:** run `cairn admin locus-key`. It prints the key's
  `did:key` and the line for the Locus admin to run,
  `aurora-locus cairn set-key <cairn DID> <did:key>`. The key lives in
  `key_dir` as `locus.key`. Configure → Labelers shows the same.
- **Link it:** set the Locus URL as the **Linked Locus** on Configure →
  Labelers.

Then the setup wizard and **Add account** create accounts on that Locus
directly. Nobody can sign in to them; cairn publishes their records through
Locus. Deleting a labeler deletes its trust-link accounts there. Every
account counts against the cap, deleted ones too.

Locus tells cairn about every account it creates and every record it
writes for this cairn. One cairn didn't ask for raises a red status-header
banner and an audit row: treat that as a sign the trust link is being
misused.

### Renaming a target

When a target changes hostname (and, for a `did:web`, its DID):

1. Set the new `url` and `did`, and list the old pair under `previous`.
2. Make the change as close to the rename as possible. For a URL-only
   rename, once the host answers at the new URL and before the PDS's
   operator moves any DID document.
3. Keep `previous` while any author not yet moved still uses the old URL.
   `cairn admin status` counts tracked authors only, so its count is a
   floor. Remove it only once the PDS's operator confirms none does, and
   never while a backup taken before the rename may still be restored.
4. Check that startup logs no `outbox_target_unconfigured`.
5. Check the Outbox screen, and run `cairn admin retry --target <did>` for
   rows that failed during the change.

Without `previous`, cairn reads the renamed host's refusals of its own
takedowns as authors' deletions and, when both URL and DID changed, pushes
reversals to the old host.

**Repairs after the gap** between the rename and the config change:

- **A reversal pushed in the gap** goes `dead` and its label is released
  unconfirmed. Once revived, cairn checks prism's restore; if prism gave up,
  a re-index note appears.
- **A takedown made in the gap**, of an author whose DID document already
  names the new URL, is label-only (`pds_target_unmatched`). Reverse each
  and take it down again at once.
- **A refusal from the new host** under cairn's takedown may have been
  recorded as a deletion. Read a "deleted" post from the gap with care.

## Horizon

Horizon sends reports to cairn and shows its labels. Point it at the
**public** labeler only:

- Set `EXPO_PUBLIC_CAIRN_LABELER_DID` to cairn's public labeler DID
  (`[service] did`). Never a twin's: Horizon can't read kryphocron labels, and
  every call it makes to cairn, kryphocron posts included, goes to the public
  labeler.
- `EXPO_PUBLIC_*` values are fixed at build time, so rebuild Horizon after
  changing it. Then check that the report dialog lists cairn's reasons.
- Set Horizon as cairn's client to get Open in Horizon links on the Post
  card (see [The client](#the-client)).
- Community-only reporting accepts Horizon's OAuth `client_id`s by default
  (see [Labelers](labelers.md#who-can-report)).

### The client

The Post card's "Open in" link opens a post or an account in a client app.
An owner or an admin sets which one in the UI, under **Configure → Client**:

- **Address**: the client's site, such as `zenith.example.com` or
  `https://bsky.app`. https only, with no path.
- **Name**: what the link calls it ("Open in Zenith"). Left empty, the
  address's host.
- **This client shows kryphocron and Umbrae posts**: leave it off for a
  client that only shows public posts. Kryphocron and Umbrae posts then get
  no link.

A save takes effect at once, with no restart, and is recorded in the audit
log. Public posts and accounts use the addresses the common clients share
(`/profile/<did>` and `/profile/<did>/post/<key>`).

`[service] horizon_url` in the configuration file is an optional default: it
applies only while nothing is saved on that screen, and the screen says
which of the two is in use. Clearing the saved client returns to the file's
value, or to no client and no links.

### Direct reports

Horizon sends two kinds of report to cairn **directly**, never through the
member's PDS: every report to an Umbrae labeler, and every report about an
Umbrae post, to any labeler. Both methods are `POST` on the primary's
public host under `/direct/xrpc/`.

| Method | Does |
|---|---|
| `tools.cairn.report.createDirectReport` `{labeler, subject, reasonType, reason?}` | `labeler` is an Umbrae id or a public labeler's DID. `subject` is a `com.atproto.admin.defs#repoRef`, a `com.atproto.repo.strongRef` or a `tools.cairn.moderation.defs#hiddenPostRef` (`{uri, cid?}`); an Umbrae post goes only as the last. To an active Umbrae moderation labeler, any of the three. To an active public moderation labeler, an Umbrae post only, filed on its author's account with the post attached; anything else goes through the PDS as usual (`400 InvalidRequest`). |
| `tools.cairn.report.getMyDirectReports` `{cursor?, limit?}` | The caller's own reports filed this way (a flagging moderator's Umbrae-post reports included), newest first, each with `labeler`, `subject`, `state` (`open` or `closed`) and `updatedAt`. An Umbrae-post entry's `subject` is the `hiddenPostRef` that was sent, never the author's account. `limit` is 1 to 100 (default 50). |

- **Auth.** The member's own service JWT, from their PDS's
  `com.atproto.server.getServiceAuth`, with `aud` exactly `[service] did`
  (bare) and `lxm` the method. The reporter is the token's `iss`. Anything
  else is `401 AuthenticationRequired`. Both methods are under
  `tools.cairn.report.*`, so the member's PDS sees the same `lxm` for a
  report to an Umbrae labeler as for an Umbrae-post report to a public one.
- **Membership first.** cairn checks the caller's community membership with
  prism before it reads the body. A non-member gets `400 InvalidRequest`
  "labeler not available" from `createDirectReport`, whatever it names, and
  `{reports: []}` from `getMyDirectReports`. When membership can't be
  checked, `createDirectReport` is `503 MembershipUnavailable` and
  `getMyDirectReports` answers `{reports: []}`.
- **A community labeler's members.** A report to a community labeler is
  checked against prism's `tools.cairn.appview.checkCommunityMembership`
  `{labeler, did}` answer: a non-member of its community gets `403
  NotCommunityMember`, and when prism gives no answer the report is `503
  MembershipUnavailable`. Nothing is stored either way. `getMyDirectReports`
  leaves out a community labeler's entries unless prism answers that the
  caller is a member.
- **One answer for an unavailable labeler.** An unknown id, a labels-only,
  draft or disabled labeler, and every Umbrae id while Umbrae labelers are
  off, all get `400 InvalidRequest` "labeler not available".
- **Other refusals:** a `tools.kryphocron.*` subject to an Umbrae labeler,
  `400 SubjectOutOfScope`; a `hiddenPostRef` while `[prism] hidden_posts =
  "off"`, `400 HiddenPostsUnavailable`; a `reason` naming an Umbrae post on a
  public labeler, `400 HiddenPostUriInText` (Horizon should check before
  sending).
- **The PDS route refuses Umbrae posts.** A PDS-proxied
  `com.atproto.moderation.createReport` naming an Umbrae post is refused
  `400 HiddenPostReportDirect`. It can't reach an Umbrae labeler at all:
  that has no DID for the proxy to address.
- **No notifications on an Umbrae labeler.** The reporter follows the
  report through `getMyDirectReports`. An Umbrae-post report to a public
  labeler is an ordinary account report there and notifies its reporter on
  close as usual.
- **CORS.** A browser call is allowed from any origin: the direct methods
  take a bearer service token and no cookie, so every answer carries
  `Access-Control-Allow-Origin: *`.

### Moderating Umbrae labelers

Horizon's Moderate dialog acts on an Umbrae labeler through four methods,
also `POST` on the primary's public host under `/direct/xrpc/`. An Umbrae
labeler has no host or DID, so its id goes only in these request bodies,
never in a URL or an `atproto-proxy` header. Each method grants a team
member exactly what cairn's own action panel grants them on that labeler.

| Method | Does |
|---|---|
| `tools.cairn.moderation.getDirectPermissions` `{}` | `{labelers: [{labeler, name, kind, did, member, permissions}]}`: every active Umbrae labeler the caller sees (a role on it, or an instance role), with the caller's effective permissions there, as `tools.cairn.team.getMyPermissions` gives them. `kind` is `moderation` or `labels_only`. |
| `tools.cairn.moderation.emitDirectEvent` `{labeler, subject, event, audience?}` | One event. On a moderation labeler: `modEventLabel` (`createLabelVals`, `negateLabelVals`, `durationInHours`; `audience` an audience's id restricts the labels created), `modEventComment`, `modEventEscalate`, `modEventAcknowledge`, or `tools.cairn.moderation.defs#flagEvent` (`{target, reasonType, comment?, escalateTarget?}`, `target` an active public moderation labeler's DID). On a labels-only labeler: `modEventLabel` with one value. Answers `{eventId, createdAt}`, a flag `{eventId, flagId}`, a labels-only label `{}`. |
| `tools.cairn.moderation.getDirectSubject` `{labeler, subject}` | The labeler's labels in force on the subject (`{val, cts, exp?, audience?}`), and on a moderation labeler the subject's `status` there and its `reports` not yet closed, with `openReportCount`. |
| `tools.cairn.moderation.getDirectLabeler` `{labeler}` | Its `labelValues` (each with `severity`, `blurs`, `defaultSetting`, `adultOnly`, `locales`), its `audiences` (`{id, name}`, and `members` for a caller holding `labeler.setup`), its `reasons` (its reasons record: groups and reasons, with tokens and display names), the `policies` and `severityLevels` cairn's policy and severity pickers offer, and, for a caller holding `cases.triage` on a moderation labeler, `flagTargets` (`{did, name, reasonTypes, canEscalate}`). |

- **Auth and membership** as for direct reports: the member's own service
  JWT (`aud` exactly `[service] did`, `lxm` the method), then the caller's
  community membership, before the body is read.
  When membership can't be checked, the answer is `503
  MembershipUnavailable` (`getDirectPermissions`: `{labelers: []}`).
- **One answer for an unavailable labeler.** A non-member, a member who
  doesn't see the labeler, an unknown id, a public labeler's DID, a draft
  or disabled labeler, and every id while Umbrae labelers are off all get
  `400 InvalidRequest` "labeler not available", byte for byte, and nothing
  is written. `getDirectPermissions` then answers `{labelers: []}`.
- **Permissions** are the action panel's: `cases.triage` for a comment,
  escalation, acknowledgement or flag; `labels.apply` for a label
  (`labels.system` as well for a `!` value). A missing one is `401
  AuthenticationRequired` naming it. A flag escalates the target's case
  only where the caller also holds `cases.triage` there.
- **What an Umbrae labeler refuses** stays refused: a takedown, its reversal
  or a `!takedown` / `!suspend` value (`400 UmbraeLabelerCannotTakeDown`),
  an email (`400 UmbraeLabelerNoEmail`), a chat subject (`400
  UmbraeLabelerUnsupported`), a kryphocron post (`400 SubjectOutOfScope`). Any
  other event type, or anything but a label on a labels-only labeler, is
  `400 UnsupportedEvent`. An event's `policies` and `severityLevel` go only
  with a takedown or its reversal, so on any event taken here they are
  `400 InvalidRequest`. An audience that isn't one of the labeler's is
  `400 UnknownAudience`; a `hiddenPostRef` while `[prism] hidden_posts =
  "off"` is `400 HiddenPostsUnavailable`; a flag's comment naming an Umbrae
  post is `400 HiddenPostUriInText`.
- **CORS** and `no-store` as for direct reports.
- The NSIDs are under `tools.cairn.moderation.*`, so the member's PDS, which
  signs the `lxm`, isn't told the work is on an Umbrae labeler.

### Routing Horizon's inbox calls

Some inbox calls already go to the labeler named in each item, and reach
cairn: opening a report or an actioned subject, and the label appeal dialog.
The rest go to Horizon's mod proxy service (`MOD_PROXY_SERVICE`,
`MOD_PROXY_DID`). When you route those:

- **Route to cairn:** `listReports`, `listActionedSubjects`,
  `getAccountStatus`, `getUnreadCount`, `getNotificationPreferences`,
  `putNotificationPreferences` and `updateSeen`.
- **Keep the age-assurance, chat-disabled and go-live dialogs on Bluesky's
  moderation service.** They send account "appeals" about Bluesky's own
  features. On an account cairn has never actioned, cairn refuses them
  (`403 NotAppealable`); on one it has, cairn would file a real appeal and
  block the author's next one.
- **Send the taken-down screen's appeal to cairn only where cairn made the
  takedown**, that is, where the account's PDS is a configured target.
  Otherwise send it to the PDS operator's service. If it reaches cairn
  anyway, cairn files it only while a cairn takedown of the account is in
  force, and answers `403 NotAppealable` otherwise.
