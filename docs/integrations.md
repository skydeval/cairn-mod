# Integrations

This page is for the operator connecting cairn-mod to the services around
it, and for developers of those services, whether the instance serves a
small community or a large network. It calls cairn-mod cairn for short, as
its command is named. cairn has four kinds of neighbour:

- **Clients**, the apps people use, which send reports and show labels:
  Zenith Social, the recommended client; Horizon; and any Bluesky-compatible
  client.
- **The horizon-prism-rs appview**, which serves kryphocron and Umbrae
  content and enforces cairn's labels on them. Only those two layers need it: public
  moderation works without one.
- **PDSes**, any of which can carry out cairn's takedowns once connected,
  and Aurora Locus, which can also host and manage cairn's labeler
  accounts.
- **Tools that speak Ozone's API**: the stock Ozone UI, link services,
  scripts. This is a compatibility feature.

Each has its own operator, so much of this page is what to ask them for.
The last two sections list every API cairn serves.

Contents:

- [Clients](#clients)
- [The horizon-prism-rs appview](#prism)
- [Umbrae](#umbrae)
- [PDS targets](#pds-targets)
- [Aurora Locus](#aurora-locus)
- [Link services](#link-services)
- [Push notifications](#push-notifications)
- [The Ozone-compatible API](#the-ozone-compatible-api)
- [cairn's own methods](#cairns-own-methods)

## Clients

### Zenith Social

[Zenith Social](https://atzenith.social) is the recommended client for
cairn-mod. With a cairn-mod instance it:

- shows labels on all three layers: public labels through the appview,
  kryphocron labels, and Umbrae labels through the horizon-prism-rs
  appview, including the
  primary labeler's Umbrae twin;
- reports to cairn's [direct route](#for-the-client-reports-and-moderation),
  Umbrae posts included;
- reads Umbrae posts;
- shows verification badges (see
  [Moderating](moderating.md#verification-and-badges));
- checks profile links against a [link service](#link-services).

Zenith Social is configured at build time with plain environment variables.
The one that names cairn is `CAIRN_URL`: cairn's base URL, the primary
labeler's public host (`[service] public_url`).

Its OAuth client id is `https://atzenith.social/client-metadata.json`.
[Community-only reporting](labelers.md#who-can-report) accepts it by
default.

To make Zenith Social the client "Open in" links lead to, set it as cairn's
client ([below](#choosing-the-client)).

### Any Bluesky-compatible client

A moderation labeler's public identity is an ordinary ATProto labeler.
Once its records are published (see [Labelers](labelers.md#publishing)),
any client that supports labelers can:

- let a user subscribe to it and see its labels on public content;
- send it reports with `com.atproto.moderation.createReport`, through the
  user's PDS.

Such a client knows nothing of kryphocron or Umbrae content, and never
sees those layers' labels. A labeler can also restrict reports to chosen
apps (see [Labelers](labelers.md#who-can-report)).

### Choosing the client

The "Open in" link on a post in cairn's UI opens that post or account in a
client. An owner or an admin (anyone with `labeler.setup` on the primary
labeler) chooses which under **Configure → Client**:

- **Address**: the client's site, such as `https://atzenith.social` or
  `https://bsky.app`. https only, with no path.
- **Name**: what the link calls it ("Open in Zenith Social"). Left empty, it is
  the address's host.
- **This client shows kryphocron and Umbrae posts**: leave it off for a
  client that shows only public posts, such as Bluesky's. Tick it for a
  client that opens kryphocron posts at the `/ppost/` address in the table
  below.

A save takes effect at once, with no restart, and is recorded in the audit
log. The links use the address form the common clients share:

| Subject | Link |
|---|---|
| an account | `<address>/profile/<did>` |
| a public post | `<address>/profile/<did>/post/<key>` |
| a kryphocron post | `<address>/profile/<did>/ppost/<key>`, only when the box is ticked |
| an Umbrae post | no link |

`[service] horizon_url` in the configuration file is an optional fallback:
it applies only while nothing is saved on that screen, and is treated as a
client that shows kryphocron and Umbrae posts. **Clear** returns
to the file's value, or to no client and no links.

### Horizon

Horizon (nearhorizon.app) is another client that reports to cairn and
shows its labels. Its app has an inbox for reporters and authors.

- Set `EXPO_PUBLIC_CAIRN_LABELER_DID` to cairn's **public** labeler DID
  (`[service] did`). Never a kryphocron twin's: every call Horizon makes
  to cairn, about any layer, goes to the public labeler.
- `EXPO_PUBLIC_*` values are fixed at build time, so rebuild Horizon after
  changing it. Then check that the report dialog lists cairn's reasons.
- Community-only reporting accepts Horizon's OAuth client ids by default.

**Horizon's inbox.** Some inbox calls already go to the labeler named in
each item and reach cairn. The rest go to Horizon's moderation proxy
service (`MOD_PROXY_SERVICE`, `MOD_PROXY_DID`). When you route those:

- **Route to cairn:** `listReports`, `listActionedSubjects`,
  `getAccountStatus`, `getUnreadCount`, `getNotificationPreferences`,
  `putNotificationPreferences` and `updateSeen`.
- **Keep the age-assurance, chat-disabled and go-live dialogs on Bluesky's
  moderation service.** They send account "appeals" about Bluesky's own
  features. On an account cairn has never actioned, cairn refuses them
  (`403 NotAppealable`); on one it has, cairn would file a real appeal and
  block the author's next one.
- **Send the taken-down screen's appeal to cairn only where cairn made the
  takedown**, that is, where the account's PDS is one of cairn's PDS
  targets. Otherwise send it to the PDS operator's service.

Horizon also reports to Umbrae labelers and about Umbrae posts, and can
moderate on an Umbrae labeler; those calls are under
[Umbrae](#for-the-client-reports-and-moderation) below.

### Reveal

**Reveal (Moderation)** is a mechanism designed to make moderating easier,
because it ties into the client itself. Team members holding the Reveal
permission see past blocks in the client, so they moderate where the
content is, without a second account or another site.

cairn decides who holds it: the members holding the Reveal permission on
a labeler (only `owner` holds it by default).
`tools.cairn.team.getRevealHolders` lists them on each moderation
labeler, and `tools.cairn.umbrae.getRevealHolders` on an Umbrae
moderation labeler. A member's client learns it holds Reveal from
`getDirectPermissions` (`reveal: true`).

<a id="prism"></a>

## The horizon-prism-rs appview

The horizon-prism-rs appview serves the kryphocron and Umbrae layers. It tells cairn
who its members are and how much public content it indexes, serves the
records cairn captures, and enforces cairn's labels: it hides what cairn
takes down and restores it when the takedown ends.

Only the kryphocron and Umbrae layers need the appview. Without `[prism]`,
public moderation works as normal, and what depends on the appview waits until
it is configured.

```toml
[prism]
did = "did:web:prism.example.com"
# url = "https://prism.example.com"
restore_grace_hours = 25
```

- `did` names the appview. Leave the section out for no appview.
- `url` is optional. If set, it must equal the `#bsky_appview` endpoint in
  the appview's DID document, or every read from the appview fails.
- `restore_grace_hours` must stay one hour above the appview's
  `restore_wait_hours` (24 by default). **Whenever the appview's operator raises
  `restore_wait_hours`, raise this to match, plus one.** Don't set it far
  above that: it is also how long cairn waits before checking a restore
  itself.

### What the appview's operator configures

| Appview setting | Holds |
|---|---|
| `moderation.services` | each moderation labeler's **public** DID |
| `moderation.kryphocron_services` | each **kryphocron twin's** DID |

Never the other way round. Labels-only labelers go in neither. Until the appview
accepts a new identity, cairn doesn't rely on the appview for that labeler's
takedowns; check with `cairn admin labeler probe <did>`.

**Check the appview's Labels card.** It should show every subscription,
connected, with no dropped labels. A subscription fails there if a twin's
host isn't reachable, or if your proxy rewrites `Host`.

### What to watch

- **The kryphocron label subscriptions' "behind since".** While one is
  behind, the appview applies no new label on kryphocron posts. It also opens a
  short window in which reversing an account's takedown can show that
  account's taken-down kryphocron posts to their audience again, until
  the appview reads each post's own takedown. Keep it short, and treat a
  kryphocron stream that stays behind as an incident.
- **`restore_states_unavailable`** in cairn's log: a call to the appview's
  `getRestoreStates` failed after one succeeded. For a twin, the usual
  cause is that its DID is missing from `moderation.kryphocron_services`.
  cairn keeps retrying.
- **Rate limits.** The appview allows each labeler DID 20 requests a second.
  cairn keeps its own calls under 15 a second, with bursts of 60.
- **Clocks.** Keep cairn's and the appview's clocks in sync: an answer about a
  restore counts only if the appview dates it at most 30 seconds before cairn's
  reversal.

### Where captures come from

When a subject is reported, and before every takedown, cairn captures the
record: it fetches it, recomputes its content hash, and stores the version
with where it came from.

- **Kryphocron posts** come from the appview's record endpoint, then from the
  author's PDS when the appview has no record or lacks the reported version.
- **Public records** come from the sources in
  `[snapshot] public_sources`, in order. Keep `prism` in the list, and
  consider adding a record cache (`record_cache:<https URL>`) or another
  appview (`appview:<https URL>`). While cairn's takedown stands, the
  horizon-prism-rs appview holds nothing of the record, so an edit made under a takedown can only
  come from another source or from the [relay log](running.md#relays).
- **Umbrae posts** come from the appview only.

**`[snapshot] e5 = "absent"`** is for an appview that doesn't serve the
record endpoint. Kryphocron posts are then read from their authors' PDSes
straight away. Leave it out for an appview that has the endpoint.

### Re-index checks

Reversing a permanent takedown makes the appview fetch the subject again from
its PDS, and that fetch can give up (for example, if the PDS still refuses
it). After every such reversal cairn asks the appview how it went. If the appview gave
up, or finished without the subject while its PDS serves it, cairn shows a
**re-index note** on the subject and Outbox screens.

The fix the note suggests: once no takedown of cairn's stands at the PDS,
take the subject down **without a length** and reverse it again. (A
suspension doesn't make the appview fetch again.)

A note clears itself once the appview serves the subject again. Otherwise a
member with `reindex.resolve` resolves it on the subject or Outbox screen,
or the operator does with `cairn admin reindex-note resolve`.

Where the appview gives no answer, cairn checks kryphocron posts and accounts
itself, through the appview's record endpoint and the author's PDS. It gives up
after 7 days of failed reads and marks the note **unverified**. Public
records have no such fallback: if the appview can't be asked at all, a public
record whose restore the appview abandoned isn't flagged.

### Umbrae readers and the verifier

The appview reads two lists from cairn, with its own token, and keeps a copy
of each so they keep working while cairn is down. There is nothing to
configure beyond `[prism] did`.

| The appview reads | From | It decides |
|---|---|---|
| `tools.cairn.team.getUmbraePostReaders` | the primary, under `/direct/` | who may read Umbrae posts in the client (the `horizon.umbrae_posts` permission) |
| `tools.cairn.verification.getTrustedVerifier` | each moderation labeler | which verifier the appview trusts, so clients such as Zenith Social show its badges |

The appview trusts the verifier named by the cairn that is its own label
service, and no other. See
[Moderating](moderating.md#verification-and-badges).

## Umbrae

Umbrae content never travels on public routes. Its labelers have no DID
for a PDS to address, so everything about it goes over a separate set of
methods under `/direct/xrpc/` on the **primary labeler's public host**
(`[service] public_url`), and on no other host. Nothing under `/direct/`
can be reached through a PDS proxy. Your reverse proxy must pass
`/direct/` through; the shipped templates do.

[Labelers](labelers.md#the-umbrae-layer) explains the layer itself.

Without Umbrae support in the build, or with `[umbrae] enabled = false`,
every method below answers as if no Umbrae labeler exists.

### For the appview: pulling labelers and records

The appview learns of Umbrae labelers and Umbrae twins from cairn itself;
there is no appview setting that lists them.

| Method | Answers |
|---|---|
| `GET tools.cairn.umbrae.listLabelers` | Every active Umbrae labeler, and every disabled one that was once active, each with `id`, `kind` and `state`. Drafts and deleted labelers are left out. A moderation labeler's Umbrae twin is listed with `id` the labeler's public DID and `public: true`. A community labeler also carries `community` (`{app, key}`), its `policy` and, once signed in, its `writer` account. |
| `POST tools.cairn.umbrae.pullRecords` `{cursor?, limit?}` | The listed labelers' records changed after `cursor`, in order, deletions as `deleted: true`, and the next `cursor`. `limit` is 1 to 1000 (default 500). No cursor is a full pull. A cursor ahead of cairn's own is `400 CursorAhead`: cairn's database was restored, and the appview starts a full pull. |
| `POST tools.cairn.umbrae.getImage` `{labeler, cid}` | A profile image's bytes and type, or `400 ImageNotFound`. |
| `GET tools.cairn.team.getUmbraePostReaders` | Every member holding `horizon.umbrae_posts` on any moderation labeler. |

**Auth.** The appview's service token: `iss` exactly `[prism] did`, `aud`
exactly `[service] did` (the bare DID, no `#fragment`), `lxm` the method.
Anything else is `401 AuthenticationRequired`. Every answer is
`Cache-Control: no-store`.

**What the appview does with them:** pull on its own schedule, and show Umbrae
labels and profiles to members only. A community labeler's labels go to
that community's members only. A label with an audience goes to that
audience only. A label on a repost is shown only to people who may see
both the repost and the post it reposts.

**Reading Umbrae posts.** cairn reads Umbrae posts from the appview alone,
over its usual signed calls to the appview, and only with:

```toml
[prism]
umbrae_posts = "read"
```

Set it only for an appview that serves Umbrae posts to cairn. At `"off"`,
the default, cairn makes no request about an Umbrae post, and refuses
every report, flag or event that names one
(`400 UmbraePostsUnavailable`).

**Community membership.** For a community labeler, cairn asks the appview
`tools.cairn.appview.checkCommunityMembership` `{labeler, did}` before it
stores a report.

### For the client: reports and moderation

A client sends two kinds of report to cairn **directly**, never through
the member's PDS: every report to an Umbrae labeler, and every report
about an Umbrae post, to any labeler.

| Method (all `POST`) | Does |
|---|---|
| `tools.cairn.report.createDirectReport` `{labeler, subject, reasonType, reason?}` | Files a report. `labeler` is an Umbrae labeler's id or a public labeler's DID. `subject` is an account reference, a record reference, or a `tools.cairn.moderation.defs#umbraePostRef` (`{uri, cid?}`) for an Umbrae post. |
| `tools.cairn.report.getMyDirectReports` `{cursor?, limit?}` | The caller's own reports filed this way, newest first, each with `labeler`, `subject`, `state` (`open` or `closed`) and `updatedAt`. `limit` is 1 to 100 (default 50). |
| `tools.cairn.moderation.getDirectPermissions` `{}` | Every labeler the caller has a role on (public and Umbrae), with their permissions and actions there. See [Moderating from a client](#moderating-from-a-client). |
| `tools.cairn.moderation.getDirectLabeler` `{labeler}` | What the action panel needs on one labeler. |
| `tools.cairn.moderation.getDirectSubject` `{labeler, subject}` | One subject's case on one labeler. |
| `tools.cairn.moderation.emitDirectEvent` `{labeler, subject, event, …}` | One moderation event, as cairn's own action panel writes it. |

Where a report goes:

- **To an Umbrae moderation labeler**: any of the three subject kinds.
- **To a moderation labeler with an Umbrae twin**: an Umbrae post goes to
  the twin.
- **To a public moderation labeler without one**: an Umbrae post only. It
  is filed on its author's account, with the post attached. Any other
  subject goes through the PDS as usual.
- **Through the PDS**, a report naming an Umbrae post is refused
  (`400 UmbraePostReportDirect`).

Rules shared by all six methods:

- **Auth.** The member's own service token, from their PDS's
  `com.atproto.server.getServiceAuth`, with `aud` exactly `[service] did`
  and `lxm` the method. The caller is the token's `iss`.
- **Membership first, for reports.** For the two report methods cairn
  checks the caller's community membership with the appview before it reads the
  request. A non-member gets the same answer as for a labeler that doesn't
  exist. When membership can't be checked, the answer is
  `503 MembershipUnavailable` (`getMyDirectReports` answers with an empty
  list instead). The four moderation methods don't ask the appview: the team is
  cairn's own roster.
- **One answer for an unavailable labeler.** An unknown id, a draft or
  disabled labeler, a labeler the caller can't see, and every Umbrae id
  while Umbrae is off, all get `400 InvalidRequest` "labeler not
  available", and nothing is written.
- **A community labeler** takes reports from its community's members only:
  a non-member gets `403 NotCommunityMember`.
- **Permissions** on the moderation methods are the same as in cairn's own
  action panel (see below). A missing one is
  `401 AuthenticationRequired`, naming it.
- **What an Umbrae labeler refuses stays refused**: takedowns
  (`400 UmbraeLabelerCannotTakeDown`), email (`400 UmbraeLabelerNoEmail`),
  kryphocron posts (`400 SubjectOutOfScope`). A report's or flag's text
  that contains an Umbrae post's address, sent to a public labeler, is
  `400 UmbraePostUriInText`.
- **Browsers.** These six methods allow calls from any origin
  (`Access-Control-Allow-Origin: *`) and answer preflight requests. They
  take a bearer token and no cookie.
- **Nothing is cached** (`Cache-Control: no-store`).
- **What the member's PDS learns.** The PDS signs the method name into the
  token. The names are the same for Umbrae and public work, so it isn't
  told which this is.

An Umbrae labeler sends no notifications, so a reporter follows their
report through `getMyDirectReports`.

### Moderating from a client

A team member signed in to a client can moderate any post or account from
it, on every labeler of the instance they hold a role on, without waiting
for a report: the client shows a Moderate option (for example in a post's
"…" menu) to team members only, and offers what cairn's own action panel
would offer that member. cairn checks everything again on every call.

**At sign-in**, the client calls `getDirectPermissions` `{}`:

```json
{
  "labelers": [
    {
      "labeler": "did:web:mod.example",
      "name": "Example moderation",
      "kind": "moderation",
      "umbrae": false,
      "did": "did:plc:the-member",
      "member": true,
      "layers": ["public", "kryphocron", "umbrae"],
      "permissions": ["cases.triage", "cases.view", "labels.apply", "…"],
      "actions": ["label", "comment", "escalate", "acknowledge", "tag", "resolve", "…"]
    }
  ],
  "reveal": true,
  "umbraePosts": true
}
```

- `labelers` is empty, and nothing else is in the answer, for anyone with
  no role. That is how the client knows to show nothing.
- `labeler` is what every other method names it by: a public labeler's
  DID, or an Umbrae labeler's id.
- `layers` says who acts for it. On a public moderation labeler a
  kryphocron post is handled by its kryphocron identity, and an Umbrae
  post by its Umbrae layer, as in cairn's own screens; the client always
  names the labeler itself.
- `reveal` and `umbraePosts` say whether the member holds the Reveal
  permission or `horizon.umbrae_posts` anywhere, so the client can offer Reveal and
  Umbrae-post reading.

**To draw the panel**, `getDirectLabeler` `{labeler}` gives the label
values, the `!` values the member may apply (`systemLabelValues`),
audiences (`umbraeAudiences` for a public labeler's Umbrae layer), reasons
(`reasonTypes`), the takedown's `policies` and `severityLevels`, flag
targets, and `actions`.

**To decide a case**, `getDirectSubject` `{labeler, subject}` gives the
acting `layer`, the labels in force, the `status`, the open `reports`
(`id`, `reasonType`, `reason`, `reportedBy`, `reporterHandle`, `createdAt`),
the last 20 `events`, and the `actions` the member may take on this
subject.

**To act**, `emitDirectEvent` `{labeler, subject, event, audience?,
subjectBlobCids?, reportAction?, scheduling?}`. `event` is read as
`tools.ozone.moderation.emitEvent` reads it:

| Action | `event.$type` | Permission |
|---|---|---|
| `label` | `tools.ozone.moderation.defs#modEventLabel` | `labels.apply` (a `!` value as the panel allows) |
| `comment`, `escalate`, `acknowledge`, `tag`, `resolveAppeal` | the `modEvent…` of that name | `cases.triage` |
| `takedown`, `reverseTakedown` | `#modEventTakedown`, `#modEventReverseTakedown` | `takedowns` (and admin for a feed generator) |
| `mute`, `unmute`, `muteReporter`, `unmuteReporter` | the `modEvent…` of that name | `mutes` |
| `schedule` | `tools.ozone.moderation.scheduleAction#takedown`, with `scheduling` | `scheduled`; an account only |
| `flag` | `tools.cairn.moderation.defs#flagEvent` | `cases.triage`; from an Umbrae moderation labeler |

- **Resolve** is any of these events with `reportAction`
  (`{ids: [...], note?}`, ids from `getDirectSubject`): the reports close
  with the event, and the reporter sees the outcome (no action for an
  acknowledge, removed or suspended for a takedown, labeled for a label).
  [Closing reports with an action](#closing-reports-with-an-action) has
  the rest of what it takes.
- **Takedowns** name at most one policy in `policies` (one is required
  when the labeler has a policy list) and a `severityLevel`. The strike
  count and expiry come from the labeler's settings, as in the panel, and
  any follow-ups (such as a suspension the thresholds call for) are listed
  in the answer's `steps`.
- **A labels-only labeler** takes a label creating or removing one value.
- The answer is `{eventId, createdAt, steps?}`; a scheduled takedown
  answers as `scheduleAction` does.

Email, diverts, credential revocations and age-assurance overrides stay in
cairn's own screens.

## One action on many subjects

`tools.ozone.moderation.emitEvents` `{event, subjects, createdBy, modTool?}`
takes one event on up to 100 subjects. Each entry of `subjects` is `{subject,
subjectBlobCids?, externalId?, reportAction?}`, and is handled as one
`emitEvent`: the same checks, and its own success or failure. The answer is
`{events, failedEvents}`, each in the order you sent them. A failed entry is
`{error, errorName?, subject}`, and nothing was written for it unless the
error says so.

- **Types:** takedown, reverseTakedown, acknowledge, label, tag, report,
  resolveAppeal, email and `revokeAccountCredentialsEvent`. Any other is
  `UnsupportedEvent`.
- **The whole request is refused**, with nothing written, for no subjects
  (`EmptySubjects`), one named twice (`DuplicateSubjects`), a label value with a
  space, comma, semicolon or quote (`InvalidLabel`), a label from somebody who
  may not label, a protected tag the caller may not change, and anything else
  wrong with the event itself. So is a field cairn doesn't act on, such as
  `isReporterMuted` on a report.
- **`createdBy`** must be the caller's own DID.
- **Time.** cairn runs 8 subjects at once, over all these requests together.
  After about two minutes (one and a half for credential revocations) it starts
  no more, and the rest come back as `NotAttempted`: send them again. Emails all start in the first few seconds or
  not at all.
- Umbrae posts are refused one by one, as on `emitEvent`.

## Closing reports with an action

`reportAction` on `emitEvent` and `emitDirectEvent` closes reports in the
same step as the event, linked to it: both happen or neither does. An
escalation escalates them instead. It needs at least one of:

| Key | Which reports |
|---|---|
| `ids` | the ones named, even assigned or escalated ones |
| `types` | those with these reasons |
| `all` | every report on the event's subject |
| `allOwned` | every report on the account, its records and its chats |

- On an event that closes reports, `types`, `all` and `allOwned` leave alone
  those that are assigned, escalated or claimed.
- An escalation takes `all`, else `ids`, else `types`, on its own subject only.
  It also escalates reports that are assigned or claimed.
- An email with `ids` links those reports to it and closes none.
- On an account event that closes reports, `ids` may also name reports on
  the account's records. `subjects` (up to 100) or `subjectTypes`
  (`account`, `record`, `message`, `conversation`) add more of the account's
  subjects; send one or the other. `allOwned`, `subjects` and `subjectTypes`
  need such an event.
- `acknowledgeAccountSubjects` on an acknowledge or takedown of an account
  closes every report `allOwned` would, in the same step, without a note. A
  report that `reportAction` names as well keeps its note. On an Umbrae
  labeler it closes none. A scheduled takedown does this when it happens.
- `note` goes to the reporters. `isAutomated` marks the entries in the
  reports' history.
- If an id is missing, already closed or out of reach, the whole request is
  refused and nothing is written. A subject or type with no reports is not an
  error, and the answer doesn't mention it.
- An event that changes no report, such as a mute or a tag, has its `ids`
  checked and does nothing else to them.
- A divert's reports close with the takedown that follows it, not with the
  divert.
- **`scheduleAction`** (and `emitDirectEvent` with `schedule`) takes
  `reportAction` with `ids`, `types`, `all`, `note` and `isAutomated`. It
  closes reports on each account itself when the schedule is made, never an
  appeal. An id that doesn't fit lists that account in `failed`, and nothing
  is scheduled for it. Their reporters see them as pending until the takedown
  happens. If it is cancelled or fails, they open again.
  `listScheduledActions` shows the event that closed them as
  `eventData.reportEventId`.
- An Umbrae post's reports belong to its own labeler, so an account action
  never reaches them. An Umbrae labeler refuses `allOwned`, `subjects` and
  `subjectTypes`.
- A key cairn doesn't know is refused, so you never close less than you asked
  for without noticing.
- Without an action, `tools.ozone.report.closeReports` closes a subject's
  reports, 500 at a time, and `closeReport` closes one. Both can link the
  close to an action that was already taken, with `actionEventId`.
  `closeReports` takes any event on the subject or its account that closes
  reports, an acknowledge or a comment included, but not an email.
  `closeReport` takes what a reporter can be told about, an email included,
  but not an acknowledge.
- `closeReports` with `reportId` closes that report too, even when it is
  assigned. If it couldn't, there is no error: the id is missing from
  `reportIds`.
- `closeReport` answers `closed: false` for a report that is already closed,
  or is assigned, escalated or claimed, unless you send
  `overrideActiveReview`. It is the only one that checks whether you can see
  the report's queue.
- A new report takes up to a minute to get its id. Until then it can't be
  closed with the others, and it arrives open.

- **The default choices** of the action forms are the setting
  `tools.ozone.setting.reportClosure`, in the stock Ozone UI's format.
  `upsertOption` refuses a value the stock UI would refuse to read, and needs
  the labeler's settings permission with `managerRole` admin. The older field
  names `reportAction`, `closeReports` and `excludedReportTypes` are still
  read. The setting fills in forms only: `emitEvent` ignores it. An import from
  Ozone takes the value as it is, and Configure → Report closing says so when
  it can't be read.

## PDS targets

Any PDS whose operator trusts cairn can be a target. List each one, and
cairn pushes its takedowns there: the PDS stops serving the account or
record, as well as the label hiding it in apps.

```toml
[[enforcement.pds]]
url = "https://pds.example.com"
did = "did:web:pds.example.com"
```

- **The PDS must trust cairn.** Each target must accept cairn's **public**
  labeler DID as a moderation service for
  `com.atproto.admin.updateSubjectStatus` and `getSubjectStatus` (and
  `sendEmail`, for email). Before relying on one, take down a test record
  and a test account and check that the Outbox screen shows each push
  confirmed and the PDS refusing the subject.
- **Any other PDS gets the label only.** A subject on a PDS that isn't a
  target, Bluesky's included, is taken down by its label alone, as with
  Ozone. The subject screen says so.
- **Adding a target later doesn't reach back.** A takedown made before its
  PDS became a target stays label-only until it is reversed and made
  again.
- **Sessions aren't restored.** An account takedown at the PDS ends the
  author's sessions there; after a reversal they sign in again.
- **Pushes are retried** with backoff. One that keeps failing goes `dead`;
  retry it with `cairn admin retry`.
- **`[enforcement] reversal_settle_secs`** (default 120) is how long after
  a PDS confirms a reversal its refusals are still read as cairn's own
  takedown. Raise it only if your PDS takes longer to serve a subject
  again.
- **Email** to an account goes through its PDS's
  `com.atproto.admin.sendEmail`. The PDS must identify itself as
  `did:web:<its hostname>` in `describeServer`.

cairn tells its own takedown apart from an author deleting their post: a
refusal from a target while cairn's takedown stands isn't recorded as a
deletion.

`[[enforcement.appview]]` lists appviews that take cairn's account and
blob takedowns the same way, with the same keys.

### Renaming a PDS

When a target changes hostname (and, for a `did:web`, its DID):

1. Set the new `url` and `did`, and list the old pair under `previous`:

   ```toml
   [[enforcement.pds]]
   url = "https://pds.example.com"
   did = "did:web:pds.example.com"
   previous = [{ url = "https://old.example.com", did = "did:web:old.example.com" }]
   ```

2. Make the change as close to the rename as you can.
3. Keep `previous` while any author still uses the old URL.
   `cairn admin status` counts the ones cairn knows of. Remove it only
   once the PDS's operator confirms none does, and never while a backup
   taken before the rename may still be restored.
4. Check that startup logs no `outbox_target_unconfigured`.
5. Check the Outbox screen, and run `cairn admin retry --target <did>` for
   pushes that failed during the change.

Without `previous`, cairn reads the renamed host's refusals of its own
takedowns as authors' deletions.

In the gap between the rename and the configuration change: a reversal
pushed then goes `dead` (retry it); a takedown made then, of an author
already at the new URL, is label-only (reverse it and take it down
again); and a "deleted" post from that time may really be cairn's own
takedown being refused.

## Aurora Locus

Aurora Locus is a PDS. It works as a PDS target like any other, and adds
two things: it tells cairn which app a report came from
(for [community-only reporting](labelers.md#who-can-report)), and it can
let cairn manage its labelers' accounts.

### Setting it up as a target

Locus's operator sets, in its environment:

- `PDS_MOD_SERVICE_DID`: cairn's public labeler DID (`[service] did`);
- `PDS_MOD_SERVICE_URL`: its origin (`[service] public_url`).

Locus's log confirms each at boot.

- **If cairn's host is served by Locus's own proxy** (cairn on a
  subdomain of the PDS's domain, under a wildcard), add a site block for
  cairn's exact hostname ahead of the wildcard, or Locus can't resolve
  cairn's DID.
- **The first push after setup can be refused** with `401`, if cairn's DID
  document wasn't reachable yet. cairn retries it. A `401` that persists
  means Locus can't resolve cairn's DID or isn't configured with it.

### The trust link

A Locus can register a cairn so that cairn creates and manages its
labelers' accounts there, with no passwords:

1. **Register:** on Locus, `aurora-locus cairn add <cairn's public labeler
   DID> [--max-accounts N]` (the default cap is 5). `cairn list`,
   `set-cap` and `remove` manage it.
2. **Pin cairn's key:** on cairn's host, run `cairn admin locus-key`. It
   prints the key and the line for the Locus admin to run,
   `aurora-locus cairn set-key <cairn DID> <did:key>`. Configure →
   Labelers shows the same.
3. **Link it:** set the Locus's URL as the **Linked Locus** on Configure →
   Labelers.

After that, the labeler setup and **Add account** create accounts on that
Locus directly. Nobody can sign in to them; cairn publishes their records
through Locus. Deleting a labeler deletes its accounts there. Every
account counts against the cap, deleted ones too. A Locus that manages the
verifier's account lets cairn write verifications the same way.

Locus tells cairn about every account it creates and every record it
writes for this cairn. One cairn didn't ask for raises a red banner in the
status header and an audit entry: treat that as a sign the trust link is
being misused.

An account on a Locus without Umbrae support can't be used to write
labels into community posts.

## Link services

cairn keeps link-safety rules (see
[Moderating](moderating.md#link-safety)) but enforces none of them. A
**link service** follows the rules and checks the links a client sends
it; Zenith Social checks profile links against one, and Horizon runs its own. It reads the rules by polling
`tools.ozone.safelink.queryEvents`, in order, from its stored position.
cairn numbers events in the order they are committed and never changes
one, so a link service receives every change exactly once.

To connect one:

1. **Create a dedicated account** for the link service, on any PDS. Give
   the service an **app password**, and keep the main password offline.
2. **Add it to the team with the least role that reads rules**, for
   example:

   ```sh
   cairn admin member add linkservice.example.com triage
   ```

   Know what that role allows. With the account's main password, someone
   could sign in to cairn's UI and read what the team reads. Over the API
   with the built-in `triage`, it can acknowledge, escalate, comment and
   tag, each logged under its DID. A custom role holding only `cases.view`
   narrows that.
3. **Route its calls to cairn** with the header

   ```
   atproto-proxy: <[service] did>#atproto_labeler
   ```

   on every `tools.ozone.*` call: the primary's **public** DID.
4. **Turn checking on** in the link service (for Horizon's,
   `LINK_SAFELINK_ENABLED=true`).
5. **Start with empty rule tables** in the link service (for Horizon's,
   `safelink_rule` and `safelink_cursor`). A position kept from
   following another service would skip cairn's events up to that point.

**Rule feeds.** An outside feed keeps its own set of rules in step by
sending its whole list to `tools.ozone.safelink.syncSource` (up to 5 MiB).
cairn adds, updates and removes that feed's rules to match, and leaves
every other source's alone. Give each feed its own account with the
`safelink` permission, never a person's, and use it only for syncing:
after a database restore, cairn tells a feed's changes from people's by
the account that made them. An empty list removes every rule of that
feed, and a sync that names the source `ozone/default` would remove every
hand-made rule.

**Logs.** cairn writes no rule URL or comment to its logs. Each change
logs one `safelink_rule_changed` line and each sync one
`safelink_source_synced` line. Keep the `safelink_rule_changed` lines as
long as your database backups: the restore runbook reads them. Horizon's
link service does log rule URLs, so treat its logs and database as
holding them.

**The stock Ozone UI** keeps link-safety filter values and the rule being
edited in its page URLs, which reach whatever serves that UI. cairn's own
UI never puts a rule URL in a request line.

**After a database restore**, link services are ahead of cairn's rule
history. See [Restoring the database](restoring.md#link-services).

## Push notifications

cairn can hand its inbox notifications to a **push worker**: a separate
program that sends them to people's phones. cairn sends no push itself. Which
devices an account has, and how to reach the push service, is the worker's
business.

It is off at first. Turn it on only when you run a worker; otherwise the
waiting work just builds up. Set `push_enabled = true` under `[inbox]` and
restart. `getCapabilities` then lists `push`. Turning it off again empties the
queue at the next start.

Give the worker an account on the team, with a role that holds `inbox.push`
and nothing else. It works for the labeler whose host it calls. All three
methods need `inbox.push`:

| Method | What it does |
|---|---|
| `tools.ozone.inbox.claimPushNotifications` | gives up to `limit` (1 to 100, default 50) waiting notifications, oldest first, each with a `leaseToken` good for 60 seconds |
| `tools.ozone.inbox.ackPushNotifications` | marks up to 100 as sent, by `id` and `leaseToken`; answers with the ids that counted |
| `tools.ozone.inbox.getPushPreference` | whether `recipientDid` wants `reports`, `account` or `labels` |

- **The same one can come twice**, when the worker stops between sending and
  acknowledging. It should remember the ids it has sent.
- **Work over an hour old is dropped**, not sent late.
- **People turn pushes off** with the inbox preferences they already have.
- A notification says what the account's own inbox says: which report, or
  which post or account and what was done. It never has a post's text, a
  moderator's name or a note.
- **A notification about a kryphocron or Umbrae post is never handed out**,
  not even its address. The one about a kryphocron post is still in the
  account's inbox.

## The Ozone-compatible API

For compatibility, each moderation labeler also serves Ozone's moderation
API on its own public host, so the stock Ozone UI and tools written for
Ozone work against it, and an existing Ozone database can be imported
(see [Running cairn-mod](running.md#cairn-import-ozone)). A
request is authenticated the way Ozone's is: a service token from the
caller's PDS, addressed to the labeler's public DID.

What is served:

| Namespace | Methods |
|---|---|
| `com.atproto.moderation` | `createReport` |
| `com.atproto.label` | `queryLabels`, `subscribeLabels` (on every labeler host) |
| `tools.ozone.moderation` | `emitEvent`, `emitEvents`, `queryEvents`, `getEvent`, `queryStatuses`, `getRecord(s)`, `getRepo(s)`, `searchRepos`, `getSubjects`, `scheduleAction`, `listScheduledActions`, `cancelScheduledActions`, `getAccountPreferences`, `getReporterStats`, `getAccountTimeline` |
| `tools.ozone.report` | `queryReports`, `getReport`, `getLatestReport`, `createActivity`, `listActivities`, `queryActivities`, `closeReports`, `closeReport`, `queryModeratorActivity`, `assignModerator`, `unassignModerator`, `getAssignments`, `reassignQueue`, `getLiveStats`, `getHistoricalStats`, `getStatGroupDetails`, `refreshStats` |
| `tools.ozone.queue` | `listQueues`, `createQueue`, `updateQueue`, `deleteQueue`, `routeReports`, `assignModerator`, `unassignModerator`, `getAssignments` |
| `tools.ozone.inbox` | the reporter's and author's inbox, with `appealActionedSubject`; a push worker's `claimPushNotifications`, `ackPushNotifications` and `getPushPreference` (see [Push notifications](#push-notifications)) |
| `tools.ozone.setting`, `tools.ozone.set` | instance settings and sets |
| `tools.ozone.team` | `listMembers`, `listOnlineMembers`, `addMember`, `updateMember`, `deleteMember` |
| `tools.ozone.communication` | the email templates |
| `tools.ozone.safelink` | the link-safety rules |
| `tools.ozone.verification` | `grantVerifications`, `revokeVerifications`, `listVerifications` |
| `tools.ozone.server` | `getConfig`, `getCapabilities` |
| `chat.bsky.moderation` | the five chat context methods, when `[chat]` is set |
| `app.bsky.feed.getPostVersions`, `app.bsky.unspecced.getAtmosphereRecordView` | passed through to the appview: `[hydration] appview_url`, then `fallback_appview_url` |
| `tools.ozone.hosting`, `tools.ozone.signature`, `com.atproto.admin.searchAccounts` | passed through to the PDS named by `[enforcement] admin_pds`, for members holding `privacy.view` |

Any other method answers `501 MethodNotImplemented`. A labels-only labeler
serves only its DID document and the two label methods. A disabled labeler
refuses every write with `400 LabelerRetired`.

Where cairn differs from Ozone:

- **Roles.** Ozone's API sees one of Ozone's role names for each member;
  cairn's permissions decide what is allowed. When the stock UI offers
  something a member's permissions don't allow, cairn answers
  `401 AuthenticationRequired` naming the missing permission.
  `addMember` and `updateMember` assign the cairn role set as that Ozone
  role's default on the Roles screen.
- **Label-only takedowns.** A takedown of a subject whose PDS isn't one of
  cairn's targets is a label and nothing more, as with Ozone.
- **Hosting status.** `queryStatuses` serves and filters on the hosting
  status and times that hosting events have reported (see
  [Hosting events](running.md#hosting-events)). A subject with none yet is
  `unknown`.
- **A new report shows in `queryReports` within about a minute**, once it
  has become a ticket.
- **Sensitive details.** Age-assurance IPs and user agents are served only
  to members holding `privacy.view`. Ozone shows them to every role.
- **An edited post's earlier versions.** `getRecord` with a `cid` answers
  with the version cairn captured, else with the one in the post's history at
  the appview. cairn checks that version against its CID, stores nothing, and
  doesn't ask the author's PDS as Ozone does.
- **Reads passed to the appview** cover public records only. A kryphocron or
  Umbrae post is answered as not found (`getPostVersions`) or `{}`
  (`getAtmosphereRecordView`) without asking. cairn signs each call as
  `[service] did`, for the appview's DID: the `[[enforcement.appview]]`
  target's with the same `url`, or `[prism] did` when its DID document names
  that URL, else `did:web:<host>`. When the signed `getPostVersions` is
  refused, cairn asks once more without signing, so an author who blocks the
  labeler can't hide a post's history from it. `getAtmosphereRecordView`
  needs a signed-in viewer, so there a record whose author blocks the
  labeler can come back as not found.
- **Kryphocron posts.** The inbox serves a kryphocron post's address,
  never its record. `tools.ozone.inbox.getReport` leaves `subjectStatus` out
  for a kryphocron post, unless the reporter is its author.
- **An account in the inbox.** `getActionedSubject` serves the handle and
  profile cairn already has, without asking anyone, so either can be missing.
- **Umbrae never appears here.** Nothing about an Umbrae labeler, an
  Umbrae twin or an Umbrae post is served on these routes.
- **Verification.** The verification methods handle the standard
  verification only; badges are given in cairn's UI.
- Ozone's quirks in instance settings are kept: a setting with no manager
  role can be overwritten by any member, and an update that leaves out a
  field clears it. The exception is the protected tags, the policies and the
  severity levels: only a holder of `settings` can write them, as on the
  Configure screen. Ozone lets any member write one that isn't set yet.
- **Custom actions** are the setting `tools.ozone.setting.customActions`, in
  Ozone's format, so both UIs show the same ones. Its `managerRole` must be
  admin, and cairn refuses a value that isn't valid. cairn runs the steps on
  the server, and names them in `modTool`: `cairn-ui/custom-action/<id>`, with
  `batchId`, `workflowId`, `stepId`, `operationId` and `reportId` in `meta`.
  The stock UI runs its own, in the browser.
- **Handing over a setting.** No one can hand a setting to a role above
  their own.

## cairn's own methods

cairn's own methods are under `tools.cairn.*`. Their lexicons are in
[`cairn-mod/lexicons/`](../cairn-mod/lexicons).

| Method | Served on | For |
|---|---|---|
| `tools.cairn.team.listPermissions`, `listRoles`, `createRole`, `updateRole`, `reorderRoles`, `deleteRole`, `listAssignments`, `setAssignment`, `setWireDefault`, `getViewer` | each moderation labeler's public host | cairn's roles and permissions |
| `tools.cairn.team.getMyPermissions` | each moderation labeler's public host | the caller's permissions on that labeler |
| `tools.cairn.team.getRevealHolders` | each moderation labeler's public host | who may use Reveal |
| `tools.cairn.verification.getTrustedVerifier` | each moderation labeler's public host | the appview |
| `tools.cairn.instance.getPrimaryLabeler` | every host | finding the primary labeler's public DID from any of cairn's hosts |
| `tools.cairn.labeler.notifyAccountCreated`, `notifyRecordWritten`, `notifyAccountReleased` | the primary's public host | Aurora Locus, for the trust link |
| `tools.cairn.labeler.getKryphocronProfile`, `getKryphocronProfileBlob` | a kryphocron twin's host | the appview, for the twin's profile |
| `/direct/xrpc/tools.cairn.umbrae.*`, `tools.cairn.team.getUmbraePostReaders` | the primary's public host | the appview (see [Umbrae](#for-the-appview-pulling-labelers-and-records)) |
| `/direct/xrpc/tools.cairn.report.*`, `tools.cairn.moderation.*` | the primary's public host | the client (see [Umbrae](#for-the-client-reports-and-moderation)) |

`tools.cairn.report.reasonSet` is not a method but a record: each
moderation labeler publishes its report reasons, with groups and
translations, in its own repo.

cairn also calls methods that the appview implements, under
`tools.cairn.appview.*`: `getMemberships`, `getRecordVersions`,
`getRestoreStates`, `getUmbraeBlob` and `checkCommunityMembership`. Their
lexicons are in the same folder, with one cairn does not call,
`listKryphocronPosts`.

Four methods have no lexicon file: `getKryphocronProfile`,
`getKryphocronProfileBlob`, `notifyRecordWritten` and
`notifyAccountReleased`.
