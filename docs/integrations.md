# Integrations

cairn works with three neighbours: **prism**, the appview that indexes
kryphocron posts and enforces cairn's labels; **community PDSes** such as
Aurora Locus, which host the community's accounts and carry out its
takedowns; and **Horizon**, the client that sends reports and shows labels.
Each has its own operator, so much of this page is what to ask them for.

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

- **The private subscriptions' "behind since".** See
  [Private posts](private-posts.md#enforcement).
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

Where prism gives no answer, cairn checks private posts and accounts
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

prism's Reveal, which shows a moderator a private post's placeholder in
Horizon, is granted per labeler by the `horizon.reveal` permission. prism
reads the holders from each moderation labeler
(`tools.cairn.team.getRevealHolders`, prism's token only) and keeps a copy.
Nothing to configure in cairn beyond `[prism] did`. See
[Roles and permissions](roles-and-permissions.md#private-content).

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
  (`[service] did`). Never a twin's: Horizon can't read private labels, and
  every call it makes to cairn, private posts included, goes to the public
  labeler.
- `EXPO_PUBLIC_*` values are fixed at build time, so rebuild Horizon after
  changing it. Then check that the report dialog lists cairn's reasons.
- Set cairn's `[service] horizon_url` to Horizon's origin to get Open in
  Horizon links on the Post card.
- Community-only reporting accepts Horizon's OAuth `client_id`s by default
  (see [Labelers](labelers.md#who-can-report)).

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
