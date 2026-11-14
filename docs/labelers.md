# Labelers

One `cairn serve` runs one or more labelers. Each is its own atproto
labeler: its own DID, signing key, label stream and hostname. Running
several lets one community keep separate services, such as a regional
moderation team or an opt-in labels-only service, on one install with one
team roster.

- **The primary labeler** comes from the configuration file: its public
  identity (`[service]`) and its private twin (`[private_labeler]`). Its
  public DID is also cairn's service identity, which signs every request
  cairn makes to other services. It can't be disabled or deleted.
- **Further labelers** are added in the UI (Configure → Labelers → New
  labeler) and live in the database. Nothing about them goes in the
  configuration file.

## Types

Each labeler's type is chosen when it is created and fixed after that.

| | Moderation | Labels-only |
|---|---|---|
| Reports | takes them | none (`createReport` answers 400) |
| Cases, events, queues, settings | its own | none |
| Takedowns | yes | no |
| Labels | through the action panel | on its Labels page |
| Subjects | accounts, `app.bsky.*` records, private posts (with a twin) | accounts and `app.bsky.*` records |
| Ozone API | an Ozone instance of its own, on its own host | no |
| Private twin | optional | never |
| prism | follows it | doesn't |

Every member of the team sees every labeler's labels on a subject's screen.
Each moderation labeler's cases stay its own.

## Private twins

A twin is a second identity of a moderation labeler that signs the labels
on kryphocron private posts (`tools.kryphocron.*` records) and serves them
only to prism, which must authenticate. cairn routes by subject: a private
post's labels go to the twin, everything else to the public identity. A
report on a private post is still sent to the labeler's public DID; cairn
routes it.

Why a separate identity: a private post's labels say something about a
post that only its audience may see. Keeping them on their own stream,
served only to prism, keeps them out of every public label consumer.

A moderation labeler without a twin doesn't moderate private posts: a
report or an action on one is refused (`400 SubjectOutOfScope`).

A twin needs a host, a DNS record and a proxy block, and nothing else. It
has no account and publishes no records: nothing reads a twin's service
record, since prism checks its labels against the `#atproto_label` key in
its DID document. (The primary's twin keeps the account and record it has
always had.) The twin's display name, description, avatar and banner are
served to prism privately, from the twin's own host
(`tools.cairn.labeler.getPrivateProfile` and `getPrivateProfileBlob`, prism's
token only). The shipped twin proxy blocks pass only the DID document and
the two label routes; add those two paths to the twin's block if prism is
to show the profile.

## The key directory

```toml
[labelers]
key_dir = "/var/lib/cairn/labeler-keys"
```

`key_dir` holds the signing keys cairn generates for new labelers, a small
non-secret sidecar file per identity, and the Locus trust-link key. It must
be owned by cairn's user, with mode `0700`. If it isn't, cairn logs
`labeler_key_dir_unusable`, keeps using the keys it can read, and creates
no labelers. Without `key_dir`, the primary works as before and no labeler
can be added.

**Back up `key_dir` separately from the database, and never restore an
older copy of it.** After a database restore, it is how cairn recognises
the keys that were in use. See [Restoring the database](restore.md).

The primary pair keeps its `signing_key_path` keys from the configuration.
A key file holds a secp256k1 private key as 64 hex characters, mode `0600`,
owned by cairn's user. `CAIRN_SIGNING_KEY` being set is a startup error.

## What each identity needs

| | Every identity |
|---|---|
| DID | its own (`did:web` or `did:plc`) |
| Host | its own, with a TLS certificate |
| Signing key | its own (generated into `key_dir` for a new labeler) |
| Account | a repo at a PDS for a public identity, for its records; none for a twin |
| prism | each moderation labeler's public DID in `moderation.services`, each twin's in `moderation.kryphocron_services`; labels-only labelers in neither |

**DIDs and hosts are fixed once used.** While a labeler is a draft and
nothing has been published or signed for an identity, its DID and host can
change. For the primary, the first start records both, and a later start
with different ones exits 78.

## Adding a labeler

Configure → Labelers → **New labeler** opens the setup steps. Each step is
saved as you go and resumes at the first step not done. Each step names the
permission it needs.

1. **Type and name.** Moderation or labels-only, a display name and a short
   slug. A second moderation labeler is refused until
   `cairn migrate --contract` has run (see [Upgrading](upgrading.md)).
2. **Identity.** The DID method and host: a `did:web` on a host cairn
   serves (cairn hosts the DID document), a `did:web` hosted elsewhere, or
   a `did:plc`. cairn refuses a DID or host any identity of this instance
   uses, one a lost identity in `key_dir` still holds, and, for a twin or a
   labels-only labeler, a DID that is a team member.
3. **Account.** On a Locus that has registered this cairn (see
   [Integrations](integrations.md#the-locus-trust-link)), cairn creates the
   account itself, and nobody can sign in to it. Elsewhere, make an account
   with a repo for this DID yourself (cairn doesn't create accounts on other
   PDSes) and give its PDS URL. For a `did:web` cairn hosts, also give the
   repo's `#atproto` key.
4. **Key.** cairn generates the signing key into `key_dir`.
5. **Proxy.** Add the host to DNS, get its certificate, and add the proxy
   blocks the step shows (Caddy and nginx). The step checks that the host
   answers.
6. **DID document.** For a `did:web` cairn hosts, cairn serves it at once.
   For a `did:web` hosted elsewhere, set the two entries the step shows. For
   a `did:plc`, make the change on the Publish screen. The step completes
   when the document names the host as `#atproto_labeler` and the active
   key as `#atproto_label`.
7. **Definitions** (and **reasons**, for a moderation labeler): the default
   set, a copy of another labeler's, or empty. Also **Who can report**
   (below).
8. **Private twin** (moderation only, optional). One step: cairn creates a
   cairn-hosted `did:web` twin on the labeler's host with `-private`
   inserted before the first dot (you can change it), generates its key,
   and shows its proxy block and document check. You add the DNS record and
   the proxy block.
9. **Publish** the records (below).
10. **Activate.** Activation checks every identity's DID document again.
    From then on its DIDs and hosts are fixed.

Then grant roles on the Team screen, and ask prism's operator to add the
new DIDs. Until prism confirms an identity, cairn doesn't rely on prism for
that labeler's takedowns; `cairn admin labeler probe <did>` checks now, and
`cairn serve` asks hourly.

A labeler's Overview page shows each identity's document check in Ozone's
terms (`needs.identity`, `needs.service`/`matching.service`,
`needs.key`/`matching.key`, `needs.pds`, `needs.record`), its proxy blocks,
the document cairn serves, what the labeler is reportable for in apps, and
a warning while prism hasn't confirmed the identity.

## Definitions, reasons and profiles

Each labeler's label definitions and report reasons live in the database
and are edited on its Definitions and Reasons pages (reorder by dragging).
On the first start, the primary's come from `[labels] definitions_file` and
`[reports] reasons_file`, or the built-in lists; after that those files are
ignored. A change applies at once; publish to update the records.

Each identity also has a **profile**: display name, description, avatar
and banner (PNG or JPEG, up to 1,000,000 bytes), edited on the Profile
tab. Publishing writes them into the account's `app.bsky.actor.profile`.
cairn owns only the fields set in cairn; anything else on the account's
profile stays as it is. Before its first profile write cairn keeps the
account's original profile, and unpublishing puts it back.

## Publishing

A labeler's records are its service record (`app.bsky.labeler.service`),
its profile, and, for a moderation labeler, its reason set
(`tools.cairn.report.reasonSet`). The Publish screen shows what cairn would
write next to what is published, field by field. **Check again** reads the
published records again.

**How cairn writes them:**

- **An account cairn created through the Locus trust link** is written
  directly through Locus, with no sign-in.
- **Any other account:** **Publish** signs you in as the labeler's account
  at its PDS with atproto OAuth, for this one publish. cairn asks for
  `repo:` access to the records it writes, `blob:image/*` for the profile
  images, and `identity:*` for a `did:plc` document change. After the
  sign-in, press **Continue** on cairn's page. For a `did:plc`, the PDS
  emails a code to enter on the next page; cairn submits the PLC operation
  only if it changes nothing but the labeler entries. cairn revokes the
  session as soon as it's done and stores no password, token or code. If
  revocation fails, it says so: revoke the session in the account's app
  settings.
- If a record changed at the PDS since you looked, the publish stops and
  shows the new diff.

If the PDS refuses the OAuth scopes, publish with the CLI:

```sh
cairn publish-service-record [--labeler public|private|both|<did>] \
    [--password-file <file>] [--private-password-file <file>]
```

- `public`, `private` and `both` (the default) are the primary pair. With
  `both`, the private record is written first, and a failure on one
  doesn't undo the other.
- `<did>` is any identity's DID, signed in with `--password-file`.
- Each password file holds an app password, mode `0600`, owned by you. The
  defaults are `/etc/cairn/service-account.password` and
  `/etc/cairn/private-labeler-account.password`.
- It reads the published record first and writes against that version.
- It skips a twin with no account, and refuses a public identity with
  none.

**What the service record declares.** A moderation labeler's record is the
same in every mode: `subjectTypes` `account` and `record`. With a twin,
`subjectCollections` is left out, which apps read as every collection
(every public record, and the private posts the twin takes). Without one it
lists the public collections apps report (`feed.post`, `actor.profile`,
`feed.generator`, `graph.list`, `graph.starterpack`), so no app offers it a
private post. A labels-only labeler's record lists no reasons, subject
types or collections.

cairn re-reads every published record hourly. A record that differs from
what cairn would write shows as **drift** in the status header until you
publish.

### Accounts

An identity with a cairn-hosted `did:web` and no PDS URL has **no
account**: nothing is published, apps can't show it or send it reports, and
the Publish screen says "No account".

- **Add account** (Publish screen, needs `labeler.setup`) creates a
  cairn-managed account on the **linked Locus**. Nobody can sign in to it.
  If anything fails after the account is created, cairn deletes it again.
  The handle is the identity's own host when its DID is that host's
  `did:web`; otherwise a name under the Locus's first handle domain.
- **Recreate account** is offered when the PDS reports the account deleted.
  It makes a new, empty account with a new key; the old records are gone. A
  taken-down, suspended or deactivated account isn't recreated: only the
  PDS admin can restore it.
- **Linked Locus** (Configure → Labelers, needs `instance.labelers`) is the
  Locus URL. Left empty, cairn uses the PDS of an identity that already has
  a trust-link account. The screen shows how many of the Locus's account
  slots are used; deleted accounts count too.

## Who can report

By default a moderation labeler takes reports from any app and any PDS. Its
**Who can report** tab can restrict that:

- **Restrict reporting access to community only** (requires an Aurora
  Locus PDS). cairn accepts `createReport` only when the reporter's PDS
  signed the service JWT with a `client_id` claim naming an accepted app. A
  Locus PDS adds the session's OAuth `client_id` when it proxies a report
  for an OAuth session. Everything else is refused with `403 CommunityOnly`
  and nothing is stored. Accounts on other PDSes and app-password sessions
  carry no claim, so they can't report.
- **Accepted apps** default to Horizon's OAuth `client_id`s. List others
  one per line.
- **Also hide reporting from other apps** (only with community only). The
  service record is published with `reasonTypes`, `subjectTypes` and
  `subjectCollections` present and empty, so other apps don't offer the
  labeler for reports. Labels and subscriptions still work everywhere. It
  takes effect when you publish.

Each change is a `labeler_reporting_changed` entry in the audit log.

## DID documents

Each identity's document lists `#atproto_labeler` (its host's origin),
`#atproto_label` (its active key) and, when its repo holds its records,
`#atproto` and `#atproto_pds`. A document names only its own identity.

cairn checks every identity's document about a minute after startup and
then hourly. A mismatch shows in the status header. An identity whose
published document names a key it no longer uses stops signing until the
document is fixed or the key is adopted (see
[`cairn admin key`](admin-commands.md#labeler-keys)).

## Labels-only labelers

The **Labels** page finds a subject (a DID or an `app.bsky.*` record URI)
and shows this labeler's labels on it, each with why it is held. A
moderator can **apply** a value from the labeler's active definitions (never
a `!` value), with an optional expiry in hours; **remove** it (the label is
negated and stays negated); or **restore** a removed one. Private posts and
`app.nearhorizon.*` records are refused.

## Disabling and deleting

A labeler's **Disable or delete** tab (needs `instance.labelers`):

- **Unpublish** removes its service record, reason set and profile fields
  from its account and puts the account's original profile back, so apps
  stop offering it. Everything in cairn stays.
- **Disable** stops it taking reports and actions (intake answers
  `400 LabelerRetired`), and takes it out of the switcher and the queue. Its
  DID document and labels are still served, so its labels stay verifiable.
  **Re-enable** undoes it; publishing again is a separate step.
- **Delete** removes everything cairn holds about it, permanently: labels
  and their history, reports, events, its audit chain, settings, roles,
  definitions, identities, keys and key files. Its DID documents stop being
  served, so its labels can no longer be verified, and its DIDs and hosts
  become free. An account cairn created through the Locus trust link is
  deleted at Locus too; any other account stays, and the screen says so.
  Delete is refused for an active labeler (disable it first), one with a
  record still published, or one whose takedowns are still in force. A
  draft is deleted as it is.

The primary can be unpublished, but not disabled or deleted. The CLI form
of delete is `cairn admin labeler delete`.

## Not available yet

- Key rotation, and re-signing labels with a new key. Each identity keeps
  the key it was set up with.
- User label requests to a labels-only labeler, and rules that apply labels
  automatically.
- Adding a twin to a labeler that is already active.
