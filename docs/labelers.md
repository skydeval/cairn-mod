# Labelers

One `cairn serve` runs one or more labelers. Each is its own atproto
labeler: its own DID, signing key, label stream and hostname. Running
several lets one community keep separate services, such as a regional
moderation team or an opt-in labels-only service, on one install with one
team roster.

- **The primary labeler** comes from the configuration file: its public
  identity (`[service]`) and its kryphocron twin (`[private_labeler]`). Its
  public DID is also cairn's service identity, which signs every request
  cairn makes to other services. It can't be disabled or deleted.
- **Further labelers** are added in the UI (Configure → Labelers → New
  labeler) and live in the database. Nothing about them goes in the
  configuration file.
- **Umbrae labelers** are further labelers with no network presence at
  all: no DID document, host, key or account. They exist only between
  cairn, prism and Horizon. They need a build with Umbrae support. See
  [Umbrae labelers](#umbrae-labelers).

A moderation labeler works on up to three layers, and its page
(Configure → Labelers → its name) has a tab for each beside its Overview:

| Layer | What it moderates | Tab |
|---|---|---|
| Public | accounts and public records | Overview |
| Kryphocron | kryphocron posts, through its [kryphocron twin](#kryphocron-twins) | **Kryphocron** |
| Umbrae | Umbrae posts and reposts, through its [Umbrae twin](#umbrae-twins) | **Umbrae** |

Moderators pick a labeler, never a layer. A label, an action, a case, a
history or a report on a subject is carried out on the layer that subject
belongs to. See [One labeler, three layers](#one-labeler-three-layers).

## Types

Each labeler's type is chosen when it is created and fixed after that.

| | Moderation | Labels-only |
|---|---|---|
| Reports | takes them | none (`createReport` answers 400) |
| Cases, events, queues, settings | its own | none |
| Takedowns | yes | no |
| Labels | through the action panel | on its Labels page |
| Subjects | accounts, `app.bsky.*` records, kryphocron posts (with a twin) | accounts and `app.bsky.*` records |
| Ozone API | an Ozone instance of its own, on its own host | no |
| Kryphocron twin | optional | never |
| prism | follows it | doesn't |

Every member of the team sees every labeler's labels on a subject's screen.
Each moderation labeler's cases stay its own.

## Kryphocron twins

A twin is a second identity of a moderation labeler that signs the labels
on kryphocron posts (`tools.kryphocron.*` records) and serves them
only to prism, which must authenticate. cairn routes by subject: a kryphocron
post's labels go to the twin, everything else to the public identity. A
report on a kryphocron post is still sent to the labeler's public DID; cairn
routes it.

Why a separate identity: a kryphocron post's labels say something about a
post that only its audience may see. Keeping them on their own stream,
served only to prism, keeps them out of every public label consumer.

A moderation labeler without a twin doesn't moderate kryphocron posts: a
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

**Historical names.** The kryphocron twin was called the private twin.
Stored and wire names keep that spelling: the `[private_labeler]` config
section, `labeler_identity.side = 'private'`, the `labeler_dids`
`service_state` key's `private` field, existing migrations, the
`?side=private` setup links, and prism's XRPC methods such as
`tools.cairn.labeler.getPrivateProfile`.

## Umbrae twins

A moderation labeler can also be present on the Umbrae layer, so one
labeler covers public posts, kryphocron posts and Umbrae posts. Its Umbrae twin needs a build with Umbrae support and `[umbrae]
enabled = true`, and is set up on the labeler's **Umbrae** tab
(`labeler.setup`), never in the config file. The tab holds everything of
the layer: on and off, its serving apps, its communities, its audiences,
the sign-in for labels in community posts, and its state.

- **Same DID.** As Umbrae's model has it, a labeler Umbrae (a
  `tools.umbrae.labeler` Umbrae at `self`) has the labeler's own DID as its
  authority. So the twin labels with `src` the labeler's **public DID**: no
  new DID and no link field. In cairn's database it is a labeler row of
  its own whose Umbrae id is that DID, but no screen lists it as a labeler:
  it is the labeler's Umbrae tab, and it is in neither the labelers list
  nor the switcher.
- **Umbrae subjects only.** It labels Umbrae posts and reposts, and takes
  reports on them, never accounts or public records. Public subjects stay
  with the public identity and kryphocron posts with the
  kryphocron twin. A moderation labeler without an Umbrae twin, or with it
  off, refuses Umbrae subjects (`400 SubjectOutOfScope`); in the UI the
  refusal reads "Turn on this labeler's Umbrae layer to moderate Umbrae
  posts".
- **Its policy** is a memberspace, not publicly readable or writable,
  published, with `allowedApps` the serving apps' OAuth client IDs, which
  the tab asks for (prism's is `https://<prism host>/umbrae/client-metadata.json`).
  Readers are read-only members. cairn checks it with Umbrae's
  `check_labeler_policy` before every write of the twin's records.
- **Its records** follow the labeler: its policies and reasons records are
  built from the labeler's definitions and reasons, and its profile from
  the labeler's public profile, whenever those change. Its audiences are
  its own. Its team is the labeler's: a role on the labeler is a role on
  its twin.
- **Delivery.** Its labels reach prism on the direct path, as every Umbrae
  labeler's do (`listLabelers` lists it with `id` the public DID and
  `public: true`). Umbrae-content labels never go on `subscribeLabels`.
- **Labels in community posts.** For the Umbrae communities listed on the
  tab, whose app names the labeler's account, cairn also writes its open
  labels on those communities' posts into each post's own Umbrae, as a
  community labeler does, through a kept OAuth session as the labeler's own
  account, after the app confirms it names the account. Its `!takedown`
  there counts as the community's takedown; anywhere else it takes nothing
  down. Nothing is ever written in-space into a group, followers or private
  Umbrae, and no label with an audience. An account on Locus, which has no
  Umbrae support, can't sign in; the tab says so, and the direct path
  still works.
- **Reports.** `createDirectReport` naming the labeler's public DID with a
  `hiddenPostRef` goes to its Umbrae twin while it is on; without one it is
  filed on the post's author as before.
- **Off.** Turning it off retires it: it takes no new label or report, and
  the labels it wrote stay. To remove it, delete it as any disabled
  labeler; a labeler with an Umbrae twin can't be deleted before it.

### One labeler, three layers

With a moderation labeler selected, a moderator opens any subject and acts
on it; cairn carries the work out on the right layer.

- **An Umbrae post or repost** (its subject screen, a label or any other
  action, its case, its history, a report on it) is handled by the
  labeler's Umbrae twin. The event, the case and the labels are stored on
  the twin's row and never on the labeler's own, so nothing about an Umbrae
  post appears on the labeler's public Ozone API or on `subscribeLabels`.
  The label choices are the labeler's own definitions.
- **Every other subject** is handled by the labeler itself: its public
  identity, or its kryphocron twin for a kryphocron post.
- **With the Umbrae layer off**, an Umbrae post shows no controls and says
  "Turn on this labeler's Umbrae layer to moderate Umbrae posts"; an action
  posted anyway is refused the same way and writes nothing.

The lists (Reports, Queue, Work) have a tab per layer above them: **All**
(the default, every layer together), **Public**, **Kryphocron** and
**Umbrae**. A layer the labeler doesn't have isn't offered, and a labeler
with only its public layer shows no tabs. Each row is marked with its
layer. The choice holds across the three lists, their filters and their
pages until another tab is picked, and the Home and menu counts always
count every layer. A session never sits on the Umbrae twin's row:
Configure, Queues and Templates always belong to the labeler, and an
Umbrae post's reports, kept on the twin's row, are read into the lists
from there.

### Manual labeling

**Manual labeling** in the menu (`/ui/manual`), for members who can label
or act, pulls a subject up by its address: type it, and it opens on that
page with its preview, its current labels and the label and moderation
panels, on the right layer by itself. It takes:

- a handle or a DID (the account);
- a post link from bsky.app or Horizon: `…/profile/<handle or
  DID>/post/<key>`, Horizon's `…/ppost/<key>` (a kryphocron post)
  and `…/hpost/<key>` (an Umbrae post), or a profile link;
- an `at://` address, by DID or by handle;
- an `at:space/` address (an Umbrae post or repost).

An Umbrae post's link names no Umbrae, so cairn finds the post among those
it already holds a version or a report of; when it holds none, or several
with that key, it asks for the `at:space/` address. Anything else is
refused with what is wrong. The search box at the top of the menu still
goes to the subject's own screen.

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
8. **Kryphocron twin** (moderation only, optional). One step: cairn creates a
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
  `both`, the kryphocron record is written first, and a failure on one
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
(every public record, and the kryphocron posts the twin takes). Without one it
lists the public collections apps report (`feed.post`, `actor.profile`,
`feed.generator`, `graph.list`, `graph.starterpack`), so no app offers it a
kryphocron post. A labels-only labeler's record lists no reasons, subject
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
negated and stays negated); or **restore** a removed one. Kryphocron posts and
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

## Umbrae labelers

An Umbrae labeler is a labeler whose labels, records and very existence
reach Horizon's members and nobody else. It has no DID document, host,
signing key, account or published record. It is a row in cairn's database
and a set of Umbrae records (`tools.umbrae.label`,
`tools.umbrae.labelerProfile`, `labelerPolicies`, `labelerReasons` and
`labelerAudience`) that prism pulls from cairn directly. prism enforces who
sees them.

There are two tiers:

- **Hidden.** A label is visible to every Horizon member, and to nobody
  else.
- **Super-hidden.** A label given an **audience** is visible only to the
  members on that audience's list.

Both tiers label what any labeler labels: accounts and public posts and
records. A moderation Umbrae labeler can also label Umbrae **Umbrae posts**
(below). No Umbrae labeler labels a kryphocron post: a report or
action on one is refused (`400 SubjectOutOfScope`). Whatever the subject, a
label stays hidden: everyone outside its tier sees the subject with no
trace of the label.

### Turning them on

Umbrae labelers need two things:

1. **A build with Umbrae support** (the `umbrae` cargo feature; see
   [Deployment](deployment.md#umbrae-support-in-the-build)). The default
   build and the shipped Docker image have none.
2. **`[umbrae] enabled = true`** in the configuration (see
   [Deployment](deployment.md#configuration)).

With either missing, no Umbrae labeler can be created, and the methods
prism and Horizon call answer as if none exists. A build without Umbrae
support refuses to start with `enabled = true` (exit 78), and treats any
Umbrae labeler a database holds as if it weren't there: it never shows,
serves or routes to one.

### Creating one

Configure → Labelers → **New labeler**, then tick **Umbrae** in
the first step. It is offered only while Umbrae labelers are on, and only
to holders of `instance.labelers`. The choice is fixed once the labeler is
created.

- **Type**: moderation or labels-only, as for any labeler (below).
- **Whose labeler**: Horizon's (every Horizon member), or one Umbrae
  community's (see [Community labelers](#community-labelers)). Fixed once
  the labeler is created.
- The setup has three steps: **type and name**, **definitions** (and
  reasons, for a moderation labeler), and **activate**. There is no
  identity, account, key, proxy, twin or publish step.
- cairn gives the labeler an **Umbrae id**, a DID-shaped id of the form
  `did:web:<cairn host>:labeler:<26 random characters>`. The host is
  `[service] public_url`'s, fixed at creation. The id never resolves: cairn
  serves no document for it, and no public identity may take that shape.
  The random part shows neither how many labelers exist nor in what order
  they were made.
- Its **Profile** tab (display name, description, avatar and banner) is
  never published. prism serves it to Horizon members only.
- A draft reaches nobody. Activation is what lists it to prism.

Then grant roles on its Team tab as for any labeler. Nothing goes to prism's
operator: prism learns of active Umbrae labelers from cairn itself (see
[Integrations](integrations.md#umbrae-labelers-and-umbrae-posts)).

### What each kind does

| | Moderation | Labels-only |
|---|---|---|
| Reports | from Horizon members, sent to cairn directly | none |
| Cases, events, queues | its own | none |
| Takedowns | never: it **flags** to a public labeler instead | never |
| Labels | through the action panel, with an optional audience | on its Labels page, with an optional audience |
| Subjects | accounts, public records, Umbrae posts | accounts and `app.bsky.*` records |
| Notifications and email | none | none |

**Refused on an Umbrae labeler**, whatever the member's permissions:

| Action | Answer |
|---|---|
| a takedown or its reversal, a scheduled takedown, a `!takedown` or `!suspend` value, a divert, a credential revocation | `400 UmbraeLabelerCannotTakeDown` |
| an email, the email composer | `400 UmbraeLabelerNoEmail` |
| age-assurance events, events on chat subjects, verification grants and revocations | `400 UmbraeLabelerUnsupported` |
| any event on a `tools.kryphocron.*` record | `400 SubjectOutOfScope` |

The permissions behind those actions grant nothing on an Umbrae labeler, and
the UI hides their controls there. Comments, acknowledgements, escalations,
tags, mutes, resolutions and labels work as on a public labeler.

**No notifications.** An Umbrae labeler notifies nobody: no author item, no
email, and no reporter notification when a report closes. A reporter
follows their report in Horizon.

On a labels-only Umbrae labeler, **Remove** negates a label as usual, but a
removed label is not restored: apply it again.

### Audiences

The **Audiences** tab lists a labeler's audiences. Editing them needs
`labeler.setup` on the labeler. An audience has an optional name and up to
5,000 members, entered one per line as handles or DIDs. A handle is
resolved to its DID when you save, and duplicates are dropped.

When you apply a label, the action panel (or the Labels page) offers an
audience. Leave it empty for every member.

- A label replaces the value's last label for everyone. Applying a value
  again with another audience, or with none, changes who sees it.
- **Deleting an audience hides its labels from everyone** until they are
  labeled again. An unknown or deleted audience always fails closed.
- An audience's name and members are never shown to anyone outside cairn,
  its members included.
- Removing a member takes effect at prism's next pull.

### Flags instead of takedowns

Where a public labeler would take a subject down, an Umbrae moderation
labeler's moderator **flags** it to a public moderation labeler. The action
panel's **Flag to a public labeler** needs `cases.triage` on the Umbrae
labeler. It asks for the target (any active public moderation labeler), a
reason from the target's reasons, a comment for the target's moderators,
and whether to escalate the target's case too (only where the moderator
also holds `cases.triage` on the target).

In one step, cairn:

1. escalates the Umbrae case, which then shows "Flagged to `<target>`" (and
   the target case's state, to a member with a role on the target);
2. files a report at the target from the flagging moderator, with the
   reason and comment and nothing else;
3. escalates the target's case, if asked.

The target's moderators see an ordinary report from a team member. They
don't see the Umbrae labeler, its labels or its case unless they hold a
role on it. Any takedown that follows is the target's own, with its PDS
push, author notification and appeal path, and none of it names the Umbrae
labeler. The comment may not name an Umbrae post (`400 HiddenPostUriInText`).

### Umbrae posts

An Umbrae post is a `tools.umbrae.post` in a `tools.umbrae.space`
group, with a URI of the form
`at:space/<owner>/tools.umbrae.space/<key>/<author>/tools.umbrae.post/<rkey>`.
cairn writes only this form. The old spelling,
`at://<owner>/space/tools.umbrae.space/…`, names the same post: while it is
still in use, a report or answer that sends it is read as the post, and
cairn's own rows written with it (moved to the new form by migration 0035,
except the audit chain's) match the same post.
cairn reads Umbrae posts **from prism only**, and only while `[prism]
hidden_posts = "read"`: never from the author's PDS, a record cache, an
appview or a `[media] sources` host. Its media loads through
`/ui/media/hidden/<did>/<cid>`, fetched from prism and checked against its
CID. While `hidden_posts = "off"`, cairn makes no request about an Umbrae
post, and every report, flag or event that names one is refused
`400 HiddenPostsUnavailable`.

- **Who acts on one.** Only a moderation Umbrae labeler holds an Umbrae post
  as a subject. It labels it; it never takes it down. Its `!hide` hides the
  post from every member, and members are an Umbrae post's only viewers.
- **A public labeler** never holds an Umbrae post as a subject. A report or
  flag about one is filed on the **author's account** there, with the post
  attached as evidence that its moderators read in cairn's UI. They act at
  account level.
- **What leaves cairn.** The report's comment ends with the fixed line "An
  Umbrae post is attached; open this report in cairn." Public moderators
  read reports through their PDS, so their PDSes learn that the author has
  an Umbrae post, but not its URI or content.
- **No Umbrae URI in public text.** A comment, tag, report reason or report
  note on a public labeler that names an Umbrae post is refused
  `400 HiddenPostUriInText`, since public moderators read those through
  their PDS. Text pasted without the URI isn't caught.
- Inside cairn, every member of the moderation team can read an Umbrae post
  in a cairn workflow, as with kryphocron posts. Reading Umbrae posts **in
  Horizon** is the `horizon.hidden_posts` permission (see
  [Roles and permissions](roles-and-permissions.md#kryphocron-content)).
- An account takedown at a public labeler leaves the author's Umbrae posts
  out of what it captures.

**Umbrae reposts** (`tools.umbrae.repost`, in the reposted post's own
Umbrae, or in a community, in the reposter's own Umbrae for it) are
subjects too, under every rule above: read from prism only,
reported, flagged and acted on as Umbrae posts are, and filed on the
reposter's account at a public labeler. A moderation Umbrae labeler labels
them too. A label on a repost is shown only to people who may see both the
repost and the post it reposts, and the label doesn't carry that post, so
cairn writes one only while it holds a version of the repost that names
it. Until then the label is refused (`400 SubjectOutOfScope`); label the
reposted post, or flag the account. A negation always goes out. Every
other Umbrae record (likes, lists, profiles, follows, gates, community
feeds, list subscriptions) is not a subject, and neither is any kind of
record a later Umbrae adds: a report or event naming one is refused.

**Profiles.** An account has one Umbrae profile, in its profile Umbrae;
the per-audience copies older clients wrote are legacy. An Umbrae profile,
or any copy, is not a subject and takes no label (Umbrae labels only
accounts, public records, Umbrae posts and Umbrae reposts). Report or label
the account instead. Each copy is its own URI, so nothing about one is
ever taken for another.

**What the team sees.** The Post card on the subject and report screens,
and every work layout's case, shows an Umbrae post's text, links, mentions
and media (veiled like all media) from the latest version cairn holds, read
by Umbrae's own record rules. Its media load only through prism. An Umbrae
repost's case shows the post it reposts. With no version held, the card
says cairn holds no copy of the post yet. Anyone off the moderation team
sees only that the content is for the team.

**Quotes and reposted posts.** An Umbrae post's subject screen shows the
Umbrae post it quotes (one in its own Umbrae, or in a community, in another
member's Umbrae of it), and a repost's shows
the post it reposts, read from prism and shown to the moderation team,
once the subject has an event of its own in cairn's log or on its author's
account.

A build without Umbrae support can't parse an Umbrae post: a report naming
one is refused (`400 UnknownCollection`).

### Who sees what inside cairn

**A member sees an Umbrae labeler only with a role on it**: an instance
role, or an enabled assignment on that labeler, while the member is
enabled. For everyone else:

- it is missing from the labeler lists and the switcher, and each of its
  pages answers as for a labeler id that doesn't exist (a moderation
  labeler's Umbrae twin is in neither for anyone: it is that labeler's
  Umbrae tab);
- the subject screen shows a subject's Umbrae labels only to members who
  see the labeler, so a public post with one looks the same as with none;
- member views leave out assignments on labelers the viewer doesn't see.

On the PDS-proxied team APIs (`tools.cairn.team.*` and
`tools.ozone.team.*` on `/xrpc/`), Umbrae assignments never appear, and a
member whose only roles are on Umbrae labelers is answered as a
non-member. Rank checks there still count every role, Umbrae roles
included, so a refusal can let one team member infer that another holds an
Umbrae role above theirs. The refusal names no labeler.

**What this doesn't hide between team members:** counts and timings that
add up across labelers, gaps in labeler ids, a member's "last active" in
the UI, the existence of a case on a subject (a flag's report at its target
is visible by design), and the subject screen's hosting history.
Instance-role holders see every labeler, and so does the instance audit
chain they read.

### What it does and doesn't protect against

**Covered: every public surface.** No one outside Horizon's members (and,
for a super-hidden label, outside its audience) sees an Umbrae labeler's
labels, records or existence through:

- any route a PDS can proxy to (`/xrpc/` on any of cairn's hosts);
- `com.atproto.label.*` and the label streams;
- any DID document or host cairn serves;
- notifications and email.

Mostly by construction: an Umbrae labeler has no identity, so it has no
host or document, and its labels are never written where `queryLabels`,
the label streams or the label signer can reach them. The only way out is
the direct methods prism calls, which take prism's token alone. Past that
point, prism and Horizon are trusted to show them only to members.

**Covered: team members without a role on it** (above).

**Not covered, by design: the operator and the infrastructure.** The
database, `cairn admin`, the process logs, backups, the host and the
reverse proxy in front of cairn all see Umbrae labelers, their records and
Umbrae posts. Anyone with the database sees everything. cairn writes
Umbrae work to its log only at `DEBUG`, naming labelers by numeric id and
never carrying an Umbrae id, a record, an audience's members or an Umbrae
post's URI. That keeps them out of logs at the usual levels when logs are
forwarded or pasted; it isn't a boundary. The proxy's access log sees UI
paths, Umbrae-post media paths included.

**Not covered: outbound reads.** An action on a public subject cairn doesn't
track yet reads it from its PDS or an appview, as for any labeler. Those
services see that a read happened, with no labeler named. An Umbrae post is
never read there.

### Community labelers

An Umbrae community is a membership kept by its **managing app** (prism
today), named by `{app, key}`: the app's service ref (`did#serviceId`) and
the community's key in it. It has no account. A community labeler is an
Umbrae labeler for one community: its labels show only to that
community's members. Run one cairn instance per community.

**Setting one up.** Configure → Labelers → **New labeler**, tick
**Umbrae**, then under **Whose labeler** choose **A
community's** and give:

- **Managing app**: the app's service ref, such as
  `did:web:prism.example#umbrae_app`;
- **Community key**: the community's key at that app, 1 to 63 lowercase
  letters, digits and dashes.

No file change is needed. Both are checked by Umbrae's rules before
anything is saved, and fixed once the labeler is created. The rest of the
setup is an Umbrae labeler's. Its Overview names the community.

**Its policy.** The labeler's Umbrae (`tools.umbrae.labeler` at `self`,
under its Umbrae id) has a published managedspace policy naming the
community's app. cairn builds it at creation and checks it with Umbrae's
`check_labeler_policy`, and that its `managingApp` is the community's app,
before every write of one of the labeler's records. A policy that fails
stops the write: nothing is stored, so nothing reaches the app
(`400 UmbraeLabelerPolicy`).

**What cairn does:**

- is the labeler's authority and its only writer: labels, profile,
  policies, reasons and audiences, as for any Umbrae labeler, under
  Umbrae's rules (`label_subject`, label audiences);
- writes its labels as records of its labeler Umbrae, and, with its
  account signed in, its open labels on community posts into those posts'
  own Umbrae too ([below](#labels-in-community-posts)); never to a public
  labeler, a label stream or `queryLabels`;
- serves them to prism alone, over the direct methods and prism's token,
  with the community and the policy in `listLabelers`;
- keeps no member list for the community: who is a member is the app's
  answer, never cairn's;
- takes reports only from the community's members. Each direct report to
  the labeler is checked against the app's membership answer
  (`tools.cairn.appview.checkCommunityMembership`) before anything is
  stored. A non-member is refused (`403 NotCommunityMember`). When the app
  can't answer (it is down, slow, or doesn't offer the method yet), the
  report is refused too (`503 MembershipUnavailable`): it never fails
  open. A member's list of their own reports leaves out the labeler's
  entries the same way unless the app answers yes;
- takes down only posts in its own community: a takedown (or its
  reversal) of an Umbrae post or repost in the community's Umbrae is the
  labeler's `!takedown` label on it, which Umbrae counts as the community's
  takedown (below). It is permanent until reversed: a timed takedown is
  refused. Anything else it flags to a public labeler, as every Umbrae
  moderation labeler does.

**What the app does:**

- checks the policy names it, and maps the labeler to the communities that
  name it as their labeler;
- is the only reader: cairn's Umbrae labelers have no network presence,
  so the app reads the labeler's records from cairn directly, with its own
  token, and nobody else can. (Were the labeler's Umbrae on a PDS, the
  app would answer `checkAccess` for it with nothing for any account, and
  read for its own attested client only.)
- shows the labels to the community's members only, through Umbrae's
  `can_view_label` and `can_view_repost_label`, label audiences included.
  Members get labels only through the app.

An audience (above) still narrows a label to its own members, within the
community.

#### Labels in community posts

Umbrae gives a community labeler's labels a second home: the community
post's own Umbrae, as a `com.atproto.label.record` the labeler's account
writes there. Apps that serve the community read labels from there; a
`!takedown` there counts as the community's takedown.

**Signing in.** On the labeler's Overview, under **Labels in community
posts**, give the labeler account (the account the community's app names
as its labeler, a handle or a DID) and press **Sign in as the labeler
account to write labels into community posts**. It needs
`labeler.setup` on the labeler. cairn asks for
`space:tools.umbrae.space?authority=*&collection=com.atproto.label.record`
and `rpc:tools.umbrae.community.getCommunity?aud=*` (both declared in its
client metadata), and keeps the session only when:

- the account that signed in is the one named (any other is refused and
  revoked);
- the token answer itself grants both scopes. A PDS that drops the
  `space:` scope silently (one without Umbrae writes) is refused with
  "this PDS doesn't support Umbrae label writes", and revoked.

The session is kept in the key directory, one file per labeler
(`label-writer-<id>.json`, mode `0600`); no token reaches the database, a
page, a log or an audit row. The Overview shows who is signed in, since
when, the last write and how many labels are written, and offers **Sign
out**, which revokes it. prism sees the account as `writer` in
`listLabelers`.

**What goes in-space.** Only an unrestricted label on an Umbrae post or
repost in this community's own Umbrae. Everything else stays in the
labeler's Umbrae only: a label with an audience, a label on an account or
a public record, and every label on group and followers posts. A
restricted label that replaces an open one removes the open one's
in-space copy.

**How.** Each label, as it is written, also marks what its in-space copy
should be. A worker then, every 15 seconds:

1. checks that a session is held whose granted scope covers the label
   records; without one, nothing is called;
2. asks the community's app, through the account's PDS, whom it names as
   the community's labeler (`getCommunity`, kept for 10 minutes). The
   account's own PDS answers 200 even for a write the Umbrae won't take, so
   cairn writes only while the app names the signed-in account;
3. checks the labeler's Umbrae policy, as for every write;
4. writes each missing label with `com.atproto.space.createRecord` into the
   post's own Umbrae, and keeps the record's URI and CID against the label;
5. deletes each label no longer in force with
   `com.atproto.space.deleteRecord`. Removal is always a delete: no record
   with `neg` is ever written (Umbrae ignores one).

**Failures.** Nothing in-space ever holds up a label: every label still
reaches prism over the direct methods, as before, so apps that read only
those keep working. A label that could not be written or removed waits,
with its reason, and is tried again (after 30 seconds, doubling up to an
hour). The Overview shows how many wait and why, with **Retry now**. A
label written by another account than the one signed in now can only be
removed by signing in as that account again.

**Other writers' labels.** cairn never reads in-space labels back: what it
wrote is in its own records, so no other writer's label is ever taken as
cairn's. A `com.atproto.label.record` met among Umbrae records is never a
moderation subject.

### Disabling and deleting

As for any labeler, on its **Disable or delete** tab. A disabled Umbrae
labeler stays listed to prism: its labels still show to members, but it
takes no more reports. Delete removes everything cairn holds about it,
records and images included, and prism drops it at its next pull. There is
nothing to unpublish.

## Not available yet

- Key rotation, and re-signing labels with a new key. Each identity keeps
  the key it was set up with.
- User label requests to a labels-only labeler, and rules that apply labels
  automatically.
- Adding a twin to a labeler that is already active.
