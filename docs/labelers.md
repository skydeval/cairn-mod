# Labelers

This page is for whoever sets up and looks after cairn-mod's labelers:
usually the operator and the team's owner or admins. One instance runs as
many labelers as you need, for a small community or a large network. This
page explains what a labeler is, the three layers one labeler can work on
(public, kryphocron and Umbrae), and how to add, publish and retire one.
It calls cairn-mod cairn for short, as its command is named.

Moderators don't need most of it. The short version for them is in
[Moderating](moderating.md#labelers-and-layers).

Contents:

- [What a labeler is](#what-a-labeler-is)
- [One labeler, three layers](#one-labeler-three-layers)
- [Names you will see](#names-you-will-see)
- [Setting up labelers](#setting-up-labelers)
- [Publishing](#publishing)
- [Who can report](#who-can-report)
- [Disabling and deleting](#disabling-and-deleting)
- [The kryphocron layer](#the-kryphocron-layer)
- [The Umbrae layer](#the-umbrae-layer)
- [Umbrae labelers](#umbrae-labelers)
- [Community labelers](#community-labelers)
- [Umbrae posts as subjects](#umbrae-posts-as-subjects)
- [What Umbrae does and doesn't keep from whom](#what-umbrae-does-and-doesnt-keep-from-whom)
- [Limits](#limits)

## What a labeler is

A labeler is an ATProto service that publishes **labels**: short signed
statements about an account or a record, such as `spam` or `!takedown`.
Apps and appviews that follow a labeler act on its labels: they show a
warning, blur an image, or hide the content.

One `cairn serve` runs one or more labelers. Each is its own labeler on
the network, with its own DID, signing key, label definitions, label
stream, hostname and team. Run as many as you need side by side: a
primary labeler for the whole network, a regional one, a community's own,
a topical tagger. You create, publish and retire them from the UI.

- **The primary labeler** comes from the configuration file: its public
  identity is `[service]` and its kryphocron twin is `[private_labeler]`.
  Its public DID is also cairn's own service identity, which signs every
  request cairn makes to other services. It can't be disabled or deleted.
- **Further labelers** are added in the UI and live in the database.
  Nothing about them goes in the configuration file.

Each labeler is one of two kinds, chosen when it is created and fixed
after that:

| | Moderation | Labels-only |
|---|---|---|
| Reports | takes them | none (`createReport` answers 400) |
| Cases, events, queues, settings | its own | none |
| Takedowns | yes | no |
| Labels | through the action panel | on its Labels page |
| Subjects | accounts, public records, and kryphocron and Umbrae posts where it has that layer | accounts and public records |
| Ozone-compatible API | its own, on its own host | no |
| Kryphocron and Umbrae layers | optional | never |
| prism | follows it | doesn't |

Every member of the team sees every labeler's labels on a subject's
screen. Each moderation labeler's cases stay its own.

## One labeler, three layers

Content sits on up to three layers, and a moderation labeler can work on
all of them. The kryphocron and Umbrae layers need
[prism](integrations.md#prism); the public layer doesn't.

| Layer | What is on it | How the labeler is present there |
|---|---|---|
| **Public** | accounts and public records (`app.bsky.*` posts, profiles, lists, feeds) | its public identity: a normal ATProto labeler anyone can follow |
| **Kryphocron** | kryphocron posts (`tools.kryphocron.*` records): posts only their audience can read, served to members by prism | its **kryphocron twin**: a second identity whose labels are served to prism alone |
| **Umbrae** | Umbrae posts and reposts (`tools.umbrae.*` records): posts in an Umbrae, a group with its own membership, readable by its members | its **Umbrae twin**: the labeler's presence on the Umbrae layer, whose labels reach prism directly and are never on a public label stream |

A labeler always has the public layer. The other two are optional, and
each is a tab on the labeler's page: **Kryphocron** and **Umbrae**.

**Moderators pick a labeler, never a layer.** With a moderation labeler
selected, a moderator opens any subject and acts on it, and cairn carries
the work out on the layer the subject belongs to:

- A kryphocron post's labels are signed by the kryphocron twin.
- An Umbrae post's or repost's label, case, history and reports are
  handled by the Umbrae twin and stored with it, so nothing about an
  Umbrae post appears on the labeler's public API or its public label
  stream.
- Everything else is handled by the public identity.

A subject on a layer the labeler doesn't have is refused
(`400 SubjectOutOfScope`). For an Umbrae post the UI says "Turn on this
labeler's Umbrae layer to moderate Umbrae posts".

Reports work the same way. The labeler's reports from all three layers
appear together in the lists, each row marked with its layer (see
[Moderating](moderating.md#reports-and-the-lists)).

Besides twins, the Umbrae layer has labelers of its own that have no
public identity at all. Those are [Umbrae labelers](#umbrae-labelers).

## Names you will see

cairn's screens and these docs say **kryphocron** and **Umbrae**. Some
stored and wire names were chosen earlier and can't change without
breaking the services that use them. They say "private" where the docs say
kryphocron, "hidden" where the docs say Umbrae, and "horizon" for things
that work in any client:

| Name | Where | Means |
|---|---|---|
| `[private_labeler]` | configuration file | the primary labeler's kryphocron twin |
| `private-label.key`, `CAIRN_PRIVATE_DOMAIN` | the compose setup | the kryphocron twin's key and host |
| `--labeler private`, `--private-password-file` | `cairn publish-service-record` | the kryphocron twin |
| `--private-host` | `cairn import ozone` | the kryphocron twin's host |
| `-private` in a hostname | the default host offered for a new twin | a kryphocron twin's host |
| `tools.cairn.labeler.getPrivateProfile`, `getPrivateProfileBlob` | methods prism calls | a kryphocron twin's profile |
| `tools.cairn.appview.listPrivatePosts` | a method cairn calls on prism | lists kryphocron posts (and Umbrae posts) |
| `/ui/media/private/` | UI media path | kryphocron media |
| `[prism] hidden_posts` | configuration file | whether cairn reads Umbrae posts from prism |
| `horizon.hidden_posts` | permission | reading Umbrae posts in the client |
| `horizon.reveal` | permission | using Reveal on kryphocron posts, in a client that supports Reveal |
| `[service] horizon_url` | configuration file | a fallback for the client "Open in" links lead to |
| `horizon` | the `umbrae_for` value of a new Umbrae labeler | a labeler for every member prism serves, not one community's |
| `tools.cairn.moderation.defs#hiddenPostRef` | report and event subjects | a reference to an Umbrae post |
| `tools.cairn.team.getHiddenPostReaders`, `tools.cairn.appview.getHiddenBlob` | methods between cairn and prism | Umbrae-post readers; an Umbrae post's media |
| `/ui/media/hidden/` | UI media path | Umbrae media |
| `HiddenPostsUnavailable`, `HiddenPostUriInText`, `HiddenPostReportDirect` | error names | refusals about Umbrae posts |
| `at:space/…`, `com.atproto.space.*`, `tools.umbrae.space` | Umbrae's own wire names | an Umbrae post's address, Umbrae's record methods, and the record type of an Umbrae |

## Setting up labelers

### The key directory

```toml
[labelers]
key_dir = "/var/lib/cairn/labeler-keys"
```

The key directory holds the signing keys cairn generates for new labelers,
a small non-secret file beside each identity's keys, and the sign-in
sessions cairn keeps (for the Aurora Locus trust link, the verifier, and
labels in community posts). It must be owned by cairn's user, with mode
`0700`. If it isn't, cairn logs `labeler_key_dir_unusable`, keeps using
the keys it can read, and creates no labelers. Without `key_dir`, the
primary works and no labeler can be added.

**Back it up separately from the database, and never restore an older
copy of it.** After a database restore, it is how cairn recognises the
keys that were in use.

The primary pair keeps the keys named by `signing_key_path` in the
configuration.

### What each identity needs

A labeler's public identity and its kryphocron twin are each an
**identity**, and each needs:

| | |
|---|---|
| A DID | its own, `did:web` or `did:plc` |
| A host | its own, with a TLS certificate and a proxy block |
| A signing key | its own (cairn generates it for a new labeler) |
| An account | a repo at a PDS, for a public identity's records; a twin needs none |
| prism | prism's operator adds each moderation labeler's public DID to `moderation.services` and each twin's to `moderation.kryphocron_services` |

**DIDs and hosts are fixed once used.** While a labeler is a draft and
nothing has been published or signed, its DID and host can change. After
that they can't.

### Adding a labeler

**Configure → Labelers → New labeler** opens the setup steps. It needs the
`instance.labelers` permission. Each step is saved as you go, and the
setup resumes at the first step not done.

1. **Type and name.** Moderation or labels-only, a display name and a
   short slug. A second moderation labeler is refused until the operator
   has run `cairn migrate --contract` once (see
   [Running cairn](running.md#before-adding-a-second-moderation-labeler)).
2. **Identity.** The DID and host. Three choices: a `did:web` on a host
   cairn serves (cairn hosts the DID document), a `did:web` hosted
   elsewhere, or a `did:plc`. cairn refuses a DID or host already in use
   on this instance.
3. **Account.** If an Aurora Locus PDS has registered this cairn (see
   [Integrations](integrations.md#the-trust-link)), cairn creates the
   account itself, and nobody can sign in to it. Otherwise, make an
   account for this DID yourself and give its PDS URL. For a `did:web`
   cairn hosts, also give the repo's key.
4. **Key.** cairn generates the signing key into the key directory.
5. **Proxy.** Add the host to DNS, get its certificate, and add the proxy
   blocks the step shows (for Caddy and nginx). The step checks that the
   host answers.
6. **DID document.** For a `did:web` cairn hosts, cairn serves it at once.
   For one hosted elsewhere, set the two entries the step shows. For a
   `did:plc`, make the change on the Publish screen. The step completes
   when the document names the host as `#atproto_labeler` and the key as
   `#atproto_label`.
7. **Definitions** (and **reasons**, for a moderation labeler): the
   default set, a copy of another labeler's, or empty. Also
   [who can report](#who-can-report).
8. **Kryphocron twin** (moderation only, optional). cairn creates a twin
   on the labeler's host with `-private` inserted before the first dot
   (you can change it), generates its key, and shows its proxy block. You
   add the DNS record and the proxy block.
9. **Publish** the records ([below](#publishing)).
10. **Activate.** Activation checks every identity's DID document again.
    From then on the DIDs and hosts are fixed.

Then grant roles on the labeler's Team tab and, if you use prism, ask
prism's operator to add the new DIDs. Until prism confirms an identity, cairn doesn't rely on
prism for that labeler's takedowns. `cairn admin labeler probe <did>`
checks now, and `cairn serve` asks hourly.

### A labeler's page

**Configure → Labelers → its name.** The tabs depend on the kind:

| Tab | What it's for |
|---|---|
| Overview | each identity's DID, host, key and document check, its proxy blocks, and a warning while prism hasn't confirmed it |
| Definitions | the label values it applies (reorder by dragging) |
| Reasons | the report reasons it offers (moderation only) |
| Who can report | [restricting reports](#who-can-report) (moderation only) |
| Kryphocron | the [kryphocron twin](#the-kryphocron-layer) (moderation only) |
| Umbrae | the [Umbrae twin](#the-umbrae-layer) (moderation only, in a build with Umbrae support) |
| Labels | finding a subject and labeling it (labels-only) |
| Profile | display name, description, avatar and banner |
| Keys | each identity's signing keys |
| Publish | [publishing its records](#publishing) |
| Team | who holds which role on it |
| Disable or delete | [retiring it](#disabling-and-deleting) |

**Definitions and reasons** are edited here, in the database. For the
primary, the first start reads them from `[labels] definitions_file` and
`[reports] reasons_file`, or uses the built-in lists; after that those
files are ignored. A change applies at once; publish to update the
labeler's public records.

**Profile.** Images are PNG or JPEG, up to 1,000,000 bytes. Publishing
writes the profile into the account's `app.bsky.actor.profile`. cairn owns
only the fields set in cairn; anything else on the account's profile stays
as it is. Before its first profile write cairn keeps the account's
original profile, and unpublishing puts it back.

**A labels-only labeler's Labels page** finds a subject (a DID or a public
record's address) and shows this labeler's labels on it. A moderator can
**apply** a value from the labeler's definitions (never a `!` system
value), with an optional expiry in hours; **remove** it; or **restore** a
removed one. Kryphocron posts are refused.

### DID documents

Each identity's document lists `#atproto_labeler` (its host),
`#atproto_label` (its active key) and, when it has an account, `#atproto`
and `#atproto_pds`.

cairn checks every identity's document about a minute after startup and
then hourly. A mismatch shows in the status header. An identity whose
published document names a key it no longer uses stops signing until the
document is fixed or the key is adopted (see
[Labeler keys](running.md#labeler-keys)).

## Publishing

A labeler's public records are its service record
(`app.bsky.labeler.service`), its profile and, for a moderation labeler,
its report reasons (`tools.cairn.report.reasonSet`). Apps read them to
show the labeler and to offer it for reports.

The **Publish** tab shows what cairn would write next to what is
published, field by field. **Check again** reads the published records
again. Publishing needs the `labeler.publish` permission.

How cairn writes them depends on the account:

- **An account cairn created through the Aurora Locus trust link** is
  written directly, with no sign-in.
- **Any other account:** **Publish** signs you in as the labeler's account
  at its PDS, for this one publish. cairn asks for access to the records
  it writes, to image uploads for the profile, and to the identity for a
  `did:plc` document change. After the sign-in, press **Continue** on
  cairn's page. For a `did:plc`, the PDS emails a code to enter on the
  next page; cairn submits the change only if it touches nothing but the
  labeler entries. cairn revokes the session as soon as it's done and
  stores no password, token or code. If revocation fails, it says so:
  revoke the session in the account's own settings.

If a record changed at the PDS since you looked, the publish stops and
shows the new comparison.

cairn re-reads every published record hourly. A record that differs from
what cairn would write shows as **drift** in the status header until you
publish.

**What the service record declares.** A moderation labeler's record says
it takes reports on accounts and records. With a kryphocron twin it lists
no collections, which apps read as "every collection", kryphocron posts
included. Without one it lists the public collections apps report (posts,
profiles, feeds, lists, starter packs), so no app offers it a kryphocron
post. A labels-only labeler's record lists no reasons or subject types.

### Publishing from the command line

If the PDS refuses the sign-in's permissions, publish from the host:

```sh
cairn publish-service-record [--labeler public|private|both|<did>] \
    [--password-file <file>] [--private-password-file <file>]
```

- `public`, `private` and `both` (the default) are the primary labeler's
  two identities; `private` is its kryphocron twin. With `both`, the
  twin's record is written first.
- `<did>` is any identity's DID, signed in with `--password-file`.
- Each password file holds an app password, mode `0600`. The defaults are
  `/etc/cairn/service-account.password` and
  `/etc/cairn/private-labeler-account.password`.
- It skips a twin with no account, and refuses a public identity with
  none.

### Accounts

An identity with a cairn-hosted `did:web` and no PDS has **no account**:
nothing is published, apps can't show it or send it reports, and the
Publish tab says "No account".

- **Add account** creates a cairn-managed account on the linked Aurora
  Locus PDS. Nobody can sign in to it. It needs `labeler.setup`.
- **Recreate account** is offered when the PDS reports the account
  deleted. It makes a new, empty account with a new key; the old records
  are gone. A taken-down, suspended or deactivated account isn't
  recreated: only the PDS's admin can restore it.
- **Linked Locus** (Configure → Labelers) is the Locus's URL. The screen
  shows how many of the Locus's account slots are used; deleted accounts
  count too.
- From the host, `cairn admin labeler account` sets an account's PDS, key
  and handle.

## Who can report

By default a moderation labeler takes reports from any app and any PDS.
Its **Who can report** tab can restrict that.

- **Restrict reporting access to community only.** This needs an Aurora
  Locus PDS. cairn then accepts a report only when the reporter's PDS says
  which app it came from, and that app is on the accepted list. Everything
  else is refused with `403 CommunityOnly` and nothing is stored. Accounts
  on other PDSes, and app-password sessions, can't report.
- **Accepted apps** default to Zenith's
  (`https://zenith.example.com/client-metadata.json`) and Horizon's (its web
  and native client ids). List others one per line, by OAuth client id;
  a list replaces the default.
- **Also hide reporting from other apps** (only with community only). The
  service record is published so that other apps don't offer the labeler
  for reports. Labels and subscriptions still work everywhere. It takes
  effect when you publish.

Each change is recorded in the audit log.

## Disabling and deleting

A labeler's **Disable or delete** tab needs `instance.labelers`.

- **Unpublish** removes its records from its account and puts the
  account's original profile back, so apps stop offering it. Everything in
  cairn stays.
- **Disable** stops it taking reports and actions (`400 LabelerRetired`)
  and takes it out of the labeler switcher. Its DID document and labels
  are still served, so its labels stay verifiable. **Re-enable** undoes
  it; publishing again is a separate step.
- **Delete** removes everything cairn holds about it, permanently: labels
  and their history, reports, events, its audit chain, settings, roles,
  definitions, identities and keys. Its DID documents stop being served,
  so its labels can no longer be verified, and its DIDs and hosts become
  free. An account cairn created through the trust link is deleted too;
  any other account stays, and the screen says so.

Delete is refused for an active labeler (disable it first), one with a
record still published, one whose takedowns are still in force, and one
whose Umbrae twin hasn't been deleted first. The primary can be
unpublished, but not disabled or deleted. From the host, the same delete
is `cairn admin labeler delete`.

## The kryphocron layer

Kryphocron posts are posts only their audience can read. prism serves
them to that audience, and an ordinary public label on one
would say something, to everyone, about a post most people can't see.

So a moderation labeler that moderates kryphocron posts has a
**kryphocron twin**: a second identity that signs the labels on
kryphocron posts and serves them only to prism, which must authenticate.
Keeping them on their own stream keeps them away from every public label
consumer.

- **Routing is automatic.** A kryphocron post's labels go to the twin and
  everything else to the public identity. A report on a kryphocron post is
  still sent to the labeler's public DID; cairn routes it.
- **A twin needs a host, a DNS record and a proxy block, and nothing
  else.** It has no account and publishes no records, since prism checks
  its labels against the key in its DID document.
- **Its profile** (display name, description, avatar and banner) is served
  to prism only, from the twin's own host. The shipped proxy blocks for a
  twin pass five paths: the DID document, the two label routes and the two
  profile routes (see [Running cairn](running.md#the-reverse-proxy)).
- **Without a twin**, a labeler doesn't moderate kryphocron posts.
- **The author must be one of prism's members**, as prism reports it. While
  prism's membership answer can't be had, a new kryphocron post can't be
  admitted (`503 MembershipUnavailable`); the status header says only new
  kryphocron posts are waiting.

The primary labeler always has a twin. Another labeler gets one during
setup; a twin can't be added to a labeler that is already active.

How the team reads kryphocron posts is in
[Moderating](moderating.md#kryphocron-and-umbrae-posts), and how prism
enforces the twin's labels is in [Integrations](integrations.md#prism).

## The Umbrae layer

Umbrae is a way to keep ATProto content inside a membership. A post lives
in **an Umbrae**: a group with an owner and a set of members who can read
it. A **community** is an Umbrae whose membership is kept by a managing
app (such as prism) instead of by one account. Labels on Umbrae content are
Umbrae records too: they are delivered to prism directly and shown only to
people who may see the content.

### Turning it on

Umbrae needs three things:

1. **A build with Umbrae support.** The default build and the shipped
   Docker image have none. See
   [Running cairn](running.md#umbrae-support-in-the-build).
2. **`[umbrae] enabled = true`** in the configuration.
3. **`[prism] hidden_posts = "read"`**, for a prism that serves Umbrae
   posts to cairn. Without it cairn makes no request about an Umbrae post
   and refuses every report or action that names one
   (`400 HiddenPostsUnavailable`).

With the first or second missing, nothing Umbrae can be created, and the
methods prism and the client call answer as if none exists.

### A labeler's Umbrae twin

A moderation labeler's **Umbrae** tab puts it on the Umbrae layer. Changes
there need `labeler.setup`. The tab holds everything about the layer: on
and off, the serving apps, the communities, the audiences, and the sign-in
for labels in community posts.

- **Same DID.** The twin labels under the labeler's own **public DID**. It
  has no new DID, host or key. Inside cairn it is kept apart from the
  labeler's public work, but no screen lists it as a labeler: it is the
  labeler's Umbrae tab.
- **Umbrae subjects only.** It labels Umbrae posts and reposts and takes
  reports on them, never accounts or public records.
- **Serving apps.** The tab asks for the OAuth client ids of the apps that
  may read the twin's records. prism's is
  `https://<prism host>/umbrae/client-metadata.json`. cairn checks the
  twin's Umbrae policy before every write.
- **Its records follow the labeler.** Its label definitions, reasons and
  profile are built from the labeler's whenever those change. Its team is
  the labeler's: a role on the labeler is a role on its twin.
- **Delivery.** Its labels reach prism directly (see
  [Integrations](integrations.md#umbrae)). Labels on Umbrae content never
  go on a public label stream.
- **Turning it off** retires it: it takes no new label or report, and the
  labels it wrote stay. To remove it, delete it as any disabled labeler.

For the communities listed on the tab, the twin can also write its labels
[into the community's posts](#labels-in-community-posts).

## Umbrae labelers

An Umbrae labeler is a labeler that exists **only** on the Umbrae layer.
It has no DID document, host, signing key, account or published record,
and nobody outside the membership can tell it exists. It is a set of
Umbrae records that prism pulls from cairn and shows to members.

Use one when the labeling itself should stay inside the membership: for
example, labels only prism's members see, or labels only a chosen list
of them sees.

### Creating one

**Configure → Labelers → New labeler**, then tick **Umbrae** in the first
step. It is offered only while Umbrae is on, and needs
`instance.labelers`.

- **Type**: moderation or labels-only.
- **Whose labeler**: every member's (its labels can reach every member
  prism serves), or one community's (see
  [Community labelers](#community-labelers)). Fixed once created.
- The setup has three steps: type and name, definitions (and reasons, for
  a moderation labeler), and activate. There is no identity, account, key,
  proxy or publish step.
- cairn gives the labeler an **Umbrae id** of the form
  `did:web:<cairn host>:labeler:<26 random characters>`. It looks like a
  DID but never resolves: cairn serves no document for it.
- Its **Profile** is never published. prism serves it to members only.
- A draft reaches nobody. Activating it is what lists it to prism.

Then grant roles on its Team tab as for any labeler. There is nothing to
ask prism's operator: prism learns of active Umbrae labelers from cairn.

### What each kind does

| | Moderation | Labels-only |
|---|---|---|
| Reports | from members, sent to cairn directly by the client | none |
| Cases, events, queues | its own | none |
| Takedowns | never; it **flags** to a public labeler instead | never |
| Labels | through the action panel, with an optional audience | on its Labels page, with an optional audience |
| Subjects | accounts, public records, Umbrae posts and reposts | accounts and public records |
| Notifications and email | none | none |

Some actions are refused on an Umbrae labeler whatever the member's
permissions, and the UI hides their controls:

| Action | Answer |
|---|---|
| a takedown or its reversal, a scheduled takedown, a `!takedown` or `!suspend` label, a divert, a credential revocation | `400 UmbraeLabelerCannotTakeDown` |
| an email | `400 UmbraeLabelerNoEmail` |
| age-assurance events, chat subjects, verification grants and revocations | `400 UmbraeLabelerUnsupported` |
| anything on a kryphocron post | `400 SubjectOutOfScope` |

Comments, acknowledgements, escalations, tags, mutes, resolutions and
labels work as on a public labeler.

**An Umbrae labeler notifies nobody**: no item in the author's inbox, no
email, and no notice to the reporter when a report closes. A reporter
follows their report in the client.

### Audiences

A label from an Umbrae labeler normally shows to every member. An
**audience** narrows it to a list.

The **Audiences** tab lists a labeler's audiences; editing them needs
`labeler.setup`. An audience has an optional name and up to 5,000 members,
entered one per line as handles or DIDs.

When you apply a label, the action panel (or the Labels page) offers an
audience. Leave it empty for every member.

- Applying a value again with another audience, or with none, changes who
  sees it.
- **Deleting an audience hides its labels from everyone** until they are
  applied again.
- An audience's name and members are never shown to anyone outside cairn,
  its members included.
- Removing a member takes effect the next time prism pulls from cairn.

### Flags instead of takedowns

Where a public labeler would take a subject down, an Umbrae moderation
labeler's moderator **flags** it to a public moderation labeler. **Flag to
a public labeler** in the action panel needs `cases.triage`. It asks for
the target labeler, a reason from the target's reasons, a comment for the
target's moderators, and whether to escalate the target's case too.

In one step, cairn escalates the Umbrae case (which then shows "Flagged to
…"), files a report at the target from the flagging moderator, and
escalates the target's case if asked.

The target's moderators see an ordinary report from a team member. They
don't see the Umbrae labeler, its labels or its case unless they hold a
role on it. Any takedown that follows is the target's own, with its own
notification and appeal, and none of it names the Umbrae labeler.

## Community labelers

A community labeler is an Umbrae labeler for one community: its labels
show only to that community's members. Each is for one community; an
instance can run community labelers for several communities beside its
other labelers.

A community is named by its managing app and its key in that app. To set
one up, create an Umbrae labeler, choose **A community's** under **Whose
labeler**, and give:

- **Managing app**: the app's service reference, such as
  `did:web:prism.example.com#umbrae_app`;
- **Community key**: the community's key at that app (1 to 63 lowercase
  letters, digits and dashes).

Both are checked before anything is saved, and fixed once the labeler is
created. No configuration file change is needed.

What is different about a community labeler:

- **Its labels reach the community's members only.** The managing app
  decides who is a member; cairn keeps no member list. An audience still
  narrows a label further, within the community.
- **It takes reports only from the community's members.** Each report is
  checked against the app's membership answer before anything is stored.
  A non-member is refused (`403 NotCommunityMember`). If the app can't
  answer, the report is refused too (`503 MembershipUnavailable`): it
  never lets a report through unchecked.
- **It can take down posts in its own community.** A takedown of an Umbrae
  post or repost in the community is the labeler's `!takedown` label on
  it, which counts as the community's takedown. It is permanent until
  reversed; a timed takedown is refused. Anything else it flags to a
  public labeler, as every Umbrae moderation labeler does.
- **cairn checks the labeler's Umbrae policy before every write.** The
  policy names the community's app. A policy that fails stops the write
  and nothing is stored (`400 UmbraeLabelerPolicy`).

### Labels in community posts

A community's labels have a second home besides the labeler's own records:
the post's own Umbrae, where apps that serve the community read them
directly. cairn can write them there, as the labeler's account. This works
for a community labeler and for a moderation labeler's Umbrae twin.

**Signing in.** Under **Labels in community posts** (on a community
labeler's Overview, or on a moderation labeler's Umbrae tab), give the
labeler account, which is the account the community's app names as its
labeler, and press **Sign in**. It needs `labeler.setup`. cairn keeps the
session only when the account that signed in is the one named and the PDS
granted the permissions cairn asked for. A PDS without Umbrae support is
refused with "this PDS doesn't support Umbrae label writes". An account on
an Aurora Locus without Umbrae support can't sign in for this reason;
everything else still works.

The session is kept in the key directory, never in the database. The
screen shows who is signed in, since when, the last write and how many
labels are written, and offers **Sign out**, which revokes it.

**What is written there.** Only a label for every member, on an Umbrae
post or repost in this community. A label with an audience, a label on an
account or a public record, and any label on a post outside the community
stay in the labeler's own records only. A `!takedown` written there counts
as the community's takedown.

**How.** A worker runs every 15 seconds. Before writing it checks that the
community's app still names the signed-in account as the community's
labeler, and that the labeler's policy passes. It then writes each missing
label and deletes each one no longer in force.

**Failures never hold up a label.** Every label still reaches prism
directly, so apps that read labels that way keep working. A label that
couldn't be written waits with its reason and is tried again, from 30
seconds, doubling, up to an hour. The screen shows how many are waiting
and why, with **Retry now**. A label written by a different account than
the one signed in now can only be removed by signing in as that account
again.

## Umbrae posts as subjects

An Umbrae post has an address of the form

```
at:space/<owner>/tools.umbrae.space/<key>/<author>/tools.umbrae.post/<rkey>
```

and a repost has the same with `tools.umbrae.repost`. An older spelling,
`at://<owner>/space/tools.umbrae.space/…`, names the same post; cairn
still reads it and never writes it.

cairn reads Umbrae posts **from prism only**, never from the author's PDS
or any other source, and their media loads only through prism.

- **Who acts on one.** A moderation labeler's Umbrae twin, or an Umbrae
  moderation labeler. Either labels it. Its `!hide` hides the post from
  every member. A takedown is possible only inside a community: a
  community labeler's, or an Umbrae twin's `!takedown` written into one of
  its listed communities' posts.
- **At a public labeler with no Umbrae twin**, an Umbrae post is never a
  subject. A report or flag about one is filed on the **author's
  account**, with the post attached as evidence that its moderators read
  in cairn. They act on the account. The report's comment ends with the
  fixed line "An Umbrae post is attached; open this report in cairn."
- **No Umbrae address in public text.** A comment, tag, report reason or
  note on a public labeler that contains an Umbrae post's address is
  refused (`400 HiddenPostUriInText`), because public moderators can read
  those through their own PDS. Text pasted without the address isn't
  caught.
- **Reposts** follow every rule above. A label on a repost is shown only
  to people who may see both the repost and the post it reposts, so cairn
  writes one only once it holds a version of the repost. Until then the
  label is refused; label the reposted post, or flag the account.
- **Nothing else is a subject.** Umbrae likes, lists, profiles, follows
  and other records can't be reported or labeled. Report or label the
  account instead.
- **An account takedown at a public labeler** leaves the author's Umbrae
  posts out of what it captures.

A build without Umbrae support can't read an Umbrae post's address: a
report naming one is refused (`400 UnknownCollection`).

## What Umbrae does and doesn't keep from whom

**From everyone outside the membership: everything.** Nobody outside sees
an Umbrae labeler's labels, records or existence, or an Umbrae twin's
labels, through any public API route, any label stream, any DID document
or host cairn serves, or any notification or email. This holds mostly by
construction: an Umbrae labeler has no identity, so it has no host or
document, and its labels are never written where the public label routes
can reach them. The only way out is the set of methods prism calls with
its own token. Past that point, prism and the client are trusted to show
them only to members.

**From team members without a role on it.** A member sees an Umbrae
labeler only with a role on it or an instance role. For everyone else it
is missing from the labeler lists and the switcher, its pages answer as
for a labeler that doesn't exist, and a subject's screen doesn't show its
labels. On the team APIs, roles on Umbrae labelers never appear.

What this doesn't keep from other team members: counts and timings that
add up across labelers, gaps in labeler numbering, a member's "last
active" time, the existence of a case on a subject (a flag's report at its
target is visible by design), and a subject's hosting history. A refusal
based on rank can let one member infer that another holds a higher role
somewhere they can't see.

**Not from the operator or the infrastructure.** The database,
`cairn admin`, the process logs, backups, the host and the reverse proxy
all see Umbrae labelers, their records and Umbrae posts. Anyone with the
database sees everything. cairn writes Umbrae work to its log only at
`DEBUG`, naming labelers by number and never carrying an id, a record, an
audience's members or a post's address. That keeps them out of logs at the
usual levels; it isn't a boundary.

**Not from the services cairn reads public content from.** Acting on a
public subject cairn hasn't seen before reads it from its PDS or an
appview, as for any labeler. Those services see that a read happened, with
no labeler named. An Umbrae post is never read that way.

**Inside cairn, the whole moderation team can read an Umbrae post** when a
case involves it, as with kryphocron posts. Reading Umbrae posts in a
client is a separate permission, `horizon.hidden_posts` (see
[Moderating](moderating.md#kryphocron-and-umbrae-posts)).

A disabled Umbrae labeler stays listed to prism: its labels still show to
members, but it takes no more reports. Deleting it removes everything
cairn holds about it, and prism drops it the next time it pulls.

## Limits

- Keys can't be rotated, and labels can't be re-signed with a new key.
  Each identity keeps the key it was set up with.
- A labels-only labeler takes no requests from users and has no rules
  that apply labels automatically.
- A kryphocron twin can't be added to a labeler that is already active.
