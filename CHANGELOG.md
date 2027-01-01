# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 0.4.0 - 2026-12-31

More ways to work through reports, and closer compatibility with Ozone's
tools.

There are two database migrations. To go back to an older version, restore the
backup you made before upgrading. See
[Running cairn](docs/running.md#upgrading).

### Added

- **The inbox says more about now.** `getAccountStatus` says whether the
  account is suspended or taken down and whether it has active strikes;
  `getReport` says whether the reported account or post is suspended, taken
  down or deleted; `getActionedSubject` shows an account's handle and profile.
  A suspension past its end stays a suspension until it is lifted.
- **The Inbox preview shows it too**: what is in force on the account, whether
  it has active strikes, the state now of each account and post it reported,
  and what an appeal was about and led to.
- **Appeals say what was appealed and what was done**: `appealedAction` and
  `resolutionAction`.
- **Appealable tags.** `[inbox] appealable_tags` lists tags whose holder may
  appeal with no takedown or label, as Ozone's `OZONE_INBOX_APPEALABLE_TAGS`
  does. The importer brings that setting over.
- **Push notifications, through a worker you run.** With
  `[inbox] push_enabled` on, a push worker can collect inbox notifications
  with Ozone's `claimPushNotifications`, `ackPushNotifications` and
  `getPushPreference`. It is off by default. The new permission `inbox.push`
  allows it; owners, admins and moderators have it. A notification about a
  kryphocron or Umbrae post is never handed out. See
  [Integrations](docs/integrations.md#push-notifications).
- **An action on an account can close the reports on its posts and chats
  too.** `reportAction` takes `allOwned`, `subjects` and `subjectTypes`, and
  the ids of reports on the account's records, as Ozone's does. Before, cairn
  ignored the first three, and refused the ids, so closing a post's report
  with an account action failed in the stock Ozone UI. See
  [Integrations](docs/integrations.md#closing-reports-with-an-action).
- **`tools.ozone.report.closeReport`** closes one report, and
  **`closeReports` takes `reportId` and `actionEventId`**: close the report
  you are looking at with the others, and link reports to an action already
  taken.
- **`tools.ozone.moderation.emitEvents`** takes one action on up to 100
  subjects, as the stock UI's workspace sends it with "Batch requests" on. If
  you run your own proxy, give the route 200 seconds as the new templates do.
  See [Integrations](docs/integrations.md#one-action-on-many-subjects).
- **Chat messages can be taken down**, as in Ozone: cairn records it, with its
  reports and strikes, and it can be reversed. The chat service still shows
  the message. See [Moderating](docs/moderating.md#chat).
- **Custom actions.** Write your team's own list of steps under Configure, and
  run it from a report with one confirmation, after a preview of what it will
  do. Each step runs with your own permissions. They are stored in Ozone's
  format, so they work in both UIs. If you run your own proxy, give
  `/ui/custom-actions/run` 200 seconds. See
  [Moderating](docs/moderating.md#custom-actions).
- **A divert closes its reports** with the takedown that follows it. Before,
  its `reportAction` did nothing.
- **A scheduled takedown can close the account's reports when it is made**
  (in the Workspace, and `reportAction` on `scheduleAction`). Their reporters
  see them as pending until the takedown happens. If it is cancelled or fails,
  the reports open again with a note that says why. See
  [Moderating](docs/moderating.md#scheduled-takedowns-and-batches).
- **The moment of a video a reporter pointed at** is shown with the report,
  with a button that plays the reported version's video from there. See
  [Moderating](docs/moderating.md#a-reported-moment-in-a-video).
- **Search posts** by their words, and add what you find to the Workspace. Public
  posts only: a search that names a kryphocron or Umbrae post is sent to nobody.
  It is off until you name an AppView that allows it, with
  `search_appview_url`. See
  [Moderating](docs/moderating.md#searching-posts).
- **Choose which reports close by default.** Configure → Report closing holds
  rules, shared with Ozone's UI, that fill in which reports a label, a takedown
  or its reversal closes, and which others close as no action. The form says
  where those reports are and for which reasons. You can always change it
  before you send. Never for appeals. See
  [Moderating](docs/moderating.md#which-reports-close-by-default).
- **`tools.ozone.report.getStatGroupDetails`**: how many reports came in for
  each reason, over up to 120 days, for one queue, one moderator, some
  reasons or everything.
- **An edited post's earlier versions.** `app.bsky.feed.getPostVersions`
  lists them, and `getRecord` with a `cid` finds one cairn didn't capture.
  Public posts only.
- **`app.bsky.unspecced.getAtmosphereRecordView`**: a preview of a record from
  another app, such as an article. Public records only.
- **Workspace import and export.** Add up to 1,000 DIDs and addresses at once,
  typed or from a CSV or JSON file, and save your list as CSV. An export never
  holds what a post says. A chat message's line has its tags from every
  conversation.
- **The `no-action` tag** now protects a subject: with a tagged post or account
  in the Workspace, only comments and escalations run. Its screens and cases
  show a warning.
- **Analytics: your own dates.** The overview takes any range of up to 100
  days, and a detail steps by day, week, month or quarter.
- **Analytics: a queue's reports by reason**, on the queue's detail.
- **Moderator history** lists what one member did in a range you choose:
  their moderation events and their work on reports. It needs
  `stats.moderators`.
- **Look further, on a subject's screen.** An account's followers, follows and
  profile links, who liked a public post, and every version of one with what
  changed and how many reports named it. Each is read from the AppView when
  you open it, and a page of accounts can go to your workspace. Never for
  kryphocron or Umbrae posts.
- **Records from other apps** (articles, publications, galleries, photos,
  livestreams) and profile links show as text and links on the Post card.
- **Reports received.** The Reports list filters by the account that was
  reported, linked from its screen.
- **Saved filters on Activity.** Keep a set of filters under a name and open it
  with one press. Each member has their own, up to 30.
- **Who is online**, in the menu: which of the labeler's team were active in
  the last few minutes. Only the team sees it, and it never says what anyone
  opened. **Tell your moderators it exists.**
- **Times in your own time zone.** Every screen shows them in your browser's
  zone and names it, with the exact UTC time as a tooltip. Fields you type in
  UTC say so, and show the same moment in your time. Statistics still count
  UTC days, and exports, emails and the API are unchanged.
- **Media kept in object storage.** When an author's PDS or a media source
  answers with a redirect, cairn follows it, so the media shows and can be
  diverted. At most 5 redirects, to https names at public addresses only, and
  nothing secret is sent along.

### Changed

- **The policies, protected tags, severity levels and report closing pages show
  their forms only to a role with `settings` whose Ozone token is admin.**
  Before, any role with `settings` saw them, and its first save locked it out.
- **One notice when you approve an appeal.** Lifting an action and closing its
  appeal in one step sent the author two notices. Now they get the first only.
- **cairn no longer uses a proxy named in the environment.** `HTTPS_PROXY`,
  `HTTP_PROXY` and `ALL_PROXY` are ignored, because a proxy got round the check
  that keeps cairn's requests off internal networks. If cairn could reach the
  network only through one, give its host direct outgoing https before you
  upgrade.
- **In Resolve, an account outcome on a post's report happens all at once.**
  If someone else closed one of the reports first, nothing is done and cairn
  says so. Before, the account was acted on and the reports stayed open.
- **No-action on every report of a subject, or on chosen types, also closes
  the report you are on**, when it is assigned, escalated, claimed or of another type.
- **`acknowledgeAccountSubjects` closes reports too**, as in Ozone: the
  account's open reports, and those on its posts and chats, close with the
  acknowledge or takedown, appeals included. Assigned, escalated and claimed
  ones stay open. In the panels it is the box that used to say "Also
  acknowledge the account's records". A scheduled takedown now does it too, when it happens; before, it
  ignored the box. **A schedule already waiting that was sent with
  `acknowledgeAccountSubjects`, by the stock UI or the API, will do it. One
  made in cairn's Workspace never kept the box: cancel it and make it again
  if you want it.** See [Moderating](docs/moderating.md#actions).
- **`scheduleAction` now acts on `reportAction`**, which it used to ignore. An
  id that isn't an open report on the account itself, or is an appeal, puts
  that account in `failed`, and nothing is scheduled for it.
- `reportAction`, `closeReports` and `scheduleAction` refuse a key they don't
  know, instead of ignoring it.
- **A `closeReports` note, and the comment on a schedule or its cancel, can't
  name an Umbrae post** on a public labeler, as other notes already can't.
- **Closing many reports at once is faster**, and holds up other moderation
  actions for less time.

### Fixed

- **An appeal of something from before the inbox's start date** is accepted and
  answered. It used to be saved and then answered with an error. The start date
  only limits what the inbox shows.
- **Appeals are always accepted**, even when the labeler's list of report
  reasons leaves the appeal reasons out.
- **Automatic language tags** go only on the record types your configuration
  lists, and never on chat messages or conversations.
- **Muting a reporter for 0 hours is permanent**, and shows as permanent.
- **The verification listener misses nothing after an outage.** It saves its
  position from the start and reads a little again when it reconnects.
- **`queryStatuses` gives an account's real hosting status**, and its hosting
  filters work.
- **Gallery posts show their pictures.**
- **The stock UI's activity-type filter on a moderator's history** finds
  moderation events again.

## 0.3.4 - 2026-12-31

The openings log: on a team of two or more, the owner can see who opened
which kryphocron or Umbrae post.

There is one database migration, and it runs in moments.

### Added

- **An openings log**, under Setup. When two or more people are on the
  moderation team, cairn records who opened a kryphocron or Umbrae post, at
  most once an hour for the same member and post: who, when, which post, the
  report that opened it, and whether the member filed one that did. It never holds what the post says, and it
  blocks nothing. Reading in a client isn't recorded. **Tell your moderators
  it exists.** See [Moderating](docs/moderating.md#the-openings-log).
- The owner can filter, edit, clear and export the log.
- **Two permissions, `openings.view` and `openings.manage`.** Only `owner`
  holds them at first. To let someone else read the log, tick one on a role and
  give it to them as their instance role.

### Changed

- **If cairn can't write to its database, a page that shows a kryphocron or
  Umbrae post answers with an error**, lists included, since the entry can't be
  written. Pages with only public posts still open.

## 0.3.3 - 2026-12-31

A security and privacy release: **update as soon as you can**, above all if
your cairn moderates kryphocron or Umbrae posts.

There is one database migration, and it runs in moments. After the start,
cairn works through the reports it already has; until it reaches one, that
report's kryphocron or Umbrae post shows as closed.

### Security

- **A kryphocron or Umbrae post opens to moderators only when it is
  reported.** Any team member could open one nobody had reported, by going to
  its page or through a report on its author's account, and could follow
  quotes and replies out from a reported one. Now a report opens the
  reported post and the posts above it in its thread, whoever wrote them, so
  you can read what it answered. Everything else stays closed on every
  screen, in media and in the API, and cairn doesn't fetch it unless you
  label it or take it down. See
  [Moderating](docs/moderating.md#kryphocron-and-umbrae-posts).
- **Looking up account details at a PDS needs `privacy.view`.** With a PDS
  connected (`[[enforcement.pds]]`), any team member could read what it tells
  its moderators about an account: email addresses, account history and IP
  matches. This was through the API only, never on cairn's own screens.
- **No one can hand a setting to a role above their own.** Any member could
  give a setting that had no manager role, or a new one, to a higher role,
  and so lock others out of changing it. A setting is now also checked again
  as it is written, in case someone else changed it in between.

### Changed

- **Cases on kryphocron and Umbrae posts show the thread above**, up to 50
  posts, ten at a time. It was two.
- **Labels and takedowns still work on a closed post.** Sending a closed post
  to an outside review service doesn't, since that would share its images.
- Copies cairn stored before this release stay in the database, closed unless
  a report opens them.
- **Check your custom roles**: one without `privacy.view` can no longer make
  the account lookups above. The built-in admin and moderator roles have it.
- **cairn-mod is no longer published on crates.io**: it's a server, not a
  library. Use the container image, or build it from source
  ([Running cairn](docs/running.md#building-from-source)).

### Removed

- The lists of an account's kryphocron posts, and of the replies to and quotes
  of a kryphocron or Umbrae post.

## 0.3.2 - 2026-12-30

A security release: **update as soon as you can.** It closes everything a
second, wider review found after 0.3.1.

There is one database migration, and it runs in moments.

### Security

- **Any team member could stop the server** with an enormous number of hours
  in the suspension form's duration.
- **An author could make a post or an account impossible to report or take
  down.** A null character in a post's language list, in an image's declared
  type or in the account's DID document made the database refuse the report
  or takedown. Such text is now cleaned or skipped, and a failure to add
  automatic tags never undoes the report it belongs to.
- **One crafted verification record, or one relay frame, could hold up all
  the ones after it.** What the database refuses to store is skipped, and the
  rest goes on.
- **Working on reports needs `cases.triage`.** Any member could claim,
  reassign, close, re-open or add notes to a report, in the UI and through
  `tools.ozone.report.*`, including verifiers and roles that can only read.
- **Umbrae labelers stay out of sight** for members who may not see them. An
  id written another way in the address opened their pages, and the "acted
  via" filter named them.
- **Outsiders have less room to use up the server.** One address gets at most
  50 label stream connections and 20 pending sign-ins, so it can no longer
  use up everyone's share. One token issuer can't push another's used tokens
  out of memory, forged signatures make cairn fetch a DID document at most
  three times in 30 seconds, and media streams end when their viewer leaves.
- cairn's outgoing requests refuse more special-purpose addresses, including
  IPv4 ones written inside IPv6.
- `safelink-extract` over an existing file, and a key file cut short by a
  full disk, no longer leave a readable or an empty file behind.

### Fixed

- **Takedowns while a PDS is down.** A takedown or reversal was given up
  after about five minutes without an answer. cairn now keeps trying for a
  day, and a PDS that is down no longer slows the others. A refusal still
  counts, and ten of them end it. `cairn_outbox_unanswered` in the metrics,
  and the Outbox screen, show what is waiting.
- **One failing item no longer stops the ones behind it**, in lifting timed
  suspensions and mutes, expiring labels and tags, strike expiry, purges of
  deleted accounts, statistics, snapshots and the reads that follow relay
  events. A host that hangs no longer uses up a whole pass.
- **A scheduled takedown's email** is sent by the next start if cairn stopped
  between the takedown and the email, and still never twice.
- **Labeler changes** made while the database was briefly unreachable are
  read again, where they were missed until the next change or restart.
- **Closing the browser during a publish** left the labeler locked for later
  publishes. The step now runs to its end.
- **Verifications of an account that moved to another PDS** could be marked
  revoked, and so could one granted while the daily check was listing.
- **An Umbrae label or takedown in a community** taken off a labeler's list
  stayed in that community for good. It is removed, and comes back if the
  community is listed again and the label still stands.
- **A late relay update** could make a deleted post show as live again.
- **The UI offers only what your role and the labeler allow**: the action
  panel, the outcomes, the report screen and the Workspace. Most of what was
  offered beyond that was then refused.
- Swiping a case while signed out said it was done. It now says it wasn't.
- The Inbox preview listed only the first 50 entries. All three lists have
  further pages.
- A bulk verification that fails part way shows what was done and what
  wasn't.
- `cairn migrate --owner` naming a disabled member enables them; until now it
  left a cairn nobody could manage.
- Deleting a draft labeler that is then refused keeps its key files.
- Paging a moderator's activity could skip entries written at the same
  moment.

### Changed

- **Check your custom roles**: one without `cases.triage` can no longer claim
  or change reports.
- A duration may be at most 1,000 years, and `[prism] restore_grace_hours` at
  most 87,600. Labels from before with a longer expiry count as never
  expiring.
- **If you run nginx**, add `client_max_body_size 6m;` to the servers that
  proxy everything, as the template now does. Its default refuses larger
  link-safety syncs.

## 0.3.1 - 2026-12-30

A security release: **update as soon as you can.** Two of the problems below
let someone with no role on your cairn stop it with one request.

### Security

- **A crafted JSON body could stop the server.** A few dozen kilobytes could
  overflow the stack in `serde_json` (RUSTSEC-2026-0650). `serde_json` is updated to 1.0.157, which refuses it.
- **A crafted service token could stop the server.** Anyone with an account
  of their own could sign a token whose expiry was at the very end of the
  calendar; checking it crashed cairn. Such a token is refused, and so is
  one that expires more than a day ahead or whose id is over 256 bytes.
- **Any team member could stop the server** with a crafted date on the
  analytics screen, or with a severity level whose strikes expire in
  billions of days. Dates are checked, and a strike's expiry is at most
  36,500 days.
- **Requests that could use up memory or processor time** are bounded: the
  DID document cache (its count and size, and a document's own size, now
  64 KiB), pending sign-ins, over-long keys and CIDs, a relay commit's proofs
  and number of operations, and `subscribeLabels` connections (1,000 for each
  labeler, small client messages only, and a client that stops reading is
  dropped).
- **Admin settings through the API.** Protected tags, policies and severity
  levels that weren't set yet could be written by any member through
  `tools.ozone.setting.upsertOption`. They now need the `settings`
  permission, as the Configure screen already did.
- **Sign-in is tied to the browser that started it**, so a team member can't
  have a colleague finish the member's own sign-in and act under their name.
- `url`, `tokio`, `pulldown-cmark`, `curve25519-dalek` and a few others are
  updated for their own advisories and withdrawn versions.

### Fixed

- **Signing in from Chrome.** Pressing Sign in did nothing in Chrome and
  browsers built on it: the page's security policy stopped the form's
  redirect to the account's authorization server. cairn now answers with a
  page that moves on by itself. The publish, verifier and community labeler
  sign-ins are fixed the same way.
- **Database writes after a cut-off request.** A request or task cancelled
  at the moment it began a database transaction could leave that transaction
  open on a shared connection. Later writes on the connection were then not
  saved, and rows stayed locked, until it was used for another transaction
  or closed. A transaction's start can no longer be cut short.
- **Scheduled takedowns after a database hiccup.** One that came due while
  the database was unreachable for a moment was marked failed for good. It
  now stays pending and runs on the next pass.
- **Requests cut off half way.** A change whose client disconnected could
  stop between two steps: a verification written but not recorded, the
  verifier or a community labeler signed out by a token refresh, a new
  labeler account left behind. Every change now runs to its end, and a
  server stop waits for it.
- **Labels in community posts.** When the account's PDS wrote a label but its
  answer was lost, a second copy was written and the first never removed. The
  first is now deleted before another is written.
- The verification listener notices a jetstream that has gone silent, and
  reconnects.
- **The Docker Compose file** pulls the 0.3 image; it still named 0.2, so an
  update from it changed nothing. PostgreSQL is updated to 16.16 and Caddy
  to 2.11.9.

### Changed

- Every sign-in that starts, and every one that comes back without an
  approval, is logged (`oauth_sign_in_started`, `oauth_sign_in_incomplete`).

## 0.3.0 - 2026-12-06

Moderating from the client, and one calm look across every screen.

### Added

- **Moderating from a client.** A team member can act from a client such
  as Zenith Social on any labeler they hold a role on, public or Umbrae,
  with everything cairn's own action panel offers them there: labels,
  comments, escalations, acknowledgements, resolving reports, takedowns and
  reversals with their strikes, mutes, tags, scheduled takedowns and flags.
  Kryphocron and Umbrae posts are handled by the right layer. Permissions
  come from cairn's own team. See "Moderating from a client" in
  `docs/integrations.md`.
- **Reveal (Moderation).** Team members with the Reveal permission see
  past blocks in the client, so they moderate where the content is,
  without a second account or another site. cairn decides who holds it.
- **Activity**, which replaces the Events screen. The team's actions on the
  selected labeler, on every layer, newest first, as cards in each member's
  case layout. Actions taken from a client are marked "from a client"
  (migration 0041). Show adds reports and hosting changes. Every Events
  filter, batch page and Add to workspace carry over, and old Events links
  forward to it.

### Changed

- **Every screen in the card look.** Reports, Queue, Team, Outbox, Link
  safety, Workspace, Verifications, Scheduled actions, Configure and the
  labeler pages show cards instead of tables. People and posts show by
  avatar, handle and excerpt, status is pills, and the lists follow the
  member's case layout. Every list has one compact filter bar, and the
  filters in use show as chips you can remove.
- **One role per member.** Adding someone asks for one role, which applies
  on every labeler. A role on a single labeler is set from that labeler's
  Team page. The Team link opens on the whole team.
- **The roles page names your client.** The Reveal and Umbrae post
  permissions say "in Zenith Social", or whichever client is set under
  Configure → Client.
- The direct moderation methods no longer ask the horizon-prism-rs appview
  for community membership: a team member is anyone holding a role on the
  instance.
- Umbrae support comes from the Umbrae crates on crates.io (0.10.16), and
  the published image includes it; it stays off until `[umbrae] enabled`
  is set. `cargo install cairn-mod --features umbrae` builds it too.

### Fixed

- Removing a member from the team takes them off the list. A member whose
  role covers every labeler can be removed from a labeler's Team page.

## 0.2.1 - 2026-12-01

### Changed

- kryphocron 0.5 and kryphocron-lexicons 0.4. Building cairn-mod, with
  `cargo install` or the image, no longer needs `proto-blue-codegen`.
- The README has no status line.

## 0.2.0 - 2026-12-01

Setup in the browser, and Umbrae support. A new install is a domain in the
compose file, `docker compose up -d` and a setup wizard. One moderation
labeler now covers three layers of content (public posts, kryphocron
posts and Umbrae posts) and the team works all three from one set of
lists. Umbrae is a way to keep posts inside a membership; it is optional,
off by default, and needs a build with the `umbrae` feature.

### Added

- **First-run setup in the browser.** A new Compose install prints a
  one-time setup key in its log, and a wizard at `/setup` names the owner
  and the service, generates the keys and writes the configuration.
  Configuring by file remains for those who prefer it.
- **A published image** for amd64 and arm64,
  `ghcr.io/skydeval/cairn-mod`, which the Compose file pulls instead of
  building from source.
- **Moving from Ozone in the wizard**: a first-run option imports an
  existing Ozone install, with a dry run before anything is written.
- **A Cloudflare switch** in the wizard and under Configure → Proxy, for a
  domain behind Cloudflare's proxy.
- **Umbrae labelers**, behind the optional `umbrae` cargo feature and
  `[umbrae] enabled`: labelers with no DID document, host, key or account
  of their own, whose labels and existence reach only prism's members,
  or a chosen audience of them, through prism. Moderation and
  labels-only kinds; flags to a public labeler in place of takedowns; and
  visibility inside cairn limited to members with a role on the labeler.
- **Reports from the client.** A client such as Zenith sends reports about
  Umbrae posts to cairn directly (`tools.cairn.report.createDirectReport`,
  `getMyDirectReports`).
- **Umbrae posts read from prism** under `[prism] umbrae_posts = "read"`,
  and the `horizon.umbrae_posts` permission for reading them in the
  client.
- **Three layers for one labeler.** A moderation labeler's page has a
  Kryphocron tab and an Umbrae tab beside its Overview. Moderators pick a
  labeler, never a layer: whatever they do to a subject is carried out on
  the layer that subject belongs to.
- **Umbrae twins.** A moderation labeler can be present on the Umbrae
  layer, labeling Umbrae posts and reposts and taking reports on them
  under its own public DID. It is turned on from the labeler's Umbrae tab.
  Nothing about an Umbrae post appears on the labeler's public API or
  label stream.
- **Community labelers.** An Umbrae labeler can belong to one Umbrae
  community: its labels reach only that community's members, it takes
  reports only from them, and it can take down posts in its own community.
- **Labels written into community posts.** For a community, cairn can also
  write its labels into each post's own Umbrae, signed in as the labeler's
  account, where apps that serve the community read them. A failure there
  never holds up a label.
- **More for Umbrae labelers.** Umbrae reposts can be reported and
  labeled; the team sees an Umbrae post's text, links and media, and the
  post it quotes or reposts; and a team member can moderate on an Umbrae
  labeler from the client (`tools.cairn.moderation.getDirectPermissions`,
  `getDirectLabeler`, `getDirectSubject`, `emitDirectEvent`).
- **The `at:space/` address form** for Umbrae posts and reposts. cairn
  writes only this form and also reads the `at://…/space/…` one.
- The proxy templates keep Umbrae media paths out of access logs.
- **Verification.** One verifier account per instance. The team grants and
  revokes verifications, one at a time or in bulk, and cairn keeps an
  index of verifications other issuers have made. A built-in `verifier`
  role and the `verification.manage` permission.
- **Verification badges.** Besides the standard verification, the verifier
  can award the badges prism defines. cairn names its verifier to prism,
  so clients that read badges through prism, such as Zenith, show them.
- **Verifier setup in the UI.** Configure → Verification sets the verifier
  up, with a kept sign-in as the verifier account, and no configuration
  file change or restart.
- **A client setting.** Configure → Client chooses the app that "Open in"
  links lead to, by address and name, and whether it shows kryphocron
  posts.
- **Manual labeling.** A page that pulls up any account or post by its
  handle, DID, post link or address, to label or moderate it without a
  report.
- **One list for every layer.** Home, Reports, Queue and Work show the
  selected labeler's public, kryphocron and Umbrae reports together, each
  row marked with its layer. Kryphocron and Umbrae links in the side menu
  show one layer alone.
- **A home screen** that says what needs you: the most urgent cases, and
  lanes for your pinned queues, reports, escalations and appeals.
- **Case layouts.** Eight ways to work through cases besides the classic
  list: Focus, Inbox, Board, Media wall and Thread lens for wide screens;
  Card stack, Swipe rows and Thumb-zone case for narrow ones. Keyboard
  shortcuts, and cards you can reorder.
- **Preferences.** Each member chooses their layouts, density, start
  screen, and whether media is blurred until shown. A team can set
  defaults and hide menu items it doesn't use.
- **Media is blurred** in posts until a moderator shows it.
- **Chat moderation.** Chat messages and conversations are subjects, and
  cairn can read a reported message's context from a chat service
  (`[chat]`).
- **Age assurance.** Ozone's age-assurance events, with override and
  purge, and the `privacy.view` permission for the sensitive details.
- **CDN invalidation.** After a record takedown, cairn can purge its media
  from Bunny, CloudFront and a video service, with retries.
- **Hosting events.** Account, identity and record changes from the relay
  log become Ozone's hosting events, with no outside firehose consumer.
- **More enforcement.** Blob divert, credential revocation, takedown
  pushes to appviews (`[[enforcement.appview]]`), and extra headers for a
  PDS target.
- **`cairn import ozone`**: imports a stopped Ozone's database and
  configuration into an empty cairn.
- A start time for the inbox (`[inbox] start_at`), and
  `tools.ozone.moderation.searchRepos` and
  `tools.ozone.report.queryModeratorActivity`.

### Changed

- **Naming.** Code, configuration, stored names, wire names and docs say
  kryphocron and Umbrae throughout.
- The methods a client calls directly (`/direct/xrpc/`) accept calls from
  any origin. `[service] horizon_origins` is no longer used.
- A public labeler's `/.well-known/did.json` can be read from a browser on
  any origin. A kryphocron twin's cannot.
- `[service] horizon_url` is now only a fallback for the client setting.
- Community-only reporting accepts Zenith's OAuth client id
  (`https://atzenith.social/client-metadata.json`) by default, beside
  Horizon's.
- Appearance moved into Preferences.
- **The compose layout.** The compose file, its Caddyfile and an example
  configuration are in `cairn-mod/deploy/`. `cairn.toml` and the key
  files it names sit in one `config/` folder, mounted read-only; the key
  directory is the `cairn-keys` volume; the setup wizard writes its
  configuration to the `cairn-config` volume; and, when configuring by
  file, `CAIRN_OWNER` in `.env` names the owner on the first start.
- The image runs `cairn migrate` before every `cairn serve`.
- Accounts are shown by their handle throughout the UI.
- The documentation is reorganised into six guides.
- Built against Umbrae 0.10.6.

### Fixed

- The nginx template passes `Host` and the forwarding headers on
  WebSocket routes.

## 0.1.0 - 2026-11-14


### Added

- Ozone-compatible moderation API (`tools.ozone.*`): events, subjects,
  reports, queues, settings, sets, team, communication templates and
  scheduled actions.
- cairn's own API (`tools.cairn.*`): roles and permissions, labeler
  discovery, report reason sets, and the endpoints clients and prism use.
- Several labelers per instance, each moderation or labels-only, with
  its own DID, signing key, label definitions and published service record.
  Publishing signs in as the labeler, writes the records, and keeps no
  secret.
- Kryphocron twins of moderation labelers for kryphocron posts; every
  team member can read captured kryphocron content decoded.
- Reports: queues, claims, assignment, escalation, appeals, a reporter
  inbox, and a Resolve section that performs one or several outcomes and
  closes the reports in one submit.
- Actions: labels, takedowns, suspensions, strikes with policies and
  severity levels, thresholds, scheduled takedowns, and reversals.
- Operator-defined roles with per-permission grants and an ordered
  hierarchy.
- A relay log for tracked subjects with commit signature checks, stored
  record versions, and follow-up reads from the author's PDS.
- Link safety rules, email to account holders through their PDS, and
  statistics.
- A web UI with live editing, per-member card layouts, and an appearance
  picker.
- Integrations: clients (Reveal, profile links), Aurora Locus PDSes
  (community-only reporting, the trust link for labeler accounts), and
  prism.
- Deployment templates for Docker Compose, Caddy and nginx; backup and
  restore with replay.
