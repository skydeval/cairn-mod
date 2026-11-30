# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-11-30

Umbrae support. One moderation labeler now covers three layers of content
(public posts, kryphocron posts and Umbrae posts) and the team works all
three from one set of lists. Umbrae is a way to keep posts inside a
membership; it is optional, off by default, and needs a build with the
`umbrae` feature.

### Added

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
  writes only this form and still reads the older `at://…/space/…` one.
- **Verification.** One verifier account per instance. The team grants and
  revokes verifications, one at a time or in bulk, and cairn keeps an
  index of verifications other issuers have made. A built-in `verifier`
  role and the `verification.manage` permission.
- **Verification badges.** Besides the standard verification, the verifier
  can award the badges prism defines. cairn names its verifier to prism,
  so Horizon shows them.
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

- **Naming.** The screens, messages and docs say kryphocron and Umbrae
  throughout. What was called a private twin is a kryphocron twin, and
  what were called private and hidden posts are kryphocron posts and
  Umbrae posts. Stored and wire names are unchanged, so nothing that
  talks to cairn needs to change; the docs list them under "Names you
  will see".
- A moderation labeler's Umbrae twin is no longer listed as a labeler of
  its own. It is the labeler's Umbrae tab.
- The methods a client calls directly (`/direct/xrpc/`) accept calls from
  any origin. `[service] horizon_origins` is no longer used.
- A public labeler's `/.well-known/did.json` can be read from a browser on
  any origin. A kryphocron twin's cannot.
- `[service] horizon_url` is now only a fallback for the client setting.
- Appearance moved into Preferences.
- The image runs `cairn migrate` before every `cairn serve`.
- Accounts are shown by their handle throughout the UI.
- The documentation is reorganised into six guides.
- Built against Umbrae 0.10.6.

### Fixed

- Labeling an Umbrae post with a moderation labeler selected no longer
  answers "this subject is not labeled here".
- The proxy templates keep Umbrae media paths out of access logs.
- The nginx template passes `Host` and the forwarding headers on
  WebSocket routes.

## [0.1.0] - 2026-11-14

First public release.

### Added

- Ozone-compatible moderation API (`tools.ozone.*`): events, subjects,
  reports, queues, settings, sets, team, communication templates and
  scheduled actions.
- cairn's own API (`tools.cairn.*`): roles and permissions, labeler
  discovery, report reason sets, and the endpoints Horizon and prism use.
- Several labelers per instance, each moderation or non-moderation, with
  its own DID, signing key, label definitions and published service record.
  Publishing signs in as the labeler, writes the records, and keeps no
  secret.
- Private twins of moderation labelers for kryphocron private posts; every
  team member can read captured private content decoded.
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
- Integrations: Horizon (Reveal in Horizon, profile links), Aurora Locus
  community PDSes (community-only reporting, the trust link for labeler
  accounts), and prism.
- Private (Umbrae) labelers, behind the optional `umbrae` cargo feature and
  `[umbrae] enabled`: labelers with no DID document, host, key or account,
  whose labels and existence reach only Horizon members (hidden) or a
  chosen audience of them (super-hidden), through prism. Moderation and
  labels-only kinds; flags to a public labeler in place of takedowns;
  reports from Horizon sent to cairn directly
  (`tools.cairn.report.createDirectReport`, `getMyDirectReports`); Umbrae
  hidden posts read from prism under `[prism] hidden_posts = "read"`; the
  `horizon.hidden_posts` permission; and visibility inside cairn limited to
  members with a role on the labeler. Migration `0031_umbrae`.
- Deployment templates for Docker Compose, Caddy and nginx; backup and
  restore with replay.

[Unreleased]: https://github.com/skydeval/cairn-mod/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/skydeval/cairn-mod/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/skydeval/cairn-mod/releases/tag/v0.1.0
