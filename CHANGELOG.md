# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Umbrae twins: a moderation labeler's presence on the Umbrae layer,
  labelling Umbrae posts and reposts under the labeler's own public DID,
  set up from the labeler's Umbrae tab (migration 0038).
- One labeler, three layers: a moderation labeler's page has a Kryphocron
  and an Umbrae tab, and its Umbrae twin is no longer listed as a labeler
  of its own. With the labeler selected, anything done to an Umbrae post is
  carried out by its Umbrae twin and stored there.
- Manual labeling (`/ui/manual`): pull a subject up by a handle, DID, post
  link or address, to label or moderate it.
- Every report of the selected labeler in one place: Home, Reports, Queue
  and Work show its public, kryphocron and Umbrae reports together, each
  row marked with its layer. Kryphocron and Umbrae links under Home and
  Reports in the side menu show one layer alone.

### Changed

- Private twins are now called kryphocron twins; stored and wire names are
  unchanged. Links say `?side=kryphocron` and `/ui/labelers/<id>/kryphocron`;
  the earlier `?side=private` and `/twin` still work.
- Umbrae labelers are called Umbrae labelers, not private (Umbrae) ones.
- The screens, messages and docs say kryphocron posts and Umbrae posts,
  not private and hidden posts; the badges read `kryphocron` and `Umbrae`.
  The listing moved from `/ui/private-posts` to `/ui/kryphocron-posts`.
  Stored and wire names are unchanged.
- Switch labeler no longer offers "Show its Umbrae layer's lists": the
  lists show every layer, and a session never sits on the Umbrae twin's
  row, so Configure, Queues and Templates always belong to the labeler.
- Labeling an Umbrae post with a moderation labeler selected no longer
  answers "this subject is not labeled here".
- A public labeler's `/.well-known/did.json` carries
  `Access-Control-Allow-Origin: *`; a kryphocron twin's does not.
- Built against Umbrae 0.10.6.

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

[Unreleased]: https://github.com/skydeval/cairn-mod/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/skydeval/cairn-mod/releases/tag/v0.1.0
