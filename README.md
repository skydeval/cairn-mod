# cairn-mod

[![crates.io](https://img.shields.io/crates/v/cairn-mod.svg)](https://crates.io/crates/cairn-mod)
[![image](https://github.com/skydeval/cairn-mod/actions/workflows/image.yml/badge.svg)](https://github.com/skydeval/cairn-mod/pkgs/container/cairn-mod)
[![license](https://img.shields.io/crates/l/cairn-mod.svg)](#license)
[![MSRV](https://img.shields.io/badge/MSRV-1.90-blue.svg)](https://blog.rust-lang.org/)

cairn-mod is a moderation platform for the AT Protocol, written in Rust.
One instance runs as many labelers as you need, takes the reports sent to
them, and gives your team a fast web UI to work through them: for a small
community with two moderators, or a network with a full trust and safety
team.

It labels and moderates on three layers with one team and one set of tools:

- **Public**: ordinary ATProto records, labeled the standard way.
- **Kryphocron**: posts only their audience can read.
- **Umbrae**: posts only a group's or community's members can read.

A label on a kryphocron or Umbrae post reaches only the people allowed to
see that post. Nothing about it appears on a public label stream.

## Why cairn-mod

**Many labelers, one instance.** Run several moderation labelers and any
number of plain labels-only labelers side by side: a primary labeler for
the whole network, a regional one, a community's own, a topical tagger.
Each has its own DID, signing key, label definitions and team, and you
create, publish and retire them from the UI. Other moderation services run
one labeler per install; cairn-mod is built around running many.

**One labeler, three layers.** A moderation labeler is the same labeler on
public, kryphocron and Umbrae content. Moderators act on whatever is in
front of them, and cairn-mod routes each label to the right place.

**Built for the daily work.** Reports become cases in queues. Moderators
claim, comment, escalate, label, take down, suspend and reverse; apply
strikes and policies; schedule actions; work many subjects at once; and
write to account holders. Nine case layouts cover wide and narrow screens,
and every list follows the one each member picks, with keyboard shortcuts
and per-member preferences. Reporters and authors
see outcomes and can appeal.

**Evidence that holds up.** cairn-mod keeps signature-checked copies of
reported records and follows relays for the subjects it tracks, so the team
sees what was actually posted, even after an edit or a delete. Every
moderation action lands in a hash-chained audit log.

**Your roles, your rules.** Define roles as sets of permissions, rank them,
and grant them per labeler. Built-in roles cover the common cases.

**Verification and badges.** Grant and revoke verification from the UI,
with the badges your appview defines.

**Community labelers.** A community can have its own Umbrae labeler, with
labels written into the community's own posts and seen only by its members.

**Rust, one binary, Postgres.** No runtime to manage beyond the database.
Server-rendered UI with no build step. Runs comfortably on a small VPS and
has room to grow.

**Speaks the Ozone API.** Each moderation labeler also serves Ozone's
moderation API, so tools written for Ozone work against it, and an existing
Ozone database can be imported.

## Quick start

You need a machine with Docker and Compose, and a domain pointing at it
with ports 80 and 443 free.

1. Set your domain at the top of
   [`cairn-mod/deploy/docker-compose.yml`](cairn-mod/deploy/docker-compose.yml),
   in place of `cairn.example.com`.
2. Start it:

   ```sh
   cd cairn-mod/deploy
   docker compose up -d
   ```

3. Get the setup key:

   ```sh
   docker compose logs cairn
   ```

4. Open `https://your-domain/setup`, enter the key, and follow the wizard.
   It asks who the owner is and what to call the service; everything else
   is optional and can be set later. cairn-mod generates its own keys.
   Behind Cloudflare's proxy? Tick the wizard's Cloudflare box.

Then sign in at `https://your-domain/ui/login` with the owner's account and
add your first labeler. [Running cairn-mod](docs/running.md) covers
everything after that, and configuring by file for those who prefer it.

## Works with

- **Clients.** [Zenith Social](https://atzenith.social) is the client
  cairn-mod is built alongside. It shows labels on all three layers and
  reports to cairn-mod directly. Team members moderate from a post's or
  account's menu, with whatever their cairn role allows, and with
  **Reveal (Moderation)** they see past blocks in the client itself, so
  moderating never needs a second account or another site. Any
  Bluesky-compatible client works for public labels. You choose the client
  your team's "open in" links use.
- **Appview.** The [horizon-prism-rs appview](docs/integrations.md#prism) serves kryphocron and
  Umbrae content and enforces their labels; those two layers need it.
  Public moderation works without it.
- **PDS.** Any PDS for public content. [Aurora Locus](docs/integrations.md)
  can host and manage labeler accounts for a cairn-mod instance.

## Documentation

| | For | Covers |
|---|---|---|
| [Running cairn-mod](docs/running.md) | the operator | installing, configuration, upgrading, backups, monitoring, relays, the command line |
| [Labelers](docs/labelers.md) | whoever sets labelers up | the three layers, adding and publishing a labeler, kryphocron and Umbrae twins, community labelers, audiences |
| [Moderating](docs/moderating.md) | the team | the screens, reports and case layouts, actions, strikes, appeals, roles and permissions, verification, statistics |
| [Integrations](docs/integrations.md) | operators and developers | clients, prism, PDSes, the Ozone-compatible API, cairn-mod's own methods |
| [Restoring the database](docs/restoring.md) | the operator, on a bad day | the restore runbook |
| [Architecture](docs/architecture.md) | contributors | how it's built, the trust model, building and testing |

Changes are in the [changelog](CHANGELOG.md).

## How it's built

cairn-mod is designed, directed and maintained by skydeval, with AI
coding agents writing most of the code. Its tests run against a real
Postgres, with a database for each test; see
[Architecture](docs/architecture.md#building-and-testing).

## License

MIT or Apache-2.0, at your option ([LICENSE-MIT](LICENSE-MIT),
[LICENSE-APACHE](LICENSE-APACHE)).

Bundled third-party files keep their own licenses: the fonts in
`cairn-mod/static/fonts/` (SIL OFL 1.1, license files alongside) and htmx
(0BSD). The stylesheet is derived from Aurora Locus's admin stylesheet
(MIT or Apache-2.0).
