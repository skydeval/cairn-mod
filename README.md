# cairn

cairn is a moderation service for ATProto communities. One cairn instance
runs a community's labelers, takes the reports sent to them, and gives the
moderation team a web UI to act on them. It moderates public content,
kryphocron posts and Umbrae posts with one team and one set of tools.

Status: 0.2, early. It runs a live service, but expect rough edges.

## Who it's for

cairn is for a community that runs its own corner of the ATProto network:
its own PDS, the [prism](docs/integrations.md#prism) appview, and a client
such as Horizon. It suits a community that:

- wants its own moderation team and rules, not only a shared public
  labeler;
- has content that isn't public, which a public labeler can't see or
  label without giving it away;
- already uses Ozone, or tools built for Ozone, and wants them to keep
  working.

cairn needs a prism to run: prism tells it who the community's members
are and enforces its labels. It can't be used without one.

## What it does

**Labelers.** A labeler is an ATProto service that publishes labels, the
signed statements apps use to warn about, blur or hide content. One cairn
runs several: full moderation labelers and plain labels-only ones, each
with its own DID, key and label definitions.

**Three layers.** A community's content can sit on three layers: public
posts; kryphocron posts, which only their audience can read; and Umbrae
posts, which only a group's members can read. One moderation labeler
covers all three. Moderators pick a labeler and act on whatever is in
front of them; cairn delivers each label only to those allowed to see the
content it is about. Umbrae is optional and off by default.

**Reports and actions.** Reports become tickets in queues. Moderators
claim, comment, escalate, label, take down, suspend and reverse; apply
strikes and policies; schedule takedowns; act on many subjects at once;
and email account holders. Reporters and authors see outcomes in an inbox
and can appeal.

**A UI for the work.** A home screen that says what needs you, nine case
layouts for wide and narrow screens, keyboard shortcuts, and settings each
member keeps for themselves.

**Evidence.** cairn keeps its own signature-checked copies of reported
records and follows relays for the subjects it tracks, so the team sees
what was actually posted, even after an edit or a delete.

**Roles.** Roles are yours to define, each a set of permissions, ranked,
and granted per labeler.

**Verification.** One verifier account per instance, with badges, granted
and revoked by the team.

**Ozone-compatible.** Each moderation labeler serves Ozone's moderation
API, so the stock Ozone UI and Ozone-aware tools work against it. cairn
can also import an existing Ozone database.

## Quick start

You need Docker with Compose, two hostnames pointing at the machine (one
for the labeler, one for its kryphocron twin) with ports 80 and 443 free,
and the DID of the prism you will run beside. The compose file in
[`cairn-mod/deploy/`](cairn-mod/deploy) builds cairn and runs it with
Postgres and Caddy.

```sh
cd cairn-mod/deploy

# 1. The configuration folder and three keys: 64 hex characters each,
#    readable only by the container's user.
mkdir config
openssl rand -hex 32 > config/label.key
openssl rand -hex 32 > config/private-label.key
openssl rand -hex 32 > config/oauth.key
chmod 600 config/*.key && sudo chown 1000:1000 config/*.key

# 2. The configuration: set the two DIDs and hosts, and prism's DID.
cp cairn.example.toml config/cairn.toml

# 3. The two hosts, a database password, and your handle as the owner.
cp .env.example .env

# 4. Start. The first run builds the image.
docker compose up -d
```

Edit `config/cairn.toml` and `.env` before step 4. Then sign in at
`https://cairn.example.com/ui/` (your labeler's host) with the account you
named as owner. `[private_labeler]` in the configuration is the kryphocron
twin; the name is historical.

[Running cairn](docs/running.md#install-with-docker-compose) explains each
step and what to do next.

## Documentation

Read them in this order the first time.

| | For | Covers |
|---|---|---|
| [Running cairn](docs/running.md) | the operator | installing, the proxy, every configuration key, upgrading, backups, monitoring, relays, CDN invalidation, the command line |
| [Labelers](docs/labelers.md) | whoever sets labelers up | what a labeler is, the three layers, adding and publishing one, kryphocron twins, Umbrae twins, Umbrae and community labelers, audiences |
| [Integrations](docs/integrations.md) | the operator, and developers of neighbouring services | clients (Horizon, Zenith, Bluesky-compatible), prism, Aurora Locus and other PDSes, link services, the Ozone-compatible API, cairn's own methods |
| [Moderating](docs/moderating.md) | the team | the screens, reports and case layouts, actions, strikes, email, appeals, roles and permissions, verification and badges, link safety, statistics |
| [Restoring the database](docs/restoring.md) | the operator, on a bad day | the restore runbook |
| [Architecture](docs/architecture.md) | contributors | how it's built, the trust model, the source layout, building and testing |

Changes are in the [changelog](CHANGELOG.md).

## Development

The crate is in [`cairn-mod/`](cairn-mod). See
[Architecture](docs/architecture.md#building-and-testing) for how to build
and test it.

## License

MIT or Apache-2.0, at your option ([LICENSE-MIT](LICENSE-MIT),
[LICENSE-APACHE](LICENSE-APACHE)).

Bundled third-party files keep their own licenses: the fonts in
`cairn-mod/static/fonts/` (SIL OFL 1.1, license files alongside) and htmx
(0BSD). The stylesheet is derived from Aurora Locus's admin stylesheet
(MIT or Apache-2.0).
