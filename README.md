# cairn

A moderation service for ATProto. One cairn instance runs a team's
labelers, takes their reports, and gives the team a web UI to act on them.
Its moderation API is compatible with Ozone, so existing tools keep working.

- **Several labelers per instance.** Moderation labelers and plain
  (non-moderation) labelers side by side, each with its own DID, key and
  label definitions.
- **Reports and actions.** Queues, claims, labels, takedowns, suspensions,
  strikes and policies, scheduled actions, appeals, and a reporter inbox.
- **Roles.** Operator-defined roles with per-permission grants.
- **Private posts.** Moderation labelers can have a kryphocron twin for
  kryphocron private content; the team reads it decoded.
- **Umbrae labelers.** Optionally, labelers with no public presence at all,
  whose labels only Horizon's members (or a chosen audience of them) see,
  and moderation of Umbrae hidden posts. Off by default; it needs a build
  with the `umbrae` feature.
- **Evidence.** cairn follows relays for the subjects it tracks and keeps
  signature-checked versions of reported records, so the team sees what
  was actually posted, even after an edit or delete.
- **Integrations.** Horizon, Aurora Locus community PDSes, prism, and
  Umbrae.

Status: 0.1, early. It runs a live service, but expect rough edges.

## Run it

cairn needs Postgres 14+ and a reverse proxy in front. The compose file in
[`cairn-mod/deploy/`](cairn-mod/deploy) runs cairn, Postgres and Caddy:

```sh
cd cairn-mod/deploy
# put cairn.toml and the key files here, and set the domains in .env
docker compose run --rm cairn migrate --owner <your DID or handle>
docker compose up -d
```

See [docs/](docs/README.md) for configuration, labelers, upgrades and
backups.

## Development

The crate is in [`cairn-mod/`](cairn-mod). Tests need a scratch Postgres
(`max_connections=400`) named by `DATABASE_URL`, and the skewed-clock tests
need `CAIRN_FAKETIME_LIB` pointing at `libfaketimeMT.so.1`:

```sh
cd cairn-mod
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## License

MIT or Apache-2.0, at your option ([LICENSE-MIT](LICENSE-MIT),
[LICENSE-APACHE](LICENSE-APACHE)).

Bundled third-party files keep their own licenses: the fonts in
`cairn-mod/static/fonts/` (SIL OFL 1.1, license files alongside) and htmx
(0BSD). The stylesheet is derived from Aurora Locus's admin stylesheet
(MIT or Apache-2.0).
