# Commands

Every command reads the configuration file given with `--config` (default
`/etc/cairn/cairn.toml`).

| Command | What it does |
|---|---|
| `cairn serve [--listen <addr>]` | Runs the service (default `0.0.0.0:8080`). Exactly one per database. |
| `cairn migrate [--owner <did\|handle>]` | Applies the migrations and builds their indexes. Run it before the first start and after every update. `--owner` names the first owner on an empty database. See [Installing and upgrading](upgrading.md). |
| `cairn migrate --contract` | Once, after upgrading to many labelers. |
| `cairn publish-service-record` | Publishes a labeler's records (the UI's Publish screen does it too). See [Labelers](labelers.md#publishing). |
| `cairn import ozone …` | Reads a stopped Ozone's database for an import into an empty cairn database. See [below](#cairn-import-ozone). |
| `cairn admin …` | The operator commands below. |

## `cairn import ozone`

```
cairn import ozone --env-file <path> --owner <did|handle> --prism-did <did>
                   [--config <path>] [--config-dir <dir>] [--key-dir <dir>]
                   [--source-db <url>] [--source-schema <name>]
                   [--rebase <from>=<to>]... [--public-url <https url>]
                   [--private-host <host>]
                   [--pds-url <https url> --repo-key <did:key>] [--handle <handle>]
                   [--allow-newer] [--quiet-window <secs>] [--dry-run]
```

Run it on the host, as the user `cairn serve` runs as (the files it writes
must be owned by that user), with every Ozone process stopped. The target is
the database the variable `[database] url_env` names (default
`CAIRN_DATABASE_URL`); it must be a database of its own, and empty. The
source is `--source-db`, else the env file's `OZONE_DB_POSTGRES_URL`, in
`--source-schema`, else `OZONE_DB_POSTGRES_SCHEMA`, else `public`.

`--rebase` rewrites a container host (`postgres=127.0.0.1:5432`) or a URL
prefix (`http://pds:3000=https://pds.example.com`) in every env value but
`OZONE_PDS_HEADERS`. Every URL cairn calls must be https afterwards: put TLS
in front of a service Ozone called over plain http.

**Identity and configuration.** With no file at `--config`, the import
writes one from the env: the labeler keeps Ozone's DID and key (written to
`label.key` in `--config-dir`, default the config's directory), gets a
kryphocron twin at `--private-host` (default the public host with `-private`
before its first dot) with a new key, and each feature Ozone had (its PDS
target and headers, AppView push, chat, blob divert, verifier, CDN and video
invalidation) is written with its secrets in files of mode 0600. A feature
Ozone did not have complete is written commented out, with the reason.
Every variable not carried is listed in the file with why. The file is
loaded with cairn's own loader before anything is written, so a value cairn
refuses stops the import (exit 65) naming the variable. With an existing
`--config`, the import loads it, checks its `[service]` against the env,
writes nothing to it, and writes a key only where a `signing_key_path` has
no file (the twin's only when cairn serves its document).

A `did:web` labeler whose document cairn will serve has its document
fetched and kept as it is; when nothing serves it, it is built as Ozone
served it, and `--pds-url`, `--repo-key` and `--handle` give the account's
values it lacks (an existing config's `[service] pds_url` and `repo_key` do
too). Values that differ from a fetched document's refuse the import.

The files are written under a marker, `.cairn-import-files` in the config
directory, that lists each one. A run that fails removes exactly the files
it made; a run that crashed leaves the marker, and the next run removes the
files it lists that are still the crashed run's own before it reads
`--config`.

This version has no data transaction yet. It takes the instance lock (so no
`cairn serve` may run on the target), checks that the target is not the
source and is empty, reads the source's schema version, then locks every
source table in `SHARE` mode, which no write can pass, and watches the
source for at least `--quiet-window` seconds (default 75, at least 65).
Anything that tries to write the source, or any other session connected to
it, stops the import, and the source is left exactly as it was. With
`--dry-run` it exits 0 after printing what it read and would write;
without, it writes the files, removes them again, says that nothing was
committed and exits 70.

The source role needs `USAGE` on the schema, `SELECT` on its tables and
`label_id_seq`, and the right to lock them in `SHARE` mode: `MAINTAIN` on
PostgreSQL 17 and later, else `UPDATE`. Ozone's own role has all of these.
Granting it `pg_read_all_stats` lets the watch see every session.

Exit codes: 0 done; 64 a bad argument (an `--owner` that does not exist or
is the twin, an `OZONE_SIGNING_KEY_HEX` that is not a key, `--pds-url`
without `--repo-key`); 65 refused (it says why: the target not empty or the
source, the source live, a standby, a newer Ozone without `--allow-newer`,
missing grants, a `SQL_ASCII` source holding text that is not UTF-8, an env
or config cairn's loader refuses, a DID document that does not match, a
file already at a path it would create, a twin that cannot be cairn's);
69 the source, the target or a DID resolution unreachable; 70 a target
database error, or the instance lock lost.

## `cairn admin`

Operator commands. They run on the host, against the configured database,
with no sign-in, and ignore the role hierarchy. Moderation itself
(takedowns, labels, reversals) is done by the team through the UI or the
Ozone API, never with these.

Exit codes: 0 on success, 64 for a bad argument (an invalid DID, role,
subject or reason), 65 when the command refuses (it says why), 69 when a
service it needs is unreachable, 70 for a database error. Every DID
argument also takes a handle, resolved and checked both ways.

### Everyday

**`cairn admin status`**: the effective mode, the restore holds, outbox rows
frozen by a restore, and the authors still using a renamed target's old URL.
During a restore it also shows prism's label subscriptions.

**`cairn admin member add <did> <role> [--instance | --labeler <slug>]`**:
gives a member a role, adding them to the roster if needed, and re-enables
them: on the primary by default, on `--labeler <slug>`, or as their
instance role. The role is any role's name. `member add <did> owner
--instance` names or recovers an owner.

**`cairn admin member remove-role <did> [--instance | --labeler <slug>]`**:
removes a member's role on the primary, on a labeler, or their instance
role.

**`cairn admin member disable <did>`** / **`enable <did>`**: disables a
member everywhere, or clears that. The last enabled owner can never lose
`owner` or be disabled (exit 65). Each member change is recorded in the
audit chain.

**`cairn admin labels <did|at-uri>`**: a subject's current labels, read from
the database: which labeler holds them, then one line per value with its
state (`active`, `negated` or `expired`), creation time and expiry,
kryphocron labels included. Use it instead of a twin's `queryLabels`, which
answers prism only.

**`cairn admin retry <row>`** / **`cairn admin retry --target <did>`**:
retries an outbox row that went `dead` or `reconcile_failed`, or every
failed row of one target. It refuses a row frozen by a restore (use
`unfreeze`). Within 7 days of `cairn admin restored`, it also refuses a row
that would lift a takedown unless you pass `--force`; pass it only when the
restore runbook confirmed that reversal is intended.

**`cairn admin cdn retry <id>`** / **`cairn admin cdn retry --failed`**:
requeues a CDN or video invalidation that ended `failed`, or every failed
one. Its paths are recomputed from the current `[cdn]` templates and
endpoint, so a corrected template reaches it; a CloudFront invalidation
whose paths changed gets a new `CallerReference`. Its attempts start again,
and the running server sends it within seconds. Exit 65 for an id that is
missing or not failed. See [CDN invalidation](cdn-invalidation.md).

**`cairn admin reindex-note resolve <id> --reason "<text>"`**: resolves a
re-index note by hand, recorded as resolved by the operator with your
reason and logged as `reindex_note_resolved`. See
[Integrations](integrations.md#re-index-checks).

**`cairn admin audit verify`**: recomputes every labeler's audit chain,
prints each, and lists every broken link with its labeler. Exits 0 when
every chain is intact, 1 when a link is broken.

**`cairn admin relay-proof-backfill`**: once, after upgrading from a version
without commit verification. For each relay version stored before
verification that is still its record's current version, it reads the
author's PDS and, if the signed repo holds it, marks it verified. See
[Relays](relays.md#commit-verification).

**`cairn admin locus-key`**: prints the Locus trust-link key's `did:key`
and the `aurora-locus cairn set-key …` line for the Locus admin. It creates
the key in `key_dir` as `locus.key` if it's missing. See
[Integrations](integrations.md#the-locus-trust-link).

### Labeler keys

`cairn admin key` works on `[labelers] key_dir` and the keys the database
records. Exit 65 when it refuses, 64 for a DID no identity has, 70 for a
database error.

**`cairn admin key list [--identity <did>]`**: every identity's keys and
states; whether it can sign and why not; key files the database doesn't
know ("a newer key exists"); keys left half-generated by a crash; and lost
identities, whose sidecars name a DID this database doesn't know. A lost
identity's host answers 404 to everything.

**`cairn admin key adopt <did> <file> [--yes]`**: makes a key file in
`key_dir` the identity's active key, after a database restore or for an
identity with no active key. Any other active key is retired. It asks for
`--yes` when the sidecar doesn't record that file as the last active key.
An identity stops signing (`503 LabelerKeyMismatch`) while a newer key file
for it sits in `key_dir`, until you adopt or dismiss it.

**`cairn admin key dismiss <did> <file>`**: records a key file as dismissed,
so it no longer stops the identity from signing. The file is kept.

**`cairn admin key forget <did>`**: acknowledges a lost identity, so the
status header stops naming it. Its host keeps answering 404. Delete its
sidecar and key files only once its host is gone from DNS and the proxy.

### Labelers

**`cairn admin labeler probe <did>`**: asks prism now whether it accepts
this identity, signed with the identity's key. `cairn serve` asks hourly.
Exit 0 confirmed, 65 refused by prism, 69 prism unreachable or the key not
available here.

**`cairn admin labeler delete <did|handle|slug> [--yes]`**: deletes a
labeler for good, as the UI's Delete does: every row of it, its key files
and sidecars. Its DIDs and hosts become free, and a running `cairn serve`
stops serving its DID documents at once. Its trust-link accounts are
queued for deletion at Locus; any other account stays, and the command
says which. Without `--yes` it prints what it would delete and exits 65.
Refused (65) for the primary, an active labeler (disable it first), one
with a record still published, or one with takedowns in force. An Umbrae
labeler has no DID or handle: name it by its slug.

**`cairn admin labeler account <did|handle|slug> --pds-url <https url>
--repo-key <did:key> [--handle <handle>]`**: sets a labeler's public
account: the PDS its repo is on, the repo's `#atproto` key and, optionally,
its handle. A `did:web` document cairn serves names them as `#atproto_pds`,
`#atproto` and `alsoKnownAs`, and `publish-service-record` writes to that
PDS. It works on an active labeler, and a running `cairn serve` serves the
change at once. Each change is recorded in the audit chain. Exit 64 for a
bad argument or no such labeler, 65 when refused.

### Restoring the database

Used only in the [restore runbook](restore.md), in this order:

| Step | Command | What it does |
|---|---|---|
| 0, 1 | `cairn admin safelink-extract --out <file>` | Writes the database's link-safety log, head and restore epoch as JSON (mode `0600`). |
| 3 | `cairn admin restored [--again]` | Before `cairn serve` starts on the restored database: holds label writes, the timed reverser and the scheduler; starts a new restore epoch and its 7-day window; marks applied outbox rows for reconciling and freezes unconfirmed reversals. Refuses if a restore hold is already set, unless `--again`. |
| 5 | `cairn admin release-labels` | Releases the label hold once prism shows its replay. The timed reverser stays held. |
| 6 | `cairn admin restore-replay --records <file> --export <file> --moderator <did> --password-file <file> [--moderator-pds <url>] [--link-safety <file>] [--refresh-stats-from <date>] [--dry-run]` | Replays what was done after the backup, as a moderator over admin XRPC. Runs only between steps 5 and 8. |
| 7 | `cairn admin unfreeze <row>` | Releases a frozen outbox row so its push runs; a record row also releases its blob rows. |
| 8 | `cairn admin restore-done` | Releases the timed reverser and the scheduler. Refuses while labels are held; does nothing when no hold is set. |
| 9 | `cairn admin retry …` | As above. |
