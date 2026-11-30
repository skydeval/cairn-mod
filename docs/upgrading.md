# Installing and upgrading

## A fresh install

On an empty database, the person installing cairn names themselves the
first owner:

```sh
cairn migrate --owner <your DID or handle>
cairn serve
```

A handle is resolved and checked both ways; the DID is stored. On an empty
database `cairn migrate` without `--owner` applies nothing and exits 64:

```
cairn migrate: this database has no members yet; name its owner with --owner <did> (the DID of the account installing cairn)
```

A malformed DID (anything but `did:plc:` or `did:web:`), a handle that
doesn't resolve, or the `[private_labeler] did` exits 64 the same way,
before anything is applied. Nothing in the UI or the API creates a first
owner. To name or recover an owner later, use
`cairn admin member add <did> owner --instance`.

## Every upgrade

1. **Back up the database.** Once a new version has started, the only way
   back to the old one is restoring that backup.
2. **Stop `cairn serve`, then run `cairn migrate`.** It applies the new
   migrations, then builds any new indexes. Index building resumes where it
   stopped: if it fails, it names the index (exit 70), and you run it
   again.
3. **Start the new `cairn serve`.**

`cairn migrate` also does any one-time data work a version needs before
it exits, and logs when it's done. Each is resumable: if it fails, it exits
70 and the next run continues.

| Log line | What it did |
|---|---|
| `report_backfill_done` | Turned every existing report into a ticket. A ticket made this way keeps the report's time as its creation time, but its update time is the upgrade. |
| `mod_tool_backfill_done` | Filled the batch and tool columns of older events. |
| `audit_chain_relinked` | Re-linked an older single audit chain into one chain per labeler. It checks the old chain first and refuses (exit 65, nothing changed) if a link is broken. |

Two follow-ups are yours, once, when you upgrade from a version without
them:

- **Commit verification:** `cairn admin relay-proof-backfill`. See
  [Relays](relays.md#commit-verification).
- **Report statistics:** no figures exist for days before the stats
  computer first ran. Recompute the days you want. See
  [Statistics](statistics.md#filling-in-past-days).

## Upgrading to Umbrae labelers

The version with Umbrae labelers adds migration `0031_umbrae`: the tables
for Umbrae records, profile images, flags and Umbrae-post evidence, a
first-granted time on each labeler role, and the `horizon.hidden_posts`
permission. It applies in every build, with or without Umbrae support, and
needs no `cairn migrate --contract`.

The rule is restore-only: **stop, back up, migrate, start.**

1. **Stop `cairn serve`.**
2. **Back up the database.**
3. **Run `cairn migrate`.** The image's entrypoint does this itself before
   `cairn serve`.
4. **Start the new `cairn serve`.**

**Going back** means restoring the step 2 backup and running the old
binary. An older `cairn migrate` refuses a database with `0031` applied
(exit 70, "previously applied but is missing"), and so does the older
image, before it serves. **Never run an older `cairn serve` by itself
against the migrated database:** it doesn't know Umbrae labelers, and would
treat them as ordinary labelers, visible to the whole team.

**The new permission.** The migration adds `horizon.hidden_posts` to the
built-in `owner`, `admin`, `moderator` and `triage` roles, but only where
the role still holds every permission it shipped with, so a built-in you
narrowed keeps your choice. Roles you made, and built-ins you took a
permission from, don't get it: add it where you want it. A new role has it ticked by default. See
[Roles and permissions](roles-and-permissions.md#kryphocron-content).

Turning Umbrae labelers on is a separate step, any time later: see
[Labelers](labelers.md#turning-them-on).

## Upgrading to many labelers

This upgrade moves labelers from the configuration file into the database.
An existing install upgrades in place: its two labelers become the primary
labeler and its twin, with the same DIDs, keys, hosts and label sequences.
Nothing published changes, and subscribers carry on from their cursors.

1. **Back up the database.**
2. **Set `[labelers] key_dir`** (see
   [Labelers](labelers.md#the-key-directory)), so you can add labelers
   later. Optional for the upgrade itself.
3. **Stop `cairn serve`, then run `cairn migrate`.**
4. **Start the new `cairn serve`.** Its first start copies the primary pair
   from `[service]` and `[private_labeler]` into the database, with their
   keys, label definitions and report reasons, then fills in the new
   columns of existing rows, before it listens. On a large database this
   takes a while. If it's interrupted, the next start resumes it.
5. **Once it serves, run `cairn migrate --contract`** (below). Until you
   do, everything works as before, but a second moderation labeler can't
   be created.

From the first start on, the primary's report reasons and label values are
edited in the UI. `[reports] reasons_file` and `[labels] definitions_file`
are no longer read (cairn logs `labeler_config_superseded`).

The upgrade makes no owner (the start logs `no_owner_after_import`):
existing admins keep everything they had, as instance-role admins. Name an
owner with `cairn migrate --owner <did>` or
`cairn admin member add <did> owner --instance`. Before the new
`cairn serve` has started once, either accepts only an account already on
the roster.

### What stops the start

`cairn serve` exits 78, starting nothing, when:

- an index from step 3 is missing or unfinished: run `cairn migrate` again;
- `[service]` or `[private_labeler]` names a DID or host other than the one
  the database recorded: a labeler's DID can't change once used;
- the primary's signing key can't be loaded, and no newer key for it is in
  `key_dir` (with one there, it starts unable to sign instead; see
  [`cairn admin key`](admin-commands.md#labeler-keys)).

### `cairn migrate --contract`

Run it once, after step 4, while the new `cairn serve` serves. It removes
the old single-labeler uniqueness rules and validates the new foreign keys.
Each change takes a short lock (5 s at most, tried again a few times), so
it can run on a live instance.

| Exit | Meaning |
|---|---|
| 0 | Done, or already done. Running it again is safe. |
| 65 | Refused, nothing changed: the first start hasn't finished filling in the new columns, or an index from `cairn migrate` isn't ready. The message says which. |
| 70 | A database error, naming the step. What ran before stays; run it again to resume. A foreign key that fails to validate names the constraint: fix the row that breaks it and run it again. |

Labels-only labelers don't need it.

### Going back

There is no downgrade once the new version has started: restore the backup
from step 1. Before the first start you can still go back by running the
old binary, since `cairn migrate` only adds.
