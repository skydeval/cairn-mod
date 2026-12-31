# Restoring the database

This page is for the operator who has to restore cairn-mod's database
(cairn for short, as its command is named) from a backup. It is a runbook: read it once now, so you know what to keep (see
[Backups](running.md#backups)), and follow it step by step on the day.

You don't need it for anything else. Upgrades, restarts and moving hosts
with the current database are covered in [Running cairn-mod](running.md).

The commands it uses, in order:

| Step | Command | What it does |
|---|---|---|
| 3 | `cairn admin restored [--again]` | Run on the restored database before `cairn serve` starts. Holds label writes, the timed reverser and the scheduler, and opens the 7-day restore window. |
| 3a | `cairn admin key list`, `key adopt`, `key dismiss`, `key forget` | Settles the labeler keys. |
| 5 | `cairn admin release-labels` | Releases the label hold once prism shows its replay. |
| 6 | `cairn admin restore-replay …` | Replays what was done after the backup, as a moderator. |
| 7 | `cairn admin unfreeze <row>` | Releases a frozen push so it runs. |
| 8 | `cairn admin restore-done` | Releases the timed reverser and the scheduler. |
| 9 | `cairn admin retry …` | Retries failed pushes. |
| link services | `cairn admin safelink-extract --out <file>` | Writes the link-safety history as JSON (mode `0600`, also over an existing file). |

Some words used below: the **outbox** is cairn's list of takedowns and
reversals to push to PDS targets, one **row** per push; the **timed
reverser** is the worker that ends suspensions and timed labels; a
**label head** is the highest sequence number in one labeler identity's
label stream.

## Why a restore needs a runbook

prism has already applied every label cairn issued after the backup. When
cairn comes back with an older label history, prism replays cairn's labels
from the start: takedowns made after the backup are lifted at prism,
reversals made after it are undone, and other labels are dropped or come
back, until you replay them. PDS targets, scheduled takedowns, strikes
and link services all need the same care. The steps below handle each.

Two steps can only be done at one moment: step 2 while `cairn serve` is
stopped, and step 6 within 7 days of step 3.

**You need:** the backup; the team's records; and prism's operator, for
step 2. If a link service follows cairn's rules, also follow
[Link services](#link-services): its step 0 runs before step 3 below, its
steps 1–3 beside steps 1–2, and its steps 4–7 once cairn serves again.

## The steps

Everything below applies to every labeler identity: each has its own label
sequence, and `cairn admin restored` holds them all.

### 1. Stop `cairn serve` and read the backup's label heads

For each labeler identity, the highest label `seq` the backup holds (0 for
one with no labels). Read them from the backup itself, for example by
restoring it to a scratch database.

### 2. Before starting `cairn serve`: get prism's export

Ask prism's operator, for each identity, for prism's verified rows of that
identity's labels with a sequence above its head, and prism's stored cursor
for it.

This is the only time those rows can be read: prism deletes them when its
replay reaches the end of the stream, which starts as soon as cairn runs
again. Labels beyond prism's cursor never reached prism and aren't in the
export. The export shows each label's final state, but not when a takedown
was meant to end; that comes from the team's records.

### 3. Restore the database and run `cairn admin restored`

Restore the database, then run `cairn admin restored` against it with the
configuration `cairn serve` will use. It:

- holds every label write (cairn answers `503 LabelsHeldAfterRestore`), the
  timed reverser and the scheduler;
- starts a new restore epoch, which opens the **7-day restore window**, and
  records the configured PDS targets;
- marks every outbox row that should be applied for reconciling, and
  freezes every row whose reversal wasn't confirmed.

It refuses if the restored database already carries a restore hold (a
backup taken during an earlier restore, or a second restore of one). Then
pass `--again`, reuse the **first** export from step 2 (prism has deleted
those rows since), and redo step 6 for everything in it.

### 3a. Check the labeler keys

Keep the current `key_dir`. Run `cairn admin key list`:

- **A key file newer than the database knows** keeps that identity from
  signing (`503 LabelerKeyMismatch`) until you decide. If it's the key the
  identity's published DID document names, `cairn admin key adopt <did>
  <file>`; otherwise `cairn admin key dismiss <did> <file>`.
- **A lost identity** (a labeler created after the backup) is listed from
  its sidecar. Its host answers 404 to everything, and setup refuses its
  DID and host. Acknowledge it with `cairn admin key forget <did>`.

### 4. Start `cairn serve` and watch prism reconnect

Watch `cairn admin status` (or the status header) for prism's
`subscribeLabels` connections. Each should ask for a cursor above cairn's
head for that identity and be answered `FutureCursor`.

### 5. Release the label hold

Run `cairn admin release-labels` once prism's Labels card shows its replay
for every identity, or once prism's cursor for each is at or below cairn's
head. Not before: a label written earlier could reuse a sequence number
prism has already passed. The timed reverser stays held.

### 6. Replay what came after the backup, at once

Do this straight away, within the 7-day window, by hand as below or with
[`cairn admin restore-replay`](#the-scripted-replay). The rules are the
same.

**Build the list.** Every subject acted on after the backup, with its
**final** state:

- whether it's taken down and, if so, when that was meant to end (a time,
  or permanent). A takedown whose end no record gives is treated as
  permanent, and the team confirms it;
- each other label value on it, present or not, with its expiry.

An end or expiry that has **already passed** counts as reversed or absent.
Durations are whole hours, rounded up; under an hour is issued as 1 h.

**Compare with now, not with the backup:** `queryStatuses`, and current
labels from `cairn admin labels <subject>`, the subject screen or the
`labels` in the Ozone views. Never a twin host's `queryLabels`, which
answers prism only.

**Replay by final state, never event by event,** in three passes in this
order (takedowns, reversals, ends), then the other labels.

**Takedowns.** Take down every subject whose final state is taken down and
whose current status isn't, with the **remaining** duration (none if
permanent). Two cases differ:

- On a configured PDS target, an **account** whose export holds an active
  `!takedown` row on its DID (or whose prism takedown state is `restoring`
  or `abandoned`) is always taken down **without** a duration: prism has
  removed it, and only a later `!takedown` reversal makes prism fetch it
  again. If its intended end is a time, handle it as in the exception
  under "Ends".
- Also take down every subject on a configured target whose final state is
  reversed, whose takedown was made after the backup, and whose current
  status isn't taken down. This writes the row its reversal will push in
  the next pass. For an account: with an active `!takedown` row on its DID
  in the export, without a duration; otherwise with one (1 h, a `!suspend`
  that prism only hides). If prism's operator can give prism's own
  takedown state for the DID, that decides instead: `restoring` or
  `abandoned` means without, no row means with.

A re-issued takedown covers only the blobs of versions cairn holds, and its
capture usually fails (prism has no copy and the PDS refuses), so a blob
only an uncaptured version names isn't covered again.

**Reversals.** Reverse every subject whose final state is reversed and whose
current status reads taken down. Never reverse in this pass a subject whose
final state is taken down.

**Ends.** For a subject whose final state is taken down but whose current
takedown has a different end, reverse it and take it down again at once
with the remaining duration (or none). It's briefly lifted in between and
the author gets two notifications; that's the cost of getting the end
right.

**Exception: an account on a configured target whose current takedown is
permanent (`!takedown`) but whose intended end is a time.** Don't reverse
it: prism's re-fetch would meet the new takedown's push, prism would give
the account up after 24 hours, and the suspension's later end wouldn't make
prism fetch it again. Leave it permanent, note the intended end in a sticky
comment, and reverse it by hand at that time. This applies to any
permanent-to-timed change of an account on a configured target, in or out
of a restore. Likewise, an account whose current status is a timed
suspension but whose export holds an active `!takedown` row is reversed and
taken down again **without** a duration, with the same by-hand end.

**Other labels.** For each subject and value whose final state differs
from its current labels, emit the label event that brings it there, with
the remaining expiry. `!takedown` and `!suspend` belong to the passes
above.

**The suspension's start.** An account suspension re-issued in the ends
pass is sent with its original start, `modTool: {"name": "cairn-ui",
"meta": {"suspensionStart": "<RFC 3339>"}}`, so a later strike reduction
measures time served from that start.

**Email.** Never re-send an email made after the backup: its event is lost,
but the account has the email. Message templates aren't in the audit chain;
re-create any changed after the backup from the team's records.

### 7. Settle the frozen rows

`cairn admin status` and the Outbox screen list them. A row whose takedown
you re-issued in step 6 at the same target is already released.

- If the reversal a frozen row carries was intended, run
  `cairn admin unfreeze <row>`. A record row also releases its blob rows.
- A re-issued takedown whose author has moved PDS writes no row at the old
  one, so the old row stays frozen until you release it. Releasing it
  pushes the old reversal there; leave it frozen if the takedown at the old
  PDS should stand.

### 7a. Re-attach strikes made after the backup

Strikes are lost with their events, and the state replay can't carry them.

1. From the team's records, list per account the strike events made after
   the backup: counts, expiries, severity and policies.
2. Attach them only to a takedown or reversal you re-issue as a **new**
   action in step 6. One event carries one `strikeExpiresAt`, so strikes
   with different expiries need one event each.
3. Never attach strikes to the re-takedown of a takedown already in the
   backup: its strikes are already counted.
4. Write down what couldn't be re-attached. Those strikes are lost from the
   account's totals and standing.

### 7b. Settle the scheduled takedowns

The scheduler is held until step 8. The restored schedules are as they
were at the backup, including ones the team cancelled, or that fired or
failed, after it.

1. List what's pending: the Scheduled screen with only `pending` checked,
   or `listScheduledActions {statuses: ["pending"]}`.
2. Cancel each whose schedule was cancelled, fired or failed after the
   backup, with a comment naming the restore. A takedown that fired after
   the backup is already settled by step 6. Cancelling also reopens the
   reports a schedule had closed, even when its takedown did fire, so expect
   some of them back for review.
3. Re-schedule each made after the backup and still pending at the
   restore, with its original time or window. A time already passed fires
   on the first tick after `restore-done`. It closes no reports unless you
   send `reportAction` with it; the replay script doesn't.

Both work during the hold. A re-scheduled row's creator is whoever
re-schedules it, so the fire's protected-tag check and attribution follow
them; cancelling a row that had fired or failed after the backup writes a
cancel event the lost history didn't have. Both are accepted costs.

### 8. Release the timed reverser and the scheduler

Run `cairn admin restore-done`. On the next tick, suspensions now due are
reversed, expired mutes lifted, and every scheduled takedown now due fires.

### 9. Retry failed pushes

Retry each `dead` or `reconcile_failed` row on the Outbox screen with
`cairn admin retry` once its PDS answers. `retry` refuses a frozen row
(use `unfreeze`). Within the 7-day restore window it also refuses a row
that would lift a takedown unless you pass `--force`; pass it only when
step 6 confirmed that reversal is intended.

### Afterwards: statistics (optional)

Report statistics computed after the backup are gone. cairn redoes today
and yesterday itself; the days between keep the backup's figures or none.
Once new reports are becoming tickets again (`stats_finalization_waiting`
is no longer logged), recompute from the backup's date to yesterday on the
Analytics screen, or let `cairn admin restore-replay --refresh-stats-from`
do it. See [Moderating](moderating.md#statistics).

## The scripted replay

`cairn admin restore-replay` does step 6, with steps 7a and 7b, the
optional statistics refresh and the link-services step 5. It acts as a
moderator: every event goes to cairn's admin XRPC (`emitEvent`,
`scheduleAction`, `cancelScheduledActions`, `tools.ozone.safelink.*`) with
a token the moderator's PDS mints, exactly as if sent from the UI. It reads
each subject's current state the same way.

```sh
cairn admin restore-replay --records team.json --export prism-export.json \
    --moderator did:plc:yourmoderator --password-file /etc/cairn/moderator.password \
    --dry-run
```

- **`--dry-run` first.** It prints the plan, one line per event, plus
  `confirm:` lines for what the team must confirm, and `report:` lines for
  strikes not re-attached, link-safety items left or open, and what a
  restore loses for good. Run it again without `--dry-run` to send.
- **It runs only between steps 5 and 8**, after `release-labels` and before
  `restore-done`.
- **It stops at the first failure.** Run it again: it rebuilds the plan
  from cairn's state at that moment, so nothing is sent twice. A subject
  reversed at its end is recognised by the replay's own comment,
  `restore replay (runbook step 6)`.
- **Strikes** ride on each account's takedowns and reversals of the first
  two passes, one expiry per event. It reads each account's strike history
  in cairn first, so nothing is counted twice.
- **Scheduled**: per account, by its state at the restore, it cancels,
  re-makes, or cancels and re-makes.
- **It never sends an email.** Strikes a lost email carried aren't
  re-issued.
- `--moderator-pds <url>` names the moderator's PDS when their DID document
  doesn't. The password file is an app password, mode `0600`. Use a
  moderator or admin: triage can't send any of it.
- `--refresh-stats-from <YYYY-MM-DD>` recomputes from the backup's date to
  yesterday once the router has caught up, and otherwise says so and skips
  it.
- `--link-safety <file>`: see [Link services](#the-scripted-recovery).

Steps 7, 8 and 9 stay manual.

**`--records`**, the team's records:

```json
{"subjects": [
  {"subject": "did:plc:…", "taken_down": true, "until": "2026-11-20T00:00:00Z"},
  {"subject": "at://did:plc:…/app.bsky.feed.post/…", "taken_down": true, "permanent": true},
  {"subject": "did:plc:…", "taken_down": false, "taken_down_after_backup": true},
  {"subject": "at://…", "cid": "bafy…", "labels": [
    {"val": "spam", "present": true, "exp": "2026-11-12T00:00:00Z"},
    {"val": "rude", "present": false}
  ]}
 ],
 "strikes": [
  {"did": "did:plc:…", "count": 1, "expires_at": "2027-02-01T00:00:00Z",
   "severity": "sev-1", "policies": ["spam"], "event": "modEventTakedown"}
 ],
 "scheduled": [
  {"subject": "did:plc:…", "pending": false},
  {"subject": "did:plc:…", "pending": true, "execute_at": "2026-11-25T09:00:00Z",
   "duration_in_hours": 48, "comment": "…"}
 ]}
```

| Field | Meaning |
|---|---|
| `subject` | an account DID or a record AT-URI |
| `taken_down` | its final state is taken down |
| `until` / `permanent` | the intended end; with neither, it's unknown |
| `taken_down_after_backup` | a takedown of it was made after the backup, whatever its final state |
| `labels` | its other label values, with `present` and `exp` |
| `cid` | a record's CID, needed only when cairn holds no version of it |
| `suspension_start` | when a running suspension started (optional) |

`strikes`: each strike event made after the backup, with `count` negative
for strikes a reversal removed. Strikes with one expiry are summed onto one
event. `scheduled`: each account whose scheduled takedown changed after
the backup. A pending one gives `execute_at`, or `execute_after` and
`execute_until`, and its takedown's `duration_in_hours`, `comment`,
`policies`, `severity_level`, `strike_count`, `strike_expires_at`,
`acknowledge_account_subjects`. Email fields aren't accepted. An account
left out isn't touched.

**`--export`**, prism's export from step 2:

```json
{"labels": [{"src": "did:…", "uri": "did:plc:…", "val": "!takedown", "neg": false, "seq": 1234}],
 "cursors": {"did:…": 1300},
 "takedown_states": {"did:plc:…": "restoring"}}
```

`takedown_states` is optional; when given, it decides instead of the rows.

## What a restore loses

Everything recorded after the backup is lost locally and isn't replayed:
reports and appeals (their reporters aren't told), mutes, comments and
tags, author notifications, inbox seen markers and preferences, snapshots
and captures, email events and template changes. Scheduled takedowns
return to their backup state (step 7b settles them). A lost appeal isn't
re-filed; the author can appeal again. The takedowns and reversals you
re-issue notify their authors again, as new notifications. Until step 8, an
expired suspension still reads as taken down.

**Umbrae labelers' work after the backup is lost for good.** The replay
works through each labeler's public host, and an Umbrae labeler has none,
so its labels, audiences, profile changes, reports and flags from after the
backup aren't replayed. prism notices the restore at its next pull (its
cursor is ahead of cairn's, `400 CursorAhead`), pulls everything again, and
drops what the backup doesn't hold. Redo what matters by hand.

## What stays at risk until step 6 is done

- **Takedowns pushed to a PDS after the backup** have no outbox row. They
  stay at the PDS, and for 7 days cairn doesn't read that PDS's refusals as
  deletions. Not re-issued by then, the refusals read as the authors'
  deletions again.
- **Shared blobs.** A blob a lost takedown covered and another record also
  uses can be lifted early by a reversal of that other record. That's why
  takedowns are replayed before reversals.
- **A lost blob takedown** that no re-issued takedown covers stays down at
  the PDS until its operator lifts it.
- **A restore without `cairn admin restored`** risks prism missing new
  labels entirely. Never skip step 3.

Restoring a backup taken before a PDS rename needs the target's
`previous` entry still in the configuration (see
[Integrations](integrations.md#renaming-a-pds)).

When **prism's** database is restored instead, nothing is needed from
cairn: prism serves anything removed since its backup until its label
streams replay the takedowns, usually within seconds.

## Link services

A restore brings back the link-safety rules and events as of the backup,
and with them the event id sequence. cairn then issues ids a link service
has already passed: the service skips the new events, and keeps rules made
after the backup that cairn no longer has. Those rule changes survive in
one place only, **each link service's own copy** (cairn logs no rule URL).
So that copy is read before the service is reset, and the changes are made
again in cairn.

| Step | When |
|---|---|
| 0 | Before runbook step 3 overwrites the database. |
| 1–3 | While `cairn serve` is stopped, beside runbook steps 1–2. |
| 4–6 | Once `cairn serve` runs again. |
| 7 | When steps 5 and 6 are both done. |

Link services keep running on their pre-restore copies throughout; step 6
resets them without a gap in checking. These steps are written for
Horizon's link service, whose tables are `safelink_rule` (one row per event
applied, keyed by cairn's event id) and `safelink_cursor`. Another link
service needs its own equivalent of each step.

Steps 0, 1, 3 and 5 are scripted (see [below](#the-scripted-recovery));
steps 2, 4, 6 and 7 are yours.

### Step 0: extract the database you're about to replace

Before step 3 restores the backup over it, extract the current database
(D), if it can be read: its whole `safelink_event` log, its head and its
restore epoch.

```sh
cairn admin safelink-extract --out d-safelink.json
```

Then open an entry for this restore in your **restore log**: the date, the
backup used, its safelink head M and `restore_epoch` (step 1), the new epoch
`cairn admin restored` sets, and later whether step 6 was completed. The
log holds no rule URLs.

### Is the backup in the link services' lineage?

Comparing a link service's copy with the backup is sound only if the
service followed a history whose log, up to the backup's head M, **is** the
backup's log. The test: the backup's events with `id ≤ M` equal the
reference history's, field by field (id, type, URL, pattern, action,
reason, source, `created_at`). The reference is D when every earlier
restore is finished. If D can't be read, use the restore log: the backup is
in the lineage if every restore logged after it used it, or a later backup
of its history. With neither, treat it as outside. A backup whose
`restore_epoch` equals D's means no restore happened since.

1. **Normal: no earlier restore unfinished, backup in the lineage.** Run
   steps 1–7.
2. **An earlier restore is unfinished** (its step 6 never completed): the
   services' rows mix histories, so they aren't exported again. Reuse the
   earlier run's exports (if it made none, there's no recovery), and test
   the lineage against the step-0 extract of the run whose exports are
   reused. If the backup's epoch differs from every unfinished restore's,
   take M from this backup; if it equals one an unfinished restore set,
   reuse that run's M. Changes made between the earlier restart and this
   stop are recoverable only from the team's records.
3. **Backup outside the lineage:** the services' copies say nothing about
   it. Skip steps 1–3 and 5; run steps 4 and 6. Decisions made after the
   backup come back only from the team's records.

In every case, step 6 resets every link service.

### Step 1: read the backup

Against the restored backup, before `cairn serve` starts:

```sh
cairn admin safelink-extract --out backup-safelink.json
```

This holds M (the highest safelink event id, 0 when none), its epoch B and
its whole log.

### Step 2: read each link service's copy

From each link service's database while cairn is stopped. For Horizon's:

```sql
SELECT cursor FROM safelink_cursor;     -- text: compare as an integer
SELECT max(id) FROM safelink_rule;      -- the highest event id it applied
\copy (SELECT * FROM safelink_rule ORDER BY id) TO 'service-rules.csv' CSV HEADER
```

Its **effective cursor** C is the larger of the two (the service ignores a
failed cursor write). If C ≤ M, no post-backup event reached it: leave it
out of step 3, but still reset it in step 6.

### Step 3: compute the difference

Use the service with the largest C (call it P). A **key** is a (pattern,
normalized URL) pair, as the service keys its rows.

- **Expected state E:** replay the backup's events in id order through the
  service's own logic: normalize each URL exactly as it does (for Horizon's,
  a WHATWG URL parser; scheme stripped, lowercased, fragment and final slash
  dropped; a domain is the host with its port, lowercased), skipping URLs
  it can't parse; insert a row per `addRule` or `updateRule`; on
  `removeRule` delete every row of the key. Then take the newest row per key
  by `createdAt`, ties to the larger id.
- **Observed state X:** the same over P's rows. Flag ties at the service
  that could have gone either way.
- **The list:** every key where E and X differ. In X but not E, or a
  different action: added or changed after the backup. In E but not X:
  removed after it.
- **Cross-check** with any other service whose C > M; flag disagreements
  for a person. Removals can't be cross-checked.

### Step 4: feeds first

Once cairn serves, ask each feed's operator to push a fresh `syncSource`
(cairn can't run it), and which keys the feed listed since the backup, with
what action, and which account its syncs run as. **Feed events** are every
event above M made by a feed's syncing account.

### Step 5: a moderator decides each item

A link service keeps no reason, source or comment, so it can't always say
who made a change. The procedure gives the moderator the facts and a
default. Its writes go only through XRPC (the script), never the UI, so
the guard is re-checked before each write.

- **Guard:** if any event above M, other than a feed event or the script's
  own writes, has the item's key, **leave the item**: a newer decision
  stands. Check again just before each item's writes.
- **Facts:** E's and X's action; cairn's current rules for the key (every
  spelling); feed events on it; what each feed listed; and the team's
  records, including the shipped `safelink_rule_changed` lines. A service
  row's id is cairn's event id, so the log line with X's row id names who
  made X; because ids repeat across restore histories, it counts only if it
  matches X's row on id, type, pattern, action and time.
- **Decision rule:** restore X unless the facts show a feed made it. If a
  feed made it, the key is the feed's: add nothing if the feed no longer
  lists it, and set any `ozone/default` rule holding it as the records
  show. Otherwise the change was a moderator's: for "removed", remove every
  current rule for the key; for "added or changed", add or update it as
  `ozone/default` with X's action, or replace a feed's rule with it.
- **Default when nothing settles it:** restore X as `ozone/default`. For a
  block this keeps the protection the services had.
- **Re-add form.** The service holds the normalized value without its
  scheme. For a `url` key enter `https://` followed by it (another scheme
  if the history shows one); a `domain` key as it is. A key whose host ends
  in `:443` came from an `http://` input. Every re-add is checked to
  normalize back to its key, and refused if not; if no form fits that and
  cairn's 2,000-byte bound, record that it couldn't be re-added.

### Step 6: reset each link service

Horizon's link service fails open: until its replay reaches a rule, it
answers "no rule". It replays about 100 events a second.

- **Preferred: a fresh instance** on its own database, with empty
  `safelink_rule` and `safelink_cursor` and **every other table copied**
  from the old one (its short links live in `link`). Let it replay to
  cairn's newest event id, move traffic to it, copy across any short links
  made meanwhile (on a clashing `path`, keep the old instance's), then
  retire the old one. No rule goes unenforced.
- **In place:** stop the service, empty the two tables, start it. Links are
  unchecked until the replay catches up.

Record in the restore log that step 6 was completed.

### Step 7: clean up

The extracts, service exports, lists and the script's output hold rule
URLs, which may come from kryphocron posts. Keep them with the same care as
the link service's database, never paste them into tickets or chat, and
delete them once steps 5 and 6 are done, along with a retired instance's
database.

### The scripted recovery

`cairn admin restore-replay --link-safety <file>` runs step 3's comparison
and step 5, while cairn serves. With `--dry-run` it prints each item, its
writes and why, and every item left or open, and writes nothing. It takes
the lineage branch, computes E and X with Horizon's link service's
normalization, applies the guard and the decision rule (the default unless
`decisions` says otherwise), replaces a feed's rule by remove then add
(repeated if a sync lands between), and records every event id it writes
in the ledger. After a run it writes this restore's entry to the restore
log (if it can't, it says so and exits 1: a later restore reads that log);
run it again with `"reset_done": true` once step 6 is done.

```json
{"backup_name": "nightly-2026-11-01",
 "backup":   {"head": 812, "epoch": "0", "events": […]},
 "replaced": {"head": 845, "epoch": "0", "events": […]},
 "restore_log": "/var/lib/cairn/restore-log.json",
 "services": [{"name": "horizon", "cursor": "845", "rows": [
   {"id": 840, "eventType": "addRule", "url": "bad.example/x", "pattern": "url",
    "action": "block", "createdAt": "2026-11-02T10:00:00Z"}]}],
 "feeds": [{"name": "feed-a", "accounts": ["did:plc:…"], "synced": true,
   "listed": [{"pattern": "domain", "url": "scam.example", "action": "block"}],
   "lists_now": []}],
 "log_lines": [{"id": 840, "event_type": "addRule", "pattern": "url", "action": "block",
   "created_at": "2026-11-02T10:00:00Z", "created_by": "did:plc:…"}],
 "decisions": [{"pattern": "url", "key": "bad.example/x", "take": "restore",
   "reason": "phishing"}],
 "ledger": "/var/lib/cairn/link-safety-ledger.json",
 "reset_done": false}
```

| Field | Meaning |
|---|---|
| `backup` | step 1's extract |
| `replaced` | step 0's extract; leave it out when D couldn't be read |
| `restore_log` | the restore log; read for the lineage test, and written |
| `unfinished` | after an unfinished earlier restore: `{"reference": <that run's step-0 extract>, "head": <its M, when the backup's epoch equals the one it set>}`; `services` are then that run's exports |
| `services` | step 2: each link service's stored cursor and rows |
| `feeds` | step 4: each feed's accounts, what it listed since the backup, what it lists now, and whether it has synced since cairn serves |
| `log_lines` | the shipped `safelink_rule_changed` lines |
| `decisions` | per item: `take` is `restore`, `feed` or `leave`; `url`, `reason`, `comment` optional |
| `ledger` | where the script records its writes' event ids |
| `reset_done` | step 6 is completed |

An item whose key an unsynced feed lists, or a flagged item with no
decision, stays open.

### What this recovery can't bring back

- Anything outside the link services' lineage, and every case the lineage
  can't be settled: those come back only from the team's records.
- What a link service never kept: reason, source, comment, and the
  original spelling.
- A change of reason or comment alone.
- Who made a change, where the facts look the same either way (the default
  then restores it as `ozone/default`).
- Changes no link service received before cairn stopped.
- Checking during an in-place reset; the fresh-instance reset avoids that.
