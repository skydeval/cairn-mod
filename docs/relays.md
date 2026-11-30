# Relays

cairn keeps its own log, read from public relays, of every subject it has
a moderation event on (a report, a takedown, a comment): edits, deletions,
and account and identity changes. That log is how cairn captures an edit
made while a post is taken down, when neither prism nor the PDS will serve
it.

```toml
[relays]
urls = ["wss://bsky.network", "wss://relay.fire.hose.cam"]
verify_fetches_per_minute = 60
hosting_events = true
```

- **Community PDSes must federate to the configured relays**, and must
  have asked them to crawl them. Otherwise cairn never sees their members'
  changes.
- **Two relays are better than one:** each covers the other's dropped
  events, and cairn writes each change once.
- **`urls = []` turns the log off.** cairn then warns at startup, exports a
  metric and shows a banner. Edits made under a takedown are then caught
  only by the daily re-reads.
- **Outages.** A relay that refuses, drops or goes quiet for 60 s is
  reconnected with backoff (up to 5 minutes). It never stops cairn.
  `cairn_relay_connected{relay}` and `cairn_relay_lag_seconds{relay}` show
  each relay's state, and the status header warns when no relay has
  delivered anything for 5 minutes.

## Hosting events

The relay log also keeps a subject's hosting status live. A worker in
`cairn serve` turns the log's account, identity and record changes into
Ozone's hosting events, `accountEvent`, `identityEvent` and `recordEvent`,
so the hosting columns, filters and views work with no outside firehose
consumer.

- **For whom.** One event per moderation labeler that has a status for the
  subject: the account for account and identity changes, the record for
  record changes. A labeler with no status for it gets nothing.
- **Changes only.** An `accountEvent` is written when it changes the
  hosting status, an `identityEvent` when the handle changes, and a
  `recordEvent` for each edit and the deletion of a tracked record. The
  same change from a second relay, and a PDS's periodic re-announcements,
  write one event or none. A record's creation writes nothing.
- **Verified record changes only.** A record change is written once its
  commit verification reads `verified`. One that stays unverified for 24
  hours is dropped and logged (`hosting_event_unverified_skipped`); a
  later copy that verifies it writes nothing.
- **From now on.** The first start with the switch on, and the first start
  after turning it back on, begin at the newest change in the log. Older
  changes are never written as events; they stay in the relay log and in
  the subject screen's hosting log.
- **Bookkeeping only.** A hosting event never opens a case, never makes an
  Umbrae post revealable and never changes a takedown, a label or what is
  pushed. A deleted account's purge is never stopped by one.
- **Each change is written once.** The worker reads a change a minute
  after it arrives, so the relay consumer's transactions have committed
  (one held open longer than that could be passed over). A change whose
  write fails is tried three times, then passed over and logged
  (`hosting_event_row_failed`); one a labeler refuses is logged
  (`hosting_event_row_refused`) and the other labelers keep theirs. While
  the database is down nothing is counted or passed over: the worker
  waits and goes on where it stopped.
- **An outside consumer.** A firehose consumer that fed hosting events to
  Ozone can feed cairn's `emitEvent` unchanged. Running it beside this
  worker is safe for the status, since the worker skips what is already
  folded, but both write events to the history, so turn one of them off:
  `hosting_events = false`, or the consumer.
- **Cost.** One event per real change per labeler holding a status for
  the subject.

## Cost

cairn reads the whole public firehose from each relay and decodes every
event's header and list of changes, to keep the few it tracks. The cost
grows with the firehose, not with what you track.

Measured in November 2026, each default relay's firehose was about
2.57 MB/s (about 21 Mbit/s, 471 events a second), so the two defaults
together are about 5.1 MB/s inbound: about 440 GB a day, 13 TB a month.
With both and a small tracked set, `cairn serve` used about 22% of one core
on a 2-vCPU host and about 40 MB of RSS.

## Commit verification

A relay is not trusted. cairn checks each tracked change against the
author's signature and repo tree before storing it: that the record's CID
was (or wasn't) at its path in the author's repo, at a revision signed by
the author's current `#atproto` key. The result is recorded on the stored
version.

To check a signature cairn needs the author's DID document, so it fetches
documents as needed:

- `verify_fetches_per_minute` (default 60) caps the fetches each relay can
  cause.
- **When authors' identity hosts are down for long**, changes wait for a
  fetch. Past cairn's limits they are refused (`deferred_cap`), and each
  refusal is followed by a re-read from the author's PDS, which captures
  only what the PDS still serves.
- **After upgrading from a version without verification**, run
  `cairn admin relay-proof-backfill` once. It proves the relay versions
  stored before verification existed, from the authors' PDSes. It can only
  prove versions that are still current; an earlier version stays
  unproved.
