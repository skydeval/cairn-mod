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
