# Statistics

cairn computes Ozone's report statistics: daily figures per queue, per
report category, per moderator and for all reports, served by
`tools.ozone.report.getLiveStats` and `getHistoricalStats` and shown on the
stock Ozone UI's `/analytics` and `/queues` screens and cairn's Analytics
screen. They are counts and sums only. They hold no record content, are
never purged, and count every report whatever the mode.

## Settings

```toml
[stats]
# computer_interval_minutes = 15  # 0 or less turns the stats computer off
# reporter_window_days = 180      # the reporter stats' window
# finalize_after_minutes = 5      # yesterday is final no earlier than this after midnight UTC
```

| Key | Default | Allowed |
|---|---|---|
| `computer_interval_minutes` | 15 | any whole number; 0 or less turns the computer off |
| `reporter_window_days` | 180 | a whole number of at least 1 |
| `finalize_after_minutes` | 5 | a whole number from 0 to 1439 |

Any other value stops the start (exit 78). These keys are never set aside:
a wrong window or schedule would change every figure quietly.

## The stats computer

A background worker, in every mode. It runs once at startup and then
`computer_interval_minutes` after each run ends. Each run:

- recomputes **today** for every group whose figures are at least 15
  minutes old (Ozone's fixed refresh age), so today is at most about 15
  minutes plus one interval behind;
- **finalizes yesterday** once the queue router has turned every report
  filed yesterday into a ticket and it is at least `finalize_after_minutes`
  past midnight UTC.

Days are UTC calendar days on the database server's clock. The worker never
recomputes older days. A restore's holds don't stop it: it reads reports
and writes only its own table.

**Watch it.** `cairn_stats_last_success_timestamp_seconds` is the time of
the last successful run; alert when it falls more than two intervals
behind (a failed run logs `stats_computer_failed`).
`cairn_stats_finalization_pending` is 1 while the router has held
yesterday's finalization for over 60 minutes, and each run then logs
`stats_finalization_waiting`; look at the router first. A day still not
final when the next day ends is logged once as
`stats_finalization_abandoned`. Each run logs `stats_computer_cycle` with
its duration and rows written.

## Recomputing past days

`tools.ozone.report.refreshStats` (needs `stats.refresh`), or **Recompute
stats** on an analytics detail screen, recomputes a range of days from the
reports as they are now:

- at most 100 days per request through the API, 31 from the UI; a range
  ending after today is refused;
- each day is computed and written on its own, so a request that fails part
  way keeps the days before the failure;
- a recompute never marks a day final.

**Cost.** The older the day, the more it reads: its pending count is
rebuilt from every report open since that day. On a test instance with
about 36,000 reports over 120 days on a small server, one day took about
0.1 s, a 31-day recompute about 2 s, and 100 days about 6.5 s. The shipped
proxy templates give these routes a 200 s read timeout; behind a shorter
one, send shorter ranges.

A recomputed day can differ from its first figures: closures count each
report on the day of its current close.

## Filling in past days

No figures exist for days before the stats computer first ran. Recompute
the days you want, in ranges of at most 100 days (31 from the UI).

## After a restore

Figures computed after the backup are gone. The computer redoes today and
finalizes yesterday by itself; the days between keep the backup's figures
or none. Once the router has caught up (`stats_finalization_waiting` no
longer logged), recompute from the backup's date to yesterday, or let
`cairn admin restore-replay --refresh-stats-from` do it. Optional, and safe
to run at any time.

## After a long stop or a stalled router

A cairn stopped for more than a day, or a router stalled past midnight,
leaves the days between with their last live figures or none. Once the
router has caught up, recompute them.

## Reporter stats and the account timeline

The account screen, and `tools.ozone.moderation.getReporterStats`, count an
account's reports over the last `reporter_window_days` (appeals not
counted) and how many of the subjects it reported were taken down or
labeled. `tools.ozone.moderation.getAccountTimeline` counts an account's
moderation events and relay-log rows per day, plus its PLC history for a
`did:plc`: one read of the PLC directory's audit log, limited to 5 s and
1 MiB. When that read fails the timeline is served without it, and
`timeline_plc_failed` is logged. Neither call writes anything.
