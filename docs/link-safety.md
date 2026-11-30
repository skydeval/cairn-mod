# Link safety

cairn serves Ozone's link-safety rules (`tools.ozone.safelink.*`): URL and
domain rules, each with an action (`block`, `warn` or `whitelist`) and a
reason. Moderators manage them in the UI (Configure → Link safety) or over
XRPC; a feed can keep its own set in step with `syncSource`.

**cairn enforces nothing.** As in Ozone, no part of cairn matches a link
against a rule. A rule takes effect only in a **link service** that
follows cairn's rules and checks the links a client sends it. Horizon's
link service is the intended consumer. It reads the rules through
`tools.ozone.safelink.queryEvents`; there is no other endpoint and no
configuration in cairn.

Links in kryphocron posts are never checked: cairn reads no record content
for this, and Horizon opens kryphocron-post links directly. A kryphocron post
with a bad link is handled the usual way: reported, read and taken down or
labelled.

## Who can see and change rules

Every team member can read rules and events (the UI, `queryRules`,
`queryEvents`). Writing them (`addRule`, `updateRule`, `removeRule`,
`syncSource`) needs the `safelink` permission (built in: `moderator` and
`admin`). Accounts that aren't team members can't read rules at all.

A rule's URL and comment are shown to every team member and sent to every
link service that follows cairn, and a link service may tell anyone who
asks whether a URL has a rule. Every rule form says so. A moderator may
type a URL read in a kryphocron post into a rule; cairn doesn't stop that, so
treat rule URLs as shared with every link service.

## Connecting a link service

1. **Create a dedicated account** for the link service, on any PDS. Give
   the service an **app password**, and keep the main password offline.
2. **Add it to the team with the least role that reads rules**, for
   example:

   ```sh
   cairn admin member add <the account's DID> triage
   ```

   Know what else that role allows. With the main password, the account
   can sign in to cairn's UI and read the kryphocron posts cairn captured.
   Over XRPC with the built-in `triage`, it can acknowledge, escalate,
   comment, tag and resolve appeals, each logged under its DID. A custom
   role with only `cases.view` narrows the XRPC side.
3. **Route its calls to cairn** with the header

   ```
   atproto-proxy: <[service] did>#atproto_labeler
   ```

   on every `tools.ozone.*` call: the primary's **public** DID. cairn
   refuses the kryphocron DID here. Horizon's link service needs this header
   added. Making cairn a PDS's default moderation service would route the
   calls too, but would send that PDS's other moderation traffic to cairn.
4. **Turn checking on** in the link service: for Horizon's,
   `LINK_SAFELINK_ENABLED=true`.
5. **Start with empty rule tables** in the link service (for Horizon's,
   `safelink_rule` and `safelink_cursor`). A cursor left from following
   another Ozone would skip cairn's events up to that id.

The link service polls `queryEvents` in ascending id order from its stored
cursor. cairn issues event ids in commit order and never changes an event,
so it receives every change exactly once.

## Feeds

A feed keeps its own source's rules in step by sending its whole list to
`tools.ozone.safelink.syncSource` (up to 5 MiB). cairn updates, adds and
removes that source's rules to match, and leaves every other source's
alone. An empty list removes every rule of that source; a sync named
`ozone/default` would remove every hand-made rule.

- **Give each feed its own account** with `safelink`, never a person's, and
  use it only for `syncSource`. The restore recovery tells a feed's changes
  from people's by the account that made them.
- Keep a feed account's credentials as carefully as a moderator's: the
  built-in `moderator` role can also label and take down.
- Removing a feed's rule in cairn doesn't last: the next sync adds it back.
  To override a key, edit the rule in cairn's UI, which replaces it with an
  `ozone/default` rule.

## Logs and the database

cairn writes no rule URL, comment or source to its logs or metrics. Each
change logs one `safelink_rule_changed` line (event id, type, pattern,
action, reason, time and acting DID), and each sync one
`safelink_source_synced` line with its counts.

- **Keep the `safelink_rule_changed` lines** at least as long as your
  database backups. The restore recovery reads them.
- **Postgres logging.** Rule URLs and comments reach Postgres only as bind
  parameters, which it logs only if told to. Keep:

  ```
  log_statement = none
  log_min_duration_statement = -1
  log_min_duration_sample = -1
  log_parameter_max_length_on_error = 0
  ```

  and no `auto_explain` with parameter logging.
- **Holding rule writes by hand.** Every rule write takes one
  transaction-scoped advisory lock, so ids commit in order. To hold writes
  still, take it in an open transaction:

  ```sql
  BEGIN;
  SELECT pg_advisory_xact_lock(1667301381, 0);
  -- rule writes wait until this transaction ends
  ROLLBACK;
  ```

  Nothing else takes it.

## Things to know about the link service

- **Its logs hold rule URLs.** Horizon's link service logs matched rules
  with their URLs, unparseable rule URLs, and on some errors the whole
  event. Treat its logs and database as holding rule URLs.
- **Cached whitelist redirects.** Its `/redirect` answers a whitelisted URL
  with `Cache-Control: max-age=3600`, so after a whitelist becomes a block
  a browser or CDN may serve the old redirect for up to an hour.
  `/safelink/check` is never cached.
- **Long rule URLs.** cairn refuses a URL over 2,000 bytes. The link
  service percent-encodes URLs as it normalizes them, so a long URL with
  non-ASCII characters can grow past Postgres's index-entry limit (about
  2.7 kB) in its table. Its insert then fails and it stops advancing,
  retrying the same page. Keep such URLs short.
- **Spellings.** cairn stores a rule's URL exactly as sent, so `a.example`,
  `A.example` and `https://a.example` are three rules in cairn and one key
  in the link service. Removing any one spelling removes that key there.

## The stock Ozone UI

The stock UI's Configure → Safelink screens work against cairn. They keep
filter values and the rule being edited in their page URLs, which reach
whatever serves the stock UI, not cairn. cairn's own UI submits every
filter and form by `POST`, so a rule URL never appears in a request line.

## After a restore

Restoring cairn's database rewinds the rule history, and link services are
then ahead of it. See [Restoring the database](restore.md#link-services).
