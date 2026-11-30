# Moderation: reports and actions

cairn follows Ozone's model. Every report and action is an **event** in a
subject's log, and the subject's **review state** is folded from its
events. Reports also become **tickets** that move through queues. The
stock Ozone UI's report, queue, action, workspace, scheduled and configure
screens work against cairn, and cairn's UI has its own.

## Reports and tickets

Each report becomes a ticket with its own status (`open`, `queued`,
`assigned`, `escalated` or `closed`), an activity timeline, a queue and
claims. A ticket's status is separate from its subject's review state:
acting on a subject from the subject screen leaves its tickets as they
are, unless you resolve them (below).

**The queue router** turns new reports into tickets every 60 s, up to 100
per run, as Ozone does. A report whose reporting tool names a queue goes to
that queue if it is enabled. Any other goes to an enabled queue whose rules
match (subject type, collection, reason and tags; a queue with tag rules
first, then the oldest), or stays unmatched. A new report appears on the
Reports screen, and in `queryReports`, once the router has picked it up,
usually within a minute. Watch it with
`cairn_report_router_last_success_timestamp_seconds` and
`cairn_report_router_skipped_total` (see
[Deployment](deployment.md#watching-it)). A skipped report is logged as
`report_router_skipped` with its event id and gets no ticket; the report
itself is unaffected.

**Claims.** Opening a report makes a temporary claim that shows the
moderator viewing it for `[assignments] report_claim_minutes` (default 5).
A permanent claim lasts until someone unclaims it; any member can.

**Tickets being worked hold the deleted-account purge.** An `escalated` or
`assigned` ticket, or one with a permanent claim, keeps its account's data
from being purged, even when the claim belongs to a member who has since
left. The UI marks such a claim "former member"; unclaim it to release the
hold.

**Strict access is a listing filter, not a read gate.** A strict-access
queue, and its reports, are left out of listings for anyone who is neither
a queue member nor holds `reports.admin`. Every member still reaches those
reports in unfiltered lists, can act on them, and can read their subjects.
Don't use it to keep content from part of the team.

## Resolving a report

The report screen's **Resolve** card, and the subject screen's Resolve
section (which lists the subject's open reports, all ticked), do an outcome
and close the reports in one submit. Pick one or more of: no action taken,
post removed, account suspended (with a length), account taken down, or
labeled; add an optional note to the reporter and an internal comment.

Each outcome goes through the same path as the equivalent action, so
policies, strikes and enforcement are the same. The closed reports are
linked to the action, so the reporter's inbox says what was done. Outcomes
your role can't perform aren't offered. Appeals keep their own flow.

## Actions

From the action panel, the stock Ozone UI, or `emitEvent`:

- **Takedown.** Without a duration it's a `!takedown` label; with one it's
  `!suspend` until the time. cairn captures the subject first. On a
  configured community PDS, the takedown is pushed to the PDS too (account,
  record, and every blob a stored version of the record names). On any
  other PDS it is **label-only**: apps and appviews that follow the labeler
  hide it, the PDS still serves it, and the subject screen says so. See
  [Integrations](integrations.md#community-pdses).
- **Reversal.** Lifts the label and pushes the reversal. A manual account
  reversal also takes off its takedown's active strikes (previewed first;
  the timed end of a suspension keeps them), and offers to cancel the
  account's pending scheduled takedowns.
- **Labels**, **mutes**, **comments**, **tags**, **acknowledge** and
  **escalate**, as in Ozone. `!takedown` and `!suspend` are never accepted
  in a label event.
- Durations are chosen in days, or typed as hours, which win.

The **Outbox** screen shows each PDS push and its state. A push that fails
is retried with backoff; one that keeps failing goes `dead`. Retry it with
`cairn admin retry` once the PDS answers again.

## Strikes and standing

cairn serves Ozone's instance settings, strikes, expiring and protected
tags, priority scores, reporter mute and sets (`tools.ozone.setting.*`,
`tools.ozone.set.*`) as Ozone has them. Configure has Policies, Protected
tags, Severity levels, Priority levels, Sets and Strike thresholds; the
account screen has a Standing tab.

```toml
[strikes]
# Ozone's NEXT_PUBLIC_STRIKE_SUSPENSION_CONFIG: "count:hours,…".
# hours is a positive whole number or "Infinity"; empty means no thresholds.
suspension = "3:24,6:72,9:Infinity"

[tags]
# Ozone's OZONE_REPORT_TAGS_DISABLED: turns off the report:* auto-tags only.
report_tags_disabled = false

[inbox]
# Ozone's OZONE_INBOX_POLICY_DEFAULT_URL; must be https.
policy_default_url = "https://example.com/guidelines"
```

A malformed `suspension`, a non-https `policy_default_url`, or a
non-boolean `report_tags_disabled` stops the start (exit 78).

- **Set `policy_default_url` to your own guidelines.** It's the link an
  author sees for a takedown's policy when that policy has no URL of its
  own. The default points at Bluesky's.
- **Thresholds.** Standing reads the second distinct count as the warning
  threshold and the third as at-risk. The server never acts when a
  threshold is crossed: the action panel (and the stock UI) send the
  account takedown. If your team uses the stock Ozone UI, build it with
  `NEXT_PUBLIC_STRIKE_SUSPENSION_CONFIG` equal to `[strikes] suspension`,
  or the two disagree.
- **Before submit**, a takedown's form shows the strikes its policy or
  severity carries, whether it crosses a threshold, and for a record what
  the account follow-up will be. A record reversal shows which strikes it
  removes and whether the account's suspension drops a tier.
- **After submit**, each account step is its own event, sent once the one
  before it committed. An escalation or a tier drop is a reversal and then
  a new takedown, so the author gets two notifications. If the new takedown
  is refused, the account is left restored and the page offers it again.
- **In the workspace**, a batch applies the same rules. An author's records
  are sent one after another, then the account gets one follow-up for what
  they did together. A scheduled takedown applies no threshold.
- **Totals are plain sums**, as in Ozone. A negative strike count sent to
  an account with no active strikes leaves its total below zero, which
  standing reads as 0. cairn's own reversals never push a total below zero.

**Auto-tags.** A record's `lang:` tag comes from its `langs`, else from a
language detected in its text (results can differ from Ozone's). An
account's comes from its author feed, read from `[hydration] appview_url`
then `fallback_appview_url`.

**Workers.** The strike-expiry worker runs hourly and writes a
`standingChanged` notification when standing changes; the stored count can
lag an expiry by up to an hour, but the action panel reads strikes live.
Tag expiry runs in the timed reverser's minute. Both are held after a
restore until `cairn admin restore-done`.

Ozone's quirks are kept: an instance setting with no `managerRole` can be
overwritten by any member and removed by none, and an update that leaves
out `managerRole` or `description` clears it. Settings and sets are not in
the audit chain; the `setting_changed` log line names who changed each.

## Scheduled takedowns and batches

Moderators schedule an account takedown for an exact time or a randomized
window (`tools.ozone.moderation.scheduleAction`, or the workspace) and list
and cancel schedules on the Scheduled screen. There's no configuration:
the tick and the default 30-second window are Ozone's.

- **The scheduler** runs once a minute and fires each due schedule through
  the same path as a moderator's account takedown: the capture, the label,
  the PDS push, the author's notification and any strike. The takedown is
  attributed to whoever scheduled it, with a `[SCHEDULED_ACTION]` comment.
  A burst due at once fires one at a time, so the last of a large batch can
  fire well after the first.
- **Failed and deferred.** A schedule fails, with the reason on its row,
  when the account is already taken down or a protected tag forbids it. It
  stays pending, retried each minute, while the account's PDS can't be
  resolved, labels are held after a restore, or the database is
  unreachable; the Scheduled screen shows "deferred since …".
- **Scheduled emails** are sent after the takedown fires, through the same
  path as the email forms. The takedown stands whatever happens to the
  email.
- **Held after a restore** with the timed reverser, until
  `cairn admin restore-done`.

**Batches.** The workspace acts on many subjects at once, posting chunks of
25 (takedowns and reversals) or 50 (other actions) under
`/ui/workspace/run/`. Every event a submit writes carries its batch id; the
Events screen filters by it.

## Email

A moderator's email to an account goes through that account's own PDS:
cairn calls `com.atproto.admin.sendEmail` there, signed as its public
labeler. cairn has no mail server.

- **It's delivered only where the PDS accepts cairn's public labeler DID**
  for `sendEmail`. For a community PDS, its operator configures that
  alongside the takedown trust. Elsewhere the PDS refuses, and the email
  event is recorded with `isDelivered: false`; the account's inbox still
  says a message was sent, not what it said.
- The PDS must identify itself as `did:web:<its hostname>` in
  `describeServer`, over https.
- **`[ui] email_pds_domains`** lists the PDS host suffixes the composer
  treats as able to receive email; the server never reads it. Any other
  account gets a **Send anyway** button. The default is an empty list.
- **`[ui] strike_email_template_id`** names the template that turns on the
  automated strike email. One that names no template turns it off, and
  cairn logs `strike_email_template_missing`.
- **Email requests can take over a minute** (a slow PDS, retries, a queue
  of sends to one PDS). The shipped proxy templates give them a 200 s read
  timeout.
- **Email text is kept** in the audit-chained event log, including after
  the deleted-account purge. cairn never logs it.
- **The stock Ozone UI renders an email event's content as HTML.** Every
  member who can send email can put markup there. cairn's screens show it
  as escaped text.
- **Send again** appears after "Not attempted" (cairn was too busy). It
  records a second email event, with no strikes.
- **From the workspace**, `{{handle}}` is filled per account. Record
  subjects are refused, and these emails carry no strikes, policies or
  reports.

## Chat

Chat messages and conversations are subjects, as in Ozone: reported,
acknowledged, escalated, commented, tagged, muted and prioritized like any
other. cairn keeps no message content, only the ids.

- **A message** takes no takedown and no label: act on the sender's account
  instead (its panel links there). An email to a message is logged and
  sends nothing; one with content is refused.
- **A conversation's takedown** marks the conversation taken down and does
  nothing else: nothing is pushed, no label is written, and the account is
  untouched. A label event on a conversation labels the account.
- **No notification** goes to anyone's inbox for a chat subject.
- **Queues** route chat reports by the `message` and `conversation`
  subject types; the queue marks chat subjects.

To read a message's context, the conversation's members and the account's
chat activity, set `[chat]`:

```toml
[chat]
url = "https://api.bsky.chat"     # Ozone's OZONE_CHAT_URL; https only
did = "did:web:api.bsky.chat"     # Ozone's OZONE_CHAT_DID
```

Both keys or neither. cairn calls the chat service's
`chat.bsky.moderation.*` methods signed as its public labeler, so the chat
service must trust that DID; for Bluesky's chat service that is Bluesky's
decision. "Load context" on a chat subject's screen reads them live and
stores nothing. A message's surrounding messages are read only when the
message has a report on the selected labeler, up to 5 each side for a role
holding `chat.context` and the reported message alone otherwise. The same
five methods are served to the stock Ozone UI on each moderation labeler's
origin. Without `[chat]` they answer "No chat service configured".

## Age assurance

cairn takes Ozone's three age-assurance events on accounts, with Ozone's
states (`unknown`, `pending`, `assured`, `reset`, `blocked`; any other value
an outside caller sends is stored and shown as it is) and Ozone's rules:

- **`ageAssuranceEvent`** is the user's own flow, written by an outside
  caller holding `cases.triage` (in Bluesky's deployment, the AppView's
  age-assurance flow). It sets the state, unless a moderator set the state
  and has not reset it.
- **Override** (`age_assurance.override`: owner, admin, moderator) sets the
  state and, optionally, the access level, with a required comment.
  Override with `reset` to hand the state back to the user's flow.
- **Purge** (`age_assurance.purge`: owner, admin, moderator) deletes the
  account's age-assurance details for good and sets the state back to
  `unknown`, with a required comment.

An attempt's IPs, user agents, attempt id and other details are not kept
in the event itself but beside it, salted, with only a commitment in the
audit chain. A purge deletes them, salt included, and the chain still
verifies: what remains is that an attempt happened at that time, as with
Ozone's own purge. `cairn admin audit verify` checks each detail that still
exists against its commitment and counts the purged ones.

**A purge acts on one labeler.** On a cairn with several moderation
labelers, each keeps its own attempts of an account, and a purge on one
removes that labeler's details only. To purge them everywhere, purge on each
labeler in turn; a member whose instance role holds `age_assurance.purge`
may do so on every labeler.

Who reads what:

- The state, the status, the access level and the attempt id: every member
  (`cases.view`), on the wire and in the UI.
- The IPs and user agents: members holding `privacy.view` (owner, admin,
  moderator by default). Others get the same events without them. Ozone
  shows them to every role.
- After a purge, `queryEvents`, `getEvent` and the account timeline leave
  the purged attempts out, as Ozone holds no row for them. cairn's own
  Events screen and the account's screen list each one as "details purged
  by event N".

On an account's screen, the **Age assurance** card shows the state, who set
it and the account's age-assurance events, the IPs and user agents behind
"Show details" for `privacy.view` holders. Override and Purge are in the
account's Actions panel, and among a case layout's actions on an account
with no report. The Queue and Events screens filter by
age-assurance state (`queryStatuses` and `queryEvents`' `ageAssuranceState`).
An Umbrae labeler takes no age-assurance event.

## The inbox and appeals

cairn serves Ozone's inbox (`tools.ozone.inbox.*`): a reporter sees the
outcome of their reports, and an author sees what was done to their posts
and account, their standing, and can appeal. Any signed-in account may
call it for its own data. A team member can preview another account's inbox
(the account screen's Inbox preview tab). Reading never changes anything.

A reporter or author never sees moderators' notes, who acted, or other
reporters. A reporter never sees label values, only the type of action. An
author sees the labels on their own posts and account. A kryphocron post's
record is never served, only its URI. The inbox holds no post content.

**Appeals.** An author may appeal a takedown or label for
`[inbox] appeal_window_months` (default 6) after it. An appeal files a
ticket at once, in the queue of the reports the action closed when they
share one, else as the queue rules route a `reasonAppeal` report. One
appeal at a time: a second is refused while one waits. A team member can
appeal on an author's behalf. Removing
`tools.ozone.report.defs#reasonAppeal` from a labeler's reasons turns inbox
appeals off.

For which of Horizon's inbox calls to route to cairn, see
[Integrations](integrations.md#horizon).
