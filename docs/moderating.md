# Moderating with cairn-mod

This page is for the moderation team: the people who sign in to
cairn-mod's web UI to handle reports, whether that is two moderators for a
small community or a full trust and safety team for a large network. It
walks through the screens and the daily work first, then the things you
set up once (roles, verification, link-safety rules) and the figures
cairn-mod keeps. The page calls it cairn for short, as its command is
named.

If you run the server, start with [Running cairn-mod](running.md). If you are
setting up a labeler, see [Labelers](labelers.md).

Contents:

- [The basics](#the-basics)
- [Finding your way around](#finding-your-way-around)
- [Labelers and layers](#labelers-and-layers)
- [Reports and the lists](#reports-and-the-lists)
- [Working cases: the layouts](#working-cases-the-layouts)
- [Resolving a report](#resolving-a-report)
- [Actions](#actions)
- [Custom actions](#custom-actions)
- [Manual labeling](#manual-labeling)
- [Kryphocron and Umbrae posts](#kryphocron-and-umbrae-posts)
- [Strikes and standing](#strikes-and-standing)
- [Scheduled takedowns and batches](#scheduled-takedowns-and-batches)
- [Email](#email)
- [Chat](#chat)
- [Age assurance](#age-assurance)
- [The inbox and appeals](#the-inbox-and-appeals)
- [Roles and permissions](#roles-and-permissions)
- [Verification and badges](#verification-and-badges)
- [Link safety](#link-safety)
- [Statistics](#statistics)

## The basics

cairn uses the standard ATProto moderation terms, the same ones Ozone,
Bluesky's moderation tool, uses, so anyone who has moderated on ATProto
will recognise them.

- A **subject** is what gets moderated: an account, a record (a post, a
  profile, a list), or a chat message or conversation.
- Everything that happens to a subject is an **event** in its history: a
  report, a comment, a label, a takedown.
- A **report** also becomes a **ticket** that moves through queues until
  someone closes it.
- A **label** is a signed statement about a subject, such as `spam`. Apps
  that follow your labeler act on it.
- A **takedown** is the strongest action: the subject is hidden by every
  app that follows the labeler and, on a PDS your operator has connected
  to cairn, no longer served at all.

You sign in at `/ui` with your own ATProto account. cairn uses the
sign-in only to learn who you are, then checks that you have a role. With
no role you can't sign in.

## Finding your way around

The side menu has three groups.

| Menu item | What it is |
|---|---|
| **Home** | What needs you now: a one-line summary, the most urgent cases, and lanes for your pinned queues, Reports, Escalated and Appeals. |
| **Work** | The case layouts (below): one place to work through cases. |
| **Manual labeling** | Pull up any account or post by its handle, link or address. |
| **Reports** | Every report as a list, with filters. |
| **Queue** | Every subject and its review state. |
| **Activity** | What the team did on this labeler, newest first, including actions taken from a client; with filters, and reports and hosting changes when you ask for them. |
| **Who is online** | Which of your team are [active right now](#who-is-online). |
| **Scheduled** | Scheduled takedowns. |
| **Workspace** | Act on many subjects at once. |
| **Analytics** | Report statistics. |
| **Queues**, **Templates**, **Team**, **Roles**, **Verifications**, **Outbox**, **Configure** | Under **Setup**: the things you arrange once. |
| **Openings log** | Under **Setup**, for the owner and whoever they choose: [who opened which kryphocron or Umbrae post](#the-openings-log). |
| **Switch labeler**, **Preferences**, **Sign out** | At the bottom. |

The search box at the top of the menu takes a handle, a DID or a post
link, and opens that subject's screen.

The **status header** at the top of each screen tells the team when
something is wrong with the service: the horizon-prism-rs appview can't be reached, a published
labeler record has drifted, a relay has gone quiet, a key can't sign,
labels are held after a restore. On Home, when all is well, it is one
quiet line.

Your team can hide menu items it doesn't use (Configure → Team defaults).

**Times** are in your own time zone, as your browser has it, with the zone's
name on each: "Nov 3, 2026, 14:31 EST". Point at one for the exact UTC time.
Where cairn needs UTC it says so: a field labelled "(UTC)" is typed in UTC,
and one with a clock shows the same moment in your time below it. Statistics
count whole UTC days, and so do the openings log's date filters. Exports are
in UTC. With JavaScript off, every time is in UTC and says so.

## Labelers and layers

One cairn can run several labelers, and you work as one of them at a time.
**Switch labeler** lists the labelers you have a role on.

A moderation labeler can cover up to three layers of content:

- **Public**: accounts and ordinary public posts.
- **Kryphocron**: kryphocron posts, which only their audience can read.
- **Umbrae**: Umbrae posts, which only the members of a group can read.

**You pick a labeler, never a layer.** Open any subject and act on it;
cairn does the work on the layer the subject belongs to. If the labeler
doesn't have that layer, the action is refused and the screen says why
("Turn on this labeler's Umbrae layer to moderate Umbrae posts").

[Labelers](labelers.md#one-labeler-three-layers) has the full picture.

## Reports and the lists

The Reports list filters by queue, reason, "assigned to me" and, under **More
filters**, subject type, record type, order, muted reports and **Received by**:
a handle or DID, for the reports that account and its records received.

### From report to ticket

Someone reports an account or a post from their app. cairn captures the
subject as it is at that moment, records the report in the subject's
history, and within about a minute turns it into a ticket. A new report
shows on the Reports screen once that has happened.

A ticket has a status: `open`, `queued`, `assigned`, `escalated` or
`closed`. That is separate from the subject's own review state: acting on
a subject from its screen leaves its tickets as they are, unless you
resolve them.

### One list for every layer

Home, Reports, Queue and Work show the selected labeler's public,
kryphocron and Umbrae reports together. Each row is marked **Public**,
**Kryphocron** or **Umbrae** when the labeler has more than one layer.
Nobody switches labeler, or layer, to reach a report.

In the side menu, **Kryphocron** and **Umbrae** under Home and under
Reports show that one layer alone. A layer the labeler doesn't have has no
link.

### Activity

**Activity** is the labeler's history: its moderation events, newest
first, on every layer, each marked with its layer as the other lists are.
At first it shows what the team did: labels, tags, comments, takedowns,
mutes and the rest. Under **Show**, tick **Reports** or **Hosting changes**
(what an account's host reported about it) to add those too. Each card
shows the action, who did it, when, what changed, the comment, and the
subject, which opens its screen, with **Add to workspace** beside it.

The filters: **Subject** (a handle or DID also matches its posts' events),
**Type** and **By**, and under **More filters**: Reason, Label added, Tag
added, Comment, Batch ID, Tool, Age assurance and Email not delivered. A
Type filter lists that type whatever Show says. Each filter in use shows as
a chip; click it to remove it.

An action a team member takes from a client carries a **from a client**
pill. A comment made in a client opens no review, so it never reaches the
queue or the reports lists; Activity is where it shows up, with no need to
look the post up.

**Saved filters.** With filters in use, **Save these filters as** keeps them
under a name of your choice, Show and the layer included. Your saved filters
are listed above the results; press one to open it. Saving under the same name
replaces it. They are yours alone, up to 30. If one stops working, say because
its report reason was taken out, the list says why, and you can delete it.

The cards follow your case layout (Preferences): the Media wall shows them
as a grid of tiles, the Thread lens as one column of messages, the Board as
columns by kind of action, and every other layout as a column of cards. The
subject screen's **Events** card uses the same card look. Activity needs
`cases.view`, which every role has.

Activity took over the old **Events** screen: a link to `/ui/events` opens
Activity with the same filters and with reports and hosting changes shown.

### Who is online

**Who is online** lists the members of this labeler's team who were active in
the last few minutes (five, unless your operator changed it): they acted on
something, worked on a report, have a report open now, or just signed in. A takedown they
scheduled earlier doesn't list them when it runs. **Tell your moderators it
exists.**

Only the team sees it. It says who, never when, where from, or what someone
opened, and cairn records nothing extra for it: a member who is only reading
lists may not show. Your operator can leave accounts out
(`[team] online_excluded_dids`).

### Queues

A queue is a named pile of tickets with rules for what lands in it:
subject type, record type, report reason and tags. Set them up under
**Queues**. A new report goes to the queue its reporting tool named, if
any; otherwise to the first enabled queue whose rules match; otherwise it
stays unmatched.

**Strict access is a filter on the lists, not a lock.** A strict-access
queue and its reports are left out of listings for anyone who is neither a
member of the queue nor holds `reports.admin`. Every team member can still
reach those reports in other lists, read their subjects and, as their role
allows, act on them.
Don't use it to keep content from part of the team.

### Claims

Opening a report puts a temporary claim on it, so others see you are
looking at it. It lapses after five minutes by default. A permanent claim
("Assign to me") lasts until someone removes it; any member whose role has
`cases.triage` can. Claiming needs `cases.triage` too: a member without it,
such as a verifier, reads reports without claiming them.

A ticket that is escalated, assigned or permanently claimed keeps its
account's data from being purged after the account is deleted, even when
the claim belongs to someone who has left the team. The UI marks such a
claim "former member"; unclaim it to release the hold.

## Working cases: the layouts

**Work** shows cases in the layout you choose. Each member picks their
own, one for a wide screen and one for a narrow one, from the **Layout**
menu at the top of the screen or in Preferences.

| Layout | What it is |
|---|---|
| **Classic** | The Reports list and a full page for each report. |
| **Focus** | One case at a time, the next one right after you act. |
| **Inbox** | A list of cases beside the open one, with tabs for All, Mine, Escalated and Appeals. |
| **Board** | New, mine, escalated and done, as columns of cards you can drag. |
| **Media wall** | Many cases' media at once, selected and acted on together. |
| **Thread lens** | The reported post inside its conversation. |
| **Card stack** | Narrow screens. One case as a card; swipe it to act. |
| **Swipe rows** | Narrow screens. The case list; swipe a row to act. |
| **Thumb-zone case** | Narrow screens. One case, its actions within reach of your thumb. |

**Keyboard shortcuts** work in the layouts. Press `?` for the list. The
main ones: `1` `2` `3` apply the first, second or third suggested label;
`l` label; `d` dismiss with no action; `e` escalate; `t` take down; `c`
comment; `a` assign to me; `s` skip; `j` and `k` move down and up a list.

**Rearranging cards.** On a report's page, and on a case in Focus, Inbox
and Thumb-zone, you can reorder the cards: drag a card's handle, or focus
the handle and use Space and the arrow keys. The order is yours and
follows you across devices. **Reset layout** restores the default.

**Preferences** holds what is yours alone:

- **Look**: light or dark, a colour scheme and a font. Kept per device.
- **Layout**: your wide and narrow case layouts, density (comfortable or
  compact), keyboard shortcuts on or off, and whether media in posts is
  blurred until you show it.
- **Start on**: which screen opens first: Home, your case layout, Reports
  or Queue.

**Configure → Team defaults** sets the same defaults for the whole team,
and which menu items and layouts the team hides.

### A subject's screen

Whichever layout you use, a subject has a full screen with everything
known about it:

- **Post**: the post as a client would show it, with up to two posts above
  it in the thread. An "Open in" link opens it in the client your team
  has chosen, if one is set.
- **Current labels**, by labeler.
- **What cairn captured**: the versions of the record cairn holds. cairn
  keeps its own copies as evidence, so you see what was actually posted
  even after an edit or a delete.
- **Reports** and **Events**: the open reports and the full history.
- **Resolve**, **Actions**, **Email**: what you can do.
- For an account: its standing, a preview of its inbox, its verification,
  age assurance, and its history as a reporter.
- **Look further**: links to what the network says about it (below), and for
  an account **Reports received**, the Reports list with only the reports on
  it and its records.

**A record from another app** (an article, a publication, a gallery, a photo,
a livestream) and a link on a profile show as text and links on the Post card.
cairn draws no pictures from them and never opens an address it finds in one.

#### What the network says

Each of these is a page of its own. cairn asks the AppView only when you open
one, keeps nothing it reads, and says so when the AppView can't be read.

| Page | For | What it shows |
|---|---|---|
| **Followers**, **Follows** | an account | 50 accounts a page. |
| **Profile links** | an account | Each link with its full address and a warning when the address is unusual, such as one that isn't encrypted. |
| **Who liked it** | a public post | 50 accounts a page. |
| **Every version** | a public post | Each version, what changed since the one before, and how many reports named it. |
| **App preview** | a record from another app | What cairn captured, and the web address the AppView gives for it. |

On a page of accounts, **Add the ticked to the workspace** puts them in your
Workspace. All are ticked at first.

Kryphocron and Umbrae posts have none of these pages: cairn never sends the
address of one to an AppView.

#### Searching posts

**Search posts**, in the menu, finds public posts by their words, best or newest
first, 50 a page. Tick posts and add them, or their authors, to your Workspace.
All are ticked at first. A post's pictures and videos are named, not shown: open
the post to see them.

- The menu shows it only when your operator has named an AppView for it
  (`search_appview_url`, see [Running cairn](running.md)).
- Your words go to that AppView. cairn keeps neither them nor what it finds.
  A proxy in front of cairn may log them: see
  [Running cairn](running.md).
- Kryphocron and Umbrae posts are never searched. A search that holds the
  address of one, or a link to one, is refused and sent to nobody, whether or
  not it is in capitals or percent-encoded.
- If the AppView doesn't let cairn search, the page says so. Trying again
  won't help: your operator has to name another one.

**Media is blurred** until you press **Show media** on it. You can turn
that off in Preferences. Avatars are never blurred.

## Resolving a report

The **Resolve** card, on a report's page and on a subject's screen, does
an outcome and closes the reports in one step. Pick one or more:

| Outcome | What happens | What the reporter sees |
|---|---|---|
| **No action taken** | The subject is marked reviewed; nothing else changes. | resolved, no action taken |
| **Post removed** | The post is taken down for good. | resolved, content removed |
| **Account suspended** | The whole account is taken down for the length you pick, then comes back. | resolved, account suspended |
| **Account taken down** | The whole account is taken down for good. | resolved, account taken down |
| **Labeled** | The labels you pick are applied. | resolved, label applied (not which label) |

You can add a note to the reporter and an internal comment. Each outcome
goes through the same path as the matching action below, so policies,
strikes and enforcement are the same. Outcomes your role can't perform
aren't offered. Appeals have their own flow.

### A reported moment in a video

When the reporter's app says which moment of a video they mean, the report
shows it, such as "at 1:23", on its page, in its case in the Focus and
Thumb-zone layouts, and in the subject's events. The other layouts don't show
it. **Go to 1:23** plays the video of the version that was reported, from
there, and never another post's. The button is missing when that video isn't
on the page: the post has none, you may not see its media, or cairn doesn't
hold that version. An app sends the time with the report as
`modTool.meta.videoTimestampSeconds`.

### Which reports close by default

**Configure → Report closing** holds rules that fill in, on a report's page,
which reports close with a label, a takedown or its reversal. A member who can
change the labeler's settings edits them; everyone can read them. Ozone's UI
shares them.

- A rule says when it applies: the action, what it is on, a takedown's length,
  the report's reason, and the policy picked. The first rule that fits is used,
  so put the narrow ones first.
- It can **close reports with the action**: the report's own reason, or the
  ones you list. A permanent takedown of an account can also reach the reports
  on its posts and chats. This part is for takedowns.
- It can **close the other reports as no action**, on the same subject, or on
  everything the account owns for a permanent takedown of an account. Reasons
  listed under **Never closed as no action** always stay open. This part needs
  `cases.triage`.
- **It only fills in the form.** The form says so, says where the reports it
  closes are and for which reasons the others close, and you can change it. If
  a rule changed since you opened the page, nothing is sent, and the form is
  filled in again for you to check.
- **Applied to the account** from a report on a post, a rule can close reports
  on the account itself too. The form says which: on the post and the account,
  or on the account and only this report.
- Other reports for the reason of the report you are on are never closed as no
  action. They close with the action when you pick "reports of these types".
- "Keep every report open" can't go with a note to the reporter. Neither it
  nor closing the others as no action can go with the box that closes all of the
  account's open reports. cairn says so and does nothing.
- The reasons a rule lists, and the others it closes, are only ever those on
  your labeler's list: reports for a reason you have taken off it stay open.
  The form's usual reasons, used where a rule lists none for that action, are
  the queue's.
- If settings made in Ozone's UI hold a list of reasons shared by all rules, a
  rule with an empty list uses that one. The rule's form shows it.
- An appeal is never closed by a rule, and its page uses none. You can still
  close appeals yourself with "all eligible reports". Assigned,
  escalated and claimed reports stay open, except the report you are on.
- Without a rule that fits, the forms close what they always did. The Resolve
  card on a subject's screen, the one-press layouts and custom actions don't
  use the rules. Neither does a browser without script: nothing is filled in.
- A suspension or takedown that strikes bring about uses no rule of its own.

## Actions

The **Actions** panel on a subject offers what your role allows.

- **Take down.** Without a length it is permanent; with one it is a
  suspension that ends by itself. Lengths are chosen in days, or typed as
  hours. cairn captures the subject first.

  What a takedown reaches depends on where the account lives. On a PDS
  your operator has connected to cairn, the PDS stops serving the account
  or record. On any other PDS (Bluesky's included) the takedown is
  **label-only**: apps and appviews that follow your labeler hide it, and
  the PDS still serves it. The subject screen says which applies.
- **Reverse takedown.** Lifts it. Reversing an account's takedown by hand
  also removes the strikes that takedown carried (you see a preview
  first), and offers to cancel the account's pending scheduled takedowns,
  which also reopens the reports those had closed.
  A suspension that simply runs out keeps its strikes.
- **Label**, **Comment**, **Tag**, **Acknowledge**, **Escalate**,
  **Mute** and **Mute reporter**, **Set priority**, as in Ozone. A reporter
  mute runs for the length you pick, or, with **Permanent**, until someone
  unmutes the account.
- **Divert and take down**, **Revoke credentials**, **Manual re-read**,
  where your role and the setup allow them.
- **Closing the rest of an account's reports.** An acknowledge or a takedown
  of an account can also close its open reports, on the account, its posts and
  its chats, and acknowledge the posts and chats themselves. Appeals close
  too. Reports that are assigned, escalated or claimed stay open, and so do
  reports still on their way to a queue (up to a minute). The reporters hear
  that their report was resolved, without a note. An Umbrae post's reports
  belong to its own labeler and are never closed this way.
- **Flag to a public labeler**, on an Umbrae labeler, in place of a
  takedown (see [Labelers](labelers.md#flags-instead-of-takedowns)).

The **Outbox** screen shows each push to a PDS and its state. A push the
PDS doesn't answer is marked "not answering since …" and retried for a day.
One it refuses is retried up to ten times. After that the push is marked
`dead`, and the operator retries it once the cause is fixed.

## Custom actions

A custom action is your team's own list of steps for a kind of report: label
the post, take it down for a day, close the appeals, leave a note. A report's
page lists the ones that fit it and your role.

**Running one.** Press its name. The preview says what each step will do, on
what, and which reports it closes. A step whose condition doesn't hold is
marked "Will skip". If the preview finds a step that can't run, it says why and
there is nothing to press. Otherwise press **Run**.

Some things only show when a step runs, such as a takedown of a post somebody
else has just taken down. A step that closes reports by their type also closes
one that comes in before you press **Run**, and those in queues you can't open;
the preview tells you there are some, not which.

- Every step runs as you, with your own permissions. A custom action never
  lets you do something your role can't.
- Each step is saved on its own. If one fails, the run stops, and the steps
  before it stay done. The page then shows each step as done, failed, skipped
  or not run.
- A run also stops if you sign out or lose your role, or after a minute.
- If the action, the post or your own last work on it changed since the
  preview, nothing runs and you see the preview again. So refreshing the
  results page never repeats a step.
- A takedown uses the strikes and length written in the action. It doesn't
  add up the account's other strikes for you, as the Actions panel does.
- They run from one report at a time, on accounts and records, kryphocron
  posts included. Chat and Umbrae reports have none.

**Writing one.** Configure, **Custom actions** lists them for everyone;
people with `settings` can change them, if their role's Ozone token is admin
(see [What Ozone tools see](#what-ozone-tools-see)). **Add** starts from a small example
that is switched off. Each action is a piece of JSON in Ozone's own format,
and "How to write one" on that page explains every field. This one labels a
post and closes the report:

```json
{
  "id": "label-post",
  "name": "Label post and close the report",
  "helpText": "For parody posts that may stay up.",
  "allowedRoles": [
    "tools.ozone.team.defs#roleModerator",
    "tools.ozone.team.defs#roleAdmin"
  ],
  "subjectTypes": ["record"],
  "collections": ["app.bsky.feed.post"],
  "actions": [
    {
      "id": "apply-label",
      "type": "event",
      "target": "subject",
      "event": {
        "$type": "tools.ozone.moderation.defs#modEventLabel",
        "createLabelVals": ["parody"],
        "negateLabelVals": []
      },
      "reportAction": { "scope": "current" }
    }
  ]
}
```

To limit an action to certain people, list them in `allowedModeratorDids`; you
can type handles. **Export** saves all of them as a file, and **Edit all as
JSON** takes that file, or one from Ozone, and replaces what is there.

## Manual labeling

**Manual labeling** in the menu pulls a subject up by its address, to
label or moderate it when no report brought it to you. It is for members
who can label, mute or take down.

Type any of these and press **Pull it up**:

- a handle or a DID (the account);
- a post link from bsky.app or from a client that uses the same address
  form, or a profile link;
- an `at://` address, by DID or by handle;
- an `at:space/` address (an Umbrae post or repost).

The subject opens on that page with its preview, its current labels and
the label and moderation panels, on the right layer by itself.

A link to an Umbrae post doesn't say which Umbrae it is in, so cairn looks
for the post among those it already holds. If it holds none, or more than
one with that key, it asks you to paste the post's `at:space/` address
instead.

## Kryphocron and Umbrae posts

Kryphocron posts and Umbrae posts aren't public: only their audience, or
their group's members, can read them. Moderating them means reading them,
so cairn works like this:

**A report opens the reported post and the posts above it in its thread,
and nothing else.** Every other kryphocron or Umbrae post is closed: its
page says so, with what your team did to it and the controls to act on it,
and shows nothing of what it says. The page is the same whether or not cairn
holds a copy.

- **The posts above** open whoever wrote them, up to 50, so you can read
  what the reported post answered. The replies below it, the posts it
  quotes and the author's other posts stay closed. A long thread shows ten
  posts at a time, with **Show earlier posts**.
- **What counts as a report**: one from a member, from a moderator, or a
  flag from an Umbrae labeler. An appeal opens the appealed post alone. A
  reported Umbrae repost opens the post it reposts too. A report on an
  account opens none of its posts, except an Umbrae post attached to it. A
  label, a comment or a takedown opens nothing.
- **An open post shows every version cairn holds**, edits made after the
  report included. It stays open after its report is closed.
- **It opens for the whole moderation team, whatever their role**, and for
  the team of every moderation labeler on this cairn, not just the one the
  report was sent to. A muted reporter's report opens it too. There is no
  separate reveal step inside cairn. That is a fixed rule, not a
  permission, so give team access with it in mind.
- **You can act on a closed post.** Labels and takedowns still store a copy
  as evidence, which stays closed. Comments, tags, acknowledgements and
  every other action are logged and fetch nothing. Naming one of its images
  on a label is refused, and no list of actions or cases names its images.

And for every one of these posts:

- **Nothing readable is stored.** cairn keeps each record encoded, as
  captured, and decodes it in memory when it shows it.
- **Media** is streamed through cairn and checked against its content
  hash. An image is checked before any of it is sent; a video whose bytes
  stop matching is cut off.
- **Nothing leaves cairn** except to your browser. The inbox shows
  reporters and authors a kryphocron post's address only, never its
  content. Link-safety rules never look at these posts.
- **Use a browser profile with the disk cache off.** cairn tells the
  browser not to store anything, but the browser is the last place media
  could be written down.

**Capturing.** When one of these posts is reported, and before every
takedown, cairn captures it from the appview (and, for a kryphocron post, from
the author's PDS when the appview can't serve it). It looks for the posts
above a reported one by itself, and tries again later when it can't read one.
An open kryphocron post cairn holds no copy of has a **Capture** button on
its page. If cairn holds no copy of an open Umbrae post yet, its card says
so.

**Two permissions cover reading in a client**, which is a different thing
from reading in cairn. Both apply in any client that supports them:

- The Reveal permission: use Reveal in the client, seeing past blocks.
  Only `owner` holds it by default.
- `horizon.umbrae_posts`: read Umbrae posts in the client. Every built-in
  role except `verifier` holds it by default. The appview reads who holds
  it and enforces it.

**Opening one is logged** when your team is two or more: see
[The openings log](#the-openings-log).

**"Open in" links.** A kryphocron post gets an "Open in" link only when
the client set under Configure → Client is marked as showing these posts.
Umbrae posts get no link.

### The openings log

When two or more people are on the moderation team, cairn records who opened
which kryphocron or Umbrae post. The owner reads it under **Setup → Openings
log**. Nothing is blocked and nobody is asked for a reason: reporting a post
to hand it to a colleague is normal work, and the log only states facts.

**An entry holds** the time, the member, the post's address, the report that
opened it, whether the member filed a report that opened it, how it was
opened, and a note. It never holds what the post says. How is one of:

- **Case, report or subject page**: at most one entry an hour for the same
  member and post.
- **List**: a list showed the start of the post, or its images. The log leaves
  these out until you choose **Include lists**. Home refreshes itself, so an
  open tab can add one while nobody is looking.
- **Image or video**: a file opened by its own address.

A list, image or video adds no entry when the member already has one for that
post from the last 24 hours. The owner's own openings are recorded too. Public
posts never are. If cairn can't write the entry, the page answers with an
error instead of showing the post.

**What the log can't tell you:**

- That two accounts belong to one person. A report filed from a member's
  second account looks like anyone else's.
- What a member reads in a client, with the Reveal permission or
  `horizon.umbrae_posts`. cairn doesn't see that.

**The owner can change it**: edit or delete an entry, clear the log whole or
up to a date, and export what the filters match as CSV or JSON. It is the
owner's own record, so it isn't part of the audit chain, and a change to it
isn't logged. Entries stay until someone deletes them, also when the author's
account is deleted or the member leaves the team.

**Letting someone else read it.** Only `owner` can at first, not `admin`. Tick
`openings.view` (read) or `openings.manage` (read, change and export) on a
role, and give that role to a member as their **instance role**. On a role
held on one labeler it does nothing.

## Strikes and standing

A takedown can carry **strikes**, set by its policy or severity level.
Strikes add up per account and expire. An account's **Standing** tab shows
its total and where that puts it.

Your operator sets thresholds in the configuration, for example
`3:24,6:72,9:Infinity`: at 3 strikes a 24-hour suspension, at 6 a 72-hour
one, at 9 a permanent takedown. Configure → Strike thresholds shows them.

- **cairn never suspends by itself when a threshold is crossed.** The
  takedown form shows, before you submit, the strikes the action carries,
  whether it crosses a threshold, and what the account follow-up will be.
  Submitting sends that follow-up.
- **Each account step is its own event.** Moving an account up or down a
  tier is a reversal and then a new takedown, so the author gets two
  notifications.
- **A record reversal** shows which strikes it removes and whether the
  account's suspension drops a tier.
- **In the Workspace**, a batch applies the same rules: an author's
  records are handled one after another, then the account gets one
  follow-up for what they did together. A scheduled takedown applies no
  threshold.

Strike totals are recomputed hourly as strikes expire, and the author is
told when their standing changes. The action panel always reads strikes
live.

Under **Configure** you also keep **Policies**, **Protected tags**,
**Severity levels**, **Priority levels** and **Sets**, as in Ozone.

If your team also uses the stock Ozone UI, build it with
`NEXT_PUBLIC_STRIKE_SUSPENSION_CONFIG` equal to cairn's thresholds, or the
two disagree.

## Scheduled takedowns and batches

**Scheduling.** You can schedule an account takedown for an exact time or
a random moment within a window, from the subject's screen or the
Workspace, and list and cancel schedules on the **Scheduled** screen.

- A scheduled takedown fires through the same path as one you make by
  hand: the capture, the label, the push to the PDS, the author's
  notification and any strike. It is attributed to whoever scheduled it.
- When the box to also close the account's open reports is ticked
  (`acknowledgeAccountSubjects`), they close when the takedown happens, not
  before: every one on the account, its posts and its chats, appeals included.
  Assigned, escalated and claimed ones stay open.
- **A schedule can close reports when it is made**: pick them under Scheduled
  in the Workspace, all of the account's open reports or those with the
  reasons you list, with a note to the reporters. Through the API it is
  `reportAction`. It closes only reports on the account itself, never on its
  posts or chats, and never an appeal; the box above closes the rest later, if
  you tick it too. The result says how many it closed. Until the takedown happens, their
  reporters still see them as pending. Then they hear the outcome.
- **If the takedown is cancelled or fails, those reports open again**, with
  a note that says why. That includes an account someone took down by hand in
  the meantime. A report you reopened yourself is left as it is.
- A schedule **fails**, with the reason on its row, when the account is
  already taken down or a protected tag forbids it.
- It stays **pending** and is retried each minute while the account's PDS
  can't be found, or the service is held after a restore. The screen shows
  "deferred since …".
- A scheduled email is sent after the takedown fires. The takedown stands
  whatever happens to the email.

**Batches.** The **Workspace** acts on many subjects at once. Every event
a batch writes carries the batch's id; its batch chip opens the batch on the
Activity screen, which can also filter by it.

- **Import** adds up to 1,000 DIDs and addresses at once, typed or from a
  CSV or JSON file with a `uri` or `did` column. It looks nothing up, so it
  takes no handles. cairn lists what it didn't add, and why.
- **Export** saves your whole list as CSV, with the columns you pick. It
  never holds what a post says. The tags and labels of a post that isn't
  open to you, and of Umbrae posts, are left empty. A chat message's line has
  its tags from every conversation it was reported in.
- **The `no-action` tag protects a subject.** Put it on an account or a post
  your team has decided to leave alone. While one is in your workspace, or a
  post whose account has it, only Comment and Escalate run, for the whole
  batch. The Workspace names the tagged subjects and can remove them. The
  subject's own screens and its cases show a warning, but you can still act
  on it there. To forbid actions by role, use a protected tag.

## Email

A moderator's email to an account goes through that account's own PDS.
cairn has no mail server.

- **It is delivered only where the PDS trusts cairn** to send email. Your
  operator sets that up for each PDS connected to cairn. Elsewhere the PDS
  refuses, and the email is recorded as not delivered; the account's inbox
  still says a message was sent, not what it said.
- The composer marks accounts whose PDS is known to accept email. Any
  other account gets a **Send anyway** button.
- **Templates** are under Setup → Templates. An automated strike email can
  be turned on by the operator.
- **Email text is kept** in the event history, including after a deleted
  account's data is purged. Reading it needs `privacy.view`.
- **Send again** appears after "Not attempted" (cairn was too busy). It
  records a second email event.
- **From the Workspace**, `{{handle}}` is filled in per account. These
  emails carry no strikes, policies or reports.
- An email can take over a minute to send when the PDS is slow.

The stock Ozone UI renders an email's content as HTML, so every member who
can send email can put markup there. cairn's own screens show it as plain
text.

## Chat

Chat messages and conversations can be reported, acknowledged, escalated,
commented on, tagged and muted like any other subject. cairn keeps no
message content, only the ids.

- **A takedown on a message or a conversation** marks it taken down in cairn
  and does nothing else: the chat service still shows it. It closes reports,
  can carry strikes for the account, and can be reversed. To stop the sender,
  act on their account; the panel links there.
- **Labels:** a message takes none. A label on a conversation labels the
  account.
- **What people are told:** the reporter of a message sees that action was
  taken, but not that the message was removed. The account is told about a
  strike only when it changes their standing.
- **Queues** can route chat reports by the `message` and `conversation`
  subject types.

If the operator has connected a chat service, **Load context** on a chat
subject reads the message's context, the conversation's members and the
account's chat activity, live, and stores nothing. The messages around a
reported message (up to five each side) are shown only to roles holding
`chat.context`; others see the reported message alone.

The operator connects a chat service with:

```toml
[chat]
url = "https://chat.example.com"
did = "did:web:chat.example.com"
```

The chat service must trust cairn's public labeler DID.

## Age assurance

cairn records Ozone's age-assurance events on accounts, with Ozone's
states: `unknown`, `pending`, `assured`, `reset` and `blocked`.

- The **user's own flow** is written by an outside service. It sets the
  state unless a moderator has set it and not reset it.
- **Override** (`age_assurance.override`) sets the state and, optionally,
  the access level, with a required comment. Override with `reset` to hand
  the state back to the user's flow.
- **Purge** (`age_assurance.purge`) deletes the account's age-assurance
  details for good and sets the state back to `unknown`, with a required
  comment.

The **Age assurance** card on an account shows the state, who set it, and
the events. An attempt's IP addresses and user agents are behind **Show
details**, for members holding `privacy.view`. After a purge they are
gone; the history still shows that an attempt happened and when.

**A purge acts on one labeler.** With several moderation labelers, each
keeps its own record of an account's attempts. To purge everywhere, purge
on each labeler in turn.

The Queue and Activity screens can filter by age-assurance state.

## The inbox and appeals

People outside the team see the results of moderation through an
**inbox**, in a client that shows one (Horizon's app has one):

- A **reporter** sees the outcome of their reports, and whether the account
  or post they reported is now suspended, taken down or deleted.
- An **author** sees what was done to their posts and account, the labels
  on them, their standing, and whether they have active strikes (not how
  many), and can appeal.

Nobody sees moderators' notes, who acted, or who reported. A reporter
never sees which label was applied, only the type of action. For a
kryphocron post, a reporter isn't told whether the post itself is taken down
or deleted now. A kryphocron post's content is never in the inbox.

A team member can preview any account's inbox from the account's screen
(**Inbox preview**). Looking never changes anything. It also shows what is
in force on the account now, whether it has active strikes, and under each
report it filed, whether the reported account or post is suspended, taken
down or deleted now.

**Appeals.** An author may appeal a takedown or a label for six months
after it (the operator can change the window). An appeal becomes a ticket
at once, in the queue of the reports the action closed, or wherever the
queue rules send appeals. One appeal at a time: a second is refused while
one is waiting. A team member can appeal on an author's behalf. A
labeler's list of report reasons doesn't affect appeals: they are always
taken, whether or not the list has the appeal reason.

The author sees what they appealed (a takedown or a label), and once it is
decided, whether it was approved or denied. When it was approved, they also
see whether the takedown was lifted or the label removed. If you lift the
action and close the appeal in one step, they get one notice, not two.

If you limit accounts with a tag of your own, the operator can list that tag
(`[inbox] appealable_tags`). An account that has it can then appeal with no
takedown or label. cairn never tells the account which tag it has.

## Roles and permissions

cairn's roles work like the roles on a chat server: your team defines
them, each is a set of permissions from a fixed list, and they are ranked.

- **A role** has a name, a rank (0 is the highest) and a set of
  permissions. It exists once for the whole instance.
- **A member** can hold one role **per labeler**, and one **instance
  role**, which applies on every labeler and carries the instance-wide
  permissions.
- What you can do on a labeler is everything your instance role and your
  role on that labeler allow, together. Every request is checked.
- A member can be **disabled** on one labeler, or everywhere.

**Roles** (under Setup) edits roles. **Team** assigns them, per labeler
and instance-wide.

### Built-in roles

| Role | Rank | Holds |
|---|---|---|
| `owner` | 0 | everything, always; can't be edited or deleted |
| `admin` | 1 | everything except creating labelers, editing roles, the openings log, and Reveal in a client |
| `moderator` | 2 | view and triage cases, manage queues, labels and system labels, takedowns, re-index notes, mutes, divert, scheduled actions, email, sets, link-safety rules, statistics, age-assurance override and purge, chat context, sensitive details, Umbrae posts in the client, collecting push notifications |
| `triage` | 3 | view and triage cases, send email through the API, statistics, Umbrae posts in the client |
| `verifier` | 4 | view cases, and grant and revoke verifications |

All but `owner` can be edited like any role you create.

### The permissions

Instance-wide (from the instance role only):

| Permission | Allows |
|---|---|
| `instance.labelers` | create labelers; disable, re-enable and delete them |
| `instance.roles` | create, rename, reorder, edit and delete roles |
| `instance.members` | add and disable team members; assign instance roles |
| `instance.audit` | read the configuration audit log |
| `openings.view` | read the [openings log](#the-openings-log) |
| `openings.manage` | read, edit, clear and export the openings log |

Per labeler:

| Permission | Allows |
|---|---|
| `cases.view` | read the lists, subjects, reports and events; every role has it |
| `cases.triage` | acknowledge, escalate, comment, tag, resolve appeals, set priority; claim reports, add notes, close and re-open them, move one to another queue |
| `reports.manage` | create, edit and delete queues; route reports |
| `reports.admin` | strict-access queues; queue membership and claims for another member |
| `labels.apply` | apply and remove the labeler's labels |
| `labels.system` | `!` system labels (never `!takedown` or `!suspend`) |
| `takedowns` | take down and reverse, with strikes; re-read a record by hand |
| `takedowns.feedgen` | takedowns and system labels on feed generators, on top of the two above |
| `divert` | divert a record's media |
| `credentials.revoke` | revoke an account's credentials at its PDS |
| `mutes` | mute and unmute subjects and reporters |
| `scheduled` | schedule and cancel takedowns |
| `email` | the email composer and the templates |
| `email.send` | send an email through the API |
| `reindex.resolve` | resolve a re-index note |
| `settings` | policies, protected tags, severity and priority levels, report closing and custom actions; changing them also needs a role whose Ozone token is admin |
| `settings.admin` | pass every protected-tag rule; set report priorities |
| `sets` | sets and their values |
| `safelink` | change link-safety rules |
| `stats`, `stats.moderators`, `stats.refresh` | read statistics; per-moderator statistics; recompute them |
| `privacy.view` | read age-assurance IPs and user agents, email text, and the account details a PDS gives its moderators (emails, account history, IP matches) |
| `age_assurance.override`, `age_assurance.purge` | override or purge an account's age assurance |
| `chat.context` | read the messages around a reported chat message |
| `inbox.push` | collect inbox notifications to push: for a [push worker](integrations.md#push-notifications)'s account |
| `verification.manage` | grant and revoke verifications |
| `team.assign` | assign and remove roles on this labeler |
| `labeler.definitions` | edit the labeler's label definitions and reasons |
| `labeler.setup` | the labeler's identity, layers, reporting settings and accounts |
| `labeler.publish` | publish the labeler's records |
| the Reveal permission | use Reveal in the client (the roles page names the client set under Configure → Client) |
| `horizon.umbrae_posts` | read Umbrae posts in the client |

Two choices differ from Ozone on purpose. Muting needs `mutes` (Ozone lets
triage mute, and a mute hides a subject from the queue). And a takedown or
system label on a feed generator needs `takedowns.feedgen`.

### The rules of rank

- You can create, edit, reorder or delete only roles ranked below your
  own instance role, and tick only permissions you hold.
- To assign a role on a labeler you need `team.assign` there, the role
  must rank below yours, and you must hold every permission it grants.
- You can act on another member only if they rank below you.
- Nobody can change their own roles or disable themselves.
- Nobody can act on an owner through the UI or the API, and the last
  enabled owner can never be removed or disabled.
- Deleting a role removes it from everyone who had it (the Team screen
  shows how many first).

If the team locks itself out, the operator can fix it from the server with
`cairn admin member` (see [Running cairn](running.md#cairn-admin)).

### On an Umbrae labeler

A member sees an Umbrae labeler only with a role on it. Takedowns, email
and the other actions an Umbrae labeler doesn't take are refused whatever
the role holds. See [Labelers](labelers.md#umbrae-labelers).

### What Ozone tools see

Ozone has only a few fixed roles, so each cairn role also carries one of
Ozone's role names (admin, moderator, triage or verifier). The stock Ozone
UI and Ozone's API see that. When the stock UI offers something your cairn
permissions don't allow, cairn refuses it and names the missing
permission.

## Verification and badges

A **verification** is a public record that says "this issuer vouches that
this account is who its handle and display name say". Anyone can write
one; what makes it count is that an app trusts the issuer. It stops
counting once the account's handle or display name changes, or the issuer
deletes it.

cairn has **one verifier per instance**: one account whose repo holds
every verification the team grants. cairn also keeps an index of
verifications other issuers have made.

### Setting up the verifier

This needs `labeler.setup` on the primary labeler (owners and admins).

1. Make an account for the verifier. Use a separate account, not a
   labeler's.
2. Open **Configure → Verification** and look the account up by handle or
   DID under "Set up the verifier". cairn shows what it found before
   anything is saved.
3. Check the options and press **Save verifier**:
   - **Login service**: leave it empty for an account on your own PDS. For
     an account that signs in through a separate entryway, such as one
     Bluesky hosts, enter it (`https://bsky.social`).
   - **Issuers to index**: empty indexes every issuer; one handle or DID
     per line indexes those issuers and your verifier.
   - **Jetstream**: a `wss` URL the index follows live. Empty, the index
     is brought up to date once a day.
   - **Name the verifier to prism** (on by default): tells the appview to trust
     this verifier, so clients that read badges through the appview, such as
     Zenith Social, show them.
4. Give cairn a way to write to the verifier's repo: press **Sign in as
   the verifier** and sign in as that account. cairn asks only for the
   verification records, keeps the session, and refreshes it as it goes.
   A sign-in as any other account is refused.

The verifier is in force as soon as it is saved, with no restart.
**Remove verifier** clears the settings and signs it out; records already
written are not deleted. Every change is in the audit log.

Two other ways to write exist. If an Aurora Locus PDS manages the
verifier's account for this cairn, cairn writes through it with no sign-in
at all. And the operator can pin the verifier in the configuration file
with an app password:

```toml
[verification]
did = "did:plc:…"
login_url = "https://bsky.social"
password_file = "/etc/cairn/verifier.password"
```

While that section exists, the screen shows its values read-only.
`login_url` is where the app password signs in: the account's PDS, or the
entryway it signs in through. Use an app password, never the account's
own, in a file with mode `0600`.

cairn tries the Locus first, then the sign-in, then the app password. With
none available, a grant answers `503 VerifierUnavailable` and writes
nothing. If the screen says the session has expired, sign in again.

### Granting and revoking

Granting and revoking need `verification.manage` on the labeler you are
working as. The built-in `owner`, `admin` and `verifier` roles hold it;
`moderator` doesn't. The labeler you acted through is recorded on the
verification; the record itself always belongs to the instance's one
verifier.

**Verifications** (under Setup) lists every verification cairn knows of,
with filters.

- **Grant**: look the account up; its current handle and display name are
  filled in from its profile. An account that already has a valid
  verification from your verifier is skipped.
- **Bulk grant**: one account per line, at most 100; each line shows its
  result.
- **Revoke**, with an optional reason, deletes the record. cairn keeps a
  row saying who revoked it and why. A verification another issuer made
  can't be revoked here.
- An account's screen has a **Verification** card: each verification of
  it, and whether it is valid, stale (the handle or display name has
  changed since) or revoked.

### Badges

The appview defines the badges a verifier can award. cairn reads the list from
the appview and offers it in **Grant** and **Bulk grant**, the default first.

- **The default badge, `verified`,** is the standard verification record.
- **Any other badge** is a separate badge record in the verifier's repo,
  naming the account, the badge, and the account's handle and display name
  when it was given. Like a verification, it counts only while those still
  match.
- **Revoke** removes a badge. "What the verifier has given" on the
  Verifications screen lists every badge and verification, with a filter
  by badge.
- While the appview can't be reached, or doesn't serve badges, only the default
  badge is offered, so verifications keep working.

Badges are given and removed in cairn's UI only; the Ozone API handles the
standard verification.

### Who trusts your verifier

Each app decides. Bluesky's app counts verifications only from issuers on
its own list. The horizon-prism-rs appview trusts the verifier cairn names to it, so clients
that read badges through the appview, such as Zenith Social, show your badges with no
further step. Configure → Verification shows
whether the appview has read the current verifier: **confirmed** once it has,
**pending** before then. Pending is not an error. The screen also has a
note the team keeps on which apps trust the verifier.

### The index

cairn keeps an index of verifications so that an account's screen can show
them. It indexes either **every issuer** on the network (the default) or a
**list of issuers** plus your verifier.

With a jetstream, the index follows new records live. After an outage it
carries on from just before where it stopped, even if the jetstream could
not be reached since cairn's first start. A **daily
reconcile** lists each known issuer's repo, adds what is missing and marks
as revoked what is gone; it also runs with no jetstream at all. It can't
discover an issuer it has never seen, so in every-issuer mode without a
jetstream, a brand-new issuer's verifications are missed until one is
seen.

In every-issuer mode anyone can become an issuer, so a reconcile lists at
most 2,000 issuers a day and carries on the next day where it stopped.
Configure → Verification shows how many issuers there are and how many
days a full cycle takes. The jetstream in this mode also delivers every
identity and account event on the network, which cairn reads and drops;
that stream is the mode's main cost.

## Link safety

**Link-safety rules** say what should happen when someone follows a link:
`block` it, `warn` first, or `whitelist` it. A rule matches a URL or a
whole domain and carries a reason. Manage them under **Configure → Link
safety**. Reading rules is open to the whole team; changing them needs the
`safelink` permission.

**cairn itself enforces nothing.** A rule takes effect only in a **link
service** that follows cairn's rules and checks the links a client sends
it (Zenith Social checks profile links against one). Connecting one is the
operator's job: see
[Integrations](integrations.md#link-services).

Things to know when writing rules:

- **A rule's URL and comment are widely shared.** Every team member sees
  them, every link service that follows cairn receives them, and a link
  service may tell anyone who asks whether a URL has a rule. Every rule
  form says so. Don't type a URL you read in a kryphocron or Umbrae post
  into a rule unless you accept that.
- **Links in kryphocron posts are never checked.** A kryphocron post with
  a bad link is handled the usual way: reported, read, and taken down or
  labeled.
- **Spellings.** cairn stores a rule's URL exactly as typed, so
  `a.example`, `A.example` and `https://a.example` are three rules in
  cairn and one in the link service. Removing any one of them removes the
  rule there.
- **Long URLs.** cairn refuses a URL over 2,000 bytes. Keep URLs with
  non-ASCII characters short: they grow when the link service encodes
  them, and one that grows too long stalls it.
- **Whitelist to block takes up to an hour** to reach everyone, because a
  whitelisted link's redirect can be cached for that long.
- **Feeds.** An outside rule feed can keep its own set of rules in step
  with cairn. Removing a feed's rule by hand doesn't last: the next sync
  adds it back. To override one, edit the rule in cairn, which replaces it
  with a rule of your own.

## Statistics

**Analytics** shows report statistics: daily figures per queue, per report
category, per moderator and overall. They are counts and sums only, hold
no content, and are never purged.

- **Today's** figures are refreshed about every 15 minutes.
- **Yesterday's** become final shortly after midnight UTC. Days are UTC
  calendar days.
- **Recompute stats** on an analytics detail screen recomputes a range of
  up to 31 days from the reports as they are now (it needs
  `stats.refresh`). A recomputed day can differ from its first figures,
  because a closure counts on the day of the report's current close.
- **A report closed by a scheduled takedown** counts as acknowledged on the
  day it was scheduled, or as a takedown if that happens before the day is
  final. If the schedule is cancelled later, that day keeps its count.
- **Choose your own dates** on the overview or a detail screen, up to 100
  days. A detail also steps by day, week, month or quarter. Pending and
  past-target figures on the overview are always as of now.
- **A queue's detail** counts its reports by reason. These are counted when
  you open the page, from the reports that are in the queue now, so they can
  differ from the daily figures.
- **Moderator history** (it needs `stats.moderators`) lists what one member
  did, newest first: their moderation events and their work on reports,
  with their notes. Choose a period, or a start and an end or length in UTC,
  and the types to list. Automated work is left out. What a schedule of theirs
  did when it ran is marked "Scheduled earlier". The figures above the list
  count the reports assigned to the member, whoever closed them. It never shows what a
  post says, or which posts the member opened.
- **No figures exist for days before statistics were first computed**, or
  for days when the service was stopped. Recompute the days you want.

An account's screen also shows its record as a reporter over the last 180
days: how many reports it made and how many of the subjects it reported
were taken down or labeled. Its **Timeline** counts its moderation events
per day, with its identity history.

For the operator: the settings are `[stats]` in the configuration (see
[Running cairn](running.md#configuration)), a recompute through the API
(`tools.ozone.report.refreshStats`) takes up to 100 days per request, and
`cairn_stats_last_success_timestamp_seconds` and
`cairn_stats_finalization_pending` are the metrics to watch. On a small
server with about 36,000 reports over 120 days, recomputing one day took
about 0.1 seconds and 100 days about 6.5 seconds.
