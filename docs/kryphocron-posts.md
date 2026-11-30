# Kryphocron posts

kryphocron posts (`tools.kryphocron.feed.postPrivate`) are posts
only their audience can read, served to members by prism. Moderating them
is cairn's first purpose; public `app.bsky.*` content is handled alongside.
This page is what cairn does differently for them. Umbrae posts are
a different thing, moderated by Umbrae labelers: see
[Labelers](labelers.md#umbrae-posts).

## Who may be moderated

A kryphocron post is moderated only by a moderation labeler with a kryphocron
twin. Its labels are signed by the twin and served only to prism (see
[Labelers](labelers.md#kryphocron-twins)). Without a twin, a report or action
on one is refused (`400 SubjectOutOfScope`).

A kryphocron post's author must be a community member, as prism reports it,
in every mode. While prism's membership answer can't be had, a new kryphocron
post can't be admitted (`503 MembershipUnavailable` or
`503 ScopeUnavailable`); the status header says only new kryphocron posts
wait.

Reports on a kryphocron post are sent to the labeler's public DID, as for any
other subject. Horizon does this.

## Capture

cairn keeps its own copies. When a kryphocron post is reported, and before
every takedown, cairn captures it:

1. from prism's record endpoint (`tools.cairn.appview.getRecordVersions`),
   which serves the version prism holds now;
2. from the author's PDS, when prism has no record, lacks the reported
   version, or fails.

cairn recomputes each version's CID from its value and records where it
came from, so the subject screen says how far each version is anchored to
the author. Captured versions are kept as evidence; only a deleted
account's purge (`[retention] deleted_account_days`) removes them.

While prism's record endpoint isn't deployed, set `[snapshot] e5 =
"absent"`: kryphocron posts are then read from their authors' PDSes at once.
Remove it as soon as prism ships the endpoint.

An uncaptured kryphocron post in a listing has a **Capture** button. The
report and subject screens show the reported post as a client would, with
up to two ancestors above it.

## Who sees them

Every member of the moderation team, whatever their role, sees every
kryphocron post cairn has captured, decoded, wherever cairn shows it. There is
no separate reveal step inside cairn. Give team access with that in mind.

- **Nothing decoded is kept at rest.** cairn stores the encoded record as
  captured and decodes it in memory each time it shows it. Swap must be off
  or encrypted, core dumps are blocked, and the proxy must not buffer
  `/ui/` to disk (see [Deployment](deployment.md#memory-stays-off-disk)).
- **Media** loads through `/ui/media/private/<did>/<cid>`, streamed from
  its host. An image is checked against its CID before any byte is sent; a
  video whose bytes stop matching is cut off, and the proxy must pass that
  abort through. Keep these paths out of access logs.
- **Outside cairn**, nothing decoded leaves it except to the moderator's
  browser. The inbox carries a kryphocron post's URI only, never its record,
  to reporters and authors alike. Link-safety rules never look at kryphocron
  posts.
- **Reveal in Horizon** (prism showing a moderator a kryphocron post's
  placeholder) is a separate grant, the `horizon.reveal` permission. See
  [Roles and permissions](roles-and-permissions.md#kryphocron-content).

## Enforcement

A takedown of a kryphocron post is a label from the twin, which prism
enforces, plus the usual PDS push when the author's PDS is a configured
community PDS. Reversing a `!takedown` makes prism fetch the post again;
cairn checks that it did (see [Integrations](integrations.md#re-index-checks)).

**Watch prism's kryphocron label stream.** While it is behind, prism applies
no new label on kryphocron posts. It also opens a short window in which
reversing an account's takedown can show that account's taken-down kryphocron
posts to their audience again, until prism reads each post's own
takedown. Keep its "behind since" short, and treat a kryphocron stream that
stays behind as an incident.
