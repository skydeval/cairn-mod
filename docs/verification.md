# Verification

A verification is a public record, `app.bsky.graph.verification`, in the
repo of the account that issues it. It says "this issuer vouches that this
account is the person known by this handle and display name". Anyone can
write one; what makes it count is that a reader (an app, an AppView) trusts
its issuer. A reader stops counting a verification once the account's handle
or display name no longer matches it, or once the issuer deletes the record.

cairn has **one verifier per instance**: one account whose repo holds every
verification cairn writes. Every labeler's team grants and revokes through
it. cairn also keeps an index of verifications other issuers have made.

## Setting up the verifier

1. Make an account for the verifier. It is normally its own account, not a
   labeler's: a labeler's identity may have no repo, and a separate account
   can be published as a trusted verifier without tying it to a label key.
2. Open **Configure → Verification** and, under "Set up the verifier", look
   the account up by handle or DID. cairn shows its DID, its handle and the
   PDS its DID document names before anything is saved.
3. Check the options and press **Save verifier**:
   - **Login service**: leave it empty for an account on a Locus or a
     self-hosted PDS (the login service is then its PDS). For an account an
     entryway signs in, such as one Bluesky hosts, enter the entryway
     (`https://bsky.social`).
   - **Issuers to index**: empty indexes every issuer; one handle or DID
     per line indexes those issuers and the verifier (see
     [The index](#the-index)).
   - **Jetstream**: the `wss` URL the listener reads; empty, only the daily
     reconcile keeps the index.
   - **Name the verifier to prism** (on by default): see
     [prism and Horizon](#prism-and-horizon).
4. Give cairn a way to write its repo (below).

The verifier is in force as soon as it is saved: grants and revocations,
the index's listener and reconcile, and what prism is told all follow the
new value without a restart. Changing it works the same way. **Remove
verifier** clears the settings (and signs the verifier out); the records
already written are not deleted, and the index stays listed.

Setting the verifier up, changing or removing it, and signing in or out as
it need `labeler.setup` on the primary labeler, as the instance's other
settings do (the built-in `owner` and `admin` roles). Every change is in the
instance's audit log; no secret is ever in it.

### How cairn writes the verifier's records

cairn tries three paths, in order, and writes nothing through a path that
is not open:

1. **A Locus that manages the account for this cairn** (no secret held).
   cairn writes each record, verifications and badges alike, through the
   Locus trust link, at a record key it picks before writing. An account a
   Locus manages has no password left (every way in, app passwords
   included, is refused), which is fine once the Locus writes verification
   records: the trust link is then the write path. An older Locus that does
   not write them yet answers that it does not, and cairn goes on to the
   next path.
2. **A sign-in as the verifier** (recommended for an account no Locus
   manages for this cairn). Press **Sign in as the verifier** on Configure →
   Verification and sign in as the verifier account. cairn asks only for its
   two collections (`app.bsky.graph.verification` and
   `app.nearhorizon.verification.badge`) and keeps the session to write
   later grants and revocations, refreshing it as it goes. A sign-in as any
   other account is refused and revoked, and nothing is kept. The screen
   shows who is signed in, since when, and the last write; if the session
   expires (its authorization server stops refreshing it), the screen says
   to sign in again, and until then nothing is written through it. **Sign
   out verifier** revokes it. The session's refresh token and its key are
   kept in the key directory (`verifier-oauth.json`, mode `0600`), never in
   the database; back it up with the key directory, or sign in again after
   a restore.
3. **An app password**, set in the configuration file only (below).

With no path open, a grant or revocation answers `503 VerifierUnavailable`
and writes nothing. The records go to the PDS the verifier's DID document
names (`#atproto_pds`), looked up again at each use, so an account that
moves is followed. While the DID does not resolve, or its document names no
PDS, Configure → Verification shows a banner and the sign-in and app
password paths answer `503 VerifierUnavailable`, writing nothing.

### Pinning it in the configuration file

The verifier can instead be set in the configuration file. A
`[verification]` section always takes precedence over the screen: while it
is there, Configure → Verification shows "Set in the configuration file"
with its values, read-only, and the form cannot change anything. The file is
also the only place to give the verifier an app password.

```toml
[verification]
did = "did:plc:…"                                  # the verifier account
login_url = "https://bsky.social"                  # where the app password signs in
password_file = "/etc/cairn/verifier.password"     # optional: an app password
# issuers_to_index = ["did:plc:…"]                 # absent: every issuer
# jetstream_url = "wss://jetstream2.us-east.bsky.network/subscribe"
# publish_to_prism = false                         # absent: true (prism is told to trust the verifier)
```

`did` and `login_url` go together. Without the section, the verifier set up
on the screen is used (or none).

**An app password.** Create an app password named "cairn verifier" on the
account (never use the account password) and put it, alone, in a file with
mode `0600` owned by the user cairn runs as. A bad file stops `cairn serve`
(exit 78). Back up the password file with the key directory.

**`login_url` is the login service, not necessarily the PDS.** It is where
the app password signs in and where its session is refreshed: the
account's PDS, or the entryway it signs in through (`https://bsky.social`
for an account Bluesky hosts). The records themselves are written at the
PDS the verifier's DID document names. The two URLs are never compared.

## Who may grant

Granting and revoking need `verification.manage` on the labeler the member
acts on. The built-in `owner`, `admin` and `verifier` roles hold it;
`moderator` does not. A custom role gets it by ticking the permission (see
[Roles and permissions](roles-and-permissions.md)). A pure verifier sees the
moderation screens read-only.

The labeler acted on is the one whose origin served the call on the Ozone
API (so the stock Ozone UI works on every moderation labeler's origin), and
the one selected in the labeler switcher in cairn's UI (a labels-only
labeler's team may verify too). It is recorded on the verification
("acted via") and on the audit row of that labeler. The record and the
issuer are the instance's whichever labeler acted.

## Granting and revoking

- **Verifications** (in the Setup menu) lists every verification cairn
  knows of, with filters for the issuer, the account, revoked or not, and
  the labeler acted through.
- **Grant**: look the account up by handle or DID; its current handle and
  display name are filled in from its profile. A verification naming
  anything else does not count for readers. An account that already has a
  valid verification by the verifier in cairn's index is skipped, and
  nothing is written.
- **Bulk grant**: one account per line, at most 100, each with its current
  profile's handle and display name; each line shows its result.
- **Revoke**, with an optional reason, deletes the record from the
  verifier's repo; cairn keeps the row, marked revoked by whom and why. A
  verification another issuer made cannot be revoked here.
- An account's subject screen has a Verification card: each verification of
  it, valid, stale (its handle or display name has changed since) or
  revoked.

The Ozone API's `tools.ozone.verification.grantVerifications`,
`revokeVerifications` and `listVerifications` work on every moderation
labeler's origin, and `tools.ozone.server.getConfig` names the verifier.
They handle the stock verification only: badges are given and removed in
cairn's UI.

## Badges

prism defines the badges a verifier can award, and which verifiers it
trusts; cairn's verifier is always trusted and can award any badge prism
lists. cairn reads the list from prism
(`app.nearhorizon.verification.getBadges`, public) and keeps it for a few
minutes. Each badge has an id, a name, a description and a colour; prism
marks one as the default (`verified`). An id over 64 bytes, or with
whitespace, `|`, `,` or `=`, is dropped from the list and refused at grant.

- **The default badge, `verified`,** is the stock verification record,
  exactly as above.
- **Any other badge** is an `app.nearhorizon.verification.badge` record in
  the verifier's repo: the account, the badge's id, and the account's
  handle and display name as its profile shows them when the badge is
  given (an empty display name when it has none). It is written through
  the same paths as a verification (the Locus trust link, else the app
  password). Like a verification, it counts only while the handle and
  display name still match.
- **Grant** and **Bulk grant** offer prism's badges, the default first.
  Bulk grant gives one badge to every account in the batch. An account
  that already validly holds that badge from the verifier is skipped.
  Giving a badge needs the account's profile to be readable, since the
  record must name its current values.
- **Removing** a badge (Revoke) deletes its record; prism stops showing
  it. "What the verifier has given" on the Verifications screen lists
  every badge and verification the verifier holds, with a filter by badge.
- The list and the Verification card show each award's badge by name and
  colour; a badge prism no longer lists shows its raw id.
- While prism cannot be reached, or does not serve badges yet, only the
  default badge is offered, so verifications keep working.

cairn indexes badge records like verifications (the jetstream subscribes
to both collections, and the reconcile lists both).

## The index

cairn indexes verifications in one of two modes:

- **Every issuer** (no `issuers_to_index`, the default): every
  verification on the network. With a jetstream, cairn receives the
  network's verification records, which are rare, and also every
  `#identity` and `#account` event on the network, which a jetstream does
  not filter by collection; cairn reads each one's kind and drops it. That
  stream of small frames is the mode's main load. The cursor moves only
  with verification records, so a reconnect after a quiet stretch replays
  every identity and account event since the last verification record (up
  to the jetstream's retention) and drops them again: the mode's largest
  burst.
- **Listed issuers**: those issuers and the verifier only. The jetstream
  sends only their events.

A **daily reconcile** lists, at each repo's PDS, the verifier's repo and
the issuers' (each listed one, or in every-issuer mode each issuer holding
at least one verification in cairn's index). It adds verifications it did
not have and marks revoked the ones whose record is gone. It repairs a
jetstream outage longer than the jetstream's retention, and runs without a
jetstream at all. It cannot discover an issuer it holds nothing from yet:
an issuer's first verification made during such an outage is missed until
the jetstream sees another.

In every-issuer mode anyone can become an issuer, so a run lists at most
2,000 issuers besides the verifier, in order, carrying on next day where it
stopped, and stops after an hour. Configure → Verification shows how many
issuers there are and how many days a full cycle takes. At most 2,001 paged
listings a day, one repo at a time.

## Who trusts the verifier

Readers decide. Bluesky's app counts verifications only from issuers on its
own list; a community verifier is not on it unless Bluesky adds it. Another
AppView trusts whom its operator configures. Configure → Verification shows
the verifier's account, the login service and PDS, the write path in use,
the index's state, whether prism has read the verifier (below), and a note
the team keeps on which readers trust it (an admin edits it).

### prism and Horizon

cairn names its verifier to prism, so Horizon shows the badges, with no
step for the operator. prism reads
`tools.cairn.verification.getTrustedVerifier` from the cairn that is its
label service, when it starts and each time it checks who may use Reveal,
and trusts the DID it names. It reads no other cairn, so a cairn that is
only on prism's list of moderation services has no say over it. cairn never
calls prism for this: grants and revocations are written as usual whether
prism has read the verifier or not.

- Unticking "Name the verifier to prism" on the screen (or
  `publish_to_prism = false` in the file) makes cairn name no verifier; prism then stops
  trusting the one it had.
- Configure → Verification shows the value named, when prism last read it
  and what it was served, and its state: **confirmed** once prism has read
  the current value, **pending** before then (never read, or read before
  the value changed). Pending is not an error. It stays pending while prism
  does not support verification.
