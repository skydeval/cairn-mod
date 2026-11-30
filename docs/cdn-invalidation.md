# CDN invalidation

When a record is taken down, its images may still sit in a CDN's cache and
its videos in a transcoding service's. cairn can tell them to drop that
media: Bunny's purge API, a CloudFront distribution, and a video
invalidation service, the same three Ozone supports, with the same
requests.

## What triggers it

A **record takedown** (`modEventTakedown` on a post or other record) with
blobs, on any moderation labeler, from `emitEvent`, the UI, or a divert's
follow-up takedown. The blobs are every blob of every version of the record
cairn has stored, **whatever the author's PDS**: a takedown that is
label-only at the PDS still invalidates. A takedown that names only some of
a post's images invalidates the others too.

Nothing else invalidates: not account takedowns or suspensions, not
reversals (a purge has no inverse; the CDN fetches the media again once it
is served), not labels, and not events brought over by `cairn import
ozone`. The caller's `targetServices` does not narrow it.

A takedown of a **kryphocron post** invalidates too. Each configured sender
then learns that this author had a kryphocron post blob with that CID taken
down. If a sender does not front kryphocron media, leave it unconfigured.

## Configuration

```toml
[cdn]
paths = ["/img/feed_thumbnail/plain/%s/%s@jpeg", "/img/feed_fullsize/plain/%s/%s@jpeg"]
image_uri_endpoint = "https://cdn.example.com"

[cdn.bunny]
access_key_file = "/etc/cairn/bunny-access.key"

[cdn.cloudfront]
distribution_id = "E2EXAMPLE"
credentials_file = "/etc/cairn/aws-credentials"
profile = "default"

[cdn.video]
url = "https://video.example.com/invalidate"
key_file = "/etc/cairn/video-invalidation.key"
```

Each sender is on when its table is present. Bunny and CloudFront need
`paths`; Bunny also needs `image_uri_endpoint`. The video service needs
neither. A missing or bad key exits 78, naming it.

**Path templates** are used as written. The first `%s` becomes the author's
DID and the second the blob's CID, as in Ozone; a third stays as it is, and
a template with one `%s` gets the DID only. A template with no `%s` purges
the same path on every takedown, which is almost always a mistake, so
`cairn serve` logs `cdn_path_without_placeholder` at start (and still uses
it).

**Bunny** purges `image_uri_endpoint` followed by each path, through
`https://api.bunny.net/purge?async=true&url=…` with the `AccessKey` header.

**CloudFront** invalidates, per blob, the endpoint's URL path followed by
each path. Where both bring a `/` (a bare-origin endpoint such as
`https://cdn.example.com` and a template starting with `/`), cairn keeps
one, so the path names the cached object; Ozone's join gives `//img/…`,
which purges nothing. With an endpoint such as `https://cdn.example.com/img`
and templates like `/feed_thumbnail/…`, the joins are the same.

**Video** is `POST <url>?did=<did>&cid=<cid>` with the `helper-key` header,
once per blob. The URL must be https; a service that is a plain-http
container needs TLS in front of it.

### Secrets

The Bunny key, the video key and the AWS credentials each live in a file,
never in the environment or the database: mode `0600`, owned by the user
cairn runs as, read at start. Back them up with the signing keys.

The CloudFront file is the AWS shared-credentials format, so you can point
at the one you already keep:

```ini
[default]
aws_access_key_id = AKIA…
aws_secret_access_key = …
# aws_session_token = …
```

cairn reads it again whenever its modification time changes, so a rotated
key needs no restart. Instance roles and container credentials are not
supported: they need calls to link-local metadata addresses, which cairn's
HTTP client refuses. Issue an access key that can do one thing:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": "cloudfront:CreateInvalidation",
    "Resource": "arn:aws:cloudfront::<account-id>:distribution/<distribution-id>"
  }]
}
```

No region is needed: the CloudFront API is global.

## Delivery

The takedown writes one invalidation per blob and sender in its own
transaction, so the takedown and the work to do are saved together. A
background worker in `cairn serve` then sends them, at most four requests
at a time. A restart picks up whatever was not sent.

- **Done** when Bunny answers `2xx` for every path, CloudFront `201`, or
  the video service `2xx`.
- **Retried** on network errors, timeouts, `408`, `429` and `5xx`, and on
  CloudFront's `TooManyInvalidationsInProgress`, `Throttling` and
  `ServiceUnavailable`, from 30 seconds, doubling, up to an hour apart, at
  most 12 attempts (about six hours). A CloudFront retry sends the same
  batch under the same `CallerReference`, which CloudFront answers with the
  invalidation it already made.
- **Failed** at once on any other `4xx` (a wrong key, an unknown
  distribution), or after the 12th attempt.

A failing or slow CDN never delays, fails or changes the takedown, its
labels or its pushes to PDSes and AppViews.

## When one fails

- The status header shows "N CDN invalidations failed" to members who can
  take things down on that labeler.
- The **Outbox** screen's CDN section lists every invalidation not
  delivered yet, with its sender, blob, attempts and last error (a status
  and code, never a key). A member who can take things down on the row's
  labeler gets a **Retry** button.
- `cairn admin cdn retry <id>`, or `--failed` for all of them, does the same
  from the host.
- The log has `cdn_invalidation_failed`, and `/metrics` has
  `cairn_cdn_invalidations{sender,state}`.

A retry reads the configuration again: it recomputes the paths from the
current templates and endpoint (and gives a CloudFront invalidation whose
paths changed a new `CallerReference`), so fixing a template and retrying
reaches the failed ones. Delivered invalidations are deleted after 30 days;
the takedown event is the record.

**Configure → Integrations** shows which senders are on, their templates,
endpoint and distribution, and each one's last success and failure. It is
for members who set up the primary labeler; the configuration itself is the
file.

## Coming from Ozone

`cairn import ozone` carries the settings over: `OZONE_CDN_PATHS` to
`[cdn] paths` (split on `,`, nothing trimmed), `OZONE_IMG_URI_ENDPOINT` to
`image_uri_endpoint`, `OZONE_BUNNY_ACCESS_KEY`, `OZONE_CF_DISTRIBUTION_ID`
with the `AWS_*` keys, and `OZONE_VIDEO_INVALIDATION_URL` and `_KEY`, each
secret into its own 0600 file. Ozone keeps no invalidation state, so none is
imported. If Ozone used an instance role for CloudFront (no `AWS_*` keys),
the import writes `[cdn.cloudfront]` commented out and says what to do.

What differs from Ozone, each for a reason:

- delivery is saved and retried (Ozone's in-memory queue loses work on a
  restart and never retries);
- Bunny's answer is checked (Ozone counts only network errors);
- secrets are files, and CloudFront credentials come from a file only;
- the `CallerReference`'s time is when the takedown was saved, so a retry
  reuses it;
- a bare-origin endpoint's CloudFront paths get one slash, not two;
- a configuration Ozone would accept and then fail on silently is refused
  at start.
