# Running cairn-mod

This page is for the operator: the person who installs cairn-mod, keeps
it running, upgrades it and backs it up, for a small community or a large
network. It starts with an install you can follow top to bottom (the
setup wizard), then covers configuring by file, the proxy, the
configuration file, upgrades, backups, monitoring, relays, CDN
invalidation and the command line. The page calls it cairn for short, as
its command is named.

If you moderate but don't run the server, read
[Moderating](moderating.md) instead.

Contents:

- [What you need](#what-you-need)
- [Install with Docker Compose](#install-with-docker-compose)
- [Running it without Compose](#running-it-without-compose)
- [The reverse proxy](#the-reverse-proxy)
- [Keeping content off disk](#keeping-content-off-disk)
- [Configuration](#configuration)
- [Umbrae support in the build](#umbrae-support-in-the-build)
- [Upgrading](#upgrading)
- [Backups](#backups)
- [Monitoring](#monitoring)
- [Relays](#relays)
- [CDN invalidation](#cdn-invalidation)
- [Commands](#commands)

## What you need

- **Postgres 14 or later**, reached directly. Don't put a transaction
  pooler in between: cairn holds a session-level lock for as long as it
  runs, and a pooler doesn't keep it.
- **One host for `cairn serve`**, with swap off or encrypted (see
  [Keeping content off disk](#keeping-content-off-disk)).
- **A reverse proxy** that terminates TLS, with one hostname per labeler
  identity. A new install has two: the primary labeler's public host and
  its kryphocron twin's host. Each labeler you add later brings one or two
  more. The repository ships a Caddyfile and an nginx configuration in
  `cairn-mod/deploy/`.
- **Two DIDs and two signing keys**, one pair for the primary labeler and
  one for its kryphocron twin, and an account (a repo at a PDS) for the
  public one. [Labelers](labelers.md) explains what these are. The
  Compose install's setup wizard makes the DIDs from your domain and
  generates the keys.
- **An OAuth client key**, which the web UI uses for sign-in. The wizard
  generates it too.
- **The horizon-prism-rs appview, for the kryphocron and Umbrae layers
  only.** It serves kryphocron and Umbrae content and enforces cairn's
  labels on it. Public moderation works without one; what depends on
  the appview waits until `[prism]` is configured. See
  [Integrations](integrations.md#prism) for what to ask the appview's operator.

Three words come up everywhere below:

- A **labeler** is an ATProto service that publishes labels. One cairn
  runs one or more of them.
- The **primary labeler** is the one named in the configuration file. Its
  public DID is also cairn's own service identity.
- A **kryphocron twin** is a labeler's second identity, which labels
  kryphocron posts and serves those labels to the appview alone.

## Install with Docker Compose

`cairn-mod/deploy/docker-compose.yml` pulls cairn's published image and runs cairn,
Postgres 16 and Caddy. You need Docker with Compose, a domain pointing at
the machine in DNS, and ports 80 and 443 free. Run every command below
from `cairn-mod/deploy/`.

**1. Set your domain** in `docker-compose.yml`. It is the one marked value
at the top of the file:

```yaml
x-cairn-domain: &domain cairn.example.com
```

This is the host people open cairn at, and the primary labeler's public
host. Nothing else needs editing, and there is no `.env` to write.

**2. Start:**

```sh
docker compose up -d
```

The first run pulls the image (`ghcr.io/skydeval/cairn-mod`, for amd64 and
arm64). To build from source instead, for example with Umbrae support,
swap the `image` line for the commented `build` block in the compose file.

**3. Read the setup key:**

```sh
docker compose logs cairn
```

cairn has no configuration yet, so it starts in setup mode and prints a
one-time setup key and the address to open:

```
cairn setup: this cairn is not set up yet. Open https://cairn.example.com/setup and enter this setup key:

    3f9c…
```

If the log says to set the domain instead, step 1 was skipped: cairn
refuses to start setup with the placeholder domain.

**4. Open the address, enter the key and answer the wizard.** It asks for:

- **Moving from Ozone:** tick the box to import an existing Ozone install
  instead of starting empty. See [Moving from Ozone in the
  wizard](#moving-from-ozone-in-the-wizard); unticked, the wizard goes on
  as below.
- **The owner:** your handle or DID. Nothing in the UI or the API can
  create the first owner, so setup does. A handle is resolved and checked
  in both directions, and the DID is what gets stored.
- **A name** for the service, shown when someone signs in to it.
- **Cloudflare:** tick the box if the domain is behind Cloudflare's proxy
  (the orange cloud). See [Behind Cloudflare's proxy](#behind-cloudflares-proxy).
- **The kryphocron twin's host**, **the appview**, **the client** and **the
  relays**: each on its own step, each with a Skip button. Skip the appview if
  you moderate public content only. Skipping the
  twin's host keeps the default, `kryphocron.` before your domain; the
  host can't change afterwards. Everything else can be set later.

Finishing writes cairn's configuration and three generated keys into the
`cairn-config` volume, creates the database's tables and names the owner.
cairn then starts as a normal instance by itself, and the wizard and the
key are gone for good.

**5. Sign in** at `https://cairn.example.com/ui/login` as the owner.

### Moving from Ozone in the wizard

The wizard's first step runs [`cairn import ozone`](#cairn-import-ozone)
for you. Before starting cairn:

1. **Let cairn's container see the Ozone install.** In
   `docker-compose.yml`, under the `cairn` service's volumes, uncomment
   the line marked "Moving from Ozone" and put your Ozone directory (the
   one with its compose file and env file) on its left:

   ```yaml
   - /ozone:/import/ozone:ro
   ```

2. **Let cairn reach Ozone's database.** Uncomment the `- ozone` network
   under the `cairn` service and the `ozone` network at the end of the
   file, with the name `docker network ls` shows for Ozone's network
   (`ozone_default` for an install in `/ozone`). Or give the database's
   address in the wizard instead.
3. `docker compose up -d`, and open the wizard with the key from the log.

Then, in the wizard:

- **Where Ozone is:** keep `/import/ozone` (or name the env file itself).
  cairn reads Ozone's env file and connects to its database at once, and
  shows what it found: Ozone's service DID and address, the database, and
  the Ozone version. A path the container doesn't see, or a database it
  can't reach, is refused with what to change. Optional fields: Ozone's
  database URL in place of the env file's, and rewrites (as `--rebase`:
  a host `postgres=10.0.0.5:5432`, or an address). If Ozone's database
  host is `postgres`, the name of cairn's own database too, name it by its
  container name instead (`docker ps` shows it).
- **The owner, Cloudflare, the twin's host and the appview** as for a new
  install; the appview's DID is required. The name, client and relays steps are
  skipped: the import's configuration takes cairn's defaults for them
  (change them later), and the service DID, labeler key, team and label
  definitions come from Ozone.
- **Review:** stop Ozone's own containers, keeping its database running,
  then **Check the import**. That is the importer's dry run: it holds
  Ozone's database quiet for at least 75 seconds while the page refreshes,
  then shows its report (rows per table, notes, refusals, worded as the
  importer words them). When it passes, **Import and finish setup** runs
  the import itself; cairn then starts on the imported data.

cairn is served at your domain: with a did:web service DID the domain
must be Ozone's host. The import's report stays readable under
Configure → Import (the `import_run` and `import_item` rows). Afterwards,
re-comment the lines you uncommented.

### What setup mode is

- cairn enters setup mode only when it has no configuration file and the
  database has no member. With a configuration file it never does, and
  with members but no configuration it refuses to start rather than run
  setup over an existing install.
- In setup mode cairn serves the wizard and nothing else: every other
  route answers 503.
- The setup key is new at every start in setup mode, and cairn keeps only
  its hash. The wizard is served only for your domain and only over HTTPS;
  a few wrong keys lock the form for a minute.
- The configuration the wizard wrote is
  `/var/lib/cairn/config/cairn.toml` in the container. Read it with
  `docker compose exec cairn cat /var/lib/cairn/config/cairn.toml`; to
  change it, see [Changing the configuration later](#changing-the-configuration-later).

### Behind Cloudflare's proxy

Out of the box Caddy asks for a public certificate for your domain and
serves its own internal certificate until one is issued. That works with
the domain pointed straight at the machine, and it also lets a domain
proxied by Cloudflare in the "Full" SSL mode reach the wizard.

Ticking the wizard's Cloudflare box (or Configure → Proxy later) tells
Caddy the site is behind Cloudflare's proxy. Caddy then:

- stops asking for a public certificate, since Cloudflare's proxy gets in
  the way of some of the checks;
- serves a Cloudflare origin certificate if you provide one, as
  `config/proxy/cloudflare-origin.pem` and
  `config/proxy/cloudflare-origin.key` beside the compose file: set
  Cloudflare's SSL mode to **Full (strict)**;
- otherwise serves its internal certificate: set the SSL mode to **Full**;
- takes each visitor's address from Cloudflare's `CF-Connecting-IP`
  header, for connections that come from Cloudflare's addresses, so logs
  and limits see the visitor and not Cloudflare.

The **Flexible** mode is not supported: cairn is never served over plain
HTTP. A change takes a few seconds to apply, with no restart, and
`docker compose logs caddy` says which certificate is in use and which
SSL mode it needs. When the wizard is opened through Cloudflare it ticks
the box for you.

The list of Cloudflare's addresses is built into cairn
(`cairn-mod/src/proxy.rs`, from <https://www.cloudflare.com/ips/>). It
needs refreshing when Cloudflare changes theirs.

### The kryphocron twin's host

The twin serves nothing until its host reaches cairn. When you want it
(the appview's operator will ask for it), point the twin's name at the machine
in DNS and put it in a `.env` file beside the compose file:

```sh
CAIRN_KRYPHOCRON_DOMAIN=kryphocron.cairn.example.com
```

Then `docker compose up -d`. Caddy gets its certificate and routes it.

### Changing the configuration later

Most settings are changed in the UI under Configure. For a key that only
the configuration file has (see [Configuration](#configuration)), copy
the wizard's file out, edit it, and run cairn from your copy:

```sh
mkdir -p config
docker compose cp cairn:/var/lib/cairn/config/cairn.toml config/cairn.toml
```

A `config/cairn.toml` wins over the wizard's file from the next
`docker compose up -d --force-recreate cairn`. Its key paths still point
into the `cairn-config` volume, which is fine: leave them.

### Building from source

Without Docker, build the `cairn` binary from a release's source (Rust 1.90
or newer):

```sh
git clone https://github.com/skydeval/cairn-mod
cd cairn-mod/cairn-mod
git checkout v0.3.4   # the release you want
cargo build --release --locked --bin cairn
```

The binary is `target/release/cairn`.

You then run Postgres and a proxy yourself, and configure cairn by file
(below).

### Configuring by file

You can skip the wizard and write the configuration yourself. With a
`config/cairn.toml` in place before the first start, setup mode never
runs.

**1. Make the configuration folder and the three key files.** The folder
`config/` is mounted read-only into the container as `/etc/cairn`.

```sh
mkdir config
openssl rand -hex 32 > config/label.key
openssl rand -hex 32 > config/kryphocron-label.key
openssl rand -hex 32 > config/oauth.key
chmod 600 config/*.key
sudo chown 1000:1000 config/*.key
```

Each key is 32 random bytes written as 64 hex characters. The two label
keys are secp256k1 keys and the OAuth key is a P-256 key; random bytes are
a valid key for both. The container runs as user 1000, and cairn refuses a
key file that isn't mode `0600` and owned by its own user.
`kryphocron-label.key` is the kryphocron twin's key.

**2. Write `config/cairn.toml`** from the example:

```sh
cp cairn.example.toml config/cairn.toml
```

Edit the values it marks as yours. Without its comments and optional
parts, it is:

```toml
[service]
did = "did:web:cairn.example.com"
public_url = "https://cairn.example.com"
signing_key_path = "/etc/cairn/label.key"

[kryphocron_labeler]
did = "did:web:cairn-kry.example.com"
public_url = "https://cairn-kry.example.com"
signing_key_path = "/etc/cairn/kryphocron-label.key"

[labelers]
key_dir = "/var/lib/cairn/labeler-keys"

[prism]
did = "did:web:prism.example.com"

[ui]
oauth_key_path = "/etc/cairn/oauth.key"
```

`[service]` is the primary labeler's public identity and
`[kryphocron_labeler]` is its kryphocron twin. The two must have different
DIDs, hosts and keys. `key_dir` is the compose file's `cairn-keys` volume;
leave it as it is. Every path in the file is a path inside the container,
so a file the configuration names later (a password file, say) goes in
`config/` and is named as `/etc/cairn/<file>`. Every other key is
described under [Configuration](#configuration).

`[kryphocron_labeler]` and `[prism]` may be left out. Without
`[kryphocron_labeler]` the twin's host is `kryphocron.` before the
`[service]` host, with the key file `kryphocron-label.key` beside
`[service] signing_key_path`. Without `[prism]` cairn runs with no appview,
and everything that depends on one waits until it is configured.

**3. Set the domain** in `docker-compose.yml` as above (the host of
`[service] public_url`), and write `.env`:

```sh
CAIRN_KRYPHOCRON_DOMAIN=cairn-kry.example.com
CAIRN_OWNER=you.example.com
```

- `CAIRN_KRYPHOCRON_DOMAIN` is the twin's host: the host of
  `[kryphocron_labeler] public_url`. Point it at this machine in DNS; Caddy
  gets its certificate.
- `CAIRN_OWNER` is your handle or DID. The first start, on an empty
  database, names this account the owner. Later starts don't read it.
- `POSTGRES_PASSWORD`, optional, is the database's password, set when the
  database is first created (letters and digits only: it goes into a
  URL). The database listens only on the compose file's private network,
  where cairn is its one client, so the default is the fixed word `cairn`.

**4. Start:**

```sh
docker compose up -d
```

`docker compose ps` shows cairn as `healthy` once its sign-in page
answers, and `docker compose logs cairn` shows why if it doesn't. A start
that stops with exit code 78 names the configuration key or file it
refused.

Without `CAIRN_OWNER`, name the owner yourself before the first start:
`docker compose run --rm cairn migrate --owner you.example.com`.

**5. Sign in** at `https://cairn.example.com/ui/login` with that account.

### After the install

From here:

- Add and publish your labelers, and, for the kryphocron and Umbrae
  layers, ask the appview's operator to follow them:
  [Labelers](labelers.md#publishing).
- Add your team: [Moderating](moderating.md#roles-and-permissions).
- Connect your PDS and your client: [Integrations](integrations.md).

What the compose file does for you:

- **cairn:** one replica, the old container stopped before the new one
  starts, no swap for the container, a 90-second stop, `cairn migrate`
  before every `cairn serve` once there is a configuration, and a health
  check on the sign-in page.
- **The configuration:** the `cairn-config` volume, where the setup wizard
  writes `cairn.toml` and its three keys.
- **The key directory:** the `cairn-keys` volume, with the owner and mode
  cairn requires, so labelers can be added, a verifier signed in and
  labels written in community posts with no further setup (see
  [The key directory](labelers.md#the-key-directory)).
- **Postgres:** the `postgres-data` volume, and cairn starts only once the
  database accepts connections.
- **Caddy:** the two hosts, routed as [The reverse proxy](#the-reverse-proxy)
  describes, with their certificates kept in a volume. Its start script
  (`caddy-start.sh`) applies what cairn says about Cloudflare's proxy,
  which cairn writes as one file in the `caddy-site` volume the two share.
  cairn has no other access to Caddy or to Docker.
- **Logs:** at most 100 MB a container. If a link service follows cairn's
  link-safety rules, ship cairn's logs somewhere that keeps them longer
  (see [Backups](#backups)).

Back up the `postgres-data`, `cairn-keys` and `cairn-config` volumes and
the `config/` folder (see [Backups](#backups)). `docker compose down -v` deletes the
volumes: never run it on an install you want to keep.

What stays optional, as commented lines to uncomment:

- **A further labeler's host:** a site block in `Caddyfile` (it carries an
  example of each kind), then `docker compose restart caddy`.
- **Umbrae support:** included in the published image; turn it on with
  `[umbrae] enabled` (see
  [Umbrae support in the build](#umbrae-support-in-the-build)).
- **Your own proxy instead of Caddy:** the `ports` line of the cairn
  service, which publishes cairn to `127.0.0.1:8080` only, with the caddy
  service removed.

One-off commands run in the same image with the same mounts:
`docker compose exec cairn cairn admin status` on the running container,
or `docker compose run --rm cairn admin status` when it is stopped.

## Running it without Compose

The same rules apply however you start it.

- **One `cairn serve` per database.** A second process against the same
  database waits for the first to exit. Never run replicas.
- **Update stop-first.** Stop the old process, run `cairn migrate`, start
  the new one. An orchestrator that waits for the new process to be
  healthy before stopping the old one waits for ever.
- `cairn serve --listen <addr>` sets the listen address (default
  `0.0.0.0:8080`). Bind it to localhost or a private network: the proxy is
  the only way in.
- The database URL comes from the environment variable named by
  `[database] url_env` (default `CAIRN_DATABASE_URL`). Besides it, cairn
  reads only `RUST_LOG`, the log filter (default `info`).
- Every command reads the file given with `--config` (default
  `/etc/cairn/cairn.toml`).
- A database that can't be reached at startup is retried every 5 seconds.
  If the lock connection fails while serving, the process exits 70 so its
  supervisor restarts it.
- **Give a stop 90 seconds.** On `SIGTERM` cairn stops taking new emails
  and blob diverts, gives open connections up to 20 seconds, then gives
  the emails and diverts already under way up to 60 seconds more to finish
  and be recorded.

An email or divert still running when the time runs out is cut off. Its
row in the `outside_call_intent` table stays open, and the next start
marks it `unknown` and logs `outside_call_unsettled`: the call may or may
not have been made, and no event records it.

### Under systemd

The repository ships no unit file. A unit for `cairn serve` should have:

```ini
[Service]
ExecStartPre=/usr/local/bin/cairn migrate --config /etc/cairn/cairn.toml
ExecStart=/usr/local/bin/cairn serve --config /etc/cairn/cairn.toml
KillSignal=SIGTERM
KillMode=control-group
TimeoutStopSec=90
Restart=on-failure
```

- `ExecStartPre` runs `cairn migrate` before every start, so an older
  binary never serves a database a newer one has migrated: its migrate
  exits 70 and the unit doesn't start.
- `TimeoutStartSec` (90 seconds by default) bounds that migrate. Raise it
  for a large database, whose first migrate after an upgrade can take
  longer.
- Check an existing unit with
  `systemctl show cairn -p TimeoutStopUSec -p KillMode -p KillSignal`.

## The reverse proxy

Use the shipped templates (`cairn-mod/deploy/Caddyfile`,
`cairn-mod/deploy/nginx/cairn.conf`), or carry the same rules into your
own proxy, load balancer or CDN.

- **Every labeler hostname goes to the one `cairn serve`, with `Host`
  passed through unchanged.** cairn tells its labelers apart by `Host`; a
  host it doesn't know is served as the primary's. Caddy passes it by
  default. In nginx, set `proxy_set_header Host $host`. The templates
  carry commented example blocks for added labelers, and each labeler's
  setup screen shows the exact blocks for its hosts.
- **A kryphocron twin's host proxies only five paths:**
  `/.well-known/did.json`, `/xrpc/com.atproto.label.queryLabels`,
  `/xrpc/com.atproto.label.subscribeLabels` (a WebSocket), and the two
  routes the appview reads the twin's profile from,
  `/xrpc/tools.cairn.labeler.getKryphocronProfile` and
  `/xrpc/tools.cairn.labeler.getKryphocronProfileBlob`. It answers 404 to
  everything else. Don't log its requests: the appview's `Authorization` header
  goes to it. The shipped templates pass exactly these five.
- **The setup wizard needs `X-Forwarded-Proto`.** cairn serves first-run
  setup only for requests the proxy marks as HTTPS
  (`X-Forwarded-Proto: https`) for the instance's own host. Caddy sets the
  header by default, and the nginx template sets it.
- **Behind Cloudflare's proxy,** take the client address from
  `CF-Connecting-IP` for connections from Cloudflare's addresses only. The
  compose setup does this when the Cloudflare box is ticked (see
  [Behind Cloudflare's proxy](#behind-cloudflares-proxy)); in a proxy of
  your own it is yours to configure.
- **Nothing under `/ui/` is written to disk.** In nginx that's
  `proxy_max_temp_file_size 0`. Caddy streams and has no disk buffer.
  Never enable a proxy cache.
- **`/ui/media/` is unbuffered.** Allow up to 180 seconds between bytes
  from cairn (a status line can take 120 seconds, and a slow video source
  can leave long pauses) and 60 seconds for the client. In nginx:
  `proxy_buffering off`, `proxy_read_timeout 180s`, `send_timeout 60s`. In
  Caddy: `flush_interval -1`, with no response-header timeout.
- **Proxy over HTTP/1.1** (`proxy_http_version 1.1` in nginx). When cairn
  aborts a media response because the bytes don't match their content
  hash, the browser must see a broken response, not a complete one.
  nginx's default HTTP/1.0 hides the abort.
- **Keep `/ui/media/kryphocron/` and `/ui/media/umbrae/` out of access
  logs.** These paths serve kryphocron and Umbrae media: the path names
  the blob, and the response size is the blob's size. The shipped
  templates exclude both.
- **Pass `/direct/` on the primary's host through to cairn** if you use
  Umbrae. The appview and the client call it there. The shipped templates pass
  every path on that host.
- **Long requests get a 200-second read timeout:**
  `/xrpc/tools.ozone.moderation.emitEvent`,
  `/xrpc/tools.ozone.moderation.emitEvents`,
  `/xrpc/tools.ozone.report.refreshStats`, and the UI's `/ui/email/`,
  `/ui/analytics/refresh`, `/ui/workspace/run/` and
  `/ui/custom-actions/run` posts. Other routes
  keep the proxy's defaults.
- **Pass the client's address in `X-Forwarded-For`**, as the last entry, as
  the shipped templates do. cairn reads it to limit what one address can
  take up: 50 label stream connections and 20 pending sign-ins. (An IPv6
  address counts as its /64. Behind Cloudflare, cairn uses its
  `CF-Connecting-IP` header.) Without it only the limits on the total apply.
- **Allow request bodies of 6 MB** on the hosts that proxy everything: a
  link feed's `tools.ozone.safelink.syncSource` may send 5 MiB. nginx's
  default is 1 MiB, so the template sets `client_max_body_size 6m`. Caddy
  has no limit.
- **Post searches:** the words are in the address of `/ui/search`. The
  shipped templates keep that page out of the access log. The next page
  opened from it sends the address as its `Referer`, so leave that out of
  your log format as well if the words must not be kept.
- **WebSockets:** `subscribeLabels` is a WebSocket on every labeler host.
  Pass the upgrade through, with a long read timeout (the nginx template
  uses one hour).
- **`/metrics`** is on the primary's host and the templates pass it
  through. Restrict it at the proxy if it shouldn't be public.

**Minimum releases.** Caddy 2.8.4 or later (`log_skip` needs 2.8; the
compose file pins 2.11.9, and releases before 2.11.4 have known security
problems), or nginx 1.28.0 or later, with the shipped
template. On these, a media response cairn aborts reaches the client as a
broken transfer over HTTP/1.1 and HTTP/2, with or without a
`Content-Length`. On an older release or a changed template, check your
proxy's abort behaviour before relying on it.

### Outgoing requests

cairn makes its own requests to the network directly, over https, and only to
public addresses. It ignores `HTTPS_PROXY`, `HTTP_PROXY` and `ALL_PROXY`: a
proxy looks names up itself, so it would get round the check that keeps cairn
off your internal network. cairn's host needs direct outgoing https.

## Keeping content off disk

The moderation team can read reported kryphocron and Umbrae posts, and the
posts above them, in cairn (see
[Moderating](moderating.md#kryphocron-and-umbrae-posts)).
cairn stores those records encoded, as it captured them, and decodes them
in memory each time it shows one. Decoded content and media bytes must
never reach disk.

- **Swap must be off, or encrypted.** The compose file gives the container
  no swap. Elsewhere, configure the host.
- **Core dumps.** cairn disables its own core dumps at startup and exits
  without a dump on every catchable crash signal. On a host whose kernel
  pipes core dumps to a helper (`kernel.core_pattern` starting with `|`,
  as systemd-coredump and apport do) and has `fs.suid_dumpable = 2`, the
  kernel can still dump cairn. cairn logs
  `core_pattern_dumps_non_dumpable` at startup on such a host. If you see
  it, set `fs.suid_dumpable` to 0 or stop piping core dumps.
- **The proxy must not buffer to disk** (above).
- **Moderators' browsers.** Ask the team to use a browser profile with the
  disk cache off. cairn sends `no-store` on everything it shows, but the
  browser is the last place media could be written down.

Two numbers for planning: the largest images need about 87 KB/s from cairn
to the moderator to arrive within cairn's time limit, and cairn opens at
most 8 streams to any one source host, images and video together. Where
most media comes from one PDS, those 8 are shared by every moderator
viewing media at once.

## Configuration

One TOML file, plus one environment variable for the database URL (and
`RUST_LOG` for the log filter). Secrets
are always files, never values in the configuration or the environment.

How cairn treats a bad value depends on the key:

- **Set aside.** For most optional keys, a bad value is logged
  (`config_set_aside`) and the default applies. An unknown key or section
  is set aside the same way.
- **Stops the start (exit 78).** For keys where ignoring a bad value would
  be unsafe. The tables below mark these "strict".

### `[service]` and `[kryphocron_labeler]`: the primary labeler

`[service]` is the primary labeler's public identity. Every key is strict.

| Key | Default | Meaning |
|---|---|---|
| `did` | required | The public labeler's DID, and cairn's own service identity. |
| `public_url` | required | Its https origin, with no path. |
| `signing_key_path` | required | Its label signing key: a secp256k1 key as 64 hex characters, mode `0600`, owned by cairn's user. |
| `pds_url` | none | The PDS that holds its account's repo, where its records are published. |
| `repo_key` | none | The repo's `#atproto` key, for a `did:web` document cairn serves. |
| `mode` | follow the appview | A ceiling on what cairn treats the appview as indexing: `kryphocron_only`, `community` or `full`. See [Architecture](architecture.md#modes). |
| `profile_link` | `https://bsky.app/profile/{actor}` | Where `/` on every public labeler host redirects. An https template with `{actor}` exactly once, filled with the labeler's handle or DID. |
| `horizon_url` | none | A fallback for the client that "Open in" links lead to: an https origin with no path. The client is normally set in the UI, and the value saved there wins. See [Integrations](integrations.md#choosing-the-client). |
| `horizon_origins` | `[]` | Not used. A list of https origins is accepted, so older files load; any other value stops the start. |

`[kryphocron_labeler]` is the primary's kryphocron twin. It takes `did`,
`public_url`, `signing_key_path`, and optionally `pds_url` and `repo_key`,
with the same meanings. Its DID, host and key must all differ from the
public identity's. The section may be left out: the twin is then the host
`kryphocron.` before the `[service]` host, with that host's `did:web` and
the key file `kryphocron-label.key` beside `[service] signing_key_path`. A
section that is present needs its `did` and `public_url`.

Once cairn has started, these DIDs and hosts are fixed: a later start with
different ones exits 78. Setting `CAIRN_SIGNING_KEY` in the environment is
also a startup error, because keys must be files.

### Everything else

| Section | Key | Default | Meaning |
|---|---|---|---|
| `[database]` | `url_env` | `CAIRN_DATABASE_URL` | The environment variable that holds the database URL. Strict. |
| `[prism]` | `did` | none | The appview's DID. Strict. Without it cairn runs with no appview: every call to the appview fails as it does while the appview is unreachable, and no caller is taken for the appview. |
| | `url` | from the appview's DID document | If set, it must equal the `#bsky_appview` endpoint in that document, or every read from the appview fails. Strict. |
| | `restore_grace_hours` | 25 | Keep it one hour above the appview's `restore_wait_hours`. At most 87600. See [Integrations](integrations.md#prism). |
| | `umbrae_posts` | `"off"` | `"read"` lets cairn read Umbrae posts from the appview. Set it when the appview serves them to cairn. See [Integrations](integrations.md#umbrae). |
| `[umbrae]` | `enabled` | `false` | Turns Umbrae on. Needs a build with [Umbrae support](#umbrae-support-in-the-build); `true` on a build without it exits 78. |
| `[labelers]` | `key_dir` | none | The key directory. Without it, no labeler can be added. See [Labelers](labelers.md#the-key-directory). |
| `[relays]` | `urls` | `wss://bsky.network`, `wss://relay.fire.hose.cam` | The relays cairn follows; `[]` turns the relay log off. See [Relays](#relays). |
| | `verify_fetches_per_minute` | 60 | DID-document fetches each relay can cause. |
| | `hosting_events` | `true` | Whether relay changes become hosting events. Strict. |
| `[retention]` | `deleted_account_days` | 90 | How long a deleted account's data is kept before it is purged. Cases being worked hold the purge. |
| `[hydration]` | `appview_url` | none | The appview cairn reads profiles and context from (usually the horizon-prism-rs appview's). |
| | `fallback_appview_url` | `https://api.bsky.app` | Used when the first doesn't answer. |
| | `search_appview_url` | none | The appview the [post search](moderating.md#searching-posts) asks, signed as your service. It must answer `app.bsky.feed.searchPosts`; many refuse it. If yours does, the screen says so and the log has one `search_appview_refuses` warning: name another. Without it there is no search screen. |
| `[snapshot]` | `public_sources` | `["prism", "pds", "appview:https://api.bsky.app"]` | Where cairn reads public records from, in order: `prism`, `pds`, `record_cache:<https URL>`, `appview:<https URL>`. |
| | `e5` | unset | Set to `"absent"` when the horizon-prism-rs appview doesn't serve its record endpoint. See [Integrations](integrations.md#where-captures-come-from). |
| `[media]` | `max_image_bytes` | 10485760 | The largest image cairn shows. |
| | `max_video_bytes` | 300000000 | The largest video it streams. |
| | `max_concurrent_streams` | 32 | Media streams at once, in all. |
| | `max_concurrent_image_checks` | min(8, streams) | Images held for checking at once. Memory use is about this times `max_image_bytes`. |
| | `sources` | none | Extra blob sources: `https://…/{did}/{cid}` templates that serve original bytes. From these and from an author's PDS, cairn follows up to 5 redirects, to https names only. |
| `[enforcement]` | `reversal_settle_secs` | 120 | 30 to 3600. See [Integrations](integrations.md#pds-targets). |
| | `admin_pds` | the first PDS target | The DID of the PDS target that account-search and hosting-history reads are passed to. Strict. |
| `[[enforcement.pds]]` | `url`, `did` | none | A PDS target that carries out cairn's takedowns. Optional `previous` (earlier `{url, did}` pairs after a rename) and `headers_file` (extra headers sent on every call to it). Strict. |
| `[[enforcement.appview]]` | `url`, `did` | none | An appview that takes cairn's account and blob takedowns the same way. Optional `previous`. Strict. |
| `[blob_divert]` | `url` | none | A blob divert service (https). Without the section there is no divert. Strict. |
| | `password_file` | none | Its admin password, in a `0600` file. Required with `url`. |
| | `max_bytes` | 314572800 | The largest blob a divert sends. The download from the author's PDS follows redirects as media does; the upload follows none. |
| `[cdn]` and its tables | | none | See [CDN invalidation](#cdn-invalidation). Strict. |
| `[reports]` | `reasons_file` | built-in list | Read once, on the first start, as the primary's starting report reasons. |
| `[labels]` | `definitions_file` | built-in list | Read once, on the first start, as the primary's starting label values. |
| `[assignments]` | `report_claim_minutes` | 5 | 1 to 1440. How long a temporary report claim lasts. |
| `[inbox]` | `appeal_window_months` | 6 | 1 to 120. How long after an action its author may appeal. Strict. |
| | `policy_default_url` | Bluesky's community guidelines | The https link an author sees for a takedown whose policy has no link of its own. Set it to your own guidelines. Strict. |
| | `start_at` | none | A time (RFC 3339). The inbox shows nothing from before it. An older action can still be appealed, within the same window; its details stay out of the inbox. Strict. |
| | `appealable_tags` | `[]` | Tags on an account that its owner may appeal when there is no takedown or label to appeal. The answer never names the tag. Strict. |
| | `push_enabled` | `false` | Queues each inbox notification for a push worker. Turn it on only with a worker: see [Push notifications](integrations.md#push-notifications). Strict. |
| `[team]` | `online_window_secs` | 300 | A member counts as online with activity this recent. Strict. |
| | `online_excluded_dids` | `[]` | Accounts never listed as online. Strict. |
| `[strikes]` | `suspension` | none | Strike thresholds, `"count:hours,…"`. See [Moderating](moderating.md#strikes-and-standing). Strict. |
| `[tags]` | `report_tags_disabled` | `false` | Turns off the `report:*` auto-tags. Strict. |
| | `language_tag_record_types` | all | A list of the record types that get an automatic `lang:*` tag, each a type (`app.bsky.feed.post`), a namespace (`app.bsky.*`) or `*`. An empty list is none. Accounts are always tagged; chat messages and conversations never are. Strict. |
| `[stats]` | `computer_interval_minutes` | 15 | How often report statistics are computed; 0 or less turns the computer off; at most 2147483647. Strict. |
| | `reporter_window_days` | 180 | The window for a reporter's statistics; at least 1. Strict. |
| | `finalize_after_minutes` | 5 | Yesterday's figures become final no earlier than this long after midnight UTC; 0 to 1439. Strict. |
| `[ui]` | `oauth_key_path` | required | The OAuth client key: a P-256 key as 64 hex characters, with the signing keys' file rules. Strict. |
| | `oauth_client_name` | `cairn` | The name the sign-in screen shows. |
| | `email_pds_domains` | `[]` | PDS host suffixes the email composer treats as able to receive email. |
| | `strike_email_template_id` | none | The template (its decimal id, as a string) that turns on the automated strike email. |
| `[chat]` | `url`, `did` | none | A chat service to read reported chat context from. Both or neither. Strict. See [Moderating](moderating.md#chat). |
| `[verification]` | `did`, `login_url` | none | Pins the instance's verifier in the file instead of the UI. Both or neither. Strict. See [Moderating](moderating.md#verification-and-badges). |
| | `password_file` | none | The verifier's app password, in a `0600` file. |
| | `issuers_to_index` | every issuer | DIDs whose verifications cairn indexes, besides the verifier's. |
| | `jetstream_url` | none | A jetstream (`wss`) the index follows. Without it only the daily reconcile runs. |
| | `publish_to_prism` | `true` | Whether cairn names the verifier to the appview. |

### A fuller example

```toml
[service]
did = "did:web:cairn.example.com"
public_url = "https://cairn.example.com"
signing_key_path = "/etc/cairn/label.key"

[kryphocron_labeler]
did = "did:web:cairn-kry.example.com"
public_url = "https://cairn-kry.example.com"
signing_key_path = "/etc/cairn/kryphocron-label.key"

[labelers]
key_dir = "/var/lib/cairn/labeler-keys"

[prism]
did = "did:web:prism.example.com"
restore_grace_hours = 25
# umbrae_posts = "read"

# Needs a build with Umbrae support.
# [umbrae]
# enabled = true

[relays]
urls = ["wss://bsky.network", "wss://relay.fire.hose.cam"]

[hydration]
appview_url = "https://prism.example.com"

[snapshot]
public_sources = ["prism", "pds", "appview:https://api.bsky.app"]

[[enforcement.pds]]
url = "https://pds.example.com"
did = "did:web:pds.example.com"

[inbox]
policy_default_url = "https://example.com/guidelines"

[strikes]
suspension = "3:24,6:72,9:Infinity"

[ui]
oauth_key_path = "/etc/cairn/oauth.key"
# email_pds_domains = ["pds.example.com"]
```

## Umbrae support in the build

Umbrae is an optional layer: labelers and posts that only a group's or
community's members can see ([Labelers](labelers.md#the-umbrae-layer) explains it). It
is a cargo feature, `umbrae`. The published image is built with it; it
stays off until `[umbrae] enabled = true` is set. From source, add
it to the build:

```sh
cargo build --release --locked --bin cairn --features umbrae
```

A build without the feature has no Umbrae support:

- `[umbrae] enabled = true` stops the start (exit 78), naming the key;
- an Umbrae labeler in the database is treated as absent: never shown,
  served or routed to;
- the methods the appview and the client call answer as if no Umbrae labeler
  exists, and an Umbrae post's address can't be parsed, so nothing can
  name one.

The database schema is the same in both builds, so either can run against
a database the other has used.

## Upgrading

Every upgrade is the same four steps:

1. **Stop `cairn serve`.**
2. **Back up the database.** Once a new version has started, the only way
   back to the old one is restoring this backup. An older `cairn migrate`
   refuses a database a newer one has migrated (exit 70).
3. **Run `cairn migrate`.** It applies the new migrations, builds any new
   indexes, and does any one-time data work the version needs. All of it
   resumes where it stopped: if it fails, it names what failed (exit 70),
   and you run it again.
4. **Start the new `cairn serve`.**

With the compose file that is `docker compose stop cairn`, back up, then
`docker compose pull` and `docker compose up -d` with the new release's
files (`--build` if you build from source); the image
runs the migrate itself.

**Never run an older `cairn serve` against a database a newer version has
migrated.** It doesn't know what the newer version added, and could, for
example, show Umbrae labelers to the whole team.

`cairn serve` exits 78, starting nothing, when:

- an index is missing or unfinished: run `cairn migrate` again;
- `[service]` or `[kryphocron_labeler]` names a DID or host other than the
  one the database recorded;
- the primary's signing key can't be loaded and no newer key for it is in
  the key directory (with one there, it starts unable to sign instead; see
  [Labeler keys](#labeler-keys)).

**If you run your own nginx or Caddy**, compare its file with the new
release's template. A route the template gives 200 seconds, such as
`/xrpc/tools.ozone.moderation.emitEvents`, is cut off at the proxy's own limit
(60 seconds in nginx) until you add it.

### Before adding a second moderation labeler

Run this once, while `cairn serve` is running:

```sh
cairn migrate --contract
```

It removes the database rules that assume a single moderation labeler and
validates the ones that replace them. Each change takes a short lock (at
most 5 seconds, retried a few times), so it is safe on a live instance.
Until it has run, creating a second moderation labeler is refused.
Labels-only labelers don't need it.

| Exit | Meaning |
|---|---|
| 0 | Done, or already done. Running it again is safe. |
| 65 | Refused, nothing changed. `cairn serve` hasn't finished its first start, or an index isn't ready. The message says which. |
| 70 | A database error, naming the step. What ran before stays; run it again to resume. |

### After an upgrade that adds a permission

When a version adds a permission, `cairn migrate` gives it to a built-in
role only where that role still holds everything it shipped with. A
built-in role you narrowed, and every role you made, keeps your choices:
add the new permission where you want it.

## Backups

Back up all of these.

- **The database**, with your usual Postgres tooling. It holds personal
  data: age-assurance IPs and user agents, email bodies, report texts and
  internal notes. Protect every backup as you protect the database. A
  backup taken before an age-assurance purge brings the purged details
  back when restored; purge again afterwards.
- **The key directory** (`[labelers] key_dir`), separately from the
  database, and never restore an older copy of it over a newer one. After
  a database restore it is how cairn recognises the keys that were in use.
- **The configuration file and every file it names**: the signing keys,
  the OAuth key, and any password or access-key files.
- **Your logs**, at least the `safelink_rule_changed` lines, kept as long
  as your database backups, if any link service follows cairn's
  link-safety rules.
- **The team's own records** of what they did (notes, a log shipper).
  After a restore they are the only source for when each takedown was
  meant to end.

Restoring the database is not a plain restore: the appview, your PDSes and your
link services have all moved on since the backup. Follow
[Restoring the database](restoring.md) step by step.

## Monitoring

`/metrics` on the primary's host serves Prometheus metrics. The ones worth
an alert:

| Metric | Alert when |
|---|---|
| `cairn_report_router_last_success_timestamp_seconds` | more than 300 seconds old: reports aren't becoming tickets |
| `cairn_report_router_skipped_total` | above 0 |
| `cairn_stats_last_success_timestamp_seconds` | more than two intervals old |
| `cairn_stats_finalization_pending` | 1 |
| `cairn_relay_connected{relay}`, `cairn_relay_lag_seconds{relay}` | no relay connected, or lag growing |
| `cairn_outbox_dead`, `cairn_outbox_reconcile_failed` | above 0: a push to a PDS has given up, after ten refusals or a day with no answer |
| `cairn_outbox_unanswered` | above 0 for long: a PDS isn't answering, and its takedowns and reversals wait |
| `cairn_cdn_invalidations{sender,state}` | `state="failed"` above 0 |

The UI's status header shows the rest to the team: the mode, restore
holds, labeler records that have drifted from what cairn would publish,
DID documents that don't match, keys that can't sign, failed CDN
invalidations, and relays that have gone quiet. Logs are structured, with
an `event` field in `snake_case`.

**Postgres logging.** Link-safety rule URLs and comments reach Postgres
only as bind parameters, which it logs only if told to. Keep
`log_statement = none`, `log_min_duration_statement = -1`,
`log_min_duration_sample = -1` and `log_parameter_max_length_on_error = 0`,
and no `auto_explain` with parameter logging.

## Relays

cairn follows public relays and keeps its own log of every subject it has
a moderation event on: edits, deletions, and account and identity changes.
That log is how the team sees an edit made while a post is taken down,
when neither the appview nor the PDS will serve it.

```toml
[relays]
urls = ["wss://bsky.network", "wss://relay.fire.hose.cam"]
verify_fetches_per_minute = 60
hosting_events = true
```

- **The PDSes of the accounts you moderate must federate to the
  configured relays** and have asked them to crawl. Otherwise cairn never
  sees their accounts' changes.
- **Two relays are better than one.** Each covers the other's dropped
  events, and cairn writes each change once.
- **`urls = []` turns the log off.** cairn then warns at startup, exports
  a metric and shows a banner. Edits made under a takedown are then caught
  only by cairn's daily re-reads.
- **Outages.** A relay that refuses, drops or goes quiet for 60 seconds is
  reconnected with backoff, up to 5 minutes. It never stops cairn. The
  status header warns when no relay has delivered anything for 5 minutes.

### What it costs

cairn reads the whole public firehose from each relay and decodes every
event's header and list of changes, to keep the few it tracks. The cost
grows with the firehose, not with what you track.

Measured in November 2026, each default relay's firehose was about
2.57 MB/s (about 21 Mbit/s, 471 events a second), so the two defaults
together are about 5.1 MB/s inbound: about 440 GB a day, 13 TB a month.
With both and a small tracked set, `cairn serve` used about 22% of one
core on a 2-vCPU host and about 40 MB of memory.

### Commit verification

A relay is not trusted. Before storing a change, cairn checks it against
the author's signature and repo tree: that the record was (or wasn't) at
its path in the author's repo, at a revision signed by the author's
current key. The result is recorded on the stored version, and the subject
screen shows it.

To check a signature cairn needs the author's DID document, so it fetches
documents as needed. `verify_fetches_per_minute` caps the fetches each
relay can cause. When authors' identity hosts are down for long, changes
wait for a fetch; past cairn's limits they are refused, and each refusal
is followed by a re-read from the author's PDS, which captures only what
the PDS still serves.

### Hosting events

The relay log also keeps each subject's hosting status current. A worker
turns the log's account, identity and record changes into Ozone's hosting
events (`accountEvent`, `identityEvent`, `recordEvent`), so the hosting
columns and filters work with no outside firehose consumer.

- **For whom.** One event per moderation labeler that has a status for the
  subject. A labeler with no status for it gets nothing.
- **Changes only.** An account event is written when the hosting status
  changes, an identity event when the handle changes, and a record event
  for each edit and for the deletion of a tracked record. The same change
  from a second relay writes nothing more. A record's creation writes
  nothing.
- **Verified record changes only.** A record change is written once its
  commit verification succeeds. One that stays unverified for 24 hours is
  dropped and logged (`hosting_event_unverified_skipped`).
- **From now on.** The first start with the switch on begins at the newest
  change in the log. Older changes are never written as events; they stay
  in the relay log and on the subject screen.
- **Bookkeeping only.** A hosting event never opens a case and never
  changes a takedown, a label or what is pushed.
- **Failures.** A change whose write fails is tried three times, then
  passed over and logged (`hosting_event_row_failed`). While the database
  is down the worker waits and carries on where it stopped.
- **If you already run an outside consumer** that feeds hosting events to
  `emitEvent`, it works unchanged, but both would write to the history.
  Turn one off: `hosting_events = false`, or the consumer.

## CDN invalidation

When a record is taken down, its images may still sit in a CDN's cache and
its videos in a transcoding service's. cairn can tell them to drop that
media. It supports the same three targets Ozone does, with the same
requests: Bunny's purge API, a CloudFront distribution, and a video
invalidation service.

### What triggers it

A **record takedown** with blobs, on any moderation labeler, from the UI
or the API. The blobs are every blob of every version of the record cairn
has stored, whatever the author's PDS: a takedown that is label-only at
the PDS still invalidates.

Nothing else invalidates: not account takedowns or suspensions, not
reversals (a purge has no inverse; the CDN fetches the media again once it
is served), and not labels.

A takedown of a **kryphocron post** invalidates too. Each configured
target then learns that this author had a kryphocron post's blob with that
content hash taken down. If a target doesn't front kryphocron media, leave
it unconfigured.

### Configuration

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

Each target is on when its table is present. Bunny and CloudFront need
`paths`; Bunny also needs `image_uri_endpoint`. The video service needs
neither. A missing or bad key exits 78, naming it.

- **Path templates** are used as written. The first `%s` becomes the
  author's DID and the second the blob's content hash. A template with no
  `%s` would purge the same path on every takedown, which is almost always
  a mistake, so cairn logs `cdn_path_without_placeholder` at start (and
  still uses it).
- **Bunny** purges `image_uri_endpoint` followed by each path.
- **CloudFront** invalidates the endpoint's URL path followed by each
  path, per blob. Where both bring a `/`, cairn keeps one, so the path
  names the cached object.
- **Video** is `POST <url>?did=<did>&cid=<cid>` with a `helper-key`
  header, once per blob. The URL must be https.

**Secrets** each live in a file with mode `0600`, owned by cairn's user,
read at start. The CloudFront file is the AWS shared-credentials format:

```ini
[default]
aws_access_key_id = AKIA…
aws_secret_access_key = …
```

cairn reads it again whenever it changes, so a rotated key needs no
restart. Instance roles and container credentials aren't supported. Issue
an access key that can do one thing:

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

### Delivery and failures

The takedown saves one invalidation per blob and target in its own
transaction, and a background worker sends them, at most four requests at
a time. A restart picks up whatever wasn't sent. A failing or slow CDN
never delays, fails or changes the takedown itself.

- **Retried** on network errors, timeouts, `408`, `429`, `5xx` and
  CloudFront's throttling answers: from 30 seconds, doubling, up to an
  hour apart, at most 12 attempts (about six hours).
- **Failed** at once on any other `4xx` (a wrong key, an unknown
  distribution), or after the 12th attempt.

When one fails, the status header says "N CDN invalidations failed", the
**Outbox** screen lists each with its target, attempts and last error and
a **Retry** button, and `cairn admin cdn retry` does the same from the
host. A retry reads the configuration again, so fixing a template and
retrying reaches the failed ones. Delivered invalidations are deleted
after 30 days.

**Configure → Integrations** in the UI shows which targets are on, their
templates, and each one's last success and failure.

## Commands

Every command reads the configuration file given with `--config` (default
`/etc/cairn/cairn.toml`). Exit codes are shared: 0 on success, 64 for a
bad argument, 65 when the command refuses (it says why), 69 when a service
it needs is unreachable, 70 for a database error, 78 for a configuration
error.

| Command | What it does |
|---|---|
| `cairn serve [--listen <addr>]` | Runs the service. Exactly one per database. |
| `cairn migrate [--owner <did\|handle>]` | Applies the migrations and builds their indexes. Run it before the first start and after every update. `--owner` names the first owner on an empty database; naming an existing member makes them the owner and enables them. |
| `cairn migrate --contract` | Once, before adding a second moderation labeler. See [above](#before-adding-a-second-moderation-labeler). |
| `cairn publish-service-record` | Publishes a labeler's records from the host. See [Labelers](labelers.md#publishing-from-the-command-line). |
| `cairn import ozone …` | Imports a stopped Ozone's database into an empty cairn. See [below](#cairn-import-ozone). |
| `cairn admin …` | The operator commands below. |

### `cairn admin`

Operator commands run on the host, against the configured database, with
no sign-in, and ignore the role hierarchy. Moderation itself (takedowns,
labels, reversals) is done by the team through the UI or the API, never
with these. Every DID argument also takes a handle.

**Everyday**

| Command | What it does |
|---|---|
| `cairn admin status` | The mode in effect, any restore holds, outbox rows frozen by a restore, and the authors still using a renamed PDS's old URL. |
| `cairn admin member add <did> <role> [--instance \| --labeler <slug>]` | Gives a member a role, adding them to the team if needed and re-enabling them. Without a flag the role is on the primary labeler; `--labeler` names another; `--instance` makes it their instance role. `member add <did> owner --instance` names or recovers an owner. |
| `cairn admin member remove-role <did> [--instance \| --labeler <slug>]` | Removes a member's role on the primary, on a labeler, or their instance role. |
| `cairn admin member disable <did>` / `enable <did>` | Disables a member everywhere, or clears that. The last enabled owner can never lose `owner` or be disabled (exit 65). |
| `cairn admin labels <did\|at-uri>` | A subject's current labels, read from the database: which labeler holds them, each value's state (`active`, `negated` or `expired`), creation time and expiry. Kryphocron labels are included; use this instead of a twin's `queryLabels`, which answers the appview only. |
| `cairn admin retry <row>` / `retry --target <did>` | Retries a push to a PDS that went `dead` or `reconcile_failed`, or every failed push to one PDS. |
| `cairn admin cdn retry <id>` / `cdn retry --failed` | Requeues a failed CDN invalidation, or all of them. |
| `cairn admin reindex-note resolve <id> --reason "<text>"` | Resolves a re-index note by hand. See [Integrations](integrations.md#re-index-checks). |
| `cairn admin audit verify` | Recomputes every labeler's audit chain and lists any broken link. Exits 0 when every chain is intact, 1 otherwise. |
| `cairn admin relay-proof-backfill` | Marks stored relay versions verified where the author's PDS still holds them. Only needed for stored versions that carry no verification result. |
| `cairn admin locus-key` | Prints the key for the Aurora Locus trust link. See [Integrations](integrations.md#the-trust-link). |

Each member change is recorded in the audit chain.

**Labelers**

| Command | What it does |
|---|---|
| `cairn admin labeler probe <did>` | Asks the appview now whether it accepts this labeler identity. `cairn serve` asks hourly. Exit 0 confirmed, 65 refused by the appview, 69 appview unreachable. |
| `cairn admin labeler delete <did\|handle\|slug> [--yes]` | Deletes a labeler for good, as the UI's Delete does. Without `--yes` it prints what it would delete and exits 65. Refused for the primary, an active labeler (disable it first), one with a record still published, or one with takedowns in force. An Umbrae labeler has no DID or handle: name it by its slug. |
| `cairn admin labeler account <did\|handle\|slug> --pds-url <https url> --repo-key <did:key> [--handle <handle>]` | Sets a labeler's public account: the PDS its repo is on, the repo's key and, optionally, its handle. A running `cairn serve` serves the change at once. |

#### Labeler keys

`cairn admin key` works on the key directory and the keys the database
records. You need it after a database restore, and when the status header
says an identity can't sign.

| Command | What it does |
|---|---|
| `cairn admin key list [--identity <did>]` | Every identity's keys and states; whether it can sign and why not; key files the database doesn't know; keys left half-generated by a crash; and **lost identities**, whose files name a DID this database doesn't know. |
| `cairn admin key adopt <did> <file> [--yes]` | Makes a key file the identity's active key. Any other active key is retired. After adopting the primary labeler's key, restart cairn: its own calls to other services are signed with the old key until then. |
| `cairn admin key dismiss <did> <file>` | Records a key file as dismissed, so it no longer stops the identity from signing. The file is kept. |
| `cairn admin key forget <did>` | Acknowledges a lost identity, so the status header stops naming it. |

An identity stops signing (`503 LabelerKeyMismatch`) while a key file
newer than the database knows sits in the key directory, until you adopt
or dismiss it. A lost identity's host answers 404 to everything; delete
its files only once its host is gone from DNS and the proxy.

**Restoring.** `restored`, `release-labels`, `restore-replay`, `unfreeze`,
`restore-done` and `safelink-extract` are used only in the
[restore runbook](restoring.md), in the order it gives.

### `cairn import ozone`

Part of the Ozone compatibility (see
[Integrations](integrations.md#the-ozone-compatible-api)). It moves an
existing Ozone instance to cairn: it reads a stopped Ozone's
database and environment file and writes them into an empty cairn
database, keeping the labeler's DID and key.

With the Compose install, the setup wizard is the usual way: it runs this
command's dry run and import for you ([Moving from Ozone in the
wizard](#moving-from-ozone-in-the-wizard)). The command is for installs
without Compose, and for operators who prefer it.

```
cairn import ozone --env-file <path> --owner <did|handle> --prism-did <did>
                   [--config <path>] [--config-dir <dir>] [--key-dir <dir>]
                   [--source-db <url>] [--source-schema <name>]
                   [--rebase <from>=<to>]... [--public-url <https url>]
                   [--kryphocron-host <host>]
                   [--pds-url <https url> --repo-key <did:key>] [--handle <handle>]
                   [--allow-newer] [--quiet-window <secs>] [--dry-run]
```

**Always run it with `--dry-run` first.** A dry run does every check,
reads the source, and prints what it read and what it would write. It
writes nothing.

How to run it:

- On the host, as the user `cairn serve` runs as, with **every Ozone
  process stopped** and no `cairn serve` running on the target.
- The target is the database `[database] url_env` names. It must be a
  database of its own, and empty.
- The source is `--source-db`, or else the env file's
  `OZONE_DB_POSTGRES_URL`, in `--source-schema`, or else
  `OZONE_DB_POSTGRES_SCHEMA`, or else `public`.
- `--rebase` rewrites a container host (`postgres=127.0.0.1:5432`) or a
  URL prefix (`http://pds:3000=https://pds.example.com`) in the env
  values. Every URL cairn calls must be https afterwards: put TLS in front
  of a service Ozone called over plain http.

What it does:

1. **Checks the source is quiet.** It locks every source table against
   writes and watches the source for at least `--quiet-window` seconds
   (default 75, at least 65). Anything that tries to write the source, or
   any other session connected to it, stops the import. The source is
   never changed.
2. **Works out the identity and configuration.** With no file at
   `--config`, it writes one from Ozone's environment: the labeler keeps
   Ozone's DID and key, gets a kryphocron twin at `--kryphocron-host`
   (default: the public host with `-kryphocron` before its first dot) with a
   new key, and each feature Ozone had configured (its PDS, appview push,
   chat, blob divert, verifier, CDN and video invalidation) is carried
   over with its secrets in `0600` files. A feature Ozone had only half
   configured is written commented out, with the reason, and every
   variable not carried is listed with why. With an existing `--config`,
   it checks that file against the environment and writes nothing to it.
3. **Writes the data** in one transaction: the team, settings, queues,
   events, statuses, labels, reports, scheduled actions, strikes, the
   inbox and verifications. It checks its own counts before it commits,
   then prints `committed` with the import's id.

A run that fails removes exactly the files it made and commits nothing.

What it prints, in a dry run and in a real one: the source's version, the
identity, each file, each configuration item, then one `rows` line per
table (rows read, written, held back or skipped) and one `rows noted` line
per kind of note. Each note is a row of the target's `import_item` table
(the source table and id, and why); the run itself, with its counts, is
the one row of `import_run`.

Two things the env file must say, or the import refuses:
`OZONE_DID_PLC_URL` is `https://plc.directory`, and every service URL is
https after `--rebase`.

`--config` defaults to `/etc/cairn/cairn.toml` and `--key-dir` to
`/var/lib/cairn/labeler-keys`; `--config-dir` defaults to the config's
directory.

Afterwards:

1. Run `cairn admin audit verify`. It must say every chain is intact.
2. Start `cairn serve` with the generated config, behind the proxy, at the
   labeler's host and at the twin's host.
3. Query `com.atproto.label.queryLabels` at the labeler's host. The labels
   are Ozone's own, with the signatures Ozone made: the key is the same.
4. Outbox rows Ozone had not delivered are retried from the first start.

The source role needs `USAGE` on the schema, `SELECT` on its tables and
`label_id_seq`, and the right to lock them: `MAINTAIN` on PostgreSQL 17
and later, `UPDATE` before that. Ozone's own role has all of these.

Exit codes: 0 done; 64 a bad argument; 65 refused (it says why: the
target not empty, the source in use, a newer Ozone without
`--allow-newer`, missing grants, a value cairn's configuration refuses, a
DID document that doesn't match); 69 the source, the target or a DID
lookup unreachable; 70 a target database error.
