# cairn documentation

cairn is an atproto moderation service for communities with kryphocron
kryphocron posts and public `app.bsky.*` content. It serves the Ozone API,
ships its own web UI, and runs beside prism.

- [Architecture](architecture.md): what cairn is, its parts, how data flows, and the trust model.
- [Deployment](deployment.md): requirements, the compose form, the reverse proxy, and every configuration key.
- [Installing and upgrading](upgrading.md): the first owner, routine upgrades, and the move to many labelers.
- [Labelers](labelers.md): moderation and labels-only labelers, kryphocron twins, keys, setup, publishing, disabling and deleting, the three layers of a moderation labeler, manual labeling, and Umbrae labelers with Umbrae posts.
- [Roles and permissions](roles-and-permissions.md): custom roles, the permission list, the hierarchy, and the Ozone role mapping.
- [Moderation](moderation.md): reports, queues, claims, resolving, actions, strikes and standing, scheduled actions, email, the inbox and appeals.
- [Verification](verification.md): the instance's one verifier, granting and revoking, and the index of everyone's verifications.
- [Kryphocron posts](kryphocron-posts.md): how kryphocron posts are captured, shown and enforced.
- [Relays](relays.md): cairn's own relay log, its cost, and commit verification.
- [Link safety](link-safety.md): URL and domain rules, link services and feeds.
- [Statistics](statistics.md): report statistics, recomputing days, reporter stats.
- [Integrations](integrations.md): prism, community PDSes and the Aurora Locus trust link, Horizon, and the direct methods for Umbrae labelers and Umbrae posts.
- [CDN invalidation](cdn-invalidation.md): purging a taken-down record's images and videos from Bunny, CloudFront and a video service.
- [Backups and restoring](restore.md): what to back up, the restore runbook, and link services after a restore.
- [Commands](admin-commands.md): `cairn` and `cairn admin` reference.

First time: read Architecture, then Deployment, Installing and upgrading,
Labelers and Integrations, in that order.
