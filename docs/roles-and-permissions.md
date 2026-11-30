# Roles and permissions

cairn's roles work like Discord's: the operator defines them, each is a
set of permissions from a fixed list, and they're ranked. The stock Ozone
UI and the Ozone API see only Ozone's three role tokens, mapped from them.

## The model

- **A role** is instance-wide: a name, a **rank** (0 is the highest), a set
  of permissions, and an **Ozone token** (`roleAdmin`, `roleModerator` or
  `roleTriage`).
- **A member** holds at most one **role per labeler**, granting its
  labeler-scope permissions on that labeler, and at most one **instance
  role**, granting its instance-scope permissions and its labeler-scope
  permissions on every labeler.
- A member's **effective permissions on a labeler** are the union of their
  instance role's and their role on that labeler. Every request is checked
  by permission, server-side, in the UI and every API.
- **Sign-in** needs an effective role on at least one labeler. A session
  whose member loses every role ends at its next request.
- **Disabled.** A member can be disabled on one labeler (no permissions
  there, the instance role's included) or roster-wide (nothing anywhere).

## Built-in roles

| Role | Rank | Permissions | Ozone token |
|---|---|---|---|
| `owner` | 0 | all, always; can't be edited, renamed, reordered or deleted | `roleAdmin` |
| `admin` | 1 | all but `instance.labelers`, `instance.roles` and `horizon.reveal` | `roleAdmin` |
| `moderator` | 2 | `cases.view`, `cases.triage`, `reports.manage`, `labels.apply`, `labels.system`, `takedowns`, `mutes`, `reindex.resolve`, `email`, `email.send`, `scheduled`, `sets`, `safelink`, `stats`, `stats.refresh`, `horizon.hidden_posts` | `roleModerator` |
| `triage` | 3 | `cases.view`, `cases.triage`, `email.send`, `stats`, `horizon.hidden_posts` | `roleTriage` |

`admin`, `moderator` and `triage` can be edited like any role you create.
Ozone's verifier role is not implemented.

## Permissions

**Instance scope** (from the instance role only):

| Permission | Allows |
|---|---|
| `instance.labelers` | create labelers, disable, re-enable and delete them |
| `instance.roles` | create, rename, reorder, edit and delete roles; set the Ozone tokens' defaults |
| `instance.members` | add and disable roster members; assign instance roles |
| `instance.audit` | read the configuration and labels-only audit in the UI |

**Labeler scope:**

| Permission | Allows |
|---|---|
| `cases.view` | the queue, events, subjects, snapshots, reports and the labeler's pages, read-only; always held |
| `cases.triage` | acknowledge, escalate, comment, tag, resolve appeals, priority scores, triage report actions |
| `reports.manage` | create, edit and delete queues, route reports, join or leave queues |
| `reports.admin` | strict-access queues, and queue membership and claims for another member |
| `labels.apply` | label events with configured values |
| `labels.system` | `!`-prefixed system labels (never `!takedown` or `!suspend`) |
| `takedowns` | takedowns and reversals, with strikes; a manual re-read of a record |
| `takedowns.feedgen` | feed-generator takedowns and system labels, on top of `takedowns` or `labels.system` |
| `mutes` | mute and unmute subjects and reporters |
| `age_assurance.override` | override an account's age-assurance state (`ageAssuranceOverrideEvent`) |
| `age_assurance.purge` | purge an account's age-assurance details on this labeler (`ageAssurancePurgeEvent`) |
| `reindex.resolve` | resolve a re-index note |
| `email` | cairn's email composer and the communication templates |
| `email.send` | an email event (`modEventEmail`) through the Ozone API |
| `scheduled` | schedule and cancel scheduled actions |
| `settings` | policies, protected tags, severity and priority levels |
| `settings.admin` | pass every protected-tag rule; set report priorities |
| `sets` | sets and their values |
| `safelink` | link-safety rule writes |
| `stats` | statistics and the account timeline |
| `stats.moderators` | per-moderator statistics |
| `stats.refresh` | recompute statistics |
| `team.assign` | assign and remove roles on this labeler, and set its disabled flags |
| `labeler.definitions` | edit definitions, reasons and the profile |
| `labeler.setup` | identity, kryphocron twin, reporting settings, accounts |
| `labeler.publish` | publish the labeler's records |
| `horizon.reveal` | use Reveal in Horizon (through prism) on this labeler's kryphocron posts |
| `horizon.hidden_posts` | read Umbrae posts in Horizon (through prism); counts on moderation labelers only |

Two choices differ from stock Ozone on purpose: muting needs `mutes`
(Ozone lets triage mute, and a mute hides a subject from the queue), and a
takedown or system label on an `app.bsky.feed.generator` record needs
`takedowns.feedgen`, as Ozone intends but doesn't enforce.

## Hierarchy

- You can create, edit, reorder or delete only roles ranked below your
  instance role, and tick only permissions your instance role holds.
- Assigning a role on a labeler needs `team.assign` there; the role must
  rank below yours on that labeler, and you must hold all its labeler-scope
  permissions and at least its Ozone token.
- Acting on another member needs them to rank below you.
- Nobody can change their own roles or disable themselves, in the UI or any
  API.
- Owners rank 0, so nobody can act on an owner through the UI or API. The
  last enabled owner can never lose `owner` or be disabled, by any path.
- Deleting a role removes its assignments (the Team screen shows how many
  first).

The UI's **Roles** screen edits roles; **Team** assigns them per labeler
and instance-wide.

## The Ozone API

On each moderation labeler's host:

- A member's token there is the stronger of their instance role's token
  and their labeler role's, so the stock Ozone UI shows every control they
  may use. `getConfig`, `listMembers` and `listOnlineMembers` show it.
- `addMember` and `updateMember` with a token assign that token's **wire
  default role** (initially the built-in of the same name; changeable on
  the Roles screen to any role carrying that token).
- When a token lets the stock UI offer something the member's permissions
  don't allow, cairn refuses it (`401 AuthenticationRequired`, as Ozone
  does), naming the missing permission, and writes nothing.

cairn's own API carries full roles: `tools.cairn.team.listPermissions`,
`listRoles`, `createRole`, `updateRole`, `reorderRoles`, `deleteRole`,
`listAssignments`, `setAssignment`, `setWireDefault` and `getViewer`, on
the primary's host. `getMyPermissions` on each moderation labeler's host
answers a caller's effective permissions there.

## The operator's commands

`cairn admin member …` ignores the hierarchy and works under any role
configuration. It's how you name the first owner, recover one, and fix a
team that has locked itself out:

```sh
cairn admin member add <did|handle> <role> [--instance | --labeler <slug>]
cairn admin member remove-role <did|handle> [--instance | --labeler <slug>]
cairn admin member disable <did|handle>
cairn admin member enable <did|handle>
```

Without `--instance` or `--labeler`, the role is on the primary. Owner
recovery is `cairn admin member add <did> owner --instance`. See
[`cairn admin`](admin-commands.md).

## Kryphocron content

Every member of the moderation team can read every kryphocron post cairn has
captured, decoded, whatever their role. That's a fixed design rule, not a
permission: moderating kryphocron posts means reading them. Give team access
accordingly.

`horizon.reveal` is separate. It decides who may use Reveal in Horizon,
where prism shows a moderator a kryphocron post's placeholder. prism reads
the holder list from each moderation labeler
(`tools.cairn.team.getRevealHolders`, prism's token only) and keeps a copy,
so Reveal keeps working while cairn is down. Only `owner` holds it by
default; to grant it, make a role that includes it. On an Umbrae
moderation labeler it works the same way, through
`tools.cairn.umbrae.getRevealHolders`.

`horizon.hidden_posts` decides who may read Umbrae posts in Horizon.
prism reads one list for the whole instance
(`tools.cairn.team.getHiddenPostReaders`, prism's token only): every member
who holds it on any moderation labeler, public or Umbrae, through a role
there or an instance role. A role on a labels-only labeler doesn't count.
The built-in `owner`, `admin`, `moderator` and `triage` hold it by default,
and a new role has it ticked. Inside cairn it changes nothing: as with kryphocron posts, every
member of the moderation team can read an Umbrae post in a cairn workflow.
See [Labelers](labelers.md#umbrae-posts).

On an Umbrae labeler, takedowns, scheduled takedowns, email and the other
actions an Umbrae labeler doesn't take are refused whatever the role holds.
See [Labelers](labelers.md#what-each-kind-does).
