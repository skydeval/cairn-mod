// Seeds the test Ozone through its own API. Every call is tallied by kind;
// a failed call is printed with Ozone's answer and the run goes on.
import { randomBytes } from 'node:crypto'
import { cid, did, keyFor } from './lib.mjs'

const OZONE = 'http://ozone:3000'
const SERVER = process.env.OZONE_SERVER_DID
const BASIC =
  'Basic ' + Buffer.from('admin:' + process.env.OZONE_ADMIN_PASSWORD).toString('base64')

const ADMIN = did('admin')
const MOD1 = did('modone')
const TRIAGE = did('triage')
for (const [v, want] of [
  ['OZONE_ADMIN_DIDS', ADMIN],
  ['OZONE_MODERATOR_DIDS', MOD1],
  ['OZONE_TRIAGE_DIDS', TRIAGE],
]) {
  if (process.env[v] !== want) throw new Error(`${v} is not ${want}`)
}
const ADMIN2 = did('admintwo')
const MOD2 = did('modtwo')
const MOD3 = did('modthree')
const TRIAGE2 = did('triagetwo')
const GONE = did('goneaway')
const R = [did('reporterx'), did('reportery'), did('reporterz')]
const A = ['one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight'].map((n) =>
  did('acct' + n),
)
const WEB = 'did:web:user.cairn-import.example'

const b64u = (s) => Buffer.from(s).toString('base64url')
async function jwt(iss, lxm) {
  const kp = await keyFor(iss)
  const now = Math.floor(Date.now() / 1000)
  const head = b64u(JSON.stringify({ typ: 'JWT', alg: 'ES256K' }))
  const body = b64u(
    JSON.stringify({
      iat: now,
      iss,
      aud: SERVER,
      exp: now + 60,
      lxm,
      jti: randomBytes(8).toString('hex'),
    }),
  )
  const sig = await kp.sign(Buffer.from(head + '.' + body))
  return head + '.' + body + '.' + Buffer.from(sig).toString('base64url')
}

async function call(as, nsid, body, method = 'POST') {
  const auth = as === 'admin' ? BASIC : 'Bearer ' + (await jwt(as, nsid))
  let url = OZONE + '/xrpc/' + nsid
  const init = { method, headers: { authorization: auth } }
  if (method === 'GET') {
    if (body) url += '?' + new URLSearchParams(body)
  } else {
    init.headers['content-type'] = 'application/json'
    init.body = JSON.stringify(body ?? {})
  }
  const res = await fetch(url, init)
  const text = await res.text()
  let json
  try {
    json = JSON.parse(text)
  } catch {
    json = text
  }
  if (!res.ok) throw new Error(`${res.status} ${text.slice(0, 300)}`)
  return json
}

const tally = {}
async function step(kind, label, fn) {
  tally[kind] ??= { ok: 0, failed: 0 }
  try {
    const out = await fn()
    tally[kind].ok += 1
    return out
  } catch (e) {
    tally[kind].failed += 1
    console.log(`FAILED ${kind} / ${label}: ${e.message}`)
    return undefined
  }
}

const repo = (d) => ({ $type: 'com.atproto.admin.defs#repoRef', did: d })
const post = (d, n) => {
  const uri = `at://${d}/app.bsky.feed.post/3kimporttest${n}`
  return { $type: 'com.atproto.repo.strongRef', uri, cid: cid(uri) }
}
const ev = (name, fields = {}) => ({
  $type: 'tools.ozone.moderation.defs#modEvent' + name,
  ...fields,
})
const emit = (kind, as, subject, event, extra = {}) =>
  step(kind, `${event.$type.split('#')[1]} on ${subject.did ?? subject.uri}`, () =>
    call(as, 'tools.ozone.moderation.emitEvent', {
      event,
      subject,
      createdBy: as === 'admin' ? ADMIN : as,
      ...extra,
    }),
  )

// Wait for Ozone.
for (let i = 0; ; i++) {
  try {
    const r = await fetch(OZONE + '/xrpc/_health')
    if (r.ok) break
  } catch {}
  if (i > 60) throw new Error('Ozone did not come up')
  await new Promise((r) => setTimeout(r, 1000))
}
console.log('config', JSON.stringify(await call('admin', 'tools.ozone.server.getConfig', null, 'GET')))

// --- the team
const role = (r) => 'tools.ozone.team.defs#role' + r
for (const [d, r] of [
  [ADMIN2, 'Admin'],
  [MOD2, 'Moderator'],
  [MOD3, 'Moderator'],
  [TRIAGE2, 'Triage'],
  [GONE, 'Moderator'],
]) {
  await step('team.add', d, () =>
    call('admin', 'tools.ozone.team.addMember', { did: d, role: role(r) }),
  )
}
await step('team.disable', MOD3, () =>
  call('admin', 'tools.ozone.team.updateMember', { did: MOD3, disabled: true }),
)
await step('team.delete', GONE, () =>
  call('admin', 'tools.ozone.team.deleteMember', { did: GONE }),
)

// --- reports, by the reporters themselves
const report = (as, subject, type, reason) =>
  step('report', `${type} by ${as}`, () =>
    call(as, 'com.atproto.moderation.createReport', {
      reasonType: type,
      reason,
      subject,
    }),
  )
const cam = (n) => 'com.atproto.moderation.defs#reason' + n
const reports = []
await makeQueues()
reports.push(await report(R[0], repo(A[0]), cam('Spam'), 'spam account'))
reports.push(await report(R[1], repo(A[0]), cam('Misleading'), 'impersonation'))
reports.push(await report(R[0], post(A[0], 'a'), cam('Rude'), 'rude post'))
reports.push(await report(R[2], post(A[1], 'b'), cam('Violation'), 'breaks the rules'))
reports.push(await report(R[1], repo(A[1]), cam('Other'), 'something else'))
reports.push(await report(R[2], repo(A[2]), cam('Sexual'), 'unlabelled'))
reports.push(
  await report(R[0], repo(WEB), 'tools.ozone.report.defs#reasonHarassmentTroll', 'trolling'),
)
reports.push(await report(R[1], post(A[5], 'f'), cam('Spam'), 'spam post'))
// A report made as a moderation event, by a moderator.
await emit('report.event', MOD1, repo(A[6]), ev('Report', { reportType: cam('Spam'), comment: 'seen by a moderator' }))

// --- labels
await emit('label', MOD1, repo(A[0]), ev('Label', { createLabelVals: ['spam'], negateLabelVals: [], comment: 'spam label' }))
await emit('label', MOD2, post(A[0], 'a'), ev('Label', { createLabelVals: ['porn', 'sexual'], negateLabelVals: [] }))
await emit('label.negate', MOD2, post(A[0], 'a'), ev('Label', { createLabelVals: [], negateLabelVals: ['sexual'], comment: 'not that one' }))
await emit('label', 'admin', repo(A[1]), ev('Label', { createLabelVals: ['!warn'], negateLabelVals: [], durationInHours: 24 }))
await emit('label', MOD1, post(A[2], 'c'), ev('Label', { createLabelVals: ['graphic-media'], negateLabelVals: [] }))
await emit('label', MOD1, repo(WEB), ev('Label', { createLabelVals: ['rude'], negateLabelVals: [] }))
await emit('label.negate', MOD1, repo(WEB), ev('Label', { createLabelVals: [], negateLabelVals: ['rude'] }))

// --- takedowns and reversals
await emit('takedown', MOD1, repo(A[2]), ev('Takedown', { comment: 'taken down' }))
await emit('takedown.reverse', ADMIN2, repo(A[2]), ev('ReverseTakedown', { comment: 'restored' }))
await emit('takedown', MOD2, repo(A[3]), ev('Takedown', { comment: 'stays down', policies: ['spam'] }))
await emit('takedown', MOD1, repo(A[4]), ev('Takedown', { comment: 'three days', durationInHours: 72 }))
await emit('takedown', MOD1, post(A[1], 'b'), ev('Takedown', { comment: 'post down' }))
await emit('takedown', MOD2, post(A[3], 'd'), ev('Takedown', { comment: 'post down then up' }))
await emit('takedown.reverse', MOD2, post(A[3], 'd'), ev('ReverseTakedown', { comment: 'post restored' }))

// --- comments, tags, escalations, acknowledgements, mutes
await emit('comment', MOD1, repo(A[0]), ev('Comment', { comment: 'a plain note' }))
await emit('comment', MOD2, repo(A[1]), ev('Comment', { comment: 'a sticky note', sticky: true }))
await emit('comment', TRIAGE, post(A[0], 'a'), ev('Comment', { comment: 'note on a post' }))
await emit('tag', MOD1, repo(A[0]), ev('Tag', { add: ['lang:en', 'vip'], remove: [] }))
await emit('tag', MOD1, repo(A[0]), ev('Tag', { add: [], remove: ['vip'], comment: 'not a vip' }))
await emit('tag', MOD2, post(A[0], 'a'), ev('Tag', { add: ['needs-review'], remove: [] }))
await emit('escalate', TRIAGE, repo(A[1]), ev('Escalate', { comment: 'needs an admin' }))
await emit('escalate', MOD1, post(A[2], 'c'), ev('Escalate', { comment: 'check this post' }))
await emit('acknowledge', MOD1, repo(A[0]), ev('Acknowledge', { comment: 'seen' }))
await emit('mute', MOD1, repo(A[5]), ev('Mute', { durationInHours: 24, comment: 'quiet' }))
await emit('unmute', MOD1, repo(A[5]), ev('Unmute', { comment: 'loud again' }))
await emit('mute', MOD2, repo(A[6]), ev('Mute', { durationInHours: 48 }))
await emit('mute.reporter', MOD1, repo(R[2]), ev('MuteReporter', { durationInHours: 24, comment: 'noisy reporter' }))
await emit('priority', 'admin', repo(A[1]), ev('PriorityScore', { score: 50, comment: 'important' }))
await emit('email', MOD1, repo(A[3]), ev('Email', { subjectLine: 'About your account', content: 'It was taken down.', comment: 'told them' }))

// --- an appeal by the taken-down account, and its resolution
await report(A[3], repo(A[3]), cam('Appeal'), 'please reconsider')
await emit('appeal.resolve', ADMIN2, repo(A[3]), ev('ResolveAppeal', { comment: 'appeal denied' }))

// --- scheduled actions
const sched = (as, d, at) =>
  step('scheduled', d, () =>
    call(as, 'tools.ozone.moderation.scheduleAction', {
      action: { $type: 'tools.ozone.moderation.scheduleAction#takedown', comment: 'scheduled takedown' },
      subjects: [d],
      createdBy: as,
      scheduling: { executeAt: at },
    }),
  )
const soon = (days) => new Date(Date.now() + days * 86400000).toISOString()
console.log('scheduled', JSON.stringify(await sched(MOD1, A[7], soon(30))))
await sched(MOD1, A[6], soon(20))
await step('scheduled.cancel', A[6], () =>
  call(MOD1, 'tools.ozone.moderation.cancelScheduledActions', { subjects: [A[6]], comment: 'changed my mind' }),
)

// --- templates, sets, settings, safelinks
for (const [name, subject] of [
  ['Takedown notice', 'Your account'],
  ['Warning', 'A warning'],
]) {
  await step('template', name, () =>
    call('admin', 'tools.ozone.communication.createTemplate', {
      name,
      subject,
      contentMarkdown: `Hello, this is the **${name}**.`,
      lang: 'en',
      createdBy: ADMIN,
    }),
  )
}
const templates = await call('admin', 'tools.ozone.communication.listTemplates', null, 'GET')
const warning = templates.communicationTemplates?.find((t) => t.name === 'Warning')
await step('template.update', 'Warning', () =>
  call('admin', 'tools.ozone.communication.updateTemplate', {
    id: String(warning.id),
    contentMarkdown: 'Hello, this is the **Warning**, edited.',
    updatedBy: ADMIN2,
  }),
)
for (const [name, description] of [
  ['blocked-words', 'Words the automod blocks'],
  ['trusted-reporters', 'Reporters whose reports go first'],
]) {
  await step('set', name, () => call('admin', 'tools.ozone.set.upsertSet', { name, description }))
}
await step('set.values', 'blocked-words', () =>
  call('admin', 'tools.ozone.set.addValues', { name: 'blocked-words', values: ['alpha', 'beta', 'gamma'] }),
)
await step('set.values', 'trusted-reporters', () =>
  call('admin', 'tools.ozone.set.addValues', { name: 'trusted-reporters', values: [R[0], R[1]] }),
)
await step('set.values.delete', 'blocked-words', () =>
  call('admin', 'tools.ozone.set.deleteValues', { name: 'blocked-words', values: ['beta'] }),
)
await step('setting', 'instance one', () =>
  call('admin', 'tools.ozone.setting.upsertOption', {
    key: 'example.cairnimport.setting.banner',
    scope: 'instance',
    value: { text: 'hello', on: true },
    description: 'A banner',
    managerRole: role('Admin'),
  }),
)
await step('setting', 'instance two', () =>
  call('admin', 'tools.ozone.setting.upsertOption', {
    key: 'example.cairnimport.setting.limits',
    scope: 'instance',
    value: { perDay: 20 },
    managerRole: role('Moderator'),
  }),
)
await step('setting', 'personal', () =>
  call(MOD1, 'tools.ozone.setting.upsertOption', {
    key: 'example.cairnimport.setting.view',
    scope: 'personal',
    value: { compact: true },
  }),
)
for (const [url, pattern, action, reason] of [
  ['https://bad.cairn-import.example', 'domain', 'block', 'phishing'],
  ['https://odd.cairn-import.example/page', 'url', 'warn', 'spam'],
]) {
  await step('safelink', url, () =>
    call('admin', 'tools.ozone.safelink.addRule', { url, pattern, action, reason, comment: 'seeded', createdBy: ADMIN }),
  )
}
await step('safelink.update', 'odd', () =>
  call('admin', 'tools.ozone.safelink.updateRule', {
    url: 'https://odd.cairn-import.example/page',
    pattern: 'url',
    action: 'block',
    reason: 'spam',
    comment: 'now blocked',
    createdBy: ADMIN,
  }),
)

await handleReports()

// --- queues (made before the reports they route) and report handling
async function makeQueues() {
const q1 = await step('queue', 'spam accounts', () =>
  call('admin', 'tools.ozone.queue.createQueue', {
    name: 'Spam accounts',
    subjectTypes: ['account'],
    reportTypes: [cam('Spam')],
    description: 'Spam reports on accounts',
  }),
)
const q2 = await step('queue', 'posts', () =>
  call('admin', 'tools.ozone.queue.createQueue', {
    name: 'Posts',
    subjectTypes: ['record'],
    collection: 'app.bsky.feed.post',
    reportTypes: [cam('Rude'), cam('Violation'), cam('Spam')],
  }),
)
console.log('queues', q1?.queue?.id, q2?.queue?.id)
const qid = q1?.queue?.id
await step('queue.assign', MOD1, () =>
  call('admin', 'tools.ozone.queue.assignModerator', { queueId: qid, did: MOD1 }),
)
}

async function handleReports() {
// The daemon's router turns report events into report rows.
let rows = []
for (let i = 0; i < 120 && rows.length < 10; i++) {
  await new Promise((r) => setTimeout(r, 1000))
  rows = []
  for (const status of ['open', 'queued', 'assigned', 'escalated', 'closed']) {
    try {
      const q = await call('admin', 'tools.ozone.report.queryReports', { limit: '50', status }, 'GET')
      rows.push(...(q.reports ?? []))
    } catch (e) {
      if (i === 0) console.log('queryReports', status, e.message.slice(0, 160))
    }
  }
}
console.log('report rows', JSON.stringify(rows.map((r) => [r.id, r.status, r.queue?.id ?? r.queueId ?? null])))
const ids = rows.map((r) => r.id).sort((x, y) => x - y)
console.log(
  'route',
  JSON.stringify(
    await step('queue.route', 'all', () =>
      call('admin', 'tools.ozone.queue.routeReports', {
        startReportId: ids[0],
        endReportId: ids[ids.length - 1],
      }),
    ),
  ),
)
await step('report.assign', String(ids[0]), () =>
  call(MOD1, 'tools.ozone.report.assignModerator', { reportId: ids[0] }),
)
await step('report.activity', String(ids[1]), () =>
  call(MOD2, 'tools.ozone.report.createActivity', {
    reportId: ids[1],
    activity: { $type: 'tools.ozone.report.defs#noteActivity' },
    internalNote: 'looked at it',
  }),
)
await step('report.close', A[2], () =>
  call(MOD1, 'tools.ozone.report.closeReports', { subject: A[2], internalNote: 'closed by hand' }),
)
}

console.log(
  'TALLY',
  Object.entries(tally)
    .map(([k, v]) => `${k}=${v.ok}${v.failed ? `(+${v.failed} failed)` : ''}`)
    .join(' '),
)
