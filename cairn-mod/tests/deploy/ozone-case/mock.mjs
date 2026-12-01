// A stand-in PLC directory, AppView and PDS for the test Ozone. It answers
// a did:plc lookup with a document whose key is derived from the DID, and
// everything else with an XRPC not-found.
import http from 'node:http'
import { docFor } from './lib.mjs'

http
  .createServer(async (req, res) => {
    const path = decodeURIComponent(new URL(req.url, 'http://x').pathname)
    const m = /^\/(did:plc:[a-z2-7]{24})$/.exec(path)
    let status = 404
    let body = { error: 'NotFound', message: 'mock: ' + path }
    if (m) {
      status = 200
      body = await docFor(m[1])
    } else if (path === '/xrpc/app.bsky.actor.getProfiles') {
      // Ozone's report views need the AppView to answer.
      status = 200
      body = { profiles: [] }
    }
    console.log(req.method, req.headers.host, path, status)
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(body))
  })
  .listen(2582, () => console.log('mock up on 2582'))
