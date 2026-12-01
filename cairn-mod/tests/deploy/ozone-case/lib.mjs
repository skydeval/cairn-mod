import { createHash } from 'node:crypto'
import * as C0 from '@atproto/crypto'

const C = C0.Secp256k1Keypair ? C0 : C0.default
const B32 = 'abcdefghijklmnopqrstuvwxyz234567'

export function b32(bytes) {
  let bits = 0
  let value = 0
  let out = ''
  for (const b of bytes) {
    value = (value << 8) | b
    bits += 8
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31]
      bits -= 5
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31]
  return out
}

export const sha = (s) => createHash('sha256').update(s).digest()

// A made-up did:plc that reads as its name.
export const did = (name) => 'did:plc:' + (name + 'a'.repeat(24)).slice(0, 24)

// Every made-up DID's key is derived from the DID, so the mock PLC and the
// seeder agree without sharing state.
export const keyFor = (d) => C.Secp256k1Keypair.import(sha('key:' + d))

export const cid = (s) =>
  'b' + b32(Buffer.concat([Buffer.from([1, 0x71, 0x12, 0x20]), sha(s)]))

export async function docFor(d) {
  const kp = await keyFor(d)
  return {
    '@context': [
      'https://www.w3.org/ns/did/v1',
      'https://w3id.org/security/multikey/v1',
    ],
    id: d,
    alsoKnownAs: ['at://' + d.slice(8, 16) + '.cairn-import.example'],
    verificationMethod: [
      {
        id: d + '#atproto',
        type: 'Multikey',
        controller: d,
        publicKeyMultibase: kp.did().slice('did:key:'.length),
      },
    ],
    service: [
      {
        id: '#atproto_pds',
        type: 'AtprotoPersonalDataServer',
        serviceEndpoint: 'http://pds-mock:2582',
      },
    ],
  }
}
