# Label signature parity corpus

Byte-exact fixtures that pin cairn's label encoding and signing
against the TypeScript reference implementation. `tests/signature_parity.rs`
asserts that cairn produces byte-identical `.cbor` and `.sig` for every
fixture, and that every reference signature verifies in cairn.
`tests/signing_kat.rs` is an independent known-answer test over fixture 01.

## Reference versions

Resolved when the fixtures were generated (2026-04-22); `package.json` pins
the two direct ones exactly:

- `@atproto/crypto@0.4.5` (`Secp256k1Keypair.sign`);
- `@ipld/dag-cbor@9.2.2` (the canonical DAG-CBOR encoder);
- `@noble/curves@1.9.7` (secp256k1, RFC 6979, low-S);
- `@noble/hashes@1.8.0` (SHA-256).

## Files

Each fixture `NN-<name>` has four files:

- `.json`: the label without `sig`, absent fields absent;
- `.cbor`: its canonical DAG-CBOR, the bytes that are signed;
- `.sha256`: hex SHA-256 of the `.cbor` (checked by the parity test);
- `.sig`: the raw 64-byte `(r, s)` signature.

`KEY.json` holds the pinned **test** private key and its `did:key`. It is a
throwaway test key that guards nothing: never use it anywhere else. The same
key is the test label key in `src/testing/mod.rs`, `src/auth/key.rs`,
`src/import/generate/tests.rs` and `tests/signing_kat.rs`.

| #  | cid | exp | neg | val                        |
|----|-----|-----|-----|----------------------------|
| 01 | –   | –   | –   | `spam`                     |
| 02 | ✓   | –   | –   | `spam`                     |
| 03 | –   | ✓   | –   | `spam`                     |
| 04 | ✓   | ✓   | –   | `spam`                     |
| 05 | –   | –   | ✓   | `spam`                     |
| 06 | ✓   | –   | ✓   | `spam`                     |
| 07 | –   | ✓   | ✓   | `spam`                     |
| 08 | ✓   | ✓   | ✓   | `spam`                     |
| 09 | –   | –   | –   | 128-character ASCII string |
| 10 | –   | –   | –   | ASCII, emoji and CJK       |

## Regenerating

Only when the label schema or the reference libraries change. With Node 20+:

```bash
cd cairn-mod/tests/fixtures/signature-corpus
npm install
npm run generate
```

Then run the parity tests (`cargo test --test signature_parity`). A failure after a
regeneration is a real parity regression: fix the encoder, not the fixtures.
Commit all four files of every fixture together with the reason.
