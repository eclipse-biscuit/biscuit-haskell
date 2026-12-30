# Changelog for biscuit-haskell

## Unreleased (0.6.0.0)

- secp256r1 (ECDSA P-256) signatures support, for root keys, block keys and
  third-party keys. Signatures use deterministic nonces (RFC 6979).
  secp384r1 is not supported yet.
- `newSecretWith`, `getPublicKeyAlgorithm`, `mkBiscuitWithAlgorithm`,
  `addBlockWithAlgorithm`, `addSignedBlockWithAlgorithm` and
  `applyThirdPartyBlockWithAlgorithm` allow choosing the signature algorithm.
  Ephemeral block keys still default to Ed25519.
- breaking: `parsePublicKeyHex`, `parseSecretKeyHex`, `serializePublicKeyHex`
  and `serializeSecretKeyHex` use the algorithm-prefixed format
  (`ed25519/<hex>`, `secp256r1-private/<hex>`, …), as used in datalog and by
  other biscuit implementations
- breaking: `parsePublicKey` and `parseSecretKey` take the signature algorithm

## 0.5.0.0

- biscuit v3.3 support
- drop support for GHC <9.6
- support for GHC 9.6, 9.8, 9.10, 9.12
- dependencies update (including removal of cryptonite in favor of crypton)

## 0.4.0.0

- abort authorization on evaluation error as mandated by the spec
- use utf8 byte count in `{string}.length()` as mandated by the spec
- fix security issue with third-party blocks public key interning, see [advisory](https://github.com/biscuit-auth/biscuit/security/advisories/GHSA-rgqv-mwc3-c78m)

## 0.3.0.1

- GHC 9.6 and 9.8 support
- Support for `!=`
- Fixed-sized arithmetic and overflow detection
- Allow parsing chained method calls

## 0.3.0.0

- GHC 9.2 support
- support for `v4` blocks:
  - support for third-party blocks & scope annotations
  - support for `check all`
  - support for bitwise operations in datalog
  - support for scoped queries after authorization
- new datalog parser with better error reporting
- forbid unbound variables during datalog parsing and
  token deserialization
- update parameters syntax: `${name}` is now `{name}`
- support for runtime datalog parsing
- support for pre-authorization queries

## 0.2.1.0

- support for string concatenation in datalog
- support for `.contains()` on strings in datalog
- update default symbol table

## 0.2.0.1

- rename `verifier` to `authorizer`
- keep track of the public key used to verify a biscuit
- check revocation id during parsing
- support for sealing biscuits
- support for querying facts after authorization

## 0.2.0.0

- support for v2 biscuits

## 0.1.1.0

Bugfix for `serializeB64` and `serializeHex`.

## 0.1.0.0

Basic biscuit support.
