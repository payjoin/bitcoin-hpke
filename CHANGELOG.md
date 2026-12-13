# Changelog
All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.20.2] - 2026-12-14

### Security

* Raised the `ml-kem` minimum to 0.3.4. Its `module-lattice` 0.2.4 dependency requires
  `ctutils` 0.4.7 or later, keeping versions affected by
  [RUSTSEC-2026-0385](https://rustsec.org/advisories/RUSTSEC-2026-0385.html) out of ML-KEM
  decapsulation.

### Changes

* The `mlkem` feature now requires Rust 1.87.0, matching `ml-kem` 0.3.4 and the patched
  `ctutils` releases. The MSRV without `mlkem` remains 1.85.0.

## [0.20.1] - 2026-12-11

### Additions

* `kem::MlKem768`, the ML-KEM-768 KEM (KEM ID `0x0041`) from
  [draft-ietf-hpke-pq](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/), behind the new
  `mlkem` feature. The feature is off by default and pulls in the
  [`ml-kem`](https://crates.io/crates/ml-kem) and [`shake`](https://crates.io/crates/shake) crates.
  ML-KEM has no authenticated encapsulation, so only the Base and Psk modes work with it. Auth and
  AuthPsk return `HpkeError::EncapError` from `setup_sender` and `HpkeError::DecapError` from
  `setup_receiver`

### Changes

* `std` now turns on `alloc`. Before, a build with `std` and without `alloc` already compiled the allocating methods
  but didn't pass `alloc` on to ml-kem, so ML-KEM-768 recomputed its public matrix on every encapsulation.

## [0.20.0] - 2026-09-23

Version numbers no longer track upstream `hpke`. Upstream 0.14.0 moved to `hybrid-array`,
`aead` 0.6, and edition 2024, which this fork does not follow, so matching version numbers
would imply a correspondence that no longer exists.

### Additions

* Zeroize DH outputs, key-derivation IKM and DeriveKeyPair candidate bytes, ported from
  upstream rust-hpke
  [#92](https://github.com/rozbb/rust-hpke/pull/92); the secp256k1 DH result and private key
  now erase themselves on drop

### Changes

* SHA-256 is now backed by rust-bitcoin's [`bitcoin_hashes`](https://crates.io/crates/bitcoin_hashes) instead of [`sha2`](https://crates.io/crates/sha2)
* ChaCha20-Poly1305 is now backed by rust-bitcoin's [`chacha20-poly1305`](https://crates.io/crates/chacha20-poly1305) instead of [`chacha20poly1305`](https://crates.io/crates/chacha20poly1305)
* HKDF is now computed over `bitcoin_hashes`' HMAC instead of the [`hkdf`](https://crates.io/crates/hkdf) and [`hmac`](https://crates.io/crates/hmac) crates. `bitcoin_hashes` 0.14 ships HMAC but not HKDF, so RFC 5869 Extract and Expand are implemented in this crate
* Removed `HkdfSha384` and `HkdfSha512`. Nothing in the Bitcoin ecosystem uses them with HPKE; `HkdfSha256` is the only KDF left, the one rust-payjoin instantiates. `bitcoin_hashes` still ships both hashes, so restoring them is a `Kdf` impl each, and the key-schedule buffers stay sized for RFC 9180's 64-byte digest bound so wider digests still fit
* `Kdf::HashImpl` is now a `bitcoin_hashes::Hash` type, and `Kdf` gained an `OutputSize` associated type. The `digest` trait tower is gone
* The `#[doc(hidden)]` KDF helpers changed shape. `labeled_extract` returns only the PRK as a `GenericArray<u8, Kdf::OutputSize>` instead of a PRK and `SimpleHkdf` pair. `labeled_expand` is a free function taking the PRK as `&[u8]`, replacing the `LabeledExpand` trait. `extract_and_expand` returns `HpkeError` instead of `hkdf::InvalidLength`. They were never public API, but code that called them will need updating
* Dropped the `sha2`, `chacha20poly1305`, `hkdf`, `hmac` and `digest` dependencies. The primitives now come from rust-bitcoin (secp256k1, the SHA-256 and HMAC in `bitcoin_hashes`, and `chacha20-poly1305`), with HKDF built on that HMAC in this crate. The remaining non-rust-bitcoin dependencies (`aead`, `generic-array`, `subtle`, `zeroize`, `rand_core`) are trait and utility crates
* Bumped MSRV from 1.63.0 to 1.85, matching [rust-payjoin](https://github.com/payjoin/rust-payjoin)

### Notes

* Wire compatibility for DHKEM(secp256k1, HKDF-SHA256) with HKDF-SHA256 and
  ChaCha20-Poly1305 is unchanged: the secp256k1 known-answer vectors in
  `test-vectors-k256.json` pass unmodified. The in-crate HKDF is also checked against
  RFC 5869 Appendix A, RFC 4231 and the Wycheproof HKDF-SHA-256 suite.
* `bitcoin_hashes` and `chacha20-poly1305` are CC0-1.0 licensed; the crates they replace were
  MIT/Apache-2.0.
* `chacha20-poly1305` does not zeroize per-operation key copies. Its key types are `Copy`
  by design, following the rust-bitcoin position in
  [rust-secp256k1#553](https://github.com/rust-bitcoin/rust-secp256k1/issues/553).
  Its 0.2.1 floor is the first release with a constant-time Poly1305 tag comparison.
* `bitcoin_hashes` has no zeroize support, so the `Hmac` outputs and consumed `HmacEngine`
  states inside the HKDF are not wiped. The PRK copies this crate holds and the last Expand
  block are zeroized. Tracked in [#16](https://github.com/payjoin/bitcoin-hpke/issues/16).


## [0.13.0] - 2024-09-04

### Additions

* Support [secp256k1-based DHKEM](https://www.ietf.org/archive/id/draft-wahby-cfrg-hpke-kem-secp256k1-01.html) with libsecp256k1 C bindings via rust-bitcoin's [`secp256k1`](https://crates.io/crates/secp256k1) crate. Enable it using the `secp` feature.

### Changes

* Removed `k256`, `x25519`, `p256`, `p384`, and `p521` features
* Removed AesGcm AEAD schemes since bitcoin uses only ChaCha20Poly1305


## [0.12.0] - 2024-07-03

### Additions

* Added `Serializable::write_exact` so serialization requires less stack space
* Added support for the P-521 curve

### Changes

* Constrained `Aead::AeadImpl` to be `Send + Sync`
* Bumped `subtle` dependency and removed `byteorder` dependency

### Removals

* Removed all impls of `serde::{Serialize, Deserailize}` from crate. See [wiki](https://github.com/rozbb/rust-hpke/wiki/Migrating-away-from-the-serde_impls-feature) for migration instructions.

## [0.11.0] - 2023-10-11

### Removals

* Removed the redundant re-export of the first encapsulated key type as `kem::EncappedKey`

### Changes

* Updated `x25519-dalek` to 2.0
* Updated `subtle` to 2.5

## [0.10.0] - 2022-10-01

### Additions
* Added `alloc` feature and feature-gated the `open()` and `seal()` methods behind it

### Changes
* Bumped MSRV from 1.56.1 (`59eed8a2a` 2021-11-01) to 1.57.0 (`f1edd0429` 2021-11-29)
* Updated dependencies and weakened `zeroize` dependency from `>=1.3` to just `^1`
* Improved documentation for the AEAD `export()` method and the KDF `labeled_expand()` method

## [0.9.0] - 2022-05-04

### Additions
* Refactored some internals so end users can theoretically define their own KEMs. See PR [#27](https://github.com/rozbb/rust-hpke/pull/27).

### Changes
* Bumped MSRV from 1.51.0 (`2fd73fabe` 2021-03-23) to 1.56.1 (`59eed8a2a` 2021-11-01)
* Updated dependencies
