# Changelog

## Unreleased

- Each GitHub release now carries a **conformance report**, `PostQuantumCrypto-<version>-conformance.toml`: which of
  NIST's test cases CI ran, on which platforms and liboqs releases, and the results.
- **`algorithm_info(name)`** gives an algorithm's family, standard, status with NIST, claimed NIST level and sizes.
  `kem_algorithms` and `sig_algorithms` can filter by `status` and `min_nist_level`.
- The documentation has a **manual**: quick start, choosing an algorithm, handling secrets, and limits. CI runs its
  examples.
- `SECURITY.md` says how to report a security problem, and what the package does not protect against.
- ML-KEM is tested against NIST's ACVP vectors: key generation, encapsulation, decapsulation and the checks that
  refuse invalid keys, for all three parameter sets. liboqs 0.14 cannot run the encapsulation tests.
- ML-DSA is tested against NIST's ACVP vectors too: key generation, deterministic and hedged signing, and
  verification, for all three parameter sets and, with liboqs 0.17, for their `-extmu` schemes.
- SLH-DSA is tested against a selection of NIST's ACVP vectors: key generation and signing for all 12 parameter sets
  and all 12 pre-hash functions, and the refusal of damaged signatures. This needs liboqs 0.16 or later.

## [v0.2.1] — 2026-12-30

- **liboqs 0.17** is supported, next to 0.14 and 0.16.
- **`ML-DSA-44-extmu`, `-65-extmu` and `-87-extmu`** (new in liboqs 0.17) sign the 64-byte message representative μ of
  FIPS 204, not a message. `sign` and `verify` now say so when given anything else, or a context string.
- CI tests each supported liboqs release, and the package's quality with Aqua.jl.

## [v0.2.0] — 2026-12-30

- **Renamed** from LibOQS to PostQuantumCrypto. The `LibOQS` in Julia's General registry is a different package.
- **Fixed an over-read:** `verify` passed short signatures to liboqs in a buffer of their own size, and some schemes
  (CROSS in liboqs 0.16) read past its end. v0.1.0 has this bug: please upgrade.
- A wiped `SecretBytes` is refused. It used to be accepted as a key of zeros.

## [v0.1.0] — 2026-12-05

- First release, as LibOQS.jl: key encapsulation, signatures and `SecretBytes`.

[v0.2.1]: https://github.com/randsley/PostQuantumCrypto.jl/compare/v0.2.0...v0.2.1
[v0.2.0]: https://github.com/randsley/PostQuantumCrypto.jl/compare/v0.1.0...v0.2.0
[v0.1.0]: https://github.com/randsley/PostQuantumCrypto.jl/releases/tag/v0.1.0
