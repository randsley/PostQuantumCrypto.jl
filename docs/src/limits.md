# Limits

This package is for research and prototyping. It has had no independent review and is not FIPS validated.

## What it does not do

- **Encrypt data.** It gives you a shared secret; use it with a symmetric cipher from another package.
- **Combine with classical cryptography.** Until post-quantum algorithms have had more scrutiny, many protocols use them
  together with a classical one, such as X25519. This package does not do that yet.
- **Tell you whose key it is.** Check that a public key belongs to the right party, for example with a signature or
  over a trusted channel.
- **Read or write standard key files.** Keys and signatures are plain bytes.
- **Stateful signatures** (XMSS and LMS), which are not planned.

What is planned is in the [roadmap](https://github.com/randsley/PostQuantumCrypto.jl/blob/main/ROADMAP.md).

## What it does not protect against

- **Copies in memory.** Julia may leave copies of data that this package cannot wipe. See [Handling
  secrets](secrets.md).
- **Timing attacks, beyond what liboqs offers.** That differs between algorithms and platforms.
- **Physical attacks**, such as measuring power use or causing faults.

## Threads

Use from several threads at once is not defined or tested yet. In particular, do not wipe a secret in one thread while
another uses it.

## How it is tested

Every algorithm in the installed liboqs is tested by making keys and using them. ML-KEM, ML-DSA and SLH-DSA are also
tested against a selection of NIST's ACVP test vectors. From v0.3 on, each GitHub release has a conformance report
with the results on every platform tested. This is evidence of conformance, not proof of security.

## liboqs versions

The package works with liboqs 0.14, 0.16 and 0.17, and the algorithms differ between them. Candidates change
most, so data from one version may not work with another. See yours with [`liboqs_version`](@ref), and say
which one you used when you publish results.

An algorithm can also be known to liboqs but switched off. `kem_algorithms(enabled_only = false)` and
`sig_algorithms(enabled_only = false)` list those too.

## Report a problem

For a security problem, follow the
[security policy](https://github.com/randsley/PostQuantumCrypto.jl/blob/main/SECURITY.md). For anything else, open an
[issue](https://github.com/randsley/PostQuantumCrypto.jl/issues).
