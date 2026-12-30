# Security policy

PostQuantumCrypto.jl is for research and prototyping. Like liboqs, which does the cryptography, it is not meant for
production use. It has had no independent review and is not FIPS validated. Reports are still welcome.

## Supported versions

Only the latest release gets fixes. v0.1.0, published as LibOQS.jl, can read past the end of a short signature in
`verify`: do not use it.

## Report privately

Use GitHub's [private report form](https://github.com/randsley/PostQuantumCrypto.jl/security/advisories/new) for
anything that could expose a secret or make a result wrong. If you have no GitHub account, email
**nigel.randsley@protonmail.com** with "PostQuantumCrypto security" in the subject. For example:

- `verify` accepts a signature it should refuse, or `decapsulate` gives a wrong shared secret;
- memory is read or written out of bounds, whatever the input to the exported functions;
- a secret is leaked, used after `wipe!`, or left in memory where the documentation says it is wiped;
- keys or signatures are made with predictable random bytes.

Please do not open a public issue for these. Include:

- the versions, from `versioninfo()`, `liboqs_version()` and `Pkg.status()`;
- the algorithm;
- the shortest code that shows the problem. Use test keys, never real ones.

This package has one maintainer, so no response time is promised. Once a fix is released, the changelog describes the
problem and credits you, unless you prefer not to be named.

## Report publicly

[Open an issue](https://github.com/randsley/PostQuantumCrypto.jl/issues) for anything else, such as an error with a
clear message, a mistake in the documentation, or a suggestion.

## Problems in liboqs or in an algorithm

- **liboqs:** if the problem also happens without this package, follow
  [liboqs's security policy](https://github.com/open-quantum-safe/liboqs/security/policy). If you are not sure, report
  it here, privately.
- **An algorithm itself:** tell its designers. `algorithm_info` gives NIST's position on each family; candidates and
  algorithms that were not selected carry more risk.

## Known limits

These are not vulnerabilities in this package:

- Julia may leave copies of data in memory that this package cannot wipe. That includes every copy made with
  `PostQuantumCrypto.bytes`, and any array you made a `SecretBytes` from.
- A `SecretBytes` that you do not `wipe!` is wiped only when Julia's garbage collector finalizes it.
- Resistance to timing attacks is that of liboqs, and differs between algorithms and platforms. Power analysis, fault
  injection and other physical attacks are not considered.
- Passing NIST's test vectors is evidence of conformance, not proof of security.
