# PostQuantumCrypto.jl

Julia bindings to [liboqs](https://github.com/open-quantum-safe/liboqs) from the
Open Quantum Safe project: post-quantum key encapsulation (ML-KEM, and others)
and signatures (ML-DSA, SLH-DSA, Falcon and others).

Documentation: [stable](https://randsley.github.io/PostQuantumCrypto.jl/stable/) ·
[dev](https://randsley.github.io/PostQuantumCrypto.jl/dev/)

> **Status: pre-release.** Not yet registered. It works with `liboqs_jll` 0.14,
> 0.16 and 0.17. See [DEVELOPMENT.md](DEVELOPMENT.md).
>
> This package was called LibOQS.jl up to v0.1.0. The `LibOQS` in Julia's General
> registry is a different package by another author.
>
> liboqs is a research and prototyping library. Its authors advise against
> relying on it in production environments; the same applies here. To report a
> security problem, see [SECURITY.md](SECURITY.md).

## Installation

```julia
using Pkg
Pkg.add(url = "https://github.com/randsley/PostQuantumCrypto.jl")
```

## Usage

```julia
using PostQuantumCrypto

# Key encapsulation
kem = KEM("ML-KEM-768")
pk, sk = keypair(kem)                 # sk::SecretBytes
ct, ss_sender = encapsulate(kem, pk)
ss_receiver = decapsulate(kem, ct, sk)
ss_sender == ss_receiver              # true (constant-time comparison)

# Signatures
sig = Signature("ML-DSA-65")
pk, sk = keypair(sig)
s = sign(sig, "hello", sk)
verify(sig, "hello", s, pk)           # true
s2 = sign(sig, "hello", sk; context = b"my-app")   # FIPS 204 context string

kem_algorithms()                      # what this build supports
sig_algorithms()
kem_algorithms(status = :standard, min_nist_level = 3)   # ML-KEM-768 and ML-KEM-1024
algorithm_info("ML-DSA-65")           # family, standard, status, NIST level, sizes
```

## Design

- `src/lib.jl`: raw `@ccall` bindings. It mirrors only the leading fields of
  `OQS_KEM` and `OQS_SIG`, which hold the lengths, so fields that liboqs adds
  later do not break it.
- Every buffer length is checked in Julia before calling C. liboqs trusts the
  lengths it is given.
- Secret keys and shared secrets are `SecretBytes`. They are wiped with
  `OQS_MEM_cleanse` on finalization or on `wipe!`. Copies you make with
  `PostQuantumCrypto.bytes` are not wiped for you. Using a wiped secret throws an
  error.
- The `ML-DSA-*-extmu` schemes of liboqs 0.17 sign the 64-byte μ of FIPS 204, not a
  message; see the documentation of `sign`.
- Stateful signatures (XMSS, LMS) are not wrapped, and not planned.

What comes next is in the [roadmap](ROADMAP.md).

## Licence

MIT. liboqs is MIT, with some bundled components under their own licences.
