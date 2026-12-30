# PostQuantumCrypto.jl

Post-quantum cryptography for Julia: key encapsulation and signatures that are designed to resist attacks by quantum
computers. The cryptography is done by [liboqs](https://github.com/open-quantum-safe/liboqs), the library of the Open
Quantum Safe project; this package makes it available in Julia.

!!! warning "For research and prototyping"
    liboqs's authors advise against relying on it in production, and the same applies here. See [Limits](limits.md).

## Installation

```julia
using Pkg
Pkg.add(url = "https://github.com/randsley/PostQuantumCrypto.jl")
```

liboqs is installed with it. Julia 1.10 or later is needed.

## Agree on a secret

A key-encapsulation mechanism (KEM) lets two parties agree on a secret over a public channel. The receiver makes a key
pair and publishes the public key:

```jldoctest kem
julia> using PostQuantumCrypto

julia> kem = KEM("ML-KEM-768")
KEM("ML-KEM-768")

julia> public_key, secret_key = keypair(kem);
```

The sender uses the public key to make a shared secret, and a ciphertext to send back:

```jldoctest kem
julia> ciphertext, sender_secret = encapsulate(kem, public_key);

julia> length(ciphertext)
1088
```

The receiver gets the same secret from the ciphertext:

```jldoctest kem
julia> receiver_secret = decapsulate(kem, ciphertext, secret_key)
SecretBytes(32 bytes, redacted)

julia> receiver_secret == sender_secret
true
```

The shared secret is meant as a key for symmetric encryption, which this package does not provide. A KEM on its own
does not tell the receiver who the sender is.

**A damaged ciphertext gives no error with ML-KEM.** The receiver gets a different secret, by design:

```jldoctest kem
julia> ciphertext[1] ⊻= 0x01;

julia> decapsulate(kem, ciphertext, secret_key) == sender_secret
false
```

## Sign a message

```jldoctest sig
julia> using PostQuantumCrypto

julia> sig = Signature("ML-DSA-65");

julia> public_key, secret_key = keypair(sig);

julia> signature = sign(sig, "pay 10 euros", secret_key);

julia> verify(sig, "pay 10 euros", signature, public_key)
true

julia> verify(sig, "pay 99 euros", signature, public_key)
false
```

`verify` returns `false` for a bad signature and throws no error, so always use its result.

A *context* ties a signature to one use, so that it is not accepted for another. It is at most 255 bytes, and the
verifier must give the same one:

```jldoctest sig
julia> signature = sign(sig, "pay 10 euros", secret_key; context = b"invoices");

julia> verify(sig, "pay 10 euros", signature, public_key; context = b"invoices")
true

julia> verify(sig, "pay 10 euros", signature, public_key; context = b"refunds")
false
```

Not every scheme takes a context; `sig.supports_context` tells.

## Next

- [Choosing an algorithm](choosing.md)
- [Handling secrets](secrets.md)
- [Limits](limits.md)
- [Reference](reference.md): every function
