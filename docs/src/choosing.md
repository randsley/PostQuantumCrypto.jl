# Choosing an algorithm

**If you have no special needs, use `ML-KEM-768` to agree on a secret and `ML-DSA-65` to sign.** Both are NIST
standards. ML-KEM-768 is the parameter set that FIPS 203 recommends by default, and ML-DSA-65 claims the same level of
security.

## Start from the standards

liboqs has hundreds of algorithms, and most are not standards. List those that are:

```jldoctest choosing
julia> using PostQuantumCrypto

julia> kem_algorithms(status = :standard)
3-element Vector{String}:
 "ML-KEM-512"
 "ML-KEM-768"
 "ML-KEM-1024"
```

[`algorithm_info`](@ref) tells what an algorithm is:

```jldoctest choosing
julia> algorithm_info("ML-DSA-65").standard
"FIPS 204"

julia> algorithm_info("Kyber768").status
:superseded
```

The other statuses, such as `:candidate`, are for research. Those algorithms may change or be broken, and a later
liboqs may remove them. `Kyber`, `Dilithium` and `SPHINCS+` are earlier versions of the standards, and not compatible
with them.

## Security levels

NIST's levels compare the work of an attack with that of breaking a well-known algorithm:

| Level | At least as hard as |
|:--|:--|
| 1 | finding an AES-128 key |
| 2 | finding a SHA-256 collision |
| 3 | finding an AES-192 key |
| 5 | finding an AES-256 key |

The level is the one that the authors claim. Filter by it with `min_nist_level`:

```jldoctest choosing
julia> sig_algorithms(status = :standard, min_nist_level = 3)[1:2]
2-element Vector{String}:
 "ML-DSA-65"
 "ML-DSA-87"
```

## Key encapsulation

Sizes in bytes:

```@eval
using PostQuantumCrypto, Markdown
row(k) = "| `$(k.name)` | $(k.nist_level) | $(k.length_public_key) | $(k.length_secret_key) | $(k.length_ciphertext) |"
Markdown.parse("""
| Name | Level | Public key | Secret key | Ciphertext |
|:--|--:|--:|--:|--:|
""" * join(row.(KEM.(kem_algorithms(status = :standard))), "\n"))
```

The shared secret is 32 bytes for all three.

## Signatures

There are two standards:

- **ML-DSA** is fast and has moderate sizes. It is the usual choice.
- **SLH-DSA** relies only on the security of hash functions, which are better understood. Its keys are tiny, but its
  signatures are large and slow to make. Choose it when a signature must stay trustworthy for a long time and is made
  rarely, such as for firmware.

```@eval
using PostQuantumCrypto, Markdown
names = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
         ("SLH_DSA_PURE_SHA2_$size" for size in ("128S", "128F", "192S", "192F", "256S", "256F"))...]
row(s) = "| `$(s.name)` | $(s.nist_level) | $(s.length_public_key) | $(s.length_secret_key) | $(s.length_signature) |"
Markdown.parse("""
| Name | Level | Public key | Secret key | Signature |
|:--|--:|--:|--:|--:|
""" * join(row.(Signature.(names)), "\n"))
```

As an indication, on one Apple computer with liboqs 0.17, ML-DSA signed in less than 0.2 ms, the `F` sets of SLH-DSA in
20 to 70 ms, and the `S` sets in 400 to 750 ms.

In the names of SLH-DSA:

- `S` has smaller signatures, `F` signs faster;
- `SHA2` or `SHAKE` is the hash function inside; the sizes are the same;
- `PURE` signs the message itself, and is what you normally want. Names with `PREHASH`, such as
  `SLH_DSA_SHA2_256_PREHASH_SHA2_128S`, sign a hash of the message. The two kinds do not verify each other's signatures.

SLH-DSA needs liboqs 0.16 or later. The names ending in `-extmu` are for programs that compute part of ML-DSA
themselves; see [`sign`](@ref sign(::Signature, ::AbstractVector{UInt8}, ::SecretBytes)).
