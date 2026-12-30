# Handling secrets

Secret keys and shared secrets are [`SecretBytes`](@ref). They are not printed, not copied by accident, and are
overwritten with zeros when no longer used.

```jldoctest secrets
julia> using PostQuantumCrypto

julia> kem = KEM("ML-KEM-768");

julia> public_key, secret_key = keypair(kem);

julia> secret_key
SecretBytes(2400 bytes, redacted)
```

## Wipe a secret when you are done

Julia's garbage collector wipes a `SecretBytes` at some later time, which may be long after its last use.
[`wipe!`](@ref) does it at once. Use `try` and `finally`, so that it also happens after an error:

```jldoctest secrets
julia> try
           ciphertext, shared_secret = encapsulate(kem, public_key)
           # use shared_secret here
           wipe!(shared_secret)
       finally
           wipe!(secret_key)
       end;

julia> secret_key
SecretBytes(2400 bytes, wiped)
```

A wiped secret cannot be used by mistake:

```jldoctest secrets
julia> decapsulate(kem, zeros(UInt8, kem.length_ciphertext), secret_key)
ERROR: ArgumentError: secret key has been wiped and cannot be used
[...]
```

## Get the bytes

Other packages need plain bytes, for example to use a shared secret as an encryption key.
[`PostQuantumCrypto.bytes`](@ref) gives a copy. **That copy is not wiped for you**, so overwrite it after use:

```jldoctest secrets
julia> ciphertext, shared_secret = encapsulate(kem, public_key);

julia> key = PostQuantumCrypto.bytes(shared_secret);

julia> length(key)   # use key here
32

julia> fill!(key, 0x00);
```

## Store a key, and load it again

This writes a secret key to a file that only you can read (on Windows, `chmod` does not limit who can read it):

```jldoctest secrets
julia> public_key, secret_key = keypair(kem);

julia> path = joinpath(mktempdir(), "secret.key");

julia> touch(path); chmod(path, 0o600);

julia> raw = PostQuantumCrypto.bytes(secret_key);

julia> write(path, raw)
2400

julia> fill!(raw, 0x00);
```

To load it, copy the bytes into a `SecretBytes` and overwrite the plain ones:

```jldoctest secrets
julia> raw = read(path);

julia> loaded = SecretBytes(raw);

julia> fill!(raw, 0x00);

julia> loaded == secret_key
true
```

- The file is **not encrypted**. Anyone who can read it has the key.
- It holds only the bytes of the key, in the format of liboqs. Store the name of the algorithm with it: a key does not
  say what it is for. Standard key files (PEM and DER) are not supported yet.

## Compare secrets

Use `==` on the `SecretBytes`. It takes the same time wherever the first difference is, so timing it reveals nothing.
Comparing plain copies does not have that protection.
