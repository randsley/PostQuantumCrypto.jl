# PostQuantumCrypto.jl

```@docs
PostQuantumCrypto
KEM
keypair
encapsulate
decapsulate
Signature
sign(::Signature, ::AbstractVector{UInt8}, ::SecretBytes)
verify
kem_algorithms
sig_algorithms
algorithm_info
SecretBytes
wipe!
PostQuantumCrypto.bytes
OQSError
liboqs_version
```

## Low-level bindings

```@docs
PostQuantumCrypto.Lib
```
