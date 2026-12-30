# Roadmap

PostQuantumCrypto.jl aims to be the easy, hard-to-misuse way to use post-quantum cryptography from Julia:
tested against the published standards, able to encrypt with a hybrid of classical and post-quantum
algorithms, and able to exchange keys with other tools.

It is for research and prototyping, and will stay so after v1.0. Passing NIST's test vectors is evidence of
conformance, not FIPS validation.

This is a plan, not a promise: the order and contents may change, and there are no dates. What has been
released is in the [changelog](CHANGELOG.md).

## v0.3: conformance

- [ ] Test ML-KEM, ML-DSA and SLH-DSA against NIST's ACVP vectors, with their source, version and checksum
      recorded. Seeded operations and the fixed source of random bytes stay inside the tests.
- [ ] `algorithm_info(name)`: family, standard, status (standard, candidate or superseded), NIST level and
      sizes, with filters to list, for example, only the standardised algorithms.
- [ ] A manual: quick start, choosing an algorithm, handling secrets, and limits. CI runs its examples.
- [ ] `SECURITY.md`: how to report a problem.

## v0.4: typed keys (breaking)

- [ ] `PublicKey`, `SecretKey`, `Ciphertext` and `SharedSecret` types that know their algorithm. Then
      `encapsulate(pk)` needs no `KEM`, and mixing algorithms is an error.
- [ ] `with_keypair(kem) do pk, sk ... end`, which wipes the secret key even after an error.
- [ ] Thread safety, defined and tested.

This comes before hybrid encryption and key files because both build on these types.

## v0.5: hybrid encryption (experimental)

- [ ] `KEM("X-Wing")`: X25519 combined with ML-KEM-768, which stays secure if either one does.
- [ ] `seal(public_key, message; info, aad)` and `unseal` for messages in memory. The format is HPKE base mode
      with MLKEM768-X25519, HKDF-SHA256 and ChaCha20-Poly1305.
- [ ] Tests against the vectors in the HPKE draft, and X-Wing checked against liboqs's ML-KEM.
- [ ] Any tampering, wrong key or wrong `info` throws, and no partial plaintext is returned.

The primitives come from libsodium (1.0.22 or later); only the HPKE key schedule is written here.
[Post-quantum HPKE](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/) and
[X-Wing](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/) are still Internet-Drafts, so the
format may change. Sealed messages will carry a format version, so that old ones fail with a clear error.
`seal` does not prove who sent a message; that needs a signature.

## v0.6: key files

- [ ] Read and write PEM and DER (SubjectPublicKeyInfo and PKCS#8) for the NIST standards, tested in both
      directions against OpenSSL 3.5 or later.
- [ ] Exporting a secret key is always an explicit call.

## v1.0: stable interface

- [ ] A documented public interface that changes only under semantic versioning.

## Companion package: benchmarks

Reproducible measurements of speed, sizes and allocations belong in a separate package, so that this one
stays light. Every result would record the versions, processor, operating system, threads and spread. It can
start once v0.3 is out.

## Not planned

- **Stateful signatures (XMSS, LMS).** Reusing a key's state breaks their security, so they need durable,
  exclusive storage that a library cannot guarantee.
- **TLS and certificates.** These belong in a TLS library such as OpenSSL.
- **Our own cryptographic primitives or hybrid constructions.** This package wraps established libraries and
  follows published specifications.
