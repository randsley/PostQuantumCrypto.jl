# Development plan

## 1. `liboqs_jll` in Yggdrasil

The recipe lives upstream at
[`L/liboqs/build_tarballs.jl`](https://github.com/JuliaPackaging/Yggdrasil/blob/master/L/liboqs/build_tarballs.jl)
in Yggdrasil. General has `liboqs_jll` 0.14.0+0, 0.16.0+0 and 0.17.0+0 (UUID
`f73f08d5-36d9-596d-acf6-d5a4dbccad08`, needs Julia ≥ 1.10); the 0.16.0 update
was Yggdrasil PR #15969. PostQuantumCrypto.jl supports all three. CI tests the newest on every
platform, and each older one in a job of its own.

liboqs 0.18 will remove Classic McEliece.

To change the recipe:

1. Fork <https://github.com/JuliaPackaging/Yggdrasil> and edit `L/liboqs/build_tarballs.jl`,
   following its `AGENTS.md`: pin the commit the release tag points to, and pass the
   tag too (`GitSource(url, hash; tag = "$(version)")`; liboqs tags have no `v`).
2. Test locally. On macOS this needs Docker Desktop running:
   ```bash
   julia -e 'using Pkg; Pkg.activate("bb"; shared=true); Pkg.add("BinaryBuilder")'
   cd L/liboqs
   BINARYBUILDER_RUNNER=docker BINARYBUILDER_AUTOMATIC_APPLE=true \
     julia --project=@bb build_tarballs.jl --debug --verbose x86_64-linux-gnu
   ```
3. Open the PR. Yggdrasil CI builds every platform. Remove the ones that fail,
   or turn off the algorithms that fail on them with `-DOQS_ENABLE_KEM_<alg>=OFF`.
4. When it is merged, the new `liboqs_jll` is registered automatically.

## 2. Develop against an unreleased liboqs

Build a JLL locally (`--deploy=local` writes `~/.julia/dev/liboqs_jll`) and
`dev` it:

```bash
julia --project=@bb build_tarballs.jl --deploy=local x86_64-linux-gnu
```

```julia
using Pkg
Pkg.activate(".")
Pkg.develop(path = joinpath(DEPOT_PATH[1], "dev", "liboqs_jll"))
Pkg.test()
```

Without BinaryBuilder, build liboqs with cmake and develop a stand-in package
named `liboqs_jll`, with the real UUID above, whose module defines
`const liboqs = "/path/to/liboqs.dylib"`. The all-zero UUID does not work as a
placeholder: Julia reads it as "no UUID".

## 3. Bumping liboqs

1. Update the upstream Yggdrasil recipe (`version`, commit hash and `tag`) as in §1.
2. Compare `typedef struct OQS_KEM` / `OQS_SIG` in `src/kem/kem.h` and
   `src/sig/sig.h` with the prefix structs in `src/lib.jl`.
3. Update `[compat] liboqs_jll` and run the tests (`struct prefix layout`
   checks the result). New algorithms are tested automatically, and one that does not take an ordinary
   message fails there, as the `-extmu` schemes of 0.17 did.
4. Add the previous version to the `liboqs` jobs in `.github/workflows/CI.yml`.

## 4. Release

- Register with `@JuliaRegistrator register` on a commit.
- Optionally ask the OQS project to list PostQuantumCrypto.jl next to its other language
  wrappers.

## Open items

Planned features are in the [roadmap](ROADMAP.md). These are notes on how to do some of them.

- Known-answer tests: `test/acvp.jl` runs NIST's ACVP vectors for ML-KEM, ML-DSA and SLH-DSA, and
  `test/acvp/extract.jl` selects them from NIST's files. liboqs has no seeded calls for signatures, so the tests
  give it fixed random bytes through `OQS_randombytes_custom_algorithm`. That hook changes the whole process, so it
  belongs in the tests only.
- Conformance report: `test/acvp/report.jl` writes what the NIST tests did when `CONFORMANCE_REPORT` names a file.
  Each CI test job writes one, and `test/acvp/combine.jl` joins them; change the expected number in `CI.yml` when
  the job matrix changes. `Conformance.yml` attaches the result to a published GitHub release, from the CI run of
  its tag. Raise `format` in `report.jl` when a field changes its meaning.
- Key serialisation helpers that avoid unwiped copies.
