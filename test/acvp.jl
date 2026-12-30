# Known-answer tests with NIST's ACVP vectors; acvp/NOTICE.md says where they come from.
# The seeded calls and the fixed random bytes below are deliberately not part of the package: a reused
# seed gives the same keys and shared secrets again.

acvp(file) = TOML.parsefile(joinpath(@__DIR__, "acvp", file))
sha256hex(v) = bytes2hex(sha256(v))

function seeded_keypair(kem, seed)
    length(seed) == 64 || error("the seed d || z must be 64 bytes, got $(length(seed))")
    pk, sk = zeros(UInt8, kem.length_public_key), zeros(UInt8, kem.length_secret_key)
    status = GC.@preserve kem @ccall Lib.liboqs.OQS_KEM_keypair_derand(
        kem.ptr::Ptr{Lib.OQS_KEM}, pk::Ptr{UInt8}, sk::Ptr{UInt8}, seed::Ptr{UInt8})::Lib.OQS_STATUS
    status == Lib.OQS_SUCCESS || error("OQS_KEM_keypair_derand failed")
    pk, sk
end

function seeded_encapsulate(kem, pk, seed)
    length(pk) == kem.length_public_key || error("wrong public key length $(length(pk))")
    length(seed) == 32 || error("the seed m must be 32 bytes, got $(length(seed))")
    ct, ss = zeros(UInt8, kem.length_ciphertext), zeros(UInt8, kem.length_shared_secret)
    status = GC.@preserve kem @ccall Lib.liboqs.OQS_KEM_encaps_derand(
        kem.ptr::Ptr{Lib.OQS_KEM}, ct::Ptr{UInt8}, ss::Ptr{UInt8}, pk::Ptr{UInt8},
        seed::Ptr{UInt8})::Lib.OQS_STATUS
    status == Lib.OQS_SUCCESS || error("OQS_KEM_encaps_derand failed")
    ct, ss
end

function test_ml_kem(operation, kem, t)
    hex(field) = hex2bytes(t[field])
    if operation == "keyGen"
        pk, sk = seeded_keypair(kem, [hex("d"); hex("z")])
        @test sha256hex(pk) == t["ek_sha256"]
        @test sha256hex(sk) == t["dk_sha256"]
    elseif operation == "encapsulation"
        ct, ss = seeded_encapsulate(kem, hex("ek"), hex("m"))
        @test sha256hex(ct) == t["c_sha256"]
        @test ss == hex("k")
    elseif operation == "decapsulation"
        # A modified ciphertext gives the shared secret of implicit rejection, not an error.
        @test decapsulate(kem, hex("c"), SecretBytes(hex("dk"))) == SecretBytes(hex("k"))
    elseif operation == "encapsulationKeyCheck"
        if t["valid"]
            @test encapsulate(kem, hex("ek")) isa Tuple
        else
            @test_throws OQSError encapsulate(kem, hex("ek"))
        end
    elseif operation == "decapsulationKeyCheck"
        ct = zeros(UInt8, kem.length_ciphertext)
        if t["valid"]
            @test decapsulate(kem, ct, SecretBytes(hex("dk"))) isa SecretBytes
        else
            @test_throws OQSError decapsulate(kem, ct, SecretBytes(hex("dk")))
        end
    else
        error("unknown operation $operation")
    end
end

# liboqs has no seeded calls for signatures, so give it the bytes it asks its random source for. The
# source belongs to the whole process: it is put back at once, also after an error.
const RANDOM_BYTES = UInt8[]
const RANDOM_MISSING = Ref(false)

function fixed_random_bytes(out::Ptr{UInt8}, n::Csize_t)::Cvoid
    # An error must not be thrown through C, so note it here and report it afterwards.
    for i in 1:Int(n)
        RANDOM_MISSING[] |= isempty(RANDOM_BYTES)
        unsafe_store!(out, isempty(RANDOM_BYTES) ? 0x00 : popfirst!(RANDOM_BYTES), i)
    end
    nothing
end

function with_random_bytes(f, random)
    append!(empty!(RANDOM_BYTES), random)
    RANDOM_MISSING[] = false
    Lib.OQS_randombytes_custom_algorithm(@cfunction(fixed_random_bytes, Cvoid, (Ptr{UInt8}, Csize_t)))
    result = try
        f()
    finally
        status = @ccall Lib.liboqs.OQS_randombytes_switch_algorithm("system"::Cstring)::Lib.OQS_STATUS
        status == Lib.OQS_SUCCESS || error("could not restore the system's random source")
    end
    RANDOM_MISSING[] && error("liboqs asked for more than $(length(random)) random bytes")
    isempty(RANDOM_BYTES) || error("liboqs left $(length(RANDOM_BYTES)) random bytes unused")
    result
end

function test_ml_dsa(operation, sig, t)
    hex(field) = hex2bytes(t[field])
    if operation == "keyGen"
        pk, sk = with_random_bytes(() -> keypair(sig), hex("seed"))
        @test sha256hex(pk) == t["pk_sha256"]
        @test sha256hex(bytes(sk)) == t["sk_sha256"]
        return
    end
    message, context = haskey(t, "mu") ? (hex("mu"), nothing) : (hex("message"), hex("context"))
    if operation == "verify"
        @test verify(sig, message, hex("signature"), hex("pk"); context) == t["valid"]
    elseif operation in ("signDeterministic", "signHedged")
        # FIPS 204's deterministic variant is the hedged one with 32 zero bytes.
        random = operation == "signHedged" ? hex("rnd") : zeros(UInt8, 32)
        s = with_random_bytes(() -> sign(sig, message, SecretBytes(hex("sk")); context), random)
        @test sha256hex(s) == t["signature_sha256"]
    else
        error("unknown operation $operation")
    end
end

# liboqs has a scheme for each pair of parameter set and pre-hash function.
function slh_dsa_scheme(parameter_set, prehash)
    underscored(s) = replace(s, r"[-/]" => "_")
    set = uppercase(underscored(chopprefix(parameter_set, "SLH-DSA-")))
    Signature(prehash == "none" ? "SLH_DSA_PURE_$set" : "SLH_DSA_$(underscored(prehash))_PREHASH_$set")
end

function test_slh_dsa(operation, t)
    hex(field) = hex2bytes(t[field])
    sig = slh_dsa_scheme(t["parameterSet"], get(t, "hashAlg", "none"))
    if operation == "keyGen"
        pk, sk = with_random_bytes(() -> keypair(sig), [hex("skSeed"); hex("skPrf"); hex("pkSeed")])
        @test pk == hex("pk")
        @test sk == SecretBytes(hex("sk"))
        return
    end
    message, context, pk = hex("message"), hex("context"), hex("pk")
    if operation == "verify"
        @test verify(sig, message, hex("signature"), pk; context) == t["valid"]
    elseif operation in ("signDeterministic", "signHedged")
        # FIPS 205's deterministic variant uses PK.seed, the first half of the public key, as its randomness.
        random = operation == "signHedged" ? hex("additionalRandomness") : pk[1:end÷2]
        s = with_random_bytes(() -> sign(sig, message, SecretBytes(hex("sk")); context), random)
        @test sha256hex(s) == t["signature_sha256"]
        @test verify(sig, message, s, pk; context)
    else
        error("unknown operation $operation")
    end
end

include("acvp/report.jl")

@testset "NIST ACVP vectors" begin
    @testset "ML-KEM (FIPS 203)" begin
        tests = acvp("ml_kem.toml")["tests"]
        @testset "$name" for name in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024")
            kem = KEM(name)
            # The number of tests is part of the test, so that none can go missing.
            @testset "$operation" for (operation, count) in (
                    "keyGen" => 25, "encapsulation" => 25, "decapsulation" => 10,
                    "encapsulationKeyCheck" => 10, "decapsulationKeyCheck" => 10)
                group = filter(t -> t["parameterSet"] == name && t["operation"] == operation, tests)
                @test length(group) == count
                missing_call = operation == "encapsulation" && liboqs_version() < v"0.16"
                run_cases("FIPS 203", name, operation, group;
                          skip = missing_call ? "this liboqs has no OQS_KEM_encaps_derand" : nothing) do t
                    test_ml_kem(operation, kem, t)
                end
            end
        end
    end

    @testset "ML-DSA (FIPS 204)" begin
        tests = acvp("ml_dsa.toml")["tests"]
        sets = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")
        @testset "$name" for name in (sets..., (sets .* "-extmu")...)
            extmu = endswith(name, "-extmu")
            available = name in sig_algorithms()
            # Only the "-extmu" schemes may be missing, and only before liboqs 0.17.
            @test available || (extmu && liboqs_version() < v"0.17")
            @testset "$operation" for (operation, count) in (
                    "keyGen" => extmu ? 0 : 25, "signDeterministic" => 5, "signHedged" => 5, "verify" => 5)
                group = filter(t -> t["parameterSet"] == name && t["operation"] == operation, tests)
                @test length(group) == count
                run_cases("FIPS 204", name, operation, group;
                          skip = available ? nothing : "this liboqs has no $name") do t
                    test_ml_dsa(operation, Signature(name), t)
                end
            end
        end
        # Keys must be random again after these tests.
        sig = Signature("ML-DSA-44")
        @test first(keypair(sig)) != first(keypair(sig))
    end

    @testset "SLH-DSA (FIPS 205)" begin
        tests = acvp("slh_dsa.toml")["tests"]
        names = ["SLH-DSA-$hash-$size" for hash in ("SHA2", "SHAKE") for size in
                 ("128s", "128f", "192s", "192f", "256s", "256f")]
        for operation in ("signDeterministic", "signHedged")
            used = [t["hashAlg"] for t in tests if t["operation"] == operation && t["hashAlg"] != "none"]
            @test length(used) == length(unique(used)) == 12
        end
        available = liboqs_version() >= v"0.16"
        @testset "$name" for name in names
            @testset "$operation" for (operation, count) in (
                    "keyGen" => 3, "signDeterministic" => 2, "signHedged" => 2,
                    "verify" => endswith(name, "128s") ? 7 : 0)
                group = filter(t -> t["parameterSet"] == name && t["operation"] == operation, tests)
                @test length(group) == count
                run_cases("FIPS 205", name, operation, group;
                          skip = available ? nothing : "this liboqs has SPHINCS+, not SLH-DSA") do t
                    test_slh_dsa(operation, t)
                end
            end
        end
    end

    # Inside the test set, so that a run with failures is reported too.
    haskey(ENV, "CONFORMANCE_REPORT") && write_report(ENV["CONFORMANCE_REPORT"])
end
