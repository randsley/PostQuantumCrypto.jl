# Known-answer tests with NIST's ACVP vectors; acvp/NOTICE.md says where they come from.
# The seeded calls below are deliberately not part of the package: a reused seed gives the same keys
# and shared secrets again.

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
                if operation == "encapsulation" && liboqs_version() < v"0.16"
                    @test_skip "liboqs $(liboqs_version()) has no OQS_KEM_encaps_derand"
                else
                    @testset "tcId $(t["tcId"])" for t in group
                        test_ml_kem(operation, kem, t)
                    end
                end
            end
        end
    end
end
