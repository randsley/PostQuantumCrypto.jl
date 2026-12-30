using PostQuantumCrypto
using PostQuantumCrypto: Lib, bytes
using Test

flipbit(v, i = 1) = (w = copy(v); w[i] ⊻= 0x01; w)

@testset "PostQuantumCrypto.jl" begin
    @testset "library" begin
        @test liboqs_version() >= v"0.14.0"
        @test "ML-KEM-768" in kem_algorithms()
        @test "ML-DSA-65" in sig_algorithms()
        @test length(kem_algorithms(enabled_only = false)) >= length(kem_algorithms())
    end

    # The structs in src/lib.jl mirror only the leading fields of OQS_KEM / OQS_SIG.
    # If liboqs ever reorders them these known FIPS 203/204 sizes stop matching.
    @testset "struct prefix layout" begin
        k = KEM("ML-KEM-768")
        @test (k.length_public_key, k.length_secret_key, k.length_ciphertext,
               k.length_shared_secret) == (1184, 2400, 1088, 32)
        @test k.nist_level == 3 && k.ind_cca
        s = Signature("ML-DSA-65")
        @test (s.length_public_key, s.length_secret_key, s.length_signature) == (1952, 4032, 3309)
        @test s.nist_level == 3 && s.euf_cma && s.supports_context
    end

    @testset "KEM round trip: $name" for name in kem_algorithms()
        kem = KEM(name)
        pk, sk = keypair(kem)
        @test length(pk) == kem.length_public_key
        @test length(sk) == kem.length_secret_key
        ct, ss_a = encapsulate(kem, pk)
        ss_b = decapsulate(kem, ct, sk)
        @test ss_a == ss_b
        @test_throws DimensionMismatch encapsulate(kem, pk[1:end-1])
        @test_throws DimensionMismatch decapsulate(kem, ct[1:end-1], sk)
    end

    @testset "ML-KEM implicit rejection" begin
        kem = KEM("ML-KEM-768")
        pk, sk = keypair(kem)
        ct, ss = encapsulate(kem, pk)
        @test decapsulate(kem, flipbit(ct), sk) != ss
    end

    @testset "signature round trip: $name" for name in sig_algorithms()
        sig = Signature(name)
        pk, sk = keypair(sig)
        msg = b"post-quantum hello"
        s = sign(sig, msg, sk)
        @test length(s) <= sig.length_signature
        @test verify(sig, msg, s, pk)
        @test !verify(sig, b"post-quantum hellp", s, pk)
        @test !verify(sig, msg, flipbit(s, length(s)), pk)
    end

    @testset "signature context strings" begin
        sig = Signature("ML-DSA-65")
        pk, sk = keypair(sig)
        s = sign(sig, "msg", sk; context = b"app-v1")
        @test verify(sig, "msg", s, pk; context = b"app-v1")
        @test !verify(sig, "msg", s, pk; context = b"app-v2")
        @test !verify(sig, "msg", s, pk)
    end

    @testset "SecretBytes" begin
        s = SecretBytes(UInt8[1, 2, 3])
        @test length(s) == 3
        @test s == SecretBytes(UInt8[1, 2, 3])
        @test s != SecretBytes(UInt8[1, 2, 4])
        @test !occursin("1", sprint(show, s))
        wipe!(s)
        @test s.data == zeros(UInt8, 3)
    end

    @testset "wiped secrets are refused" begin
        kem = KEM("ML-KEM-768")
        pk, sk = keypair(kem)
        ct, ss = encapsulate(kem, pk)
        wipe!(sk)
        @test_throws ArgumentError decapsulate(kem, ct, sk)
        sig = Signature("ML-DSA-65")
        _, sigsk = keypair(sig)
        wipe!(sigsk)
        @test_throws ArgumentError sign(sig, "msg", sigsk)
        @test_throws ArgumentError sign(sig, "msg", sigsk; context = b"ctx")
        @test_throws ArgumentError bytes(sk)
        @test_throws ArgumentError sk == sk
        @test_throws ArgumentError ss == wipe!(SecretBytes(32))
        @test occursin("wiped", sprint(show, sk))
    end

    if Sys.isapple() || Sys.islinux()
        @testset "short signatures are not read past their end" begin
            script = joinpath(@__DIR__, "short_signatures.jl")
            cmd = `$(Base.julia_cmd()) --startup-file=no --project=$(Base.active_project()) $script`
            @test success(pipeline(cmd; stdout, stderr))
        end
    end

    @testset "errors" begin
        @test_throws ArgumentError KEM("No-Such-KEM")
        @test_throws ArgumentError Signature("No-Such-Sig")
    end
end
