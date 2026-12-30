using PostQuantumCrypto
using PostQuantumCrypto: Lib, bytes
using Aqua, SHA, TOML, Test

flipbit(v, i = 1) = (w = copy(v); w[i] ⊻= 0x01; w)

@testset "PostQuantumCrypto.jl" begin
    @testset "library" begin
        @test liboqs_version() >= v"0.14.0"
        # Set in CI, so that a job for one liboqs release cannot quietly test another.
        wanted = get(ENV, "LIBOQS_EXPECTED", "")
        @test isempty(wanted) || startswith(string(liboqs_version()), wanted * ".")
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

    include("acvp.jl")

    @testset "signature round trip: $name" for name in sig_algorithms()
        sig = Signature(name)
        pk, sk = keypair(sig)
        # The "-extmu" schemes take 64 bytes in place of a message.
        msg = endswith(name, "-extmu") ? collect(0x01:0x40) : collect(b"post-quantum hello")
        s = sign(sig, msg, sk)
        @test length(s) <= sig.length_signature
        @test verify(sig, msg, s, pk)
        @test !verify(sig, flipbit(msg), s, pk)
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

    @testset "external μ: $name" for name in filter(endswith("-extmu"), sig_algorithms())
        ext, plain = Signature(name), Signature(replace(name, "-extmu" => ""))
        pk, sk = keypair(ext)
        for n in (0, 18, 63, 65)
            @test_throws DimensionMismatch sign(ext, zeros(UInt8, n), sk)
            @test_throws DimensionMismatch verify(ext, zeros(UInt8, n), zeros(UInt8, 10), pk)
        end
        @test_throws "message representative" sign(ext, "a message", sk)
        @test_throws ArgumentError sign(ext, zeros(UInt8, 64), sk; context = b"ctx")
        @test_throws ArgumentError verify(ext, zeros(UInt8, 64), zeros(UInt8, 10), pk; context = b"ctx")
        # μ as in FIPS 204: the two schemes then accept each other's signatures. The SHA.jl
        # of Julia 1.10 has no SHAKE256.
        if isdefined(SHA, :shake256)
            H(x) = SHA.shake256(x, UInt(64))
            msg = collect(b"post-quantum hello")
            for ctx in (UInt8[], collect(b"app-v1"))
                mu = H([H(pk); 0x00; UInt8(length(ctx)); ctx; msg])
                @test verify(plain, msg, sign(ext, mu, sk), pk; context = ctx)
                @test verify(ext, mu, sign(plain, msg, sk; context = ctx), pk)
                @test !verify(ext, flipbit(mu), sign(plain, msg, sk; context = ctx), pk)
            end
        end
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

    @testset "algorithm information" begin
        kem = algorithm_info("ML-KEM-768")
        @test (kem.name, kem.kind, kem.family, kem.standard, kem.status) ==
              ("ML-KEM-768", :kem, "ML-KEM", "FIPS 203", :standard)
        @test (kem.nist_level, kem.length_public_key, kem.length_secret_key, kem.length_ciphertext,
               kem.length_shared_secret) == (3, 1184, 2400, 1088, 32)
        @test algorithm_info(KEM("ML-KEM-768")) == kem
        sig = algorithm_info("ML-DSA-65")
        @test (sig.kind, sig.standard, sig.status, sig.nist_level, sig.length_signature) ==
              (:signature, "FIPS 204", :standard, 3, 3309)
        falcon = algorithm_info("Falcon-512")
        @test (falcon.family, falcon.standard, falcon.status) == ("Falcon", nothing, :selected)
        @test algorithm_info("Kyber768").status == :superseded
        @test algorithm_info("cross-rsdp-128-fast").status == :not_selected
        @test_throws "unknown to liboqs" algorithm_info("No-Such-Algorithm")

        # A new liboqs release may bring a family that is missing from the table in src/info.jl.
        everything = [kem_algorithms(enabled_only = false); sig_algorithms(enabled_only = false)]
        @test filter(n -> PostQuantumCrypto.family_info(n).status == :unknown, everything) == []
        @test all(n -> count(f -> startswith(n, f.prefix), PostQuantumCrypto.FAMILIES) == 1, everything)
        @test all(f -> (f.standard !== nothing) == (f.status == :standard), PostQuantumCrypto.FAMILIES)
        @test all(f -> f.status in PostQuantumCrypto.STATUSES, PostQuantumCrypto.FAMILIES)
        @test PostQuantumCrypto.family_info("New-1") == (family = nothing, standard = nothing, status = :unknown)

        @test kem_algorithms(status = :standard) == ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]
        @test kem_algorithms(status = :standard, min_nist_level = 3) == ["ML-KEM-768", "ML-KEM-1024"]
        @test all(startswith(r"ML-DSA-|SLH_DSA_"), sig_algorithms(status = :standard))
        @test all(n -> Signature(n).nist_level == 5, sig_algorithms(min_nist_level = 5))
        by_status = [sig_algorithms(; status) for status in PostQuantumCrypto.STATUSES]
        @test sort(reduce(vcat, by_status)) == sort(sig_algorithms())
        @test_throws "status must be one of" kem_algorithms(status = :standardised)
        @test_throws "enabled_only" kem_algorithms(enabled_only = false, min_nist_level = 3)
    end

    @testset "errors" begin
        @test_throws ArgumentError KEM("No-Such-KEM")
        @test_throws ArgumentError Signature("No-Such-Sig")
    end

    @testset "package quality (Aqua.jl)" begin
        Aqua.test_all(PostQuantumCrypto)
    end
end
