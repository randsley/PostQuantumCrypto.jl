# Writes the test vectors in this folder from NIST's originals. Not run by the tests; to repeat it:
#   julia -e 'using Pkg; Pkg.activate(temp = true); Pkg.add("JSON"); include("test/acvp/extract.jl")'
# To move to a newer ACVP release, change the three constants below.
using Dates, Downloads, SHA, TOML
import JSON

const RELEASE = "v1.1.0.44"
const COMMIT = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
const CHECKSUMS = Dict(
    "ML-KEM-keyGen-FIPS203" => "1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713",
    "ML-KEM-encapDecap-FIPS203" => "42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055",
    "ML-DSA-keyGen-FIPS204" => "d4f2771fcb883f8cb77503b6e10416b0e2d4f7c20f5cd4998fa387a3b8ac9c8c",
    "ML-DSA-sigGen-FIPS204" => "ba88872cab864233a00a440bd8702fc6592ab28c46f556d608c82e36a6b0d3b6",
    "ML-DSA-sigVer-FIPS204" => "4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a",
    "SLH-DSA-keyGen-FIPS205" => "37e3005b8c9592ea602157e46eb7d9cd17d95455b9c5fc0c1a1a4726609c8592",
    "SLH-DSA-sigGen-FIPS205" => "88ebee9d9aa95a38cd4ecf6c0bb63668782c3af9a931acbcd6364f86e6693347",
    "SLH-DSA-sigVer-FIPS205" => "fc63f0985992bad1e68d24a74b3eec2b82199b4a94b06ba7195b61c44ec092d0",
)

source_url(set) = "https://raw.githubusercontent.com/usnistgov/ACVP-Server/$COMMIT/" *
                  "gen-val/json-files/$set/internalProjection.json"

function original(set)
    data = take!(Downloads.download(source_url(set), IOBuffer()))
    found = bytes2hex(sha256(data))
    found == CHECKSUMS[set] || error("$set: SHA-256 is $found, expected $(CHECKSUMS[set])")
    JSON.parse(String(data))["testGroups"]
end

hash(hex) = bytes2hex(sha256(hex2bytes(hex)))

const SLH_DSA_SETS = ["SLH-DSA-$hash-$size" for hash in ("SHA2", "SHAKE") for size in
                      ("128s", "128f", "192s", "192f", "256s", "256f")]
const PREHASHES = ["SHA2-224", "SHA2-256", "SHA2-384", "SHA2-512", "SHA2-512/224", "SHA2-512/256",
                   "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512", "SHAKE-128", "SHAKE-256"]

# Signatures are up to 50 kB and slow to make, so take few tests, spread over the 12 pre-hash functions.
function select_slh_dsa(set, g)
    name = g["parameterSet"]
    set == "SLH-DSA-keyGen-FIPS205" && return "keyGen", name, first(g["tests"], 3)
    g["signatureInterface"] == "external" || return nothing
    if set == "SLH-DSA-sigGen-FIPS205"
        operation = g["deterministic"] ? "signDeterministic" : "signHedged"
        g["preHash"] == "pure" && return operation, name, first(g["tests"], 1)
        i = findfirst(==(name), SLH_DSA_SETS) + (g["deterministic"] ? 0 : 6)
        return operation, name, filter(t -> t["hashAlg"] == PREHASHES[mod1(i, 12)], g["tests"])
    end
    set == "SLH-DSA-sigVer-FIPS205" || error("unknown set $set")
    endswith(name, "128s") && g["preHash"] == "pure" || return nothing
    "verify", name, unique(t -> t["reason"], g["tests"])
end

# The operation, parameter set and tests to keep of one of NIST's groups, or nothing to leave it out.
function select(set, g)
    startswith(set, "ML-KEM") && return get(g, "function", "keyGen"), g["parameterSet"], g["tests"]
    startswith(set, "SLH-DSA") && return select_slh_dsa(set, g)
    set == "ML-DSA-keyGen-FIPS204" && return "keyGen", g["parameterSet"], g["tests"]
    # liboqs signs plain messages, and μ in the schemes it calls "-extmu".
    name = g["externalMu"] ? g["parameterSet"] * "-extmu" :
           g["preHash"] == "pure" ? g["parameterSet"] : return nothing
    set == "ML-DSA-sigGen-FIPS204" &&
        return g["deterministic"] ? "signDeterministic" : "signHedged", name, first(g["tests"], 5)
    set == "ML-DSA-sigVer-FIPS204" && return "verify", name, unique(t -> t["reason"], g["tests"])
    error("unknown set $set")
end

# The fields to keep of one test. Inputs are kept whole, long expected outputs as a hash.
function fields(set, operation, t)
    if startswith(set, "SLH-DSA")
        operation == "keyGen" && return ("skSeed" => t["skSeed"], "skPrf" => t["skPrf"],
                                         "pkSeed" => t["pkSeed"], "pk" => t["pk"], "sk" => t["sk"])
        common = ("message" => t["message"], "context" => t["context"], "hashAlg" => t["hashAlg"],
                  "pk" => t["pk"])
        operation == "verify" && return (common..., "signature" => t["signature"],
                                         "valid" => t["testPassed"], "reason" => t["reason"])
        random = operation == "signHedged" ? ("additionalRandomness" => t["additionalRandomness"],) : ()
        return (common..., random..., "sk" => t["sk"], "signature_sha256" => hash(t["signature"]))
    end
    if startswith(set, "ML-DSA")
        operation == "keyGen" &&
            return ("seed" => t["seed"], "pk_sha256" => hash(t["pk"]), "sk_sha256" => hash(t["sk"]))
        message = haskey(t, "mu") ? ("mu" => t["mu"],) : ("message" => t["message"], "context" => t["context"])
        operation == "verify" && return (message..., "pk" => t["pk"], "signature" => t["signature"],
                                         "valid" => t["testPassed"], "reason" => t["reason"])
        random = operation == "signHedged" ? ("rnd" => t["rnd"],) : ()
        return (message..., random..., "sk" => t["sk"], "signature_sha256" => hash(t["signature"]))
    end
    operation == "keyGen" &&
        return ("d" => t["d"], "z" => t["z"], "ek_sha256" => hash(t["ek"]), "dk_sha256" => hash(t["dk"]))
    operation == "encapsulation" &&
        return ("ek" => t["ek"], "m" => t["m"], "c_sha256" => hash(t["c"]), "k" => t["k"])
    operation == "decapsulation" &&
        return ("dk" => t["dk"], "c" => t["c"], "k" => t["k"], "reason" => t["reason"])
    operation == "encapsulationKeyCheck" &&
        return ("ek" => t["ek"], "valid" => t["testPassed"], "reason" => t["reason"])
    operation == "decapsulationKeyCheck" &&
        return ("dk" => t["dk"], "valid" => t["testPassed"], "reason" => t["reason"])
    error("unknown operation $operation")
end

function extract(file, title, selection, sets)
    tests = Dict{String,Any}[]
    for set in sets, g in original(set)
        kept = select(set, g)
        kept === nothing && continue
        operation, name, selected = kept
        for t in selected
            push!(tests, Dict{String,Any}("set" => set, "tcId" => t["tcId"], "operation" => operation,
                                          "parameterSet" => name, fields(set, operation, t)...))
        end
    end
    source = Dict{String,Any}(
        "title" => title, "selection" => selection, "publisher" => "National Institute of Standards and Technology (NIST)",
        "repository" => "https://github.com/usnistgov/ACVP-Server", "release" => RELEASE,
        "commit" => COMMIT, "extracted" => today(), "licence" => "See NOTICE.md",
        "sha256" => Dict(set => CHECKSUMS[set] for set in sets))
    open(joinpath(@__DIR__, file), "w") do io
        println(io, "# Written by extract.jl from NIST's ACVP vectors: do not edit. See NOTICE.md.")
        TOML.print(io, Dict("source" => source, "tests" => tests); sorted = true)
    end
    println(file, ": ", length(tests), " tests")
end

extract("ml_kem.toml", "ML-KEM (FIPS 203)", "All tests.",
        ["ML-KEM-keyGen-FIPS203", "ML-KEM-encapDecap-FIPS203"])
extract("ml_dsa.toml", "ML-DSA (FIPS 204)",
        "All key generation tests. Signing: the first 5 of each group. Verification: the first of each reason " *
        "in each group. Left out: the pre-hash groups and the internal ones without external μ, which liboqs " *
        "has no function for.",
        ["ML-DSA-keyGen-FIPS204", "ML-DSA-sigGen-FIPS204", "ML-DSA-sigVer-FIPS204"])
extract("slh_dsa.toml", "SLH-DSA (FIPS 205)",
        "Key generation: the first 3 tests of each parameter set. Signing: for each parameter set, the first " *
        "plain test and one pre-hash test, deterministic and hedged, so that each pre-hash function is used in " *
        "both. Verification: the first of each reason for plain messages with the two 128s sets. Left out: the " *
        "internal groups, which liboqs has no function for.",
        ["SLH-DSA-keyGen-FIPS205", "SLH-DSA-sigGen-FIPS205", "SLH-DSA-sigVer-FIPS205"])
