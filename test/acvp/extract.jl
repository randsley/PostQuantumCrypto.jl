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

# The fields to keep of one test. Inputs are kept whole, long expected outputs as a hash.
function fields(operation, t)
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

function extract(file, title, sets)
    tests = Dict{String,Any}[]
    for set in sets, g in original(set), t in g["tests"]
        operation = get(g, "function", "keyGen")
        push!(tests, Dict{String,Any}("set" => set, "tcId" => t["tcId"], "operation" => operation,
                                      "parameterSet" => g["parameterSet"], fields(operation, t)...))
    end
    source = Dict{String,Any}(
        "title" => title, "publisher" => "National Institute of Standards and Technology (NIST)",
        "repository" => "https://github.com/usnistgov/ACVP-Server", "release" => RELEASE,
        "commit" => COMMIT, "extracted" => today(), "licence" => "See NOTICE.md",
        "sha256" => Dict(set => CHECKSUMS[set] for set in sets))
    open(joinpath(@__DIR__, file), "w") do io
        println(io, "# Written by extract.jl from NIST's ACVP vectors: do not edit. See NOTICE.md.")
        TOML.print(io, Dict("source" => source, "tests" => tests); sorted = true)
    end
    println(file, ": ", length(tests), " tests")
end

extract("ml_kem.toml", "ML-KEM (FIPS 203)", ["ML-KEM-keyGen-FIPS203", "ML-KEM-encapDecap-FIPS203"])
