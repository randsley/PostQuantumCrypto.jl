# Runs groups of NIST's test cases and notes what happened, for the conformance report.
# CI sets CONFORMANCE_REPORT to the file to write; combine.jl joins the files of all its jobs.

const RESULTS = Dict{String,Any}[]

failed(ts::Test.DefaultTestSet) = any(failed, ts.results)
failed(result) = result isa Union{Test.Fail,Test.Error}

function run_cases(f, standard, algorithm, operation, group; skip = nothing)
    isempty(group) && return
    ids = Int[t["tcId"] for t in group]
    result = Dict{String,Any}("standard" => standard, "algorithm" => algorithm, "operation" => operation,
                              "tcIds" => ids, "passed" => 0, "failed" => 0, "skipped" => 0)
    push!(RESULTS, result)
    if skip !== nothing
        result["skipped"] = length(ids)
        result["skip_reason"] = skip
        @test_skip "$skip"
        return
    end
    cases = @testset "tcId $(t["tcId"])" for t in group
        f(t)
    end
    # A case that checked nothing has not passed.
    passed = count(ts -> !failed(ts) && ts.n_passed > 0, cases)
    result["passed"] = passed
    result["failed"] = length(ids) - passed
    nothing
end

function write_report(path)
    files = ("ml_kem.toml", "ml_dsa.toml", "slh_dsa.toml")
    report = Dict{String,Any}(
        "format" => 1,
        "note" => "Results of a selection of NIST's ACVP test vectors. Evidence of conformance, not FIPS validation.",
        "package" => Dict("name" => "PostQuantumCrypto", "version" => string(pkgversion(PostQuantumCrypto)),
                          "commit" => get(ENV, "GITHUB_SHA", "not recorded")),
        "vectors" => [merge(acvp(file)["source"], Dict("file" => file)) for file in files],
        "runs" => [Dict{String,Any}(
            "julia" => string(VERSION), "machine" => Sys.MACHINE, "os" => string(Sys.KERNEL),
            "arch" => string(Sys.ARCH), "liboqs" => string(liboqs_version()),
            # `which` gives the module that defines the library: liboqs_jll.
            "liboqs_jll" => string(pkgversion(which(Lib, :liboqs))), "results" => RESULTS)])
    open(io -> TOML.print(io, report; sorted = true), path, "w")
end
