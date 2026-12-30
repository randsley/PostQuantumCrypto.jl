# Joins the conformance reports of CI's test jobs into one file. Refuses if a report is missing, has a failure,
# or is about another commit or other vectors. Usage:
#     julia test/acvp/combine.jl <directory with the reports> <number expected> <output file>
using Dates, TOML

function combine(directory, expected, output)
    paths = filter(endswith(".toml"), readdir(directory; join = true))
    length(paths) == expected || error("expected $expected reports in $directory, found $(length(paths))")
    reports = TOML.parsefile.(paths)
    first_report = first(reports)
    for (path, report) in zip(paths, reports)
        for key in ("format", "note", "package", "vectors")
            report[key] == first_report[key] || error("$path: \"$key\" differs from $(first(paths))")
        end
        for run in report["runs"], r in run["results"]
            where = "$path: $(r["algorithm"]) $(r["operation"])"
            r["failed"] == 0 || error("$where: $(r["failed"]) cases failed")
            r["passed"] + r["skipped"] == length(r["tcIds"]) || error("$where: the counts do not add up")
        end
    end
    occursin(r"^[0-9a-f]{40}$", first_report["package"]["commit"]) || error("the reports do not name a commit")
    groups(run) = Set((r["algorithm"], r["operation"], r["tcIds"]) for r in run["results"])
    runs = reduce(vcat, [report["runs"] for report in reports])
    all(run -> !isempty(run["results"]) && groups(run) == groups(first(runs)), runs) ||
        error("the runs do not cover the same test cases")

    combined = merge(first_report, Dict("runs" => runs, "generated" => now(UTC)))
    haskey(ENV, "GITHUB_RUN_ID") && (combined["ci_run"] =
        "$(ENV["GITHUB_SERVER_URL"])/$(ENV["GITHUB_REPOSITORY"])/actions/runs/$(ENV["GITHUB_RUN_ID"])")
    open(io -> TOML.print(io, combined; sorted = true), output, "w")
    total(key) = sum(r[key] for run in runs for r in run["results"])
    println("$output: $(length(runs)) runs, $(total("passed")) cases passed, $(total("skipped")) skipped")
end

length(ARGS) == 3 || error("usage: combine.jl <directory> <number expected> <output file>")
combine(ARGS[1], parse(Int, ARGS[2]), ARGS[3])
