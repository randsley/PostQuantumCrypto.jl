# What each family of algorithms is, by the start of its liboqs names. The status is NIST's position on
# 30 December 2026. Sources:
# - FIPS 203, 204 and 205 (13 August 2024) replaced Kyber, Dilithium and SPHINCS+.
# - Selected, with no draft standard published yet: Falcon (planned as FIPS 206) and HQC (NIST IR 8545).
# - Third round of the additional signatures, 14 May 2026 (NIST IR 8610): FAEST, MAYO, MQOM, QR-UOV, SDitH,
#   SNOVA, SQIsign and UOV. CROSS did not advance.
# - Not selected in the main process: BIKE, Classic McEliece, FrodoKEM, NTRU and NTRU Prime.
const FAMILIES = (
    (prefix = "ML-KEM-", family = "ML-KEM", standard = "FIPS 203", status = :standard),
    (prefix = "ML-DSA-", family = "ML-DSA", standard = "FIPS 204", status = :standard),
    (prefix = "SLH_DSA_", family = "SLH-DSA", standard = "FIPS 205", status = :standard),
    (prefix = "Falcon-", family = "Falcon", standard = nothing, status = :selected),
    (prefix = "HQC-", family = "HQC", standard = nothing, status = :selected),
    (prefix = "FAEST-", family = "FAEST", standard = nothing, status = :candidate),
    (prefix = "MAYO-", family = "MAYO", standard = nothing, status = :candidate),
    (prefix = "mqom", family = "MQOM", standard = nothing, status = :candidate),
    (prefix = "QRUOV-", family = "QR-UOV", standard = nothing, status = :candidate),
    (prefix = "SDitH", family = "SDitH", standard = nothing, status = :candidate),
    (prefix = "SNOVA_", family = "SNOVA", standard = nothing, status = :candidate),
    (prefix = "SQIsign-", family = "SQIsign", standard = nothing, status = :candidate),
    (prefix = "OV-", family = "UOV", standard = nothing, status = :candidate),
    (prefix = "Kyber", family = "Kyber", standard = nothing, status = :superseded),
    (prefix = "Dilithium", family = "Dilithium", standard = nothing, status = :superseded),
    (prefix = "SPHINCS+-", family = "SPHINCS+", standard = nothing, status = :superseded),
    (prefix = "cross-", family = "CROSS", standard = nothing, status = :not_selected),
    (prefix = "BIKE-", family = "BIKE", standard = nothing, status = :not_selected),
    (prefix = "Classic-McEliece-", family = "Classic McEliece", standard = nothing, status = :not_selected),
    (prefix = "FrodoKEM-", family = "FrodoKEM", standard = nothing, status = :not_selected),
    (prefix = "eFrodoKEM-", family = "FrodoKEM", standard = nothing, status = :not_selected),
    (prefix = "NTRU-", family = "NTRU", standard = nothing, status = :not_selected),
    (prefix = "sntrup", family = "NTRU Prime", standard = nothing, status = :not_selected),
)
const STATUSES = (:standard, :selected, :candidate, :superseded, :not_selected, :unknown)

# A family that is not in the table is reported as unknown, not guessed at.
function family_info(name)
    i = findfirst(f -> startswith(name, f.prefix), FAMILIES)
    i === nothing && return (family = nothing, standard = nothing, status = :unknown)
    f = FAMILIES[i]
    (family = f.family, standard = f.standard, status = f.status)
end

"""
    algorithm_info(name::AbstractString) -> NamedTuple
    algorithm_info(algorithm::Union{KEM,Signature}) -> NamedTuple

What is known about an algorithm:

- `name`, and `kind`: `:kem` or `:signature`;
- `family`, for example `"ML-KEM"`;
- `standard`: the published standard, for example `"FIPS 203"`, or `nothing`;
- `status`: NIST's position on the family, see below;
- the properties of the [`KEM`](@ref) or [`Signature`](@ref): `version`, `nist_level`, the lengths in bytes, and
  the others listed there.

| `status` | Meaning |
|:--|:--|
| `:standard` | published as a FIPS standard |
| `:selected` | chosen by NIST, standard not published yet; the final version may differ from the one in liboqs |
| `:candidate` | in the third round of NIST's additional signatures |
| `:superseded` | an earlier version of what is now a standard, and not compatible with it |
| `:not_selected` | not chosen by NIST, or no longer considered |
| `:unknown` | a family this package does not know |

The status is that of 30 December 2026. It is not a judgement of security, and `:standard` does not make this
implementation validated. `nist_level` is the level that the authors claim.

```jldoctest
julia> info = algorithm_info("ML-KEM-768");

julia> info.standard, info.status, info.nist_level, info.length_public_key
("FIPS 203", :standard, 3, 1184)
```

To list algorithms by status or level, see [`kem_algorithms`](@ref) and [`sig_algorithms`](@ref).
"""
function algorithm_info(name::AbstractString)
    name in kem_algorithms(enabled_only = false) && return algorithm_info(KEM(name))
    name in sig_algorithms(enabled_only = false) && return algorithm_info(Signature(name))
    throw(ArgumentError("algorithm \"$name\" is unknown to liboqs $(liboqs_version())"))
end

function algorithm_info(a::Union{KEM,Signature})
    properties = filter(!=(:name), propertynames(a))
    (; name = a.name, kind = a isa KEM ? :kem : :signature, family_info(a.name)...,
       NamedTuple{properties}(map(p -> getproperty(a, p), properties))...)
end

# The filters shared by kem_algorithms and sig_algorithms.
function filter_algorithms(names, T; enabled_only, status, min_nist_level)
    status === nothing || status in STATUSES ||
        throw(ArgumentError("status must be one of $(join(repr.(STATUSES), ", ")), got $(repr(status))"))
    min_nist_level === nothing || enabled_only ||
        throw(ArgumentError("liboqs gives the NIST level of enabled algorithms only: min_nist_level needs enabled_only = true"))
    filter(names) do name
        (status === nothing || family_info(name).status == status) &&
            (min_nist_level === nothing || T(name).nist_level >= min_nist_level)
    end
end
