"""
    Signature(name::AbstractString)

A signature scheme, e.g. `Signature("ML-DSA-65")`. See [`sig_algorithms`](@ref)
for the names enabled in this build.

Properties: `name`, `version`, `nist_level`, `euf_cma`, `suf_cma`,
`supports_context`, `length_public_key`, `length_secret_key`,
`length_signature` (the maximum; some schemes produce shorter signatures).
"""
mutable struct Signature
    ptr::Ptr{Lib.OQS_SIG}
    name::String
    function Signature(name::AbstractString)
        p = Lib.OQS_SIG_new(name)
        p == C_NULL && throw(ArgumentError("signature scheme \"$name\" is unknown or not enabled in this liboqs build"))
        finalizer(new(p, String(name))) do s
            Lib.OQS_SIG_free(s.ptr)
            s.ptr = C_NULL
        end
    end
end

function details(s::Signature)
    s.ptr == C_NULL && throw(ArgumentError("Signature object has been freed"))
    unsafe_load(s.ptr)
end

function Base.getproperty(s::Signature, f::Symbol)
    f in (:ptr, :name) && return getfield(s, f)
    d = details(s)
    f === :version && return unsafe_string(d.alg_version)
    f === :nist_level && return Int(d.claimed_nist_level)
    f === :euf_cma && return d.euf_cma
    f === :suf_cma && return d.suf_cma
    f === :supports_context && return d.sig_with_ctx_support
    f in (:length_public_key, :length_secret_key, :length_signature) && return Int(getfield(d, f))
    error("type Signature has no property $f")
end
Base.propertynames(::Signature) = (:name, :version, :nist_level, :euf_cma, :suf_cma,
                                   :supports_context, :length_public_key,
                                   :length_secret_key, :length_signature)

Base.show(io::IO, s::Signature) = print(io, "Signature(\"", s.name, "\")")

# liboqs 0.17 added "ML-DSA-*-extmu", which sign FIPS 204's 64-byte message representative μ in place of a
# message. liboqs answers any other length, and any context string, with a bare error.
const MU_BYTES = 64
takes_mu(s::Signature) = endswith(s.name, "-extmu")

function checkmu(s::Signature, msg, context)
    takes_mu(s) || return
    checklen(msg, MU_BYTES, "$(s.name) signs the message representative μ, not a message: μ")
    context === nothing ||
        throw(ArgumentError("$(s.name) takes no context: the context string is already part of μ"))
end

"""
    keypair(sig::Signature) -> (public_key::Vector{UInt8}, secret_key::SecretBytes)
"""
function keypair(s::Signature)
    d = details(s)
    pk = Vector{UInt8}(undef, d.length_public_key)
    sk = SecretBytes(d.length_secret_key)
    GC.@preserve s check(Lib.OQS_SIG_keypair(s.ptr, pk, sk.data), :sig_keypair)
    pk, sk
end

"""
    sign(sig::Signature, message, secret_key::SecretBytes; context = nothing) -> Vector{UInt8}

`context` is the FIPS 204/205 context string (at most 255 bytes); it is only
accepted by schemes with `sig.supports_context == true`.

The schemes `ML-DSA-44-extmu`, `ML-DSA-65-extmu` and `ML-DSA-87-extmu` (liboqs 0.17 and later) do
not sign a message. They take the 64-byte message representative μ of FIPS 204, which the caller
computes as `H(H(pk, 64) ‖ 0x00 ‖ length(context) ‖ context ‖ message, 64)` with `H` = SHAKE256.
The signature is then an ordinary ML-DSA signature of that message. Any other length throws a
`DimensionMismatch`, here and in [`verify`](@ref).
"""
function Base.sign(s::Signature, msg::AbstractVector{UInt8}, sk::SecretBytes;
              context::Union{Nothing,AbstractVector{UInt8}} = nothing)
    d = details(s)
    checklen(sk, d.length_secret_key, "secret key")
    checkwiped(sk, "secret key")
    checkmu(s, msg, context)
    msg = convert(Vector{UInt8}, msg)
    sigbuf = Vector{UInt8}(undef, d.length_signature)
    siglen = Ref{Csize_t}(0)
    GC.@preserve s sk begin
        if context === nothing
            check(Lib.OQS_SIG_sign(s.ptr, sigbuf, siglen, msg, length(msg), sk.data), :sig_sign)
        else
            ctx = convert(Vector{UInt8}, context)
            check(Lib.OQS_SIG_sign_with_ctx_str(s.ptr, sigbuf, siglen, msg, length(msg),
                                                ctx, length(ctx), sk.data), :sig_sign_with_ctx)
        end
    end
    resize!(sigbuf, siglen[])
end
Base.sign(s::Signature, msg::AbstractString, sk::SecretBytes; kw...) = sign(s, codeunits(msg), sk; kw...)

"""
    verify(sig::Signature, message, signature, public_key; context = nothing) -> Bool
"""
function verify(s::Signature, msg::AbstractVector{UInt8}, signature::AbstractVector{UInt8},
                pk::AbstractVector{UInt8}; context::Union{Nothing,AbstractVector{UInt8}} = nothing)
    d = details(s)
    pk = convert(Vector{UInt8}, pk)
    checklen(pk, d.length_public_key, "public key")
    checkmu(s, msg, context)
    length(signature) <= d.length_signature || return false
    msg = convert(Vector{UInt8}, msg)
    # Some schemes (CROSS in liboqs 0.16) read `length_signature` bytes even when the
    # signature is shorter, so pass a full-size buffer along with the actual length.
    siglen = length(signature)
    padded = zeros(UInt8, d.length_signature)
    copyto!(padded, signature)
    st = GC.@preserve s begin
        if context === nothing
            Lib.OQS_SIG_verify(s.ptr, msg, length(msg), padded, siglen, pk)
        else
            ctx = convert(Vector{UInt8}, context)
            Lib.OQS_SIG_verify_with_ctx_str(s.ptr, msg, length(msg), padded, siglen,
                                            ctx, length(ctx), pk)
        end
    end
    st == Lib.OQS_SUCCESS
end
verify(s::Signature, msg::AbstractString, signature, pk; kw...) =
    verify(s, codeunits(msg), signature, pk; kw...)

"""
    sig_algorithms(; enabled_only = true, status = nothing, min_nist_level = nothing) -> Vector{String}

Names of the signature schemes liboqs knows about (by default, only those enabled in this build), with the same
filters as [`kem_algorithms`](@ref).
"""
function sig_algorithms(; enabled_only::Bool = true, status::Union{Nothing,Symbol} = nothing,
                        min_nist_level::Union{Nothing,Integer} = nothing)
    names = [unsafe_string(Lib.OQS_SIG_alg_identifier(i)) for i in 0:Lib.OQS_SIG_alg_count()-1]
    enabled_only && filter!(n -> Lib.OQS_SIG_alg_is_enabled(n) == 1, names)
    filter_algorithms(names, Signature; enabled_only, status, min_nist_level)
end
