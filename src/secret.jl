"""
    SecretBytes

Holds secret key material or a shared secret. The buffer is overwritten with
`OQS_MEM_cleanse` when the object is finalized, or right away by [`wipe!`](@ref).

It is deliberately not an `AbstractVector`, so secrets are not copied by
accident. Use `bytes(s)` when you must have a plain `Vector{UInt8}`; that copy
is *not* wiped for you.

A wiped secret cannot be used again: signing, decapsulating, comparing or
copying it throws an `ArgumentError`.

Comparison with `==` is constant-time in the contents (lengths are not secret).
"""
mutable struct SecretBytes
    data::Vector{UInt8}
    wiped::Bool
    function SecretBytes(n::Integer)
        s = new(zeros(UInt8, n), false)
        finalizer(wipe!, s)
    end
end

"""
    SecretBytes(v::AbstractVector{UInt8})

Copy `v` into a new `SecretBytes`, e.g. to load a stored secret key. The
caller remains responsible for wiping `v`.
"""
function SecretBytes(v::AbstractVector{UInt8})
    s = SecretBytes(length(v))
    copyto!(s.data, v)
    s
end

"""
    wipe!(s::SecretBytes)

Overwrite the secret with zeros now. Returns `s`, which cannot be used again.
"""
function wipe!(s::SecretBytes)
    s.wiped = true
    isempty(s.data) || Lib.OQS_MEM_cleanse(s.data, length(s.data))
    s
end

# An all-zero key has a valid length, so liboqs would accept it without complaint.
checkwiped(s::SecretBytes, what) =
    s.wiped && throw(ArgumentError("$what has been wiped and cannot be used"))

Base.length(s::SecretBytes) = length(s.data)

"""
    bytes(s::SecretBytes) -> Vector{UInt8}

Return a copy of the secret bytes. The copy is not wiped automatically.
"""
function bytes(s::SecretBytes)
    checkwiped(s, "secret")
    copy(s.data)
end

function Base.:(==)(a::SecretBytes, b::SecretBytes)
    checkwiped(a, "secret")
    checkwiped(b, "secret")
    length(a.data) == length(b.data) || return false
    acc = 0x00
    @inbounds for i in eachindex(a.data, b.data)
        acc |= a.data[i] ⊻ b.data[i]
    end
    acc == 0x00
end

Base.show(io::IO, s::SecretBytes) = print(io, "SecretBytes(", length(s), " bytes, ",
                                               s.wiped ? "wiped" : "redacted", ")")
