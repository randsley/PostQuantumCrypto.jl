# Run by runtests.jl in its own process, because an over-read kills Julia.
# Each short signature ends right before a page that cannot be read, so a
# read past its end is a bus error or segfault instead of passing unnoticed.
using PostQuantumCrypto

const PROT_NONE, PROT_READ_WRITE = 0, 3
const MAP_PRIVATE_ANON = Sys.isapple() ? 0x1002 : 0x0022

function guarded_byte()
    page = Int(ccall(:getpagesize, Cint, ()))
    p = ccall(:mmap, Ptr{UInt8}, (Ptr{Cvoid}, Csize_t, Cint, Cint, Cint, Int),
              C_NULL, 2page, PROT_READ_WRITE, MAP_PRIVATE_ANON, -1, 0)
    p == Ptr{UInt8}(-1) && error("mmap failed")
    ccall(:mprotect, Cint, (Ptr{UInt8}, Csize_t, Cint), p + page, page, PROT_NONE) == 0 ||
        error("mprotect failed")
    unsafe_wrap(Array, p + page - 1, 1)
end

short = guarded_byte()
short[1] = 0x01
# SLH-DSA is left out: its many variants share one implementation and are slow.
for name in filter(!startswith("SLH_DSA"), sig_algorithms())
    sig = Signature(name)
    pk, _ = keypair(sig)
    msg = endswith(name, "-extmu") ? zeros(UInt8, 64) : collect(b"msg")
    verify(sig, msg, short, pk) && error("$name accepted a 1-byte signature")
    sig.supports_context && !endswith(name, "-extmu") && verify(sig, msg, short, pk; context = b"ctx") &&
        error("$name accepted a 1-byte signature with a context")
end
println("short signatures ok")
