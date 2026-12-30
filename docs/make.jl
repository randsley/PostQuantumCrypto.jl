using Documenter, PostQuantumCrypto

makedocs(sitename = "PostQuantumCrypto.jl", modules = [PostQuantumCrypto],
         format = Documenter.HTML(canonical = "https://randsley.github.io/PostQuantumCrypto.jl/stable/"),
         pages = ["Home" => "index.md"])

deploydocs(repo = "github.com/randsley/PostQuantumCrypto.jl.git", devbranch = "main")
