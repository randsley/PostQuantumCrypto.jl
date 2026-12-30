using Documenter, PostQuantumCrypto

DocMeta.setdocmeta!(PostQuantumCrypto, :DocTestSetup, :(using PostQuantumCrypto); recursive = true)

makedocs(sitename = "PostQuantumCrypto.jl", modules = [PostQuantumCrypto],
         format = Documenter.HTML(canonical = "https://randsley.github.io/PostQuantumCrypto.jl/stable/"),
         pages = ["Quick start" => "index.md", "Choosing an algorithm" => "choosing.md",
                  "Handling secrets" => "secrets.md", "Limits" => "limits.md", "Reference" => "reference.md"])

deploydocs(repo = "github.com/randsley/PostQuantumCrypto.jl.git", devbranch = "main")
