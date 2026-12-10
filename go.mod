module draco

go 1.24.7

require golang.org/x/crypto v0.31.0

require golang.org/x/sys v0.28.0 // indirect

replace golang.org/x/crypto => ./third_party/x-crypto

replace golang.org/x/sys => ./third_party/x-sys
