module github.com/legogit007/tv-router/golib

go 1.27.4

toolchain go1.27.5

// Dependency versions are filled in by `go get` / `go mod tidy` (see
// docs/building.md), not typed by hand.

require (
	filippo.io/age v1.4.0
	github.com/amnezia-vpn/amneziawg-go/v3 v3.1.20261221
	github.com/sagernet/sing v0.9.6
	github.com/sagernet/sing-shadowsocks2 v0.2.1
	golang.org/x/crypto v0.62.0
	golang.org/x/mobile v0.0.0-20261210021432-8278c22f72ca
	golang.zx2c4.com/wireguard v0.0.0-20261024220952-b3bc704ef0ee
	gvisor.dev/gvisor v0.0.0-20261207201845-820ace4e285a
	lukechampine.com/blake3 v1.5.3
)

require (
	filippo.io/hpke v0.4.0 // indirect
	github.com/google/btree v1.1.3 // indirect
	github.com/klauspost/cpuid/v2 v2.4.2 // indirect
	golang.org/x/exp v0.0.0-20261211212107-2c960c75c82f // indirect
	golang.org/x/mod v0.44.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/time v0.16.0 // indirect
	golang.org/x/tools v0.54.0 // indirect
	golang.zx2c4.com/wintun v0.0.0-20230126152724-0fa3db229ce2 // indirect
)

tool (
	golang.org/x/mobile/cmd/gobind
	golang.org/x/mobile/cmd/gomobile
)
