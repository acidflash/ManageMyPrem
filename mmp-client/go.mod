module mmp/client

go 1.24.0

// The language version stays 1.24 (docs/dependencies.md); builds use the newest patched toolchain for the
// standard library's security fixes (govulncheck, 2026-12-06).
toolchain go1.26.11


require (
	github.com/ncruces/go-sqlite3 v0.30.0
	golang.org/x/sys v0.37.0
	mmp/common v0.0.0
)

require (
	github.com/ncruces/julianday v1.0.0 // indirect
	github.com/tetratelabs/wazero v1.9.0 // indirect
)

replace mmp/common => ../mmp-common
