module mmp/server

go 1.24.0

// The language version stays 1.24 (docs/dependencies.md); builds use the newest patched toolchain for the
// standard library's security fixes (govulncheck, 2026-12-06).
toolchain go1.26.11

require mmp/common v0.0.0

require (
	github.com/coreos/go-oidc/v3 v3.17.0
	github.com/ebfe/scard v0.0.0-20241214075232-7af069cabc25
	github.com/go-jose/go-jose/v4 v4.1.9
	github.com/go-piv/piv-go/v2 v2.5.0
	github.com/go-sql-driver/mysql v1.7.1
	github.com/go-webauthn/webauthn v0.15.0
	github.com/zalando/go-keyring v0.2.8
	golang.org/x/crypto v0.43.0
	golang.org/x/oauth2 v0.35.0
	golang.org/x/term v0.36.0
)

require (
	github.com/danieljoos/wincred v1.2.3 // indirect
	github.com/fxamacker/cbor/v2 v2.9.0 // indirect
	github.com/go-viper/mapstructure/v2 v2.4.0 // indirect
	github.com/go-webauthn/x v0.1.26 // indirect
	github.com/godbus/dbus/v5 v5.2.2 // indirect
	github.com/golang-jwt/jwt/v5 v5.3.0 // indirect
	github.com/google/go-tpm v0.9.6 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/x448/float16 v0.8.4 // indirect
	golang.org/x/sys v0.37.0 // indirect
)

replace mmp/common => ../mmp-common
