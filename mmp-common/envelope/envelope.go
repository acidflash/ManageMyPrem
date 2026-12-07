// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package envelope implements the MMP signed envelope (LLD Common 4): parsing, signing input, object digest,
// Ed25519 and ES256 (P1363) signatures, and the verification order of 4.5. WebAuthn signatures are verified
// by package webauthn through Opened.VerifyWebAuthn; ValidKeys ignores them.
package envelope

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"math/big"
	"sort"
	"strconv"

	"mmp/common/canon"
	"mmp/common/ids"
	"mmp/common/refusal"
	"mmp/common/schema"
)

// B64 is base64url without padding, strict (non-zero trailing bits are refused).
var B64 = base64.RawURLEncoding.Strict()

const MaxSigs = 8

var outerMembers = []string{"type", "ver", "installation_id", "payload", "sigs"}

// Limits on the serialized envelope (LLD Common 13; REVOCATION 1 MiB from the change list, C2/R142).
var limits = map[string]int{
	"TASK": 320 << 10, "CATALOG": 12 << 20, "RESULT": 2560 << 10, "INVENTORY": 8 << 20,
	"LOGBATCH": 4 << 20, "REVOCATION": 1 << 20, "HEALTH": 256 << 10,
}

const generalLimit = 64 << 10

// Supported types and their highest supported envelope version. ver 2 (N362, Common 4.2 as changed in slice 12)
// keeps every payload schema and changes only what the key signatures cover: ver 1 signs the object bytes, ver 2
// the fixed-size digest form (SigInput). One rule for every type and every key signature.
var supported = map[string]int64{
	"POLICY": 2, "BASELINE": 2, "DEVICE_RECORD": 2, "TASK": 2, "CONFIG_ITEM": 2, "CATALOG": 2, "REVOCATION": 2,
	"JOB": 2, "APPROVAL": 2, "STANDING_APPROVAL": 2, "SETTINGS": 2, "CANCEL": 2,
	"RESULT": 2, "INVENTORY": 2, "LOGBATCH": 2, "STATUS": 2, "HEALTH": 2, "ENROLL_PROOF": 2,
}

// CurrentVer is the envelope version new signer-key objects (mmp-sign) are made in (N362). Server and executor
// objects stay at ver 1 until no client older than 0.14 is left (backlog N364).
const CurrentVer = 2

func Limit(typ string) int {
	if l, ok := limits[typ]; ok {
		return l
	}
	return generalLimit
}

func maxLimit() int {
	m := generalLimit
	for _, l := range limits {
		m = max(m, l)
	}
	return m
}

type Sig struct {
	Alg               string `json:"alg"`
	KeyID             string `json:"key_id"`
	Sig               string `json:"sig,omitempty"`
	AuthenticatorData string `json:"authenticator_data,omitempty"`
	ClientDataJSON    string `json:"client_data_json,omitempty"`
	Signature         string `json:"signature,omitempty"`
	UserHandle        string `json:"user_handle,omitempty"`
}

type Envelope struct {
	Type           string `json:"type"`
	Ver            int64  `json:"ver"`
	InstallationID string `json:"installation_id"`
	Payload        string `json:"payload"`
	Sigs           []Sig  `json:"sigs"`
}

// Key is a public key the verifier trusts for this envelope, with its registered algorithm.
type Key struct {
	ID   string
	Alg  string // "ed25519" or "es256"
	Ed   ed25519.PublicKey
	P256 *ecdsa.PublicKey
}

// Opened is an envelope that passed steps 1–3 of LLD Common 4.5.
type Opened struct {
	Env          Envelope
	PayloadBytes []byte
	ObjectBytes  []byte   // "MMP/" type "/v" ver 0x00 installation_id 0x00 payload: the object digest's input
	SigningInput []byte   // what Ed25519/ES256 signatures cover: SigInput (ver 1: ObjectBytes; ver 2: digest form)
	Digest       [32]byte // object digest: SHA-256(ObjectBytes), for every ver (WebAuthn approvals, catalogs, chains)
}

func (o *Opened) DigestString() string { return ids.FormatDigest(o.Digest[:]) }

// ObjectBytes builds "MMP/" type "/v" ver 0x00 installation_id 0x00 payload (LLD Common 4.2): the input of the
// object digest for every ver, and what ver-1 key signatures cover.
func ObjectBytes(typ string, ver int64, installationID string, payload []byte) []byte {
	in := []byte("MMP/" + typ + "/v" + strconv.FormatInt(ver, 10))
	in = append(in, 0)
	in = append(in, installationID...)
	in = append(in, 0)
	return append(in, payload...)
}

// SigLabel is the domain label of the ver-2 signing input (N362).
const SigLabel = "mmp-sig/v1"

// SigInput is what an Ed25519 or ES256 key signature covers (Common 4.2, N362):
//
//	ver 1:  ObjectBytes (the whole object)
//	ver 2+: "mmp-sig/v1" 0x00 || u8 len(type) || type || u64be ver || u8 len(installation_id) || installation_id
//	        || SHA-512(payload)
//
// Every field is fixed-size or length-prefixed, so no two different (type, ver, installation, payload) give the same
// input, and the ver-2 form never equals a ver-1 one (it starts with the label, ver 1 with "MMP/"). The input is at
// most 11 + 256 + 8 + 256 + 64 bytes, whatever the payload's size: a smart card signs it in one command. ES256 signs
// its SHA-256 as before. nil for a type or installation ID longer than 255 bytes (never valid).
func SigInput(typ string, ver int64, installationID string, payload []byte) []byte {
	if ver <= 1 {
		return ObjectBytes(typ, ver, installationID, payload)
	}
	if len(typ) > 255 || len(installationID) > 255 {
		return nil
	}
	in := append([]byte(SigLabel), 0, byte(len(typ)))
	in = append(in, typ...)
	in = binary.BigEndian.AppendUint64(in, uint64(ver))
	in = append(in, byte(len(installationID)))
	in = append(in, installationID...)
	h := sha512.Sum512(payload)
	return append(in, h[:]...)
}

// Open runs steps 1–3: size, strict outer parse, type, version, installation, payload decoding.
func Open(raw []byte, pinnedInstallation string) (*Opened, refusal.Code, error) {
	if len(raw) > maxLimit() {
		return nil, refusal.TooLarge, errors.New("envelope larger than any type allows")
	}
	v, err := canon.Parse(raw)
	if err != nil {
		return nil, refusal.Envelope, err
	}
	if m, ok := v.(map[string]any); !ok || len(m) != len(outerMembers) {
		return nil, refusal.Envelope, errors.New("envelope must have exactly type, ver, installation_id, payload, sigs")
	} else {
		for _, k := range outerMembers {
			if _, ok := m[k]; !ok {
				return nil, refusal.Envelope, errors.New("envelope member missing: " + k)
			}
		}
	}
	var env Envelope
	if err := canon.DecodeValue(v, &env); err != nil {
		return nil, refusal.Envelope, err
	}
	if len(raw) > Limit(env.Type) {
		return nil, refusal.TooLarge, errors.New("envelope larger than its type allows")
	}
	maxVer, ok := supported[env.Type]
	if !ok {
		return nil, refusal.Envelope, errors.New("unknown type")
	}
	if env.Ver < 1 || env.Ver > maxVer {
		return nil, refusal.Envelope, errors.New("unsupported version")
	}
	if env.InstallationID != pinnedInstallation {
		return nil, refusal.Installation, errors.New("installation_id")
	}
	if len(env.Sigs) > MaxSigs {
		return nil, refusal.Envelope, errors.New("more than 8 signature entries")
	}
	p, err := B64.DecodeString(env.Payload)
	if err != nil {
		return nil, refusal.Envelope, errors.New("payload is not unpadded base64url")
	}
	ob := ObjectBytes(env.Type, env.Ver, env.InstallationID, p)
	return &Opened{Env: env, PayloadBytes: p, ObjectBytes: ob, SigningInput: SigInput(env.Type, env.Ver, env.InstallationID, p),
		Digest: sha256.Sum256(ob)}, refusal.OK, nil
}

// ValidKeys runs step 4: returns the IDs of distinct trusted keys with a valid signature, sorted.
// Entries for unknown keys, with an alg other than the key's registered one, or malformed, are ignored.
func (o *Opened) ValidKeys(keys map[string]Key) []string {
	seen := map[string]bool{}
	for _, s := range o.Env.Sigs {
		k, ok := keys[s.KeyID]
		if !ok || seen[s.KeyID] || s.Alg != k.Alg {
			continue
		}
		sig, err := B64.DecodeString(s.Sig)
		if err != nil {
			continue
		}
		switch k.Alg {
		case "ed25519":
			if len(k.Ed) == ed25519.PublicKeySize && o.SigningInput != nil && ed25519.Verify(k.Ed, o.SigningInput, sig) {
				seen[s.KeyID] = true
			}
		case "es256":
			if k.P256 != nil && len(sig) == 64 && o.SigningInput != nil {
				h := sha256.Sum256(o.SigningInput)
				r, ss := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
				if ecdsa.Verify(k.P256, h[:], r, ss) {
					seen[s.KeyID] = true
				}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// Decode runs step 6: the payload must parse strictly, be canonical, and decode into out without unknown members.
// A payload that doesn't parse strictly (duplicates, floats, bad UTF-8 …) is reported as E_NONCANONICAL: such bytes
// can't be JCS output (library decision L1).
func (o *Opened) Decode(out any) (refusal.Code, error) {
	v, err := canon.Parse(o.PayloadBytes)
	if err != nil {
		return refusal.NonCanonical, err
	}
	c, err := canon.Canonical(v)
	if err != nil || string(c) != string(o.PayloadBytes) {
		return refusal.NonCanonical, errors.New("payload is not in canonical form")
	}
	if err := canon.DecodeValue(v, out); err != nil {
		return refusal.Schema, err
	}
	return refusal.OK, nil
}

// DecodeChecked is Decode plus the type's payload schema (package schema, Common 5.x): required and conditional
// members, types, ranges, patterns and enums. A schema failure is E_SCHEMA with the JSON pointer of the first
// failing member. out may be nil when only the check is wanted.
func (o *Opened) DecodeChecked(out any) (refusal.Code, string, error) {
	v, err := canon.Parse(o.PayloadBytes)
	if err != nil {
		return refusal.NonCanonical, "", err
	}
	c, err := canon.Canonical(v)
	if err != nil || string(c) != string(o.PayloadBytes) {
		return refusal.NonCanonical, "", errors.New("payload is not in canonical form")
	}
	if code, path := schema.ValidateValue(o.Env.Type, v); code != refusal.OK {
		return code, path, errors.New("payload schema: refused at " + strconv.Quote(path))
	}
	if out != nil {
		if err := canon.DecodeValue(v, out); err != nil {
			return refusal.Schema, "", err
		}
	}
	return refusal.OK, "", nil
}

// Verify is steps 1–6 for types with a fixed threshold.
func Verify(raw []byte, pinnedInstallation string, keys map[string]Key, threshold int, out any) (*Opened, refusal.Code, error) {
	o, code, err := Open(raw, pinnedInstallation)
	if code != refusal.OK {
		return nil, code, err
	}
	if n := len(o.ValidKeys(keys)); n < threshold || threshold < 1 {
		return o, refusal.SigThreshold, errors.New("not enough valid signatures from trusted keys")
	}
	if code, err := o.Decode(out); code != refusal.OK {
		return o, code, err
	}
	return o, refusal.OK, nil
}

// New canonicalizes payload and returns an unsigned envelope.
func New(typ string, ver int64, installationID string, payload any) (*Envelope, error) {
	b, err := canon.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return &Envelope{Type: typ, Ver: ver, InstallationID: installationID, Payload: B64.EncodeToString(b), Sigs: []Sig{}}, nil
}

func (e *Envelope) signingInput() ([]byte, error) {
	p, err := B64.DecodeString(e.Payload)
	if err != nil {
		return nil, err
	}
	return SigInput(e.Type, e.Ver, e.InstallationID, p), nil
}

func (e *Envelope) SignEd25519(priv ed25519.PrivateKey) error {
	in, err := e.signingInput()
	if err != nil {
		return err
	}
	pub := priv.Public().(ed25519.PublicKey)
	e.Sigs = append(e.Sigs, Sig{Alg: "ed25519", KeyID: ids.Ed25519KeyID(pub), Sig: B64.EncodeToString(ed25519.Sign(priv, in))})
	return nil
}

// SignES256 signs with P-256 and stores the fixed 64-byte r || s form.
func (e *Envelope) SignES256(priv *ecdsa.PrivateKey) error {
	in, err := e.signingInput()
	if err != nil {
		return err
	}
	h := sha256.Sum256(in)
	r, s, err := ecdsa.Sign(rand.Reader, priv, h[:])
	if err != nil {
		return err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	id, err := ids.P256KeyID(&priv.PublicKey)
	if err != nil {
		return err
	}
	e.Sigs = append(e.Sigs, Sig{Alg: "es256", KeyID: id, Sig: B64.EncodeToString(sig)})
	return nil
}

// JSON returns the canonical serialization of the envelope.
func (e *Envelope) JSON() ([]byte, error) { return canon.Marshal(e) }
