// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package signreq is the file pair of a signing request (the GUI builder, decided 1 Dec 2026): the server writes a
// request, one file with the drafts of one round in signing order (a TASK or CONFIG_ITEM, then the CATALOG that
// lists it); mmp-sign reviews and signs each draft on its own and writes the signed file with the envelopes, which
// goes back to the server. Neither file is trusted as such: every draft is checked by mmp-sign exactly as a draft
// file is (package draft), and every envelope is verified by the import (package publish).
//
// A CATALOG draft of a request may list an object that isn't signed yet: an earlier draft of the same request.
// The server can't put that item's envelope into the draft's context, so mmp-sign does, right after it signed the
// item (Attach). A catalog whose new item didn't get all its signatures in this run isn't offered for signing.
package signreq

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"mmp/common/draft"
	"mmp/common/payload"
)

const (
	FormatRequest = "mmp-request/v1"
	FormatSigned  = "mmp-signed/v1"
	ExtRequest    = ".mmpreq"
	ExtSigned     = ".mmpsigned"
	// MaxObjects bounds a request: a round is a handful of objects.
	MaxObjects = 8
)

// Request is the request file.
type Request struct {
	Format         string `json:"format"`
	RequestID      string `json:"request_id"`
	InstallationID string `json:"installation_id"`
	// Title is display text from the server, signed by nobody: mmp-sign shows it as such.
	Title   string            `json:"title"`
	Objects []json.RawMessage `json:"objects"`
}

// Signed is the signed file: the envelopes of the request's objects that got all their signatures, in the
// request's order.
type Signed struct {
	Format         string            `json:"format"`
	RequestID      string            `json:"request_id"`
	InstallationID string            `json:"installation_id"`
	Envelopes      []json.RawMessage `json:"envelopes"`
}

// IsRequest reports whether b looks like a request file (and not a single draft).
func IsRequest(b []byte) bool {
	var v struct {
		Format string `json:"format"`
	}
	return json.Unmarshal(b, &v) == nil && v.Format == FormatRequest
}

// New builds a request from drafts in signing order.
func New(id, installation, title string, drafts ...*draft.Draft) (*Request, error) {
	r := &Request{Format: FormatRequest, RequestID: id, InstallationID: installation, Title: title}
	for _, d := range drafts {
		b, err := json.Marshal(d)
		if err != nil {
			return nil, err
		}
		r.Objects = append(r.Objects, b)
	}
	if _, err := r.Drafts(); err != nil {
		return nil, err
	}
	return r, nil
}

// Parse decodes a request file (unknown members refused) and checks its shape.
func Parse(b []byte) (*Request, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var r Request
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("signing request: %w", err)
	}
	if r.Format != FormatRequest {
		return nil, fmt.Errorf("signing request: format %q, want %q", r.Format, FormatRequest)
	}
	if _, err := r.Drafts(); err != nil {
		return nil, err
	}
	return &r, nil
}

// Drafts decodes the request's drafts.
func (r *Request) Drafts() ([]*draft.Draft, error) {
	if len(r.Objects) == 0 || len(r.Objects) > MaxObjects {
		return nil, fmt.Errorf("signing request: %d objects (1 to %d)", len(r.Objects), MaxObjects)
	}
	out := make([]*draft.Draft, 0, len(r.Objects))
	for i, raw := range r.Objects {
		d, err := draft.Parse(raw)
		if err != nil {
			return nil, fmt.Errorf("signing request: object %d: %w", i+1, err)
		}
		if d.InstallationID != r.InstallationID {
			return nil, fmt.Errorf("signing request: object %d is for installation %s, the request for %s", i+1, d.InstallationID, r.InstallationID)
		}
		out = append(out, d)
	}
	return out, nil
}

// Set stores a draft (with the signatures collected so far) back into the request.
func (r *Request) Set(i int, d *draft.Draft) error {
	b, err := json.Marshal(d)
	if err != nil {
		return err
	}
	r.Objects[i] = b
	return nil
}

// JSON is the request file's content.
func (r *Request) JSON() []byte {
	b, _ := json.MarshalIndent(r, "", "  ")
	return append(b, '\n')
}

// JSON is the signed file's content.
func (s *Signed) JSON() []byte {
	if s.Envelopes == nil {
		s.Envelopes = []json.RawMessage{}
	}
	b, _ := json.MarshalIndent(s, "", "  ")
	return append(b, '\n')
}

// ParseSigned decodes a signed file (unknown members refused).
func ParseSigned(b []byte) (*Signed, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var s Signed
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("signed file: %w", err)
	}
	if s.Format != FormatSigned {
		return nil, fmt.Errorf("signed file: format %q, want %q", s.Format, FormatSigned)
	}
	if len(s.Envelopes) > MaxObjects {
		return nil, fmt.Errorf("signed file: %d envelopes (at most %d)", len(s.Envelopes), MaxObjects)
	}
	return &s, nil
}

// Earlier is an object that comes before a CATALOG draft in its request: its digest, and its envelope once it has
// all its signatures (nil until then).
type Earlier struct {
	Digest   string
	Envelope []byte
}

// ErrNotCatalog: Attach was given another kind of draft.
var ErrNotCatalog = errors.New("signreq: not a CATALOG draft")

// Attach prepares a CATALOG draft of a request for its check: for every earlier object of the request that the
// catalog's active list names, the object's envelope is added to the draft's context (unless it is there already).
// It returns the digests of such objects that have no complete envelope yet: while there are any, the catalog
// can't be signed. The context is not part of what is signed, so adding to it changes no signature.
func Attach(cat *draft.Draft, earlier []Earlier) (missing []string, err error) {
	if cat.Type != "CATALOG" {
		return nil, ErrNotCatalog
	}
	var c payload.Catalog
	if err := json.Unmarshal(cat.Payload, &c); err != nil {
		return nil, fmt.Errorf("signing request: CATALOG payload: %w", err)
	}
	for _, e := range earlier {
		if !slices.Contains(c.Active, e.Digest) {
			continue
		}
		if e.Envelope == nil {
			missing = append(missing, e.Digest)
			continue
		}
		if slices.ContainsFunc(cat.Context.Items, func(r json.RawMessage) bool { return bytes.Equal(r, e.Envelope) }) {
			continue
		}
		cat.Context.Items = append(cat.Context.Items, json.RawMessage(e.Envelope))
	}
	return missing, nil
}
