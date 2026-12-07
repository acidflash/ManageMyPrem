// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package ipc is the agent ↔ executor IPC (LLD Common 11): framing (4-byte big-endian length + JSON, at most
// 20 MiB) and the op bodies slice 1 uses. Transport and caller checks are the client's (LLD Client 5.9).
package ipc

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"mmp/common/canon"
	"mmp/common/payload"
)

// MaxFrame is the largest frame (Common 11, 13).
const MaxFrame = 20 << 20

// Ops.
const (
	OpInstallObject = "install_object"
	OpSubmitJob     = "submit_job"
	OpCancelJob     = "cancel_job" // a CANCEL envelope (Common 5.12, 11)
	OpGetOutbox     = "get_outbox"
	OpAckOutbox     = "ack_outbox"
	OpRejectOutbox  = "reject_outbox"
	OpStatus        = "status"
	OpVersions      = "versions"
	// OpGetHeldObjects pages the held-object set for server recovery (Common 11, 10.4, D29, R146, R175).
	OpGetHeldObjects = "get_held_objects"
	// OpExecutorKey returns the executor's public key (payload.ExecutorKey) for enrollment (LLD Client 3); unlike
	// status it works before a DEVICE_RECORD is installed. Slice 5.
	OpExecutorKey = "executor_key"
	// OpEnrollProof asks the executor for an ENROLL_PROOF (Common 10.1, security review finding #3): its signature
	// over the agent CSR's public key and the enrollment token, sent with the enrollment request.
	OpEnrollProof = "enroll_proof"
	// Artifact download on Windows (LLD Client 4.4, R40): the executor authorizes the exact URL first, then takes the
	// agent's file over. Slice 7.
	OpAuthorizeArtifact = "authorize_artifact"
	OpProvideArtifact   = "provide_artifact"
	// The Windows agent's TLS key in CNG (LLD Client 2.2, N173, slice 12): the executor creates a non-exportable
	// machine key the agent's service SID may use (TPM, else the software KSP) and deletes the replaced one after a
	// renewal. Linux executors answer E_UNKNOWN_OP (the key stays a 0600 file there, N348).
	OpAgentKeyCreate = "agent_key_create"
	OpAgentKeyDelete = "agent_key_delete"
)

// AgentKeyResp names a CNG key the executor created for the agent (agent_key_create): provider, name and the
// STATUS.key_storage value it gives (tpm or software).
type AgentKeyResp struct {
	Provider string `json:"provider"`
	Name     string `json:"name"`
	Storage  string `json:"storage"`
}

// AgentKeyDeleteReq names an agent key to delete (one the executor created and the agent no longer uses).
type AgentKeyDeleteReq struct {
	Name string `json:"name"`
}

// StatusReq is the status op's body (N149, slice 12): the agent's current TLS public key (base64url of its SPKI DER),
// so the executor can sign STATUS.key_storage from its own record of the keys it created (tpm only for a key it
// created in the TPM). Empty: the last one the agent gave, else software.
type StatusReq struct {
	AgentKey string `json:"agent_key,omitempty"`
}

// EnrollProofReq is enroll_proof's body: the agent's CSR (DER, base64url) and the token as it will be sent.
type EnrollProofReq struct {
	CSR   string `json:"csr"`
	Token string `json:"token"`
}

// EnrollProofResp carries the signed ENROLL_PROOF envelope.
type EnrollProofResp struct {
	Envelope json.RawMessage `json:"envelope"`
}

// AuthorizeArtifactReq asks whether the agent may download url for job_id (LLD Client 4.4 step 2).
type AuthorizeArtifactReq struct {
	JobID string `json:"job_id"`
	URL   string `json:"url"`
}

// AuthorizeArtifactResp is the executor's answer: the URL to fetch, the prefixes redirects may go to, the size cap and
// when the permission ends.
type AuthorizeArtifactResp struct {
	URL            string   `json:"url"`
	AllowedOrigins []string `json:"allowed_origins"`
	MaxBytes       int64    `json:"max_bytes"`
	ExpiresAt      int64    `json:"expires_at"`
}

// ProvideArtifactReq hands a downloaded file over (4.4 step 4); the executor copies it before it verifies it.
type ProvideArtifactReq struct {
	JobID string `json:"job_id"`
	Path  string `json:"path"`
}

// ProvideArtifactResp says whether the copy matched the manifest's identity.
type ProvideArtifactResp struct {
	Accepted bool   `json:"accepted"`
	Refusal  string `json:"refusal,omitempty"`
}

// ErrFrameTooLarge is returned for a frame over MaxFrame; the connection must be closed.
var ErrFrameTooLarge = errors.New("ipc: frame larger than 20 MiB")

// WriteFrame writes one message.
func WriteFrame(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(b) > MaxFrame {
		return ErrFrameTooLarge
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(b)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

// ReadFrame reads one message and strictly decodes it into out.
func ReadFrame(r io.Reader, out any) error {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > MaxFrame {
		return ErrFrameTooLarge
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return err
	}
	if err := canon.Decode(b, out); err != nil {
		return fmt.Errorf("ipc: %w", err)
	}
	return nil
}

// Request is { id, op, body }.
type Request struct {
	ID   int64           `json:"id"`
	Op   string          `json:"op"`
	Body json.RawMessage `json:"body"`
}

// Response is { id, ok, error?, body }.
type Response struct {
	ID    int64           `json:"id"`
	OK    bool            `json:"ok"`
	Error string          `json:"error,omitempty"`
	Body  json.RawMessage `json:"body"`
}

type InstallObjectReq struct {
	Envelope json.RawMessage `json:"envelope"`
}

type InstallObjectResp struct {
	Installed    bool            `json:"installed"`
	Refusal      string          `json:"refusal,omitempty"`
	ServerTLSCAs []payload.TLSCA `json:"server_tls_cas,omitempty"`
}

type SubmitJobReq struct {
	Job        json.RawMessage   `json:"job"`
	Approvals  []json.RawMessage `json:"approvals"`
	BatchProof json.RawMessage   `json:"batch_proof,omitempty"`
	Standing   json.RawMessage   `json:"standing,omitempty"`
}

type SubmitJobResp struct {
	Accepted bool   `json:"accepted"`
	Refusal  string `json:"refusal,omitempty"`
	State    string `json:"state"`
}

type GetOutboxReq struct {
	SinceSeq int64 `json:"since_seq"`
	MaxItems int64 `json:"max_items"`
	MaxBytes int64 `json:"max_bytes"`
}

type OutboxItem struct {
	OutboxSeq int64           `json:"outbox_seq"`
	Attempts  int64           `json:"attempts"`
	Envelope  json.RawMessage `json:"envelope"`
}

type GetOutboxResp struct {
	Items   []OutboxItem `json:"items"`
	LastSeq int64        `json:"last_seq"`
}

type AckOutboxReq struct {
	IDs []int64 `json:"ids"`
}

type AckOutboxResp struct {
	Deleted []int64 `json:"deleted"`
}

type RejectOutboxReq struct {
	IDs   []int64 `json:"ids"`
	Error string  `json:"error"`
}

type RejectOutboxResp struct {
	DeadLettered []int64 `json:"dead_lettered"`
}

// The status op's response body is the STATUS envelope itself.

type VersionsResp struct {
	payload.Held
	ServerTLSCAs   []payload.TLSCA `json:"server_tls_cas"`
	CatalogPending *int64          `json:"catalog_pending"`
	CatalogAfter   *string         `json:"catalog_after"`
}

// GetHeldObjectsReq is get_held_objects: a page after cursor of at most MaxBytes (at least one object).
type GetHeldObjectsReq struct {
	Cursor   string `json:"cursor,omitempty"`
	MaxBytes int64  `json:"max_bytes"`
}

// GetHeldObjectsResp is one page: POLICY, BASELINE, DEVICE_RECORD, SETTINGS, the CATALOG header, then every
// installed REVOCATION envelope; NextCursor is empty after the last page.
// CancelJobReq is cancel_job: one CANCEL envelope, unchanged from the server (Common 11).
type CancelJobReq struct {
	Envelope json.RawMessage `json:"envelope"`
}

// CancelJobResp: the jobs cancelled now (each with a signed RESULT cancelled), and the others with their state:
// started or a final state (R148: no RESULT for the cancel), or unknown when the executor never received the job.
type CancelJobResp struct {
	Cancelled    []string       `json:"cancelled"`
	NotCancelled []NotCancelled `json:"not_cancelled"`
}

type NotCancelled struct {
	JobID string `json:"job_id"`
	State string `json:"state"`
}

type GetHeldObjectsResp struct {
	Objects    []json.RawMessage `json:"objects"`
	NextCursor string            `json:"next_cursor,omitempty"`
}
