// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package proto holds the agent API request and response bodies (LLD Common 10) that slice 1 uses: GET /v1/work,
// POST /v1/results and POST /v1/heartbeat, and the error body (10.2). Bodies are JSON and strictly parsed
// (Decode); envelopes travel inside them as json.RawMessage, unchanged in meaning (their payload bytes and
// signatures are never touched; the outer JSON need not be canonical, 4.1).
package proto

import (
	"encoding/json"

	"mmp/common/canon"
	"mmp/common/payload"
)

// Protocol versions the agent API speaks (10.3).
const (
	Protocol    = 1
	MinProtocol = 1
	MaxProtocol = 1
)

// Limits (Common 13).
const (
	MaxBody        = 16 << 20 // HTTP request or response body, decompressed
	MaxWait        = 55       // GET /v1/work ?wait
	MaxJobsPerWork = 100
)

// Error codes the agent API uses besides the refusal codes (10.2).
const ErrDeviceBlocked = "E_DEVICE_BLOCKED"

// Error is the error body (10.2).
type Error struct {
	Error       string `json:"error"`
	Message     string `json:"message,omitempty"`
	RetryAfterS *int64 `json:"retry_after_s,omitempty"`
}

// BatchProof travels next to a job of a batch (6.5, F1). slice 4.
type BatchProof struct {
	Root  string   `json:"root"`
	Index int64    `json:"index"`
	Count int64    `json:"count"`
	Proof []string `json:"proof"`
}

// WorkJob is one job of a WorkResponse.
type WorkJob struct {
	Job        json.RawMessage   `json:"job"`
	Approvals  []json.RawMessage `json:"approvals"`
	BatchProof *BatchProof       `json:"batch_proof,omitempty"`
	Standing   json.RawMessage   `json:"standing,omitempty"`
}

// Artifact is a download proposal (Windows, later slice).
type Artifact struct {
	JobID  string         `json:"job_id"`
	URL    string         `json:"url"`
	Winget map[string]any `json:"winget,omitempty"`
}

// WorkResponse is the body of a 200 answer to GET /v1/work.
type WorkResponse struct {
	Objects         []json.RawMessage `json:"objects"`
	Jobs            []WorkJob         `json:"jobs"`
	Cancels         []json.RawMessage `json:"cancels"`
	Artifacts       []Artifact        `json:"artifacts"`
	SendHeldObjects bool              `json:"send_held_objects"`
}

// ResultsRequest is the body of POST /v1/results.
type ResultsRequest struct {
	Items []json.RawMessage `json:"items"`
}

// ResultAck names one stored RESULT (D23).
type ResultAck struct {
	JobID string `json:"job_id"`
	RunID string `json:"run_id"`
	State string `json:"state"`
}

// Rejected is an item left out of the acks.
type Rejected struct {
	Index int    `json:"index"`
	Error string `json:"error"`
}

// ResultsResponse is the answer to POST /v1/results: every item now stored, duplicates included.
type ResultsResponse struct {
	Acked    []ResultAck `json:"acked"`
	Rejected []Rejected  `json:"rejected"`
}

// HeartbeatRequest is the body of POST /v1/heartbeat. Status is omitted while the executor is unreachable
// (LLD Client 4.3).
type HeartbeatRequest struct {
	AgentVersion string          `json:"agent_version"`
	Protocol     int64           `json:"protocol"`
	AgentTime    int64           `json:"agent_time"`
	LastRTTMs    int64           `json:"last_rtt_ms"`
	Status       json.RawMessage `json:"status,omitempty"`
}

// HeartbeatResponse is the answer to POST /v1/heartbeat.
type HeartbeatResponse struct {
	ServerTime  int64 `json:"server_time"`
	MinProtocol int64 `json:"min_protocol"`
	MaxProtocol int64 `json:"max_protocol"`
}

// WorkQuery holds the query parameters of GET /v1/work (10.1); CatalogPending and CatalogAfter are sent only when
// not null (R166).
type WorkQuery struct {
	Wait                                                    int64
	Policy, Baseline, Record, Catalog, Revocation, Settings int64
	CatalogPending                                          *int64
	CatalogAfter                                            *string
}

// Decode strictly parses a body (canon: no duplicates, integers only, depth ≤ 16, exact member names).
func Decode(b []byte, out any) error { return canon.Decode(b, out) }

// HealthRequest is the body of POST /v1/health (R164).
type HealthRequest struct {
	Samples []json.RawMessage `json:"samples"`
}

// HeldObjectsRequest is the body of POST /v1/held-objects (Common 10.2, 10.4, D29): one page of the executor's
// held-object set.
type HeldObjectsRequest struct {
	Objects []json.RawMessage `json:"objects"`
}

// HeldObjectsResponse lists the object digests the server kept.
type HeldObjectsResponse struct {
	Stored []string `json:"stored"`
}

// LogsRequest is the body of POST /v1/logs (Common 10.2).
type LogsRequest struct {
	Batches []json.RawMessage `json:"batches"`
}

// LogsResponse lists the LOGBATCH seqs now stored, already stored, or expired at or below log_retired_seq (R147):
// the client drops exactly those (D23).
type LogsResponse struct {
	AckedSeqs []int64       `json:"acked_seqs"`
	Rejected  []SeqRejected `json:"rejected"`
}

// SeqRejected is a HEALTH or LOGBATCH left out of the acks.
type SeqRejected struct {
	Seq   int64  `json:"seq"`
	Error string `json:"error"`
}

// HealthResponse lists the seqs now stored or already superseded (5.13): the client drops exactly those.
type HealthResponse struct {
	AckedSeqs []int64       `json:"acked_seqs"`
	Rejected  []SeqRejected `json:"rejected"`
}

// InventoryResponse is the 200 answer to POST /v1/inventory; a 409 carries NeedFull.
type InventoryResponse struct {
	AckedSeq int64 `json:"acked_seq,omitempty"`
	NeedFull bool  `json:"need_full,omitempty"`
}

// Enrollment (Common 10.1, LLD Server 5.1) on the enrollment listener (:8444).

// EnrollRequest is the body of POST /v1/enroll.
type EnrollRequest struct {
	Token       string              `json:"token"`
	CSRPEM      string              `json:"csr_pem"`
	ExecutorKey payload.ExecutorKey `json:"executor_key"`
	// ExecutorProof is the ENROLL_PROOF envelope signed by ExecutorKey over the CSR's public key and the token
	// (Common 10.1, security review finding #3). Required.
	ExecutorProof json.RawMessage `json:"executor_proof"`
	OSFamily      string          `json:"os_family"`
	Hostname      string          `json:"hostname"`
}

// EnrollResponse is the 202 answer to POST /v1/enroll.
type EnrollResponse struct {
	EnrollmentID string `json:"enrollment_id"`
	PollSecret   string `json:"poll_secret"`
}

// EnrollPending is the 202 answer to GET /v1/enroll/{id} while the enrollment waits (for an admin, or for the
// signature of its device record).
type EnrollPending struct {
	State string `json:"state"`
}

// EnrollCert is the 200 answer to GET /v1/enroll/{id} once the certificate is issued.
type EnrollCert struct {
	DeviceID string `json:"device_id"`
	CertPEM  string `json:"cert_pem"`
	ChainPEM string `json:"chain_pem"`
}

// RenewRequest is the body of POST /v1/renew (a new key pair, D5).
type RenewRequest struct {
	CSRPEM string `json:"csr_pem"`
}

// RenewResponse is the 200 answer to POST /v1/renew.
type RenewResponse struct {
	CertPEM  string `json:"cert_pem"`
	ChainPEM string `json:"chain_pem"`
}

// Enrollment error codes.
const (
	ErrEnrollToken    = "E_ENROLL_TOKEN"
	ErrEnrollRejected = "E_ENROLL_REJECTED"
	ErrEnrollExpired  = "E_ENROLL_EXPIRED"
	PollSecretHeader  = "MMP-Poll-Secret"
)
