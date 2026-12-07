// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package executor

import (
	"encoding/json"
	"strings"

	"mmp/client/executor/ipcsrv"
	"mmp/common/enrollproof"
	"mmp/common/envelope"
	"mmp/common/ipc"
)

// maxCSRBytes bounds the CSR the agent hands over (a P-256 CSR is a few hundred bytes).
const maxCSRBytes = 16 << 10

// EnrollProof is enroll_proof (Common 10.1, security review finding #3): the executor signs, with its own key, the
// SHA-256 of the CSR's public key (after checking the CSR's self-signature) and of the token. It works before and
// after a DEVICE_RECORD is installed (first enrollment and re-enrollment, N215).
func (x *Executor) EnrollProof(req *ipc.EnrollProofReq) (*ipc.EnrollProofResp, error) {
	tok := req.Token
	if tok == "" || len(tok) > enrollproof.MaxTokenBytes || strings.TrimSpace(tok) != tok {
		return nil, &ipcsrv.OpError{Code: "E_SCHEMA"}
	}
	der, err := envelope.B64.DecodeString(req.CSR)
	if err != nil || len(der) > maxCSRBytes {
		return nil, &ipcsrv.OpError{Code: "E_SCHEMA"}
	}
	csr, err := enrollproof.ParseCSR(der)
	if err != nil {
		x.Log.Printf("enroll_proof refused: %v", err)
		return nil, &ipcsrv.OpError{Code: "E_SCHEMA"}
	}
	p := enrollproof.For(csr, tok)
	env, err := x.Key.Sign(enrollproof.Type, p)
	if err != nil {
		return nil, err
	}
	x.Log.Printf("enroll_proof signed for agent key %s", p.CSRSPKISHA256)
	return &ipc.EnrollProofResp{Envelope: json.RawMessage(env)}, nil
}
