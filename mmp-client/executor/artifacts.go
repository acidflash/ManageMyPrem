// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package executor

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"mmp/client/actions/clientupdate"
	"mmp/client/executor/ipcsrv"
	"mmp/client/executor/store"
	"mmp/client/update"
	"mmp/common/artifact"
	"mmp/common/ipc"
	"mmp/common/payload"
)

// MaxArtifactBytes caps a download the agent makes for a job (LLD Client 4.4 step 2).
const MaxArtifactBytes = 1 << 30

// artifactJob reads a queued job's task for the artifact ops: it must be queued and authorized (it is in the
// journal only after intake authorization) and its task must have network artifact.
func (x *Executor) artifactJob(jobID string) (*payload.Task, int64, error) {
	var state, digest string
	var notAfter int64
	err := x.Store.DB.QueryRow("SELECT state, task_digest, not_after FROM jobs WHERE job_id = ?", jobID).Scan(&state, &digest, &notAfter)
	if err != nil || state != "queued" {
		return nil, 0, &ipcsrv.OpError{Code: "E_ARTIFACT"}
	}
	te, ok := store.TaskEntry(x.Store.DB, digest)
	if !ok {
		return nil, 0, &ipcsrv.OpError{Code: "E_ARTIFACT"}
	}
	var t payload.Task
	if store.PayloadOf(te.Envelope, &t) != nil || t.Network != "artifact" {
		return nil, 0, &ipcsrv.OpError{Code: "E_ARTIFACT"}
	}
	return &t, notAfter, nil
}

// AuthorizeArtifact is authorize_artifact (4.4 step 2, R40): the URL must be the manifest's content URL exactly.
func (x *Executor) AuthorizeArtifact(req *ipc.AuthorizeArtifactReq) (*ipc.AuthorizeArtifactResp, error) {
	t, notAfter, err := x.artifactJob(req.JobID)
	if err != nil {
		return nil, err
	}
	want, err := artifact.ContentURL(t.Artifact)
	if err != nil || req.URL != want {
		x.Log.Printf("authorize_artifact %s: %s refused (want %s, %v)", req.JobID, req.URL, want, err)
		return nil, &ipcsrv.OpError{Code: "E_ARTIFACT"}
	}
	exp := x.Now() + 3600
	if notAfter+3600 < exp {
		exp = notAfter + 3600
	}
	allowed := append(append([]string{}, t.Artifact.Origins...), t.Artifact.RedirectOrigins...)
	return &ipc.AuthorizeArtifactResp{URL: want, AllowedOrigins: allowed, MaxBytes: MaxArtifactBytes, ExpiresAt: exp}, nil
}

// agentArtifactPath is the only file provide_artifact reads for a job: <AgentArtifactDir>/<job_id>.bin, the name the
// agent downloads to. The path is built here, never taken from the agent: a path from the agent opened as SYSTEM
// could be a named pipe or a UNC path, whose server would get the executor's token (security review finding #1).
func (x *Executor) agentArtifactPath(jobID, given string) (string, bool) {
	if x.AgentArtifactDir == "" {
		return "", false
	}
	want := filepath.Join(x.AgentArtifactDir, jobID+".bin")
	return want, samePath(filepath.Clean(given), want)
}

// ProvideArtifact is provide_artifact (4.4 step 4): the agent's file is copied into the executor's staging
// directory first and only the copy is verified. Only the agent's own download file is read (agentArtifactPath),
// opened as a regular local file without following links (openAgentArtifact).
func (x *Executor) ProvideArtifact(req *ipc.ProvideArtifactReq) (*ipc.ProvideArtifactResp, error) {
	t, _, err := x.artifactJob(req.JobID)
	if err != nil {
		return nil, err
	}
	src, ok := x.agentArtifactPath(req.JobID, req.Path)
	if !ok {
		x.Log.Printf("provide_artifact %s: path %q refused (only %s)", req.JobID, req.Path, src)
		return &ipc.ProvideArtifactResp{Refusal: "E_ARTIFACT"}, nil
	}
	sum, err := artifact.SHA256(t.Artifact)
	if err != nil {
		return &ipc.ProvideArtifactResp{Refusal: "E_ARTIFACT"}, nil
	}
	ext := "bin"
	if x.Update != nil {
		ext = x.Update.Ext()
	}
	dir := filepath.Join(x.Dir, "staging")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	dst := filepath.Join(dir, req.JobID+"."+ext)
	if err := copyLimited(src, dst+".part", MaxArtifactBytes); err != nil {
		os.Remove(dst + ".part")
		x.Log.Printf("provide_artifact %s: %v", req.JobID, err)
		return &ipc.ProvideArtifactResp{Refusal: "E_ARTIFACT"}, nil
	}
	got, err := clientupdate.SHA256File(dst + ".part")
	if err != nil || got != sum {
		os.Remove(dst + ".part")
		x.Log.Printf("provide_artifact %s: sha256 %s, manifest %s", req.JobID, got, sum)
		return &ipc.ProvideArtifactResp{Refusal: "E_HASH_MISMATCH"}, nil
	}
	if err := os.Rename(dst+".part", dst); err != nil {
		return nil, err
	}
	fi, _ := os.Stat(dst)
	err = x.Store.Tx(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO staged_artifacts (job_id, path, sha256, size, staged_at) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT (job_id) DO UPDATE SET path = excluded.path, sha256 = excluded.sha256, size = excluded.size, staged_at = excluded.staged_at`,
			req.JobID, dst, sum, fi.Size(), x.Now())
		return err
	})
	if err != nil {
		return nil, err
	}
	return &ipc.ProvideArtifactResp{Accepted: true}, nil
}

// copyLimited copies the agent's file. The path is the agent's: only a regular file is read, never a symlink, a FIFO
// or a device. openAgentArtifact opens it without following links and without blocking on a FIFO (which would block
// the IPC server: it handles one request at a time), and the opened file is checked again to be the one that was
// checked.
func copyLimited(src, dst string, max int64) error {
	fi, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file (%s)", src, fi.Mode().Type())
	}
	in, err := openAgentArtifact(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if ofi, err := in.Stat(); err != nil || !ofi.Mode().IsRegular() || !os.SameFile(fi, ofi) {
		return fmt.Errorf("%s changed while it was opened", src)
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	n, err := io.Copy(out, io.LimitReader(in, max+1))
	if err == nil && n > max {
		err = fmt.Errorf("larger than %d bytes", max)
	}
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	return err
}

// Staged reports whether a job's artifact was handed over and verified.
func (x *Executor) Staged(jobID string) bool {
	var n int
	x.Store.DB.QueryRow("SELECT COUNT(*) FROM staged_artifacts WHERE job_id = ?", jobID).Scan(&n)
	return n > 0
}

// StagedFetcher is the Windows Fetcher: the package is already in staging (provide_artifact).
type StagedFetcher struct{ X *Executor }

func (f StagedFetcher) Fetch(_ context.Context, jobID, _, sum string, _ *payload.ArtifactSpec) (string, error) {
	var path, got string
	if err := f.X.Store.DB.QueryRow("SELECT path, sha256 FROM staged_artifacts WHERE job_id = ?", jobID).Scan(&path, &got); err != nil {
		return "", fmt.Errorf("no staged artifact for job %s: %w", jobID, err)
	}
	if got != sum {
		return "", fmt.Errorf("staged artifact sha256 %s, manifest %s", got, sum)
	}
	return path, nil
}

// confirmUpdate is 8.9 step 6's first branch, on the agent's round trip.
func (x *Executor) confirmUpdate() {
	if x.Update == nil {
		return
	}
	ok, err := update.Confirm(x.Dir, Version, x.Update, x.Now())
	if err != nil {
		x.Log.Printf("update confirmation: %v", err) // with ok: confirmed, only the disarm failed
	}
	if ok {
		x.Log.Printf("update to %s confirmed", Version)
		if x.WatchdogSelf != "" {
			if err := update.CopyFile(x.WatchdogSelf, x.Update.WatchdogPath(x.Dir)); err != nil {
				x.Log.Printf("refreshing the update watchdog: %v", err)
			}
		}
		if err := x.Store.Contract(); err != nil {
			x.Log.Printf("contracting migrations: %v", err)
		}
	}
}

// ClientUpdate builds the client.update action for this executor (LLD Client 8.9).
func (x *Executor) ClientUpdate(f clientupdate.Fetcher) *clientupdate.Action {
	return &clientupdate.Action{Dir: x.Dir, Sys: x.Update, Fetch: f, Version: Version, SecurityVersion: SecurityLevel(),
		MinSec: func() int64 {
			if p, err := store.Policy(x.Store.DB); err == nil && p != nil {
				return p.MinClientSecurityVersion
			}
			return 0
		}, Self: os.Executable, Now: func() int64 { return x.Now() }}
}
