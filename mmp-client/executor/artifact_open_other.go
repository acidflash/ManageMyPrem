// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build !windows

package executor

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

func samePath(a, b string) bool { return a == b }

// openAgentArtifact opens the agent's download without following links, only as a regular file with one link and
// with no symlink in its directory path. Artifacts are offered to Windows devices only (Linux fetches through
// mmp-egress); this keeps the same rule where the op is reachable (security review finding #1).
func openAgentArtifact(path string) (*os.File, error) {
	if dir, err := filepath.EvalSymlinks(filepath.Dir(path)); err != nil || dir != filepath.Dir(path) {
		return nil, fmt.Errorf("%s: directory path has a link (%v)", path, err)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		err = fmt.Errorf("%s: not a regular file", path)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); err == nil && ok && st.Nlink != 1 {
		err = fmt.Errorf("%s: %d links", path, st.Nlink)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
