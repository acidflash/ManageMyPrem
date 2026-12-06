// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package executor

import "os"

// openNoBlock: Windows has no FIFOs in the file system (named pipes are \\.\pipe\ paths, which Lstat doesn't report
// as regular files); the caller's checks are enough.
func openNoBlock(path string) (*os.File, error) { return os.Open(path) }
