// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package executor

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"golang.org/x/sys/windows"
)

func samePath(a, b string) bool { return strings.EqualFold(a, b) }

// openAgentArtifact opens the agent's download as SYSTEM safely (security review finding #1): without following a
// reparse point, with identification-only impersonation should the name ever reach a pipe, and only if the handle is
// a regular file on a local disk, with one link, whose final path is the name asked for (no junction in the agent's
// directories redirects it).
func openAgentArtifact(path string) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_SEQUENTIAL_SCAN|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			windows.CloseHandle(h)
		}
	}()
	if t, err := windows.GetFileType(h); err != nil || t != windows.FILE_TYPE_DISK {
		return nil, fmt.Errorf("%s: not a disk file", path)
	}
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return nil, err
	}
	if fi.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DEVICE) != 0 {
		return nil, fmt.Errorf("%s: not a regular file (attributes %#x)", path, fi.FileAttributes)
	}
	if fi.NumberOfLinks != 1 {
		return nil, fmt.Errorf("%s: %d links", path, fi.NumberOfLinks)
	}
	final, err := finalPath(h)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(final, path) {
		return nil, fmt.Errorf("%s: resolves to %s", path, final)
	}
	ok = true
	return os.NewFile(uintptr(h), path), nil
}

// finalPath is the handle's normalized DOS path without the \\?\ prefix.
func finalPath(h windows.Handle) (string, error) {
	buf := make([]uint16, windows.MAX_LONG_PATH)
	const fileNameNormalized, volumeNameDOS = 0x0, 0x0 // winbase.h; not in x/sys
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), fileNameNormalized|volumeNameDOS)
	if err != nil {
		return "", err
	}
	if int(n) >= len(buf) {
		return "", errors.New("final path too long")
	}
	s := windows.UTF16ToString(buf[:n])
	if strings.HasPrefix(s, `\\?\UNC\`) {
		return "", errors.New("final path is a network path")
	}
	return strings.TrimPrefix(s, `\\?\`), nil
}
