//go:build unix

package pqfile

import "os"

func renameReplace(tmp, dst string) error {
	return os.Rename(tmp, dst)
}
