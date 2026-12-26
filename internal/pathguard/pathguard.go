// Package pathguard confines operator-registered artifact paths to known
// directories. noded runs as root and copies these trees into sandboxes, so an
// unconfined path would hand a tenant any file on the host.
package pathguard

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

// ErrOutsideRoots means the path resolves to somewhere no root contains.
var ErrOutsideRoots = errors.New("path is outside the configured template roots")

// Resolve follows symlinks in path and returns the real path if it lies
// strictly inside one of roots. No roots means nothing is allowed.
//
// Call it at registration AND at use: a symlink can be repointed in between.
// Callers must use the returned path, not the one they passed in.
func Resolve(path string, roots []string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("path %q must be absolute", path)
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("resolve path: %w", err)
	}
	for _, root := range roots {
		if !filepath.IsAbs(root) {
			continue
		}
		realRoot, err := filepath.EvalSymlinks(root)
		if err != nil {
			continue // a root that does not exist contains nothing
		}
		rel, err := filepath.Rel(realRoot, real)
		if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, "../") {
			continue
		}
		return real, nil
	}
	return "", ErrOutsideRoots
}
