package api

import (
	"errors"
	"net/http"
	"regexp"
	"time"

	"github.com/substrate-sh/substrate/internal/ids"
	"github.com/substrate-sh/substrate/internal/pathguard"
	"github.com/substrate-sh/substrate/internal/store"
)

// Images are the only way a host path enters the system: an operator registers
// one here, and tenants refer to it by name.

var imageName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)

func (s *Server) handleAdminCreateImage(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name       string `json:"name"`
		RootfsPath string `json:"rootfs_path"`
		KernelPath string `json:"kernel_path"`
	}
	if !readStrict(w, r, &req, `{"name":"alpine","rootfs_path":"/..."}`) {
		return
	}
	if !imageName.MatchString(req.Name) {
		writeErr(w, errBadRequest("name must be 1-128 of a-z 0-9 . _ - and start with a letter or digit", ""))
		return
	}
	if req.RootfsPath == "" {
		writeErr(w, errBadRequest("rootfs_path is required", "templates-build prints the path it installed"))
		return
	}
	// The resolved path is stored, so that repointing a symlink later does not
	// change an image that is already in use. Drivers resolve it again at use.
	rootfs, bad := s.artifactPath("rootfs_path", req.RootfsPath)
	if bad != nil {
		writeErr(w, bad)
		return
	}
	var kernel string
	if req.KernelPath != "" {
		if kernel, bad = s.artifactPath("kernel_path", req.KernelPath); bad != nil {
			writeErr(w, bad)
			return
		}
	}
	img := &store.Image{ID: ids.New("img"), Name: req.Name, RootfsPath: rootfs, KernelPath: kernel, CreatedAt: time.Now()}
	err := s.audited(r, "image.create", func(tx store.Store, e *store.AuditEntry) error {
		e.TargetType, e.TargetID = "image", img.ID
		e.Detail = auditDetail(map[string]any{"name": img.Name, "rootfs_path": rootfs, "kernel_path": kernel})
		err := tx.PutImage(r.Context(), img)
		if errors.Is(err, store.ErrConflict) {
			return &apiError{Status: 409, Code: "image_name_taken", Message: "an image named " + img.Name + " exists",
				Fix: "images do not change once registered; use a new name such as " + img.Name + "-2"}
		}
		return err
	})
	if err != nil {
		s.writeChangeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, img)
}

func (s *Server) artifactPath(field, path string) (string, *apiError) {
	real, err := pathguard.Resolve(path, s.cfg.Driver.TemplateRoots)
	if err != nil {
		return "", &apiError{Status: 400, Code: "image_path_refused", Message: field + ": " + err.Error(),
			Fix: "put the file under one of driver.template_roots on this node"}
	}
	return real, nil
}

func (s *Server) handleAdminListImages(w http.ResponseWriter, r *http.Request) {
	imgs, err := s.store.ListImages(r.Context())
	if err != nil {
		s.writeChangeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"images": notNil(imgs)})
}

func (s *Server) handleAdminDeleteImage(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := s.audited(r, "image.delete", func(tx store.Store, e *store.AuditEntry) error {
		img, err := tx.GetImage(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) {
			return errNotFound("image " + id)
		}
		if err != nil {
			return err
		}
		e.TargetType, e.TargetID = "image", img.ID
		e.Detail = auditDetail(map[string]any{"name": img.Name})
		err = tx.DeleteImage(r.Context(), id)
		if errors.Is(err, store.ErrConflict) {
			return &apiError{Status: 409, Code: "image_in_use", Message: "templates still use image " + img.Name}
		}
		return err
	})
	if err != nil {
		s.writeChangeErr(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
