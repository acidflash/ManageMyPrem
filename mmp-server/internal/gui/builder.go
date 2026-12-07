// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package gui

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"

	"mmp/common/payload"
	"mmp/server/internal/builder"
	"mmp/server/internal/jobs"
	"mmp/server/internal/rbac"
	"mmp/server/internal/replace"
	"mmp/server/internal/scheduler"
	"mmp/server/internal/signreq"
)

// The builder's pages (decided 1 Dec 2026; package builder): a TASK is written in a form, kept as an unsigned
// draft, turned into a signing request for mmp-sign, and its signed file is handed back here. Every page needs the
// author permission (a webauthn-level session); creating a request and handing a signed file back need a step-up
// as well, like the other catalog and trust actions (HLD 4.1). The GUI still holds no key: nothing made here is
// accepted by a device until the catalog signers' signatures verify at import.

func (s *Server) builder() *builder.Service {
	b := &builder.Service{DB: s.DB, InstallationID: s.InstallationID, TrustRoots: s.TrustRoots, Now: s.now}
	if s.Signer != nil { // the follow-up of a catalog import cancels with the job key and plans schedules again (N385)
		c := &jobs.Creator{DB: s.DB, Signer: s.Signer, InstallationID: s.InstallationID, Now: s.now}
		b.Replace = &replace.Applier{DB: s.DB, Canceller: &jobs.Canceller{DB: s.DB, Signer: s.Signer, InstallationID: s.InstallationID, Now: s.now},
			Engine: &scheduler.Engine{DB: s.DB, Creator: c, Now: s.now, Log: s.Log}, Log: s.Log}
	}
	return b
}

var (
	draftID   = regexp.MustCompile(`^[0-9a-f-]{36}$`)
	digestRef = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// builderFail maps the builder's errors to pages.
func (s *Server) builderFail(w http.ResponseWriter, r *http.Request, err error) {
	var st *builder.ErrState
	var rf *builder.Refused
	switch {
	case errors.Is(err, builder.ErrNotFound):
		s.fail(w, r, http.StatusNotFound, errors.New("no such draft or signing request"))
	case errors.As(err, &st), errors.As(err, &rf):
		s.fail(w, r, http.StatusConflict, err)
	default:
		s.fail(w, r, http.StatusInternalServerError, err)
	}
}

type draftRow struct {
	ID, Title, Item, Version, State, By, Outcome, Href string
	Catalog                                            bool // a catalog-only request
	At                                                 int64
}

// draftRows lists the drafts and signing requests for the Catalog page and the Signing requests page.
func (s *Server) draftRows(r *http.Request) []draftRow {
	ds, err := s.builder().List(r.Context())
	if err != nil {
		s.Log.Printf("gui: builder list: %v", err)
		return nil
	}
	nm := s.names(r.Context())
	var out []draftRow
	for _, d := range ds {
		by, _ := nm.actor(d.UpdatedBy)
		row := draftRow{ID: d.ID, Title: d.Title(), Item: d.ItemID, Version: d.Version, State: d.State, By: by, Outcome: d.Outcome,
			Catalog: d.Kind == builder.KindCatalog, At: d.UpdatedAt, Href: "/catalog/requests/" + d.ID}
		if d.State == builder.StateDraft {
			row.Href = "/catalog/drafts/" + d.ID
		}
		out = append(out, row)
	}
	return out
}

func (s *Server) canAuthor(r *http.Request) bool { return s.can(r.Context(), session(r), rbac.Author) }

// requestList: GET /catalog/requests.
func (s *Server) requestList(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, "sigrequests", "Signing requests", "requests", s.draftRows(r))
}

// draftNew: POST /catalog/drafts (from = the digest of a script task to copy; empty = an empty task).
func (s *Server) draftNew(w http.ResponseWriter, r *http.Request) {
	from := r.PostFormValue("from")
	if from != "" && !digestRef.MatchString(from) {
		s.fail(w, r, http.StatusBadRequest, errors.New("bad digest"))
		return
	}
	id, err := s.builder().NewTask(r.Context(), actor(r), from)
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, err)
		return
	}
	http.Redirect(w, r, "/catalog/drafts/"+id, http.StatusSeeOther)
}

type osRow struct {
	Family, MinVersion, Hint string
	On                       bool
}

func osRows(t *payload.Task) []osRow {
	var out []osRow
	for _, f := range builder.Families {
		row := osRow{Family: f, Hint: builder.DefaultMinVersion[f]}
		for _, o := range t.OS {
			if o.Family == f {
				row.On, row.MinVersion = true, o.MinVersion
			}
		}
		out = append(out, row)
	}
	return out
}

// draftPage renders the task form: the stored draft, or what was just posted (rows and problems as typed).
func (s *Server) draftPage(w http.ResponseWriter, r *http.Request, d *builder.Draft, rows []builder.ParamRow, problems []string, saved string) {
	var rep *builder.Report
	if len(problems) == 0 {
		var err error
		if rep, err = s.builder().Check(r.Context(), d); err != nil {
			s.fail(w, r, http.StatusInternalServerError, err)
			return
		}
	}
	lines := strings.Count(d.Task.Body, "\n")
	s.render(w, r, "taskdraft", "Task draft", "catalog", map[string]any{"D": d, "T": d.Task, "Rows": rows, "OS": osRows(&d.Task),
		"Kinds": builder.KindNames, "Problems": problems, "Report": rep, "Saved": saved, "Lines": lines, "Bytes": len(d.Task.Body),
		"WinPath": builder.WinPathPattern, "LinuxPath": builder.LinuxPathPattern})
}

func (s *Server) loadDraft(w http.ResponseWriter, r *http.Request, state string) *builder.Draft {
	id := r.PathValue("id")
	if !draftID.MatchString(id) {
		s.fail(w, r, http.StatusNotFound, errors.New("no such draft or signing request"))
		return nil
	}
	d, err := s.builder().Get(r.Context(), id)
	if err != nil {
		s.builderFail(w, r, err)
		return nil
	}
	if state != "" && d.State != state {
		to := "/catalog/requests/" + id
		if d.State == builder.StateDraft {
			to = "/catalog/drafts/" + id
		}
		http.Redirect(w, r, to, http.StatusSeeOther)
		return nil
	}
	return d
}

// draftEdit: GET /catalog/drafts/{id}.
func (s *Server) draftEdit(w http.ResponseWriter, r *http.Request) {
	d := s.loadDraft(w, r, builder.StateDraft)
	if d == nil {
		return
	}
	if d.Kind != builder.KindTask {
		s.fail(w, r, http.StatusNotFound, errors.New("no such draft"))
		return
	}
	s.draftPage(w, r, d, builder.Rows(&d.Task), nil, "")
}

// draftSave: POST /catalog/drafts/{id}: save the form (also "add a parameter" and "remove"); with do=request, go
// on to the summary page when nothing is wrong.
func (s *Server) draftSave(w http.ResponseWriter, r *http.Request) {
	d := s.loadDraft(w, r, builder.StateDraft)
	if d == nil {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.fail(w, r, http.StatusBadRequest, err)
		return
	}
	f := builder.ParseForm(r.PostForm, d.Task)
	if err := s.builder().SaveTask(r.Context(), d.ID, actor(r), f.Task, f.AddToCatalog); err != nil {
		s.builderFail(w, r, err)
		return
	}
	d.Task, d.AddToCatalog, d.ItemID, d.Version, d.Name = f.Task, f.AddToCatalog, f.Task.TaskID, f.Task.Version, f.Task.Name
	if r.PostForm.Get("do") == "request" && len(f.Problems) == 0 {
		rep, err := s.builder().Check(r.Context(), d)
		if err != nil {
			s.fail(w, r, http.StatusInternalServerError, err)
			return
		}
		if rep.OK() {
			http.Redirect(w, r, "/catalog/drafts/"+d.ID+"/confirm", http.StatusSeeOther)
			return
		}
	}
	s.draftPage(w, r, d, f.Rows, f.Problems, "Draft saved.")
}

// draftDiscard: POST /catalog/drafts/{id}/discard.
func (s *Server) draftDiscard(w http.ResponseWriter, r *http.Request) {
	d := s.loadDraft(w, r, builder.StateDraft)
	if d == nil {
		return
	}
	if err := s.builder().Discard(r.Context(), d.ID, actor(r)); err != nil {
		s.builderFail(w, r, err)
		return
	}
	done(w, r, "/catalog", "Draft discarded.")
}

// draftConfirm: GET /catalog/drafts/{id}/confirm: what the request will ask the signers to sign.
func (s *Server) draftConfirm(w http.ResponseWriter, r *http.Request) {
	d := s.loadDraft(w, r, builder.StateDraft)
	if d == nil {
		return
	}
	rep, err := s.builder().Check(r.Context(), d)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	if !rep.OK() {
		http.Redirect(w, r, "/catalog/drafts/"+d.ID, http.StatusSeeOther)
		return
	}
	s.render(w, r, "taskconfirm", "Create signing request", "catalog", map[string]any{"D": d, "T": d.Task, "Rows": builder.Rows(&d.Task),
		"Report": rep, "OS": d.Task.OS})
}

// draftRequest: POST /catalog/drafts/{id}/request (step-up).
func (s *Server) draftRequest(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !draftID.MatchString(id) {
		s.fail(w, r, http.StatusNotFound, errors.New("no such draft"))
		return
	}
	if !s.stepUp(w, r, "/catalog/drafts/"+id+"/confirm") {
		return
	}
	// The summary page's tick boxes (N385): schedules to move to the new version at import. They travel in the form,
	// so a step-up keeps them (the pending action stores the form's values).
	var ticked map[string]bool
	if r.PostFormValue("moves_shown") == "1" {
		ticked = map[string]bool{}
		for _, id := range r.PostForm["move"] {
			if draftID.MatchString(id) {
				ticked[id] = true
			}
		}
	}
	if err := s.builder().Request(r.Context(), id, actor(r), ticked); err != nil {
		s.builderFail(w, r, err)
		return
	}
	done(w, r, "/catalog/requests/"+id, "Signing request created.")
}

// catalogActivate: POST /catalog/activate/{digest} (step-up): a request that only adds an imported task to the
// catalog.
func (s *Server) catalogActivate(w http.ResponseWriter, r *http.Request) {
	dg := r.PathValue("digest")
	if !digestRef.MatchString(dg) {
		s.fail(w, r, http.StatusNotFound, errors.New("no such catalog item"))
		return
	}
	if !s.stepUp(w, r, "/catalog/"+dg) {
		return
	}
	id, err := s.builder().RequestCatalog(r.Context(), actor(r), dg)
	if err != nil {
		s.fail(w, r, http.StatusConflict, err)
		return
	}
	done(w, r, "/catalog/requests/"+id, "Signing request created.")
}

// requestPage: GET /catalog/requests/{id}.
func (s *Server) requestPage(w http.ResponseWriter, r *http.Request) {
	d := s.loadDraft(w, r, "")
	if d == nil {
		return
	}
	if d.State == builder.StateDraft {
		http.Redirect(w, r, "/catalog/drafts/"+d.ID, http.StatusSeeOther)
		return
	}
	stale, err := s.builder().Stale(r.Context(), d)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	nm := s.names(r.Context())
	by, _ := nm.actor(d.UpdatedBy)
	objects := 1
	if d.Kind == builder.KindTask && d.CatalogDigest != "" {
		objects = 2
	}
	s.render(w, r, "sigrequest", "Sign "+d.Title(), "requests", map[string]any{"D": d, "Stale": stale, "By": by, "Objects": objects,
		"File": d.FileName() + signreq.ExtRequest, "SignedFile": d.FileName() + signreq.ExtSigned, "Task": d.Kind == builder.KindTask,
		"NextGen": d.BaseGeneration + 1, "Open": d.State == builder.StateRequested, "MaxKiB": builder.MaxSigned >> 10})
}

// requestFile: GET /catalog/requests/{id}/file: the request file for mmp-sign.
func (s *Server) requestFile(w http.ResponseWriter, r *http.Request) {
	d := s.loadDraft(w, r, builder.StateRequested)
	if d == nil {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="`+d.FileName()+signreq.ExtRequest+`"`)
	w.Write(d.Request)
}

// requestReopen: POST /catalog/requests/{id}/reopen: back to a draft (a catalog-only request is dropped).
func (s *Server) requestReopen(w http.ResponseWriter, r *http.Request) {
	d := s.loadDraft(w, r, builder.StateRequested)
	if d == nil {
		return
	}
	if err := s.builder().Reopen(r.Context(), d.ID, actor(r)); err != nil {
		s.builderFail(w, r, err)
		return
	}
	if d.Kind == builder.KindCatalog {
		done(w, r, "/catalog", "Signing request cancelled.")
		return
	}
	done(w, r, "/catalog/drafts/"+d.ID, "The signing request is cancelled; this is a draft again.")
}

// requestUpload: POST /catalog/requests/{id}/upload (step-up): the signed file from mmp-sign, as the multipart
// file "signed" or, when a step-up interrupted the upload, as signed_b64 in the resumed form (N336). The file is
// imported by package builder: only this request's objects, with the checks of mmp-admin import.
func (s *Server) requestUpload(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !draftID.MatchString(id) {
		s.fail(w, r, http.StatusNotFound, errors.New("no such signing request"))
		return
	}
	var signed []byte
	if v := r.PostFormValue("signed_b64"); v != "" {
		b, err := base64.RawURLEncoding.DecodeString(v)
		if err != nil {
			s.fail(w, r, http.StatusBadRequest, errors.New("bad upload"))
			return
		}
		signed = b
	} else {
		f, _, err := r.FormFile("signed")
		if err != nil {
			s.fail(w, r, http.StatusBadRequest, errors.New("choose the signed file first (the .mmpsigned file mmp-sign wrote)"))
			return
		}
		signed, err = io.ReadAll(io.LimitReader(f, builder.MaxSigned+1))
		f.Close()
		if err != nil {
			s.fail(w, r, http.StatusBadRequest, err)
			return
		}
	}
	if len(signed) > builder.MaxSigned {
		s.fail(w, r, http.StatusRequestEntityTooLarge, fmt.Errorf("the file is larger than %d KiB", builder.MaxSigned>>10))
		return
	}
	// Kept in the form so that a step-up doesn't lose the file: the pending action stores the form's values.
	r.PostForm.Set("signed_b64", base64.RawURLEncoding.EncodeToString(signed))
	if !s.stepUp(w, r, "/catalog/requests/"+id) {
		return
	}
	out, err := s.builder().Upload(r.Context(), id, actor(r), signed)
	if err != nil {
		s.builderFail(w, r, err)
		return
	}
	done(w, r, "/catalog/requests/"+id, out)
}
