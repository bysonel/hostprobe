package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"regexp"
	"time"
)

const (
	formatVersion  = 1
	maxRequestSize = 256 << 10
	maxTargets     = 64
	maxParallel    = 16
	maxTimeout     = 5 * time.Minute
)

// Request is the single JSON document read from standard input.
type Request struct {
	Version        int      `json:"version"`
	ID             string   `json:"id"`
	Probes         []string `json:"probes"`
	Targets        []Target `json:"targets"`
	TimeoutSeconds int      `json:"timeout_seconds"`
	Parallel       int      `json:"parallel"`
}

// Target names one host and the files used to authenticate both sides.
type Target struct {
	Host           string `json:"host"`
	Port           int    `json:"port"`
	User           string `json:"user"`
	KeyFile        string `json:"key_file"`
	KnownHostsFile string `json:"known_hosts_file"`
}

var (
	idPattern   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	userPattern = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	hostPattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
)

var errBadRequest = errors.New("bad_request")

func badRequest(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errBadRequest, fmt.Sprintf(format, args...))
}

// readRequest decodes exactly one request and rejects anything it does not
// recognize, so a typo in a field name fails instead of being ignored.
func readRequest(in io.Reader) (Request, error) {
	var req Request
	body, err := io.ReadAll(io.LimitReader(in, maxRequestSize+1))
	if err != nil {
		return req, badRequest("unreadable input")
	}
	if len(body) > maxRequestSize {
		return req, badRequest("request larger than %d bytes", maxRequestSize)
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return req, badRequest("invalid JSON")
	}
	if dec.More() {
		return req, badRequest("more than one JSON document")
	}
	return req, req.check()
}

func (r *Request) check() error {
	if r.Version != formatVersion {
		return badRequest("version must be %d", formatVersion)
	}
	if !idPattern.MatchString(r.ID) {
		return badRequest("id")
	}
	if len(r.Probes) == 0 {
		return badRequest("no probes")
	}
	seen := map[string]bool{}
	for _, name := range r.Probes {
		if _, ok := probes[name]; !ok || seen[name] {
			return badRequest("probe %q", name)
		}
		seen[name] = true
	}
	if len(r.Targets) == 0 || len(r.Targets) > maxTargets {
		return badRequest("between 1 and %d targets", maxTargets)
	}
	for i := range r.Targets {
		if err := r.Targets[i].check(); err != nil {
			return err
		}
	}
	if r.TimeoutSeconds == 0 {
		r.TimeoutSeconds = 30
	}
	if r.TimeoutSeconds < 1 || time.Duration(r.TimeoutSeconds)*time.Second > maxTimeout {
		return badRequest("timeout_seconds")
	}
	if r.Parallel == 0 {
		r.Parallel = 4
	}
	if r.Parallel < 1 || r.Parallel > maxParallel {
		return badRequest("parallel")
	}
	return nil
}

func (t *Target) check() error {
	if net.ParseIP(t.Host) == nil && !hostPattern.MatchString(t.Host) {
		return badRequest("host")
	}
	if t.Port == 0 {
		t.Port = 22
	}
	if t.Port < 1 || t.Port > 65535 {
		return badRequest("port")
	}
	if !userPattern.MatchString(t.User) {
		return badRequest("user")
	}
	if !filepath.IsAbs(t.KeyFile) || !filepath.IsAbs(t.KnownHostsFile) {
		return badRequest("key_file and known_hosts_file must be absolute paths")
	}
	return nil
}
