// Command hostprobe reads one JSON request from standard input, collects
// read-only facts from the listed hosts over SSH, and writes one JSON event
// per line to standard output.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Event is one line of output.
type Event struct {
	ID     string `json:"id"`
	Seq    int    `json:"seq"`
	Event  string `json:"event"`
	Host   string `json:"host,omitempty"`
	Probe  string `json:"probe,omitempty"`
	Data   any    `json:"data,omitempty"`
	Error  string `json:"error,omitempty"`
	Detail string `json:"detail,omitempty"`
	Hosts  *int   `json:"hosts,omitempty"`
	Failed *int   `json:"failed,omitempty"`
	// DurationMS is how long the probe, the failed connection attempt, or the
	// whole run took, in milliseconds.
	DurationMS *int64 `json:"duration_ms,omitempty"`
}

func since(began time.Time) *int64 {
	ms := time.Since(began).Milliseconds()
	return &ms
}

type emitter struct {
	mu  sync.Mutex
	enc *json.Encoder
	id  string
	seq int
}

func (e *emitter) emit(ev Event) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.seq++
	ev.ID, ev.Seq = e.id, e.seq
	e.enc.Encode(ev)
}

func code(err error) string {
	var f failure
	if errors.As(err, &f) {
		return string(f)
	}
	return "internal_error"
}

// probeHost reports one event per probe and returns false if anything failed.
func probeHost(ctx context.Context, out *emitter, t Target, names []string) bool {
	host := net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
	began := time.Now()
	client, err := connect(ctx, t)
	if err != nil {
		out.emit(Event{Event: "host_failed", Host: host, Error: code(err), DurationMS: since(began)})
		return false
	}
	defer client.Close()
	ok := true
	for _, name := range names {
		began := time.Now()
		output, err := runCommand(ctx, client, probes[name].command)
		var data any
		if err == nil {
			if data, err = probes[name].parse(output); err != nil {
				err = errUnparsedOutput
			}
		}
		if err != nil {
			ok = false
			out.emit(Event{Event: "probe", Host: host, Probe: name, Error: code(err), DurationMS: since(began)})
			continue
		}
		out.emit(Event{Event: "probe", Host: host, Probe: name, Data: data, DurationMS: since(began)})
	}
	return ok
}

// run returns the process exit status: 0 when every probe on every host
// succeeded, 1 when something failed, and 2 when the request was rejected.
func run(in io.Reader, stdout io.Writer) int {
	out := &emitter{enc: json.NewEncoder(stdout)}
	req, err := readRequest(in)
	if err != nil {
		out.id = req.ID
		if !idPattern.MatchString(out.id) {
			out.id = ""
		}
		out.emit(Event{Event: "rejected", Error: "bad_request", Detail: strings.TrimPrefix(err.Error(), "bad_request: ")})
		return 2
	}
	out.id = req.ID
	began := time.Now()
	out.emit(Event{Event: "started"})

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(req.TimeoutSeconds)*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	var mu sync.Mutex
	failed := 0
	slots := make(chan struct{}, req.Parallel)
	for _, target := range req.Targets {
		wg.Add(1)
		slots <- struct{}{}
		go func(t Target) {
			defer wg.Done()
			defer func() { <-slots }()
			if !probeHost(ctx, out, t, req.Probes) {
				mu.Lock()
				failed++
				mu.Unlock()
			}
		}(target)
	}
	wg.Wait()

	hosts := len(req.Targets)
	out.emit(Event{Event: "finished", Hosts: &hosts, Failed: &failed, DurationMS: since(began)})
	if failed > 0 {
		return 1
	}
	return 0
}

func main() {
	if len(os.Args) > 1 {
		fmt.Fprintln(os.Stderr, "usage: hostprobe < request.json")
		os.Exit(2)
	}
	os.Exit(run(os.Stdin, os.Stdout))
}
