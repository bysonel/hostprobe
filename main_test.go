package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

type reply struct {
	output string
	status uint32
	delay  time.Duration
}

// fakeHost is an SSH server that answers exec requests from a fixed table and
// records every command it was asked to run.
type fakeHost struct {
	t        *testing.T
	listener net.Listener
	hostKey  ssh.Signer
	client   ssh.PublicKey
	replies  map[string]reply

	mu       sync.Mutex
	commands []string
}

func generateKeyPair(t *testing.T) (ssh.Signer, []byte) {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(private, "")
	if err != nil {
		t.Fatal(err)
	}
	return signer, pem.EncodeToMemory(block)
}

func startHost(t *testing.T, client ssh.PublicKey, replies map[string]reply) *fakeHost {
	t.Helper()
	hostKey, _ := generateKeyPair(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	host := &fakeHost{t: t, listener: listener, hostKey: hostKey, client: client, replies: replies}
	t.Cleanup(func() { listener.Close() })
	go host.accept()
	return host
}

func (h *fakeHost) accept() {
	config := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(key.Marshal(), h.client.Marshal()) {
				return nil, nil
			}
			return nil, fmt.Errorf("unknown key")
		},
	}
	config.AddHostKey(h.hostKey)
	for {
		conn, err := h.listener.Accept()
		if err != nil {
			return
		}
		go h.serve(conn, config)
	}
}

func (h *fakeHost) serve(conn net.Conn, config *ssh.ServerConfig) {
	defer conn.Close()
	_, channels, requests, err := ssh.NewServerConn(conn, config)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(requests)
	for incoming := range channels {
		if incoming.ChannelType() != "session" {
			incoming.Reject(ssh.UnknownChannelType, "session only")
			continue
		}
		channel, reqs, err := incoming.Accept()
		if err != nil {
			return
		}
		go func() {
			defer channel.Close()
			for req := range reqs {
				if req.Type != "exec" {
					req.Reply(false, nil)
					continue
				}
				var payload struct{ Command string }
				ssh.Unmarshal(req.Payload, &payload)
				h.mu.Lock()
				h.commands = append(h.commands, payload.Command)
				h.mu.Unlock()
				req.Reply(true, nil)
				answer, known := h.replies[payload.Command]
				if !known {
					answer = reply{status: 127}
				}
				time.Sleep(answer.delay)
				channel.Write([]byte(answer.output))
				channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{answer.status}))
				return
			}
		}()
	}
}

func (h *fakeHost) ran() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.commands...)
}

func (h *fakeHost) addr() *net.TCPAddr { return h.listener.Addr().(*net.TCPAddr) }

// target writes the key and known_hosts files for h and returns its target.
// listed is the host key that known_hosts should hold, or nil for none.
func target(t *testing.T, h *fakeHost, clientKey []byte, listed ssh.PublicKey) Target {
	t.Helper()
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "id")
	knownFile := filepath.Join(dir, "known_hosts")
	known := ""
	if listed != nil {
		known = knownhosts.Line([]string{h.addr().String()}, listed) + "\n"
	}
	if err := os.WriteFile(keyFile, clientKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(knownFile, []byte(known), 0o600); err != nil {
		t.Fatal(err)
	}
	return Target{Host: "127.0.0.1", Port: h.addr().Port, User: "probe", KeyFile: keyFile, KnownHostsFile: knownFile}
}

func runRequest(t *testing.T, req any) (int, []Event) {
	t.Helper()
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	return runRaw(t, string(body))
}

func runRaw(t *testing.T, body string) (int, []Event) {
	t.Helper()
	var out bytes.Buffer
	status := run(strings.NewReader(body), &out)
	var events []Event
	for i, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var ev Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("line %d is not JSON: %q", i+1, line)
		}
		if ev.Seq != i+1 {
			t.Fatalf("line %d has seq %d", i+1, ev.Seq)
		}
		events = append(events, ev)
	}
	return status, events
}

func find(events []Event, kind, probe string) *Event {
	for i := range events {
		if events[i].Event == kind && events[i].Probe == probe {
			return &events[i]
		}
	}
	return nil
}

var facts = map[string]reply{
	"cat /etc/os-release": {output: "ID=debian\nVERSION_ID=\"13\"\nPRETTY_NAME=\"Debian 13\"\n"},
	"uname -sr":           {output: "Linux 6.12.0\n"},
}

func TestCollectsFacts(t *testing.T) {
	client, clientKey := generateKeyPair(t)
	host := startHost(t, client.PublicKey(), facts)
	status, events := runRequest(t, Request{Version: 1, ID: "run-1", Probes: []string{"os", "kernel"},
		Targets: []Target{target(t, host, clientKey, host.hostKey.PublicKey())}})
	if status != 0 || len(events) != 4 || events[0].Event != "started" || events[3].Event != "finished" {
		t.Fatalf("status %d, events %+v", status, events)
	}
	os := find(events, "probe", "os")
	if os == nil || os.Error != "" || os.Data.(map[string]any)["id"] != "debian" || os.ID != "run-1" {
		t.Fatalf("os event %+v", os)
	}
	if kernel := find(events, "probe", "kernel"); kernel == nil || kernel.Data.(map[string]any)["release"] != "6.12.0" {
		t.Fatalf("kernel event %+v", kernel)
	}
	if *events[3].Hosts != 1 || *events[3].Failed != 0 {
		t.Fatalf("summary %+v", events[3])
	}
}

func TestSendsNothingToAHostWithAChangedKey(t *testing.T) {
	client, clientKey := generateKeyPair(t)
	host := startHost(t, client.PublicKey(), facts)
	other, _ := generateKeyPair(t)
	status, events := runRequest(t, Request{Version: 1, ID: "run-2", Probes: []string{"os"},
		Targets: []Target{target(t, host, clientKey, other.PublicKey())}})
	failed := find(events, "host_failed", "")
	if status != 1 || failed == nil || failed.Error != "host_key_mismatch" {
		t.Fatalf("status %d, events %+v", status, events)
	}
	if ran := host.ran(); len(ran) != 0 {
		t.Fatalf("commands reached the host: %v", ran)
	}
}

func TestRefusesAHostMissingFromKnownHosts(t *testing.T) {
	client, clientKey := generateKeyPair(t)
	host := startHost(t, client.PublicKey(), facts)
	status, events := runRequest(t, Request{Version: 1, ID: "run-3", Probes: []string{"os"},
		Targets: []Target{target(t, host, clientKey, nil)}})
	failed := find(events, "host_failed", "")
	if status != 1 || failed == nil || failed.Error != "host_key_unknown" || len(host.ran()) != 0 {
		t.Fatalf("status %d, events %+v, ran %v", status, events, host.ran())
	}
}

func TestReportsARejectedClientKey(t *testing.T) {
	client, _ := generateKeyPair(t)
	_, strangerKey := generateKeyPair(t)
	host := startHost(t, client.PublicKey(), facts)
	status, events := runRequest(t, Request{Version: 1, ID: "run-4", Probes: []string{"os"},
		Targets: []Target{target(t, host, strangerKey, host.hostKey.PublicKey())}})
	failed := find(events, "host_failed", "")
	if status != 1 || failed == nil || failed.Error != "auth_failed" || len(host.ran()) != 0 {
		t.Fatalf("status %d, events %+v", status, events)
	}
}

func TestProbeFailuresDoNotStopTheOtherProbes(t *testing.T) {
	client, clientKey := generateKeyPair(t)
	host := startHost(t, client.PublicKey(), map[string]reply{
		"cat /etc/os-release": {output: "ID=debian\n"},
		"uname -sr":           {output: "garbage\n"},
		"cat /proc/uptime":    {output: strings.Repeat("x", maxProbeOutput+1)},
		"df -Pk":              {status: 1},
	})
	status, events := runRequest(t, Request{Version: 1, ID: "run-5", Probes: []string{"kernel", "uptime", "disks", "os"},
		Targets: []Target{target(t, host, clientKey, host.hostKey.PublicKey())}})
	want := map[string]string{"kernel": "unparsed_output", "uptime": "output_too_large", "disks": "command_failed", "os": ""}
	for name, code := range want {
		if ev := find(events, "probe", name); ev == nil || ev.Error != code {
			t.Errorf("%s: %+v, want error %q", name, ev, code)
		}
	}
	if status != 1 || *events[len(events)-1].Failed != 1 {
		t.Fatalf("status %d, summary %+v", status, events[len(events)-1])
	}
	for _, ev := range events {
		if strings.Contains(fmt.Sprint(ev.Data), "garbage") || strings.Contains(ev.Detail, "garbage") {
			t.Fatalf("remote output leaked into %+v", ev)
		}
	}
}

func TestStopsAtTheDeadline(t *testing.T) {
	client, clientKey := generateKeyPair(t)
	host := startHost(t, client.PublicKey(), map[string]reply{"uname -sr": {output: "Linux 1\n", delay: 5 * time.Second}})
	began := time.Now()
	status, events := runRequest(t, Request{Version: 1, ID: "run-6", Probes: []string{"kernel"}, TimeoutSeconds: 1,
		Targets: []Target{target(t, host, clientKey, host.hostKey.PublicKey())}})
	if ev := find(events, "probe", "kernel"); status != 1 || ev == nil || ev.Error != "timeout" {
		t.Fatalf("status %d, events %+v", status, events)
	}
	if elapsed := time.Since(began); elapsed > 3*time.Second {
		t.Fatalf("returned after %s", elapsed)
	}
}

func TestProbesSeveralHosts(t *testing.T) {
	client, clientKey := generateKeyPair(t)
	var targets []Target
	for range 3 {
		host := startHost(t, client.PublicKey(), facts)
		targets = append(targets, target(t, host, clientKey, host.hostKey.PublicKey()))
	}
	dead := startHost(t, client.PublicKey(), facts)
	unreachable := target(t, dead, clientKey, dead.hostKey.PublicKey())
	dead.listener.Close()
	targets = append(targets, unreachable)
	status, events := runRequest(t, Request{Version: 1, ID: "run-7", Probes: []string{"os"}, Targets: targets, Parallel: 2})
	answered := map[string]bool{}
	for _, ev := range events {
		if ev.Event == "probe" && ev.Error == "" {
			answered[ev.Host] = true
		}
	}
	failed := find(events, "host_failed", "")
	if status != 1 || len(answered) != 3 || failed == nil || failed.Error != "unreachable" || *events[len(events)-1].Failed != 1 {
		t.Fatalf("status %d, answered %v, events %+v", status, answered, events)
	}
}

func TestRejectsRequestsItDoesNotUnderstand(t *testing.T) {
	valid := `{"version":1,"id":"r","probes":["os"],"targets":[{"host":"192.0.2.1","user":"probe","key_file":"/k","known_hosts_file":"/h"}]}`
	if _, err := readRequest(strings.NewReader(valid)); err != nil {
		t.Fatalf("the baseline request was rejected: %v", err)
	}
	cases := map[string]string{
		"unknown field":      strings.Replace(valid, `"id":"r"`, `"id":"r","command":"id"`, 1),
		"unknown probe":      strings.Replace(valid, `["os"]`, `["os","shell"]`, 1),
		"repeated probe":     strings.Replace(valid, `["os"]`, `["os","os"]`, 1),
		"other version":      strings.Replace(valid, `"version":1`, `"version":2`, 1),
		"relative key path":  strings.Replace(valid, `"/k"`, `"k"`, 1),
		"user with a space":  strings.Replace(valid, `"probe"`, `"probe -oProxyCommand=x"`, 1),
		"host with a space":  strings.Replace(valid, `"192.0.2.1"`, `"192.0.2.1 x"`, 1),
		"port out of range":  strings.Replace(valid, `"user"`, `"port":70000,"user"`, 1),
		"timeout too long":   strings.Replace(valid, `"id":"r"`, `"id":"r","timeout_seconds":301`, 1),
		"no targets":         `{"version":1,"id":"r","probes":["os"],"targets":[]}`,
		"second document":    valid + valid,
		"not JSON":           "probe everything",
		"oversized document": valid + strings.Repeat(" ", maxRequestSize),
	}
	for name, body := range cases {
		status, events := runRaw(t, body)
		if status != 2 || len(events) != 1 || events[0].Event != "rejected" || events[0].Error != "bad_request" {
			t.Errorf("%s: status %d, events %+v", name, status, events)
		}
	}
}

func TestReportsHowLongEachStepTook(t *testing.T) {
	client, clientKey := generateKeyPair(t)
	host := startHost(t, client.PublicKey(), map[string]reply{
		"cat /etc/os-release": {output: "ID=debian\n", delay: 300 * time.Millisecond},
		"uname -sr":           {output: "Linux 6.12.0\n"},
	})
	good := target(t, host, clientKey, host.hostKey.PublicKey())
	missing := target(t, host, clientKey, nil)
	_, events := runRequest(t, Request{Version: 1, ID: "run-9", Probes: []string{"os", "kernel"}, Parallel: 1,
		Targets: []Target{good, missing}})

	slow, fast := find(events, "probe", "os"), find(events, "probe", "kernel")
	if slow == nil || slow.DurationMS == nil || *slow.DurationMS < 300 || *slow.DurationMS > 2000 {
		t.Fatalf("os event %+v", slow)
	}
	if fast == nil || fast.DurationMS == nil || *fast.DurationMS >= 300 {
		t.Fatalf("kernel event %+v", fast)
	}
	failed := find(events, "host_failed", "")
	if failed == nil || failed.DurationMS == nil {
		t.Fatalf("host_failed event %+v", failed)
	}
	last := events[len(events)-1]
	if last.Event != "finished" || last.DurationMS == nil || *last.DurationMS < *slow.DurationMS {
		t.Fatalf("finished event %+v", last)
	}
	if started := events[0]; started.DurationMS != nil {
		t.Fatalf("started event %+v", started)
	}
}
