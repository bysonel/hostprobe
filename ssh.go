package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

const (
	maxProbeOutput = 256 << 10
	dialTimeout    = 10 * time.Second
)

// failure is a short code that is safe to print. It never carries the remote
// output, a path, or the text of a library error.
type failure string

func (f failure) Error() string { return string(f) }

const (
	errKeyUnreadable   failure = "key_unreadable"
	errKnownHosts      failure = "known_hosts_unreadable"
	errHostKeyUnknown  failure = "host_key_unknown"
	errHostKeyMismatch failure = "host_key_mismatch"
	errAuthFailed      failure = "auth_failed"
	errUnreachable     failure = "unreachable"
	errTimeout         failure = "timeout"
	errConnectionLost  failure = "connection_lost"
	errOutputTooLarge  failure = "output_too_large"
	errCommandFailed   failure = "command_failed"
	errUnparsedOutput  failure = "unparsed_output"
)

// knownKeyTypes asks the known_hosts checker which keys it holds for addr by
// offering a key it cannot know. An empty answer means the host is not listed.
func knownKeyTypes(check ssh.HostKeyCallback, addr string, remote net.Addr) ([]string, error) {
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	throwaway, err := ssh.NewPublicKey(public)
	if err != nil {
		return nil, err
	}
	var keyErr *knownhosts.KeyError
	if !errors.As(check(addr, remote, throwaway), &keyErr) {
		return nil, nil
	}
	var types []string
	for _, known := range keyErr.Want {
		if known.Key.Type() == ssh.KeyAlgoRSA {
			types = append(types, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256)
		} else {
			types = append(types, known.Key.Type())
		}
	}
	return types, nil
}

// connect opens an SSH connection to t. The host must already be listed in
// the target's known_hosts file. Nothing is sent to a host whose key differs.
func connect(ctx context.Context, t Target) (*ssh.Client, error) {
	keyBytes, err := os.ReadFile(t.KeyFile)
	if err != nil {
		return nil, errKeyUnreadable
	}
	signer, err := ssh.ParsePrivateKey(keyBytes)
	if err != nil {
		return nil, errKeyUnreadable
	}
	check, err := knownhosts.New(t.KnownHostsFile)
	if err != nil {
		return nil, errKnownHosts
	}

	addr := net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
	dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", addr)
	if err != nil {
		if ctx.Err() != nil {
			return nil, errTimeout
		}
		return nil, errUnreachable
	}

	types, err := knownKeyTypes(check, addr, conn.RemoteAddr())
	if err != nil || len(types) == 0 {
		conn.Close()
		return nil, errHostKeyUnknown
	}

	mismatch := false
	config := &ssh.ClientConfig{
		User:              t.User,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyAlgorithms: types,
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			if err := check(hostname, remote, key); err != nil {
				mismatch = true
				return err
			}
			return nil
		},
	}
	deadline, _ := dialCtx.Deadline()
	conn.SetDeadline(deadline)
	sshConn, channels, requests, err := ssh.NewClientConn(conn, addr, config)
	if err != nil {
		conn.Close()
		switch {
		case mismatch:
			return nil, errHostKeyMismatch
		case strings.Contains(err.Error(), "unable to authenticate"):
			return nil, errAuthFailed
		case strings.Contains(err.Error(), "no common algorithm for host key"):
			return nil, errHostKeyMismatch
		case ctx.Err() != nil || dialCtx.Err() != nil:
			return nil, errTimeout
		}
		return nil, errUnreachable
	}
	conn.SetDeadline(time.Time{})
	return ssh.NewClient(sshConn, channels, requests), nil
}

// capped keeps at most limit bytes and records whether more arrived.
type capped struct {
	mu       sync.Mutex
	data     []byte
	limit    int
	overflow bool
}

func (c *capped) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	room := c.limit - len(c.data)
	if len(p) > room {
		c.overflow = true
		c.data = append(c.data, p[:room]...)
		return len(p), nil
	}
	c.data = append(c.data, p...)
	return len(p), nil
}

// runCommand runs one fixed command and returns its standard output.
func runCommand(ctx context.Context, client *ssh.Client, command string) (string, error) {
	session, err := client.NewSession()
	if err != nil {
		return "", errConnectionLost
	}
	defer session.Close()
	output := &capped{limit: maxProbeOutput}
	session.Stdout = output
	if err := session.Start(command); err != nil {
		return "", errConnectionLost
	}
	done := make(chan error, 1)
	go func() { done <- session.Wait() }()
	select {
	case <-ctx.Done():
		session.Close()
		return "", errTimeout
	case err = <-done:
	}
	output.mu.Lock()
	defer output.mu.Unlock()
	if output.overflow {
		return "", errOutputTooLarge
	}
	if err != nil {
		var exit *ssh.ExitError
		if errors.As(err, &exit) {
			return "", errCommandFailed
		}
		return "", errConnectionLost
	}
	return string(output.data), nil
}
