package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
)

// A probe is a fixed command and a parser for its output. Callers choose
// probes by name and cannot pass a command or arguments of their own.
type probe struct {
	command string
	parse   func(output string) (any, error)
}

var errUnparsed = errors.New("unexpected output")

var probes = map[string]probe{
	"os":         {"cat /etc/os-release", parseOSRelease},
	"kernel":     {"uname -sr", parseKernel},
	"uptime":     {"cat /proc/uptime", parseUptime},
	"memory":     {"cat /proc/meminfo", parseMemory},
	"disks":      {"df -Pk", parseDisks},
	"listeners":  {"ss -Hltn", parseListeners},
	"containers": {"docker ps --no-trunc --format '{{json .}}'", parseContainers},
}

func lines(output string) []string {
	var out []string
	scanner := bufio.NewScanner(strings.NewReader(output))
	scanner.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for scanner.Scan() {
		if line := strings.TrimSpace(scanner.Text()); line != "" {
			out = append(out, line)
		}
	}
	return out
}

func parseOSRelease(output string) (any, error) {
	fields := map[string]string{}
	for _, line := range lines(output) {
		key, value, ok := strings.Cut(line, "=")
		if !ok || strings.HasPrefix(key, "#") {
			continue
		}
		fields[key] = strings.Trim(value, `"'`)
	}
	if fields["ID"] == "" {
		return nil, errUnparsed
	}
	return map[string]string{
		"id":      fields["ID"],
		"version": fields["VERSION_ID"],
		"name":    fields["PRETTY_NAME"],
	}, nil
}

func parseKernel(output string) (any, error) {
	parts := strings.Fields(output)
	if len(parts) != 2 {
		return nil, errUnparsed
	}
	return map[string]string{"system": parts[0], "release": parts[1]}, nil
}

func parseUptime(output string) (any, error) {
	parts := strings.Fields(output)
	if len(parts) == 0 {
		return nil, errUnparsed
	}
	seconds, err := strconv.ParseFloat(parts[0], 64)
	if err != nil || seconds < 0 {
		return nil, errUnparsed
	}
	return map[string]int64{"seconds": int64(seconds)}, nil
}

func parseMemory(output string) (any, error) {
	wanted := map[string]string{
		"MemTotal": "total_kb", "MemAvailable": "available_kb",
		"SwapTotal": "swap_total_kb", "SwapFree": "swap_free_kb",
	}
	result := map[string]int64{}
	for _, line := range lines(output) {
		key, rest, ok := strings.Cut(line, ":")
		name, known := wanted[key]
		if !ok || !known {
			continue
		}
		parts := strings.Fields(rest)
		if len(parts) == 0 {
			return nil, errUnparsed
		}
		value, err := strconv.ParseInt(parts[0], 10, 64)
		if err != nil {
			return nil, errUnparsed
		}
		result[name] = value
	}
	if _, ok := result["total_kb"]; !ok {
		return nil, errUnparsed
	}
	return result, nil
}

// Disk is one mounted filesystem as reported by df.
type Disk struct {
	Filesystem  string `json:"filesystem"`
	Mount       string `json:"mount"`
	SizeKB      int64  `json:"size_kb"`
	UsedKB      int64  `json:"used_kb"`
	AvailableKB int64  `json:"available_kb"`
}

func parseDisks(output string) (any, error) {
	rows := lines(output)
	if len(rows) == 0 || !strings.HasPrefix(rows[0], "Filesystem") {
		return nil, errUnparsed
	}
	disks := []Disk{}
	for _, row := range rows[1:] {
		parts := strings.Fields(row)
		if len(parts) < 6 {
			return nil, errUnparsed
		}
		numbers := make([]int64, 3)
		for i := range numbers {
			value, err := strconv.ParseInt(parts[i+1], 10, 64)
			if err != nil {
				return nil, errUnparsed
			}
			numbers[i] = value
		}
		// A mount point can contain spaces, so it is everything after the
		// capacity column.
		disks = append(disks, Disk{
			Filesystem: parts[0], Mount: strings.Join(parts[5:], " "),
			SizeKB: numbers[0], UsedKB: numbers[1], AvailableKB: numbers[2],
		})
	}
	return disks, nil
}

// Listener is one listening TCP socket.
type Listener struct {
	Address string `json:"address"`
	Port    int    `json:"port"`
}

func parseListeners(output string) (any, error) {
	listeners := []Listener{}
	for _, row := range lines(output) {
		parts := strings.Fields(row)
		if len(parts) < 4 {
			return nil, errUnparsed
		}
		local := parts[3]
		split := strings.LastIndex(local, ":")
		if split < 0 {
			return nil, errUnparsed
		}
		port, err := strconv.Atoi(local[split+1:])
		if err != nil || port < 1 || port > 65535 {
			return nil, errUnparsed
		}
		listeners = append(listeners, Listener{Address: strings.Trim(local[:split], "[]"), Port: port})
	}
	return listeners, nil
}

// Container is one running container.
type Container struct {
	Name   string `json:"name"`
	Image  string `json:"image"`
	Status string `json:"status"`
}

func parseContainers(output string) (any, error) {
	containers := []Container{}
	for _, row := range lines(output) {
		var entry struct{ Names, Image, Status string }
		if err := json.Unmarshal([]byte(row), &entry); err != nil || entry.Names == "" {
			return nil, errUnparsed
		}
		containers = append(containers, Container{Name: entry.Names, Image: entry.Image, Status: entry.Status})
	}
	return containers, nil
}
