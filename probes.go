package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"strings"
	"time"
)

// A probe is a fixed command and a parser for its output. Callers choose
// probes by name and cannot pass a command or arguments of their own.
type probe struct {
	command string
	parse   func(output string) (any, error)
}

var errUnparsed = errors.New("unexpected output")

var probes = map[string]probe{
	"os":           {"cat /etc/os-release", parseOSRelease},
	"kernel":       {"uname -sr", parseKernel},
	"uptime":       {"cat /proc/uptime", parseUptime},
	"memory":       {"cat /proc/meminfo", parseMemory},
	"disks":        {"df -Pk", parseDisks},
	"listeners":    {"ss -Hltn", parseListeners},
	"containers":   {"docker ps --no-trunc --format '{{json .}}'", parseContainers},
	"cpu":          {"cat /proc/loadavg /proc/cpuinfo", parseCPU},
	"failed_units": {"systemctl list-units --state=failed --no-legend --plain --no-pager", parseFailedUnits},
	// date runs first so its reading is not delayed by timedatectl, and
	// timedatectl may be missing on older hosts without failing the probe.
	"time": {"date -u +%s.%N; timedatectl show -p Timezone -p NTPSynchronized 2>/dev/null || true", parseTime},
}

// now is the local clock that a remote reading is compared with.
var now = time.Now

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

// CPU is the processor count, model, and load averages.
type CPU struct {
	LogicalCPUs int     `json:"logical_cpus"`
	Model       string  `json:"model"`
	Load1       float64 `json:"load_1"`
	Load5       float64 `json:"load_5"`
	Load15      float64 `json:"load_15"`
}

// parseCPU reads /proc/loadavg followed by /proc/cpuinfo. Some ARM kernels
// print no model name, so the model can be empty.
func parseCPU(output string) (any, error) {
	rows := lines(output)
	if len(rows) == 0 {
		return nil, errUnparsed
	}
	load := strings.Fields(rows[0])
	if len(load) < 3 {
		return nil, errUnparsed
	}
	var cpu CPU
	for i, target := range []*float64{&cpu.Load1, &cpu.Load5, &cpu.Load15} {
		value, err := strconv.ParseFloat(load[i], 64)
		if err != nil || value < 0 {
			return nil, errUnparsed
		}
		*target = value
	}
	for _, row := range rows[1:] {
		key, value, ok := strings.Cut(row, ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "processor":
			cpu.LogicalCPUs++
		case "model name":
			if cpu.Model == "" {
				cpu.Model = strings.TrimSpace(value)
			}
		}
	}
	if cpu.LogicalCPUs == 0 {
		return nil, errUnparsed
	}
	return cpu, nil
}

// Unit is one systemd unit in the failed state.
type Unit struct {
	Name        string `json:"name"`
	Load        string `json:"load"`
	Active      string `json:"active"`
	Sub         string `json:"sub"`
	Description string `json:"description"`
}

func parseFailedUnits(output string) (any, error) {
	units := []Unit{}
	for _, row := range lines(output) {
		parts := strings.Fields(row)
		if len(parts) < 4 || !strings.Contains(parts[0], ".") {
			return nil, errUnparsed
		}
		units = append(units, Unit{
			Name: parts[0], Load: parts[1], Active: parts[2], Sub: parts[3],
			Description: strings.Join(parts[4:], " "),
		})
	}
	return units, nil
}

// Time is the host clock compared with the clock of the machine running
// hostprobe, with the time zone and NTP state when timedatectl reports them.
type Time struct {
	ClockOffsetMS   int64  `json:"clock_offset_ms"`
	Timezone        string `json:"timezone,omitempty"`
	NTPSynchronized *bool  `json:"ntp_synchronized,omitempty"`
}

func parseTime(output string) (any, error) {
	received := now()
	rows := lines(output)
	if len(rows) == 0 {
		return nil, errUnparsed
	}
	// BusyBox date prints nothing for %N, so the fraction is optional.
	whole, fraction, _ := strings.Cut(rows[0], ".")
	seconds, err := strconv.ParseInt(whole, 10, 64)
	if err != nil || seconds <= 0 {
		return nil, errUnparsed
	}
	nanos := int64(0)
	if digits := strings.TrimRight(fraction, "N"); digits != "" {
		if len(digits) > 9 {
			digits = digits[:9]
		}
		value, err := strconv.ParseInt(digits, 10, 64)
		if err != nil {
			return nil, errUnparsed
		}
		nanos = value * int64(math.Pow10(9-len(digits)))
	}
	remote := time.Unix(seconds, nanos)
	result := Time{ClockOffsetMS: remote.Sub(received).Milliseconds()}
	for _, row := range rows[1:] {
		key, value, ok := strings.Cut(row, "=")
		if !ok {
			return nil, errUnparsed
		}
		switch key {
		case "Timezone":
			result.Timezone = value
		case "NTPSynchronized":
			synced := value == "yes"
			result.NTPSynchronized = &synced
		}
	}
	return result, nil
}
