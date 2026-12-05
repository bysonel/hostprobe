package main

import (
	"reflect"
	"testing"
)

func TestParsers(t *testing.T) {
	cases := []struct {
		probe  string
		output string
		want   any
	}{
		{"os", "NAME=\"Ubuntu\"\nID=ubuntu\nVERSION_ID=\"24.04\"\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\n",
			map[string]string{"id": "ubuntu", "version": "24.04", "name": "Ubuntu 24.04.1 LTS"}},
		{"kernel", "Linux 6.8.0-45-generic\n", map[string]string{"system": "Linux", "release": "6.8.0-45-generic"}},
		{"uptime", "86400.51 172000.10\n", map[string]int64{"seconds": 86400}},
		{"memory", "MemTotal:       16000000 kB\nMemFree:  100 kB\nMemAvailable:    9000000 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n",
			map[string]int64{"total_kb": 16000000, "available_kb": 9000000, "swap_total_kb": 0, "swap_free_kb": 0}},
		{"disks", "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 1000 400 600 40% /\n/dev/sdb1 50 10 40 20% /mnt/my data\n",
			[]Disk{{"/dev/sda1", "/", 1000, 400, 600}, {"/dev/sdb1", "/mnt/my data", 50, 10, 40}}},
		{"listeners", "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\nLISTEN 0 511 [::]:443 [::]:*\n",
			[]Listener{{"0.0.0.0", 22}, {"::", 443}}},
		{"listeners", "", []Listener{}},
		{"containers", `{"Names":"web","Image":"nginx:1.27","Status":"Up 3 hours"}` + "\n",
			[]Container{{"web", "nginx:1.27", "Up 3 hours"}}},
		{"containers", "", []Container{}},
	}
	for _, c := range cases {
		got, err := probes[c.probe].parse(c.output)
		if err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %#v, %v; want %#v", c.probe, got, err, c.want)
		}
	}
}

func TestParsersRejectUnexpectedOutput(t *testing.T) {
	cases := map[string]string{
		"os":         "VERSION_ID=1\n",
		"kernel":     "Linux\n",
		"uptime":     "soon\n",
		"memory":     "MemFree: 5 kB\n",
		"disks":      "/dev/sda1 1000 400 600 40% /\n",
		"listeners":  "LISTEN 0 128 nowhere 0.0.0.0:*\n",
		"containers": "not json\n",
	}
	for name, output := range cases {
		if got, err := probes[name].parse(output); err == nil {
			t.Errorf("%s accepted %q as %#v", name, output, got)
		}
	}
}
