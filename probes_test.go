package main

import (
	"reflect"
	"testing"
	"time"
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
		{"cpu", "0.52 0.58 1.25 1/467 12345\nprocessor\t: 0\nmodel name\t: AMD EPYC 7763 64-Core Processor\n\nprocessor\t: 1\nmodel name\t: AMD EPYC 7763 64-Core Processor\n",
			CPU{LogicalCPUs: 2, Model: "AMD EPYC 7763 64-Core Processor", Load1: 0.52, Load5: 0.58, Load15: 1.25}},
		{"cpu", "0.00 0.01 0.05 1/90 77\nprocessor : 0\nBogoMIPS : 50.00\nCPU part : 0xd0c\n",
			CPU{LogicalCPUs: 1, Load5: 0.01, Load15: 0.05}},
		{"failed_units", "nginx.service loaded failed failed A high performance web server\nbackup.timer loaded failed failed Nightly backup\n",
			[]Unit{{"nginx.service", "loaded", "failed", "failed", "A high performance web server"}, {"backup.timer", "loaded", "failed", "failed", "Nightly backup"}}},
		{"failed_units", "", []Unit{}},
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
		"os":           "VERSION_ID=1\n",
		"kernel":       "Linux\n",
		"uptime":       "soon\n",
		"memory":       "MemFree: 5 kB\n",
		"disks":        "/dev/sda1 1000 400 600 40% /\n",
		"listeners":    "LISTEN 0 128 nowhere 0.0.0.0:*\n",
		"containers":   "not json\n",
		"cpu":          "0.52 0.58 1.25 1/467 12345\n",
		"failed_units": "0 loaded units listed.\n",
		"time":         "N\n",
	}
	for name, output := range cases {
		if got, err := probes[name].parse(output); err == nil {
			t.Errorf("%s accepted %q as %#v", name, output, got)
		}
	}
}

func TestTimeComparesTheHostClockWithOurs(t *testing.T) {
	t.Cleanup(func() { now = time.Now })
	now = func() time.Time { return time.Unix(1800000000, 0) }
	yes, no := true, false
	cases := []struct {
		output string
		want   Time
	}{
		{"1800000002.500000000\nTimezone=Asia/Seoul\nNTPSynchronized=yes\n", Time{ClockOffsetMS: 2500, Timezone: "Asia/Seoul", NTPSynchronized: &yes}},
		{"1799999990.25\nTimezone=UTC\nNTPSynchronized=no\n", Time{ClockOffsetMS: -9750, Timezone: "UTC", NTPSynchronized: &no}},
		// BusyBox date, which prints nothing for %N, and no timedatectl.
		{"1800000000.\n", Time{}},
		{"1800000000.N\n", Time{}},
	}
	for _, c := range cases {
		got, err := parseTime(c.output)
		if err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%q: got %#v, %v; want %#v", c.output, got, err, c.want)
		}
	}
	for _, bad := range []string{"", "soon\n", "1800000000.12x\n", "1800000000\nnot a setting\n"} {
		if got, err := parseTime(bad); err == nil {
			t.Errorf("accepted %q as %#v", bad, got)
		}
	}
}
