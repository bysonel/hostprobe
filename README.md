# hostprobe

Collects read-only facts from Linux hosts over SSH. It reads one JSON request from standard input and writes one JSON event per line to standard output.

```sh
go build -o hostprobe .
./hostprobe < examples/request.json
```

```json
{"id":"nightly","seq":2,"event":"probe","host":"192.0.2.10:22","probe":"os","data":{"id":"debian","name":"Debian 13","version":"13"},"duration_ms":38}
{"id":"nightly","seq":3,"event":"probe","host":"192.0.2.10:22","probe":"containers","error":"command_failed","duration_ms":41}
```

## What it will and will not do

- Only the probes listed below can run. A request cannot carry a command, an argument, or a path on the remote host.
- Connections go only to hosts that are already in the given `known_hosts` file. If the host key differs, hostprobe disconnects before authenticating and sends no command. A key is never accepted on first contact.
- Authentication uses the given private key file, never a password or an SSH agent.
- Nothing on the host changes. Every probe reads a file or lists state.
- Errors are short codes. Remote output and library error text never appear in one.

## Request

```
version            always 1
id                 your label for the run, copied into every event
probes             names from the list below, each at most once
targets            1 to 64 hosts
  host             IP address or host name
  port             default 22
  user             remote user
  key_file         absolute path to the private key
  known_hosts_file absolute path to a known_hosts file that lists the host
timeout_seconds    1 to 300 for the whole run, default 30
parallel           1 to 16 hosts at a time, default 4
```

Unknown fields, a second JSON document, and requests over 256 KiB are rejected.

## Probes

```
os            /etc/os-release: id, version, name
kernel        uname: system, release
uptime        seconds since boot
memory        total, available, and swap in kB
disks         mounted filesystems with size, used, and available in kB
listeners     listening TCP sockets (needs ss)
containers    running Docker containers: name, image, status
cpu           logical CPU count, model, and 1, 5, and 15 minute load averages
failed_units  systemd units in the failed state: name, load, active, sub, description
time          host clock offset from this machine in ms, time zone, NTP sync
```

- `cpu` can report an empty model, because some ARM kernels do not print one.
- `failed_units` needs systemd. A user other than root also needs D-Bus running on the host.
- `time` compares the host clock with the clock of the machine running hostprobe when the reply arrives, so the offset includes the network delay. BusyBox hosts report whole seconds, so their offset can be up to one second lower. The time zone and NTP state come from `timedatectl show` (systemd 239 or later) and are left out when it is not available.

A probe keeps at most 256 KiB of output. Anything larger fails with `output_too_large`.

## Events

```
started      the request was accepted
probe        one probe on one host, with data or an error code
host_failed  the connection to a host failed, with an error code
finished     host count and how many had a failure
rejected     the request was not accepted, and nothing was contacted
```

`probe`, `host_failed`, and `finished` carry `duration_ms`: how long the probe, the connection attempt, or the whole run took.

Error codes: `bad_request`, `key_unreadable`, `known_hosts_unreadable`, `host_key_unknown`, `host_key_mismatch`, `auth_failed`, `unreachable`, `timeout`, `connection_lost`, `output_too_large`, `command_failed`, `unparsed_output`.

The exit status is 0 when every probe on every host succeeded, 1 when something failed, and 2 when the request was rejected.

## Tests

```sh
go vet ./...
go test -race ./...
```

The tests start an SSH server inside the test process. They need no network and no real host.
