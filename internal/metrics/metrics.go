// Package metrics writes Prometheus textfile-collector output.
package metrics

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Sample is one device's state.
type Sample struct {
	Device      string
	NotAfter    int64 // unix seconds, 0 if unknown/no cert
	LastSuccess int64 // unix seconds of last successful run, 0 if never
	OK          bool  // result of the latest run
}

// Write renders samples atomically to path.
func Write(path string, s []Sample) error {
	sort.Slice(s, func(i, j int) bool { return s[i].Device < s[j].Device })
	var b strings.Builder
	emit := func(name, help string, v func(Sample) int64) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s gauge\n", name, help, name)
		for _, x := range s {
			fmt.Fprintf(&b, "%s{device=%q} %d\n", name, x.Device, v(x))
		}
	}
	emit("shelly_cert_push_not_after_timestamp_seconds", "Expiry of the certificate served by the device.", func(x Sample) int64 { return x.NotAfter })
	emit("shelly_cert_push_last_success_timestamp_seconds", "Time of the last successful run for the device.", func(x Sample) int64 { return x.LastSuccess })
	emit("shelly_cert_push_last_run_success", "1 if the latest run succeeded, else 0.", func(x Sample) int64 {
		if x.OK {
			return 1
		}
		return 0
	})
	tmp, err := os.CreateTemp(filepath.Dir(path), ".scp-*.prom")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(b.String()); err != nil {
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Read returns previously written LastSuccess values so a failed run does not reset them.
func Read(path string) map[string]int64 {
	out := map[string]int64{}
	b, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	for _, l := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(l, "shelly_cert_push_last_success_timestamp_seconds{device=") {
			continue
		}
		var dev string
		var v int64
		rest := strings.TrimPrefix(l, "shelly_cert_push_last_success_timestamp_seconds{device=")
		if i := strings.Index(rest, "} "); i > 0 {
			dev = strings.Trim(rest[:i], `"`)
			fmt.Sscanf(rest[i+2:], "%d", &v)
			out[dev] = v
		}
	}
	return out
}
