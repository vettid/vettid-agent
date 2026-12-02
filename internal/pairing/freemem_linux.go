//go:build linux

package pairing

import (
	"bufio"
	"bytes"
	"os"
	"strconv"
	"strings"
)

// freeMemory reports the memory available for a derivation: /proc/meminfo's
// MemAvailable, lowered to what the cgroup (v2) limit leaves when one is
// set; and whether MemAvailable could be read.
func freeMemory() (uint64, bool) {
	avail, ok := memAvailable()
	if !ok {
		return 0, false
	}
	if room, ok := cgroupRoom(); ok && room < avail {
		avail = room
	}
	return avail, true
}

func memAvailable() (uint64, bool) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, false
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		rest, ok := strings.CutPrefix(s.Text(), "MemAvailable:")
		if !ok {
			continue
		}
		kib, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimSpace(rest), " kB"), 10, 64)
		if err != nil {
			return 0, false
		}
		return kib * 1024, true
	}
	return 0, false
}

// cgroupRoom is the least room left under a cgroup v2 memory limit, on
// this process's cgroup and each parent: memory.max minus what is in use,
// counting the inactive file cache (which the kernel reclaims first) as
// free. ok is false when no limit is set or nothing could be read.
func cgroupRoom() (uint64, bool) {
	raw, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return 0, false
	}
	var path string
	for _, l := range bytes.Split(raw, []byte("\n")) {
		if p, ok := bytes.CutPrefix(l, []byte("0::")); ok {
			path = string(p)
		}
	}
	if !strings.HasPrefix(path, "/") || strings.Contains(path, "..") {
		return 0, false
	}
	var room uint64
	found := false
	for p := path; ; p = parentCgroup(p) {
		if r, ok := roomIn("/sys/fs/cgroup" + strings.TrimSuffix(p, "/")); ok && (!found || r < room) {
			room, found = r, true
		}
		if p == "/" {
			break
		}
	}
	return room, found
}

func parentCgroup(p string) string {
	i := strings.LastIndexByte(strings.TrimSuffix(p, "/"), '/')
	if i <= 0 {
		return "/"
	}
	return p[:i]
}

// roomIn is the room under dir's memory.max, if it sets one.
func roomIn(dir string) (uint64, bool) {
	read := func(name string) (uint64, bool) {
		b, err := os.ReadFile(dir + "/" + name)
		if err != nil {
			return 0, false
		}
		v, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
		return v, err == nil // "max" is no limit
	}
	limit, ok := read("memory.max")
	if !ok {
		return 0, false
	}
	used, ok := read("memory.current")
	if !ok {
		return 0, false
	}
	if stat, err := os.ReadFile(dir + "/memory.stat"); err == nil {
		for _, l := range strings.Split(string(stat), "\n") {
			if v, ok := strings.CutPrefix(l, "inactive_file "); ok {
				if n, err := strconv.ParseUint(strings.TrimSpace(v), 10, 64); err == nil && n <= used {
					used -= n
				}
			}
		}
	}
	if used >= limit {
		return 0, true
	}
	return limit - used, true
}
