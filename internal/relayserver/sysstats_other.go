//go:build !windows

package relayserver

import (
	"os"
	"strconv"
	"strings"
)

type cpuSample struct {
	total uint64
	idle  uint64
	proc  uint64
}

func readCPUSample() cpuSample {
	var sample cpuSample
	if data, err := os.ReadFile("/proc/stat"); err == nil {
		lines := strings.Split(string(data), "\n")
		if len(lines) > 0 {
			fields := strings.Fields(lines[0])
			if len(fields) >= 5 && fields[0] == "cpu" {
				var total uint64
				for i := 1; i < len(fields) && i <= 8; i++ {
					v, _ := strconv.ParseUint(fields[i], 10, 64)
					total += v
					if i == 4 || i == 5 {
						sample.idle += v
					}
				}
				sample.total = total
			}
		}
	}
	if data, err := os.ReadFile("/proc/self/stat"); err == nil {
		text := string(data)
		if idx := strings.LastIndex(text, ")"); idx >= 0 {
			fields := strings.Fields(text[idx+1:])
			// fields[0] is state (field 3); utime is field 14, stime field 15.
			if len(fields) > 12 {
				utime, _ := strconv.ParseUint(fields[11], 10, 64)
				stime, _ := strconv.ParseUint(fields[12], 10, 64)
				sample.proc = utime + stime
			}
		}
	}
	return sample
}

func cpuPercents(prev, cur cpuSample) (system float64, process float64) {
	totalDelta := cur.total - prev.total
	if totalDelta == 0 {
		return 0, 0
	}
	idleDelta := cur.idle - prev.idle
	system = 100 * float64(totalDelta-idleDelta) / float64(totalDelta)
	procDelta := cur.proc - prev.proc
	process = 100 * float64(procDelta) / float64(totalDelta)
	if system < 0 {
		system = 0
	}
	if system > 100 {
		system = 100
	}
	if process < 0 {
		process = 0
	}
	return system, process
}

func memoryStats() (total uint64, used uint64) {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, 0
	}
	var memTotal, memAvailable, memFree uint64
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		value, _ := strconv.ParseUint(fields[1], 10, 64)
		switch fields[0] {
		case "MemTotal:":
			memTotal = value * 1024
		case "MemAvailable:":
			memAvailable = value * 1024
		case "MemFree:":
			memFree = value * 1024
		}
	}
	if memAvailable == 0 {
		memAvailable = memFree
	}
	if memAvailable < memTotal {
		used = memTotal - memAvailable
	}
	return memTotal, used
}
