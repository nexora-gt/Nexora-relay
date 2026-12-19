//go:build windows

package relayserver

import (
	"syscall"
	"unsafe"
)

type cpuSample struct {
	total uint64
	idle  uint64
	proc  uint64
}

type fileTime struct {
	Low  uint32
	High uint32
}

func (f fileTime) uint64() uint64 {
	return uint64(f.High)<<32 | uint64(f.Low)
}

var (
	kernel32                 = syscall.NewLazyDLL("kernel32.dll")
	procGetSystemTimes       = kernel32.NewProc("GetSystemTimes")
	procGetCurrentProcess    = kernel32.NewProc("GetCurrentProcess")
	procGetProcessTimes      = kernel32.NewProc("GetProcessTimes")
	procGlobalMemoryStatusEx = kernel32.NewProc("GlobalMemoryStatusEx")
)

func readCPUSample() cpuSample {
	var idle, kernel, user fileTime
	r1, _, _ := procGetSystemTimes.Call(uintptr(unsafe.Pointer(&idle)), uintptr(unsafe.Pointer(&kernel)), uintptr(unsafe.Pointer(&user)))
	if r1 == 0 {
		return cpuSample{}
	}
	handle, _, _ := procGetCurrentProcess.Call()
	var creation, exit, procKernel, procUser fileTime
	r2, _, _ := procGetProcessTimes.Call(handle, uintptr(unsafe.Pointer(&creation)), uintptr(unsafe.Pointer(&exit)), uintptr(unsafe.Pointer(&procKernel)), uintptr(unsafe.Pointer(&procUser)))
	proc := uint64(0)
	if r2 != 0 {
		proc = procKernel.uint64() + procUser.uint64()
	}
	// Windows kernel time includes idle time.
	return cpuSample{
		total: kernel.uint64() + user.uint64(),
		idle:  idle.uint64(),
		proc:  proc,
	}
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

type memoryStatusEx struct {
	Length               uint32
	MemoryLoad           uint32
	TotalPhys            uint64
	AvailPhys            uint64
	TotalPageFile        uint64
	AvailPageFile        uint64
	TotalVirtual         uint64
	AvailVirtual         uint64
	AvailExtendedVirtual uint64
}

func memoryStats() (total uint64, used uint64) {
	var status memoryStatusEx
	status.Length = uint32(unsafe.Sizeof(status))
	r1, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&status)))
	if r1 == 0 {
		return 0, 0
	}
	total = status.TotalPhys
	if status.AvailPhys < total {
		used = total - status.AvailPhys
	}
	return total, used
}
