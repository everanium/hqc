//go:build arm64 && !purego

package hqc

import "golang.org/x/sys/cpu"

func probeCPU() (pclmul, avx2, avx512, arm64 bool) {
	arm64 = cpu.ARM64.HasASIMD && cpu.ARM64.HasPMULL
	return
}
