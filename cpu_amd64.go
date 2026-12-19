//go:build amd64 && !purego

package hqc

import "golang.org/x/sys/cpu"

var (
	hasVPCLMUL256 bool
	hasGFNI       bool
)

func cpuid(eaxArg, ecxArg uint32) (eax, ebx, ecx, edx uint32)

func probeCPU() (pclmul, avx2, avx512, arm64 bool) {
	pclmul = cpu.X86.HasSSE41 && cpu.X86.HasPCLMULQDQ
	avx2 = pclmul && cpu.X86.HasAVX && cpu.X86.HasAVX2 && cpu.X86.HasBMI1
	if avx2 {
		_, _, ecx7, _ := cpuid(7, 0)
		hasVPCLMUL256 = ecx7&(1<<10) != 0
		hasGFNI = ecx7&(1<<8) != 0
	}
	avx512 = avx2 &&
		cpu.X86.HasPOPCNT &&
		cpu.X86.HasAVX512 &&
		cpu.X86.HasAVX512F &&
		cpu.X86.HasAVX512BW &&
		cpu.X86.HasAVX512DQ &&
		cpu.X86.HasAVX512VL &&
		cpu.X86.HasAVX512VPCLMULQDQ &&
		cpu.X86.HasAVX512GFNI &&
		hasVPCLMUL256 &&
		hasGFNI
	return
}
