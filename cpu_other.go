//go:build (!amd64 && !arm64) || purego

package hqc

func probeCPU() (pclmul, avx2, avx512, arm64 bool) {
	return false, false, false, false
}
