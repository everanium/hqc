//go:build (!amd64 && !arm64) || purego

package hqc

import (
	"runtime"
	"runtime/debug"
	"testing"
	"unsafe"
)

const (
	hasSIMDRegProbe    = false
	hqcResidueGap      = 1 << 10
	hqcResiduePad      = 2 << 10
	hqcResidueWindow   = 32 << 10
	hqcResidueSentinel = uint64(0x5A5A5A5A5A5A5A5A)
	hqcSIMDWords       = 96
	hqcStackWords      = hqcResidueWindow / 8
	hqcTotalWords      = hqcStackWords + hqcSIMDWords
)

func dirtySIMDRegForTest(masked uint64) {
	_ = masked
}

//go:noinline
func hqcResidueGrow(i int) byte {
	var pad [4 * hqcResidueWindow]byte
	pad[i] = 1
	return pad[(i+1)%len(pad)]
}

//go:noinline
//go:nocheckptr
func hqcResidueProbe(fn func(), res []uint64) {
	var anchor uint64
	top := unsafe.Pointer(uintptr(unsafe.Add(unsafe.Pointer(&anchor), -hqcResidueGap)) &^ 7)
	for i := range res {
		*(*uint64)(unsafe.Add(top, -8*(i+1))) = hqcResidueSentinel
	}
	hqcResidueDeep(fn, 0)
	for i := range res {
		res[i] = *(*uint64)(unsafe.Add(top, -8*(i+1)))
	}
}

//go:noinline
func hqcResidueDeep(fn func(), i int) byte {
	var pad [hqcResiduePad]byte
	pad[i] = 1
	fn()
	return pad[(i+7)%len(pad)]
}

//go:noinline
func captureHQCFrameAndRegResidue(call func(), dst *[hqcTotalWords]uint64) int {
	prev := debug.SetGCPercent(-1)
	defer debug.SetGCPercent(prev)
	runtime.GC()
	done := make(chan struct{})
	go func() {
		defer close(done)
		hqcResidueGrow(0)
		clear(dst[hqcStackWords:])
		hqcResidueProbe(call, dst[:hqcStackWords])
	}()
	<-done
	written := 0
	for i := 0; i < hqcStackWords; i++ {
		if dst[i] != hqcResidueSentinel {
			written++
		}
	}
	return written
}

func testHQCArchAsmNegativeControls(t *testing.T, res *[hqcTotalWords]uint64) {
	_ = t
	_ = res
}

func testHQCArchAsmKernels(t *testing.T, tier string, res *[hqcTotalWords]uint64) {
	_ = t
	_ = tier
	_ = res
}
