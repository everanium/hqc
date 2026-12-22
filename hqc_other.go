//go:build (!amd64 && !arm64) || purego

package hqc

func dispatchScatterSupportCT(words []uint64, wIdx []uint32, bitMask []uint64, sc *kemScratch) {
	scatterSupportCTPureGo(words, wIdx, bitMask, sc)
}

func dispatchPolyMulMod(out, a, b []uint64, wCount, nBits int) {
	polyMulModPureGo(out, a, b, wCount, nBits)
}

func dispatchFHT128Decode(rxOut []byte, vWords []uint64, n1, mDup int) {
	fht128DecodePureGo(rxOut, vWords, n1, mDup)
}

func dispatchRSEncode(cwOut, msg []byte, n1, k, delta int, genPoly []byte) {
	rsEncodePureGo(cwOut, msg, n1, k, delta, genPoly)
}

func dispatchRSDecodeCT(msgOut, rx []byte, n1, k, delta int) uint32 {
	return rsDecodeCTPureGo(msgOut, rx, n1, k, delta)
}

func dispatchKeccakF1600(state *[25]uint64) {
	keccakF1600PureGo(state)
}

func dispatchKeccakF1600Raw(state *[25]uint64) {
	keccakF1600Body(state)
}

func wipePureGoKernelStack() {
	wipeKernelStack()
}
