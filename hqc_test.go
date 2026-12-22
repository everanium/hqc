package hqc

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"runtime/debug"
	"sync"
	"testing"
)

var raceEnabled = func() bool {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			if s.Key == "-race" && s.Value == "true" {
				return true
			}
		}
	}
	return false
}()

func TestVersionConstants(t *testing.T) {
	if Version != "0.1.0" || VersionMajor != 0 || VersionMinor != 1 || VersionPatch != 0 {
		t.Fatalf("unexpected version %s (%d.%d.%d)", Version, VersionMajor, VersionMinor, VersionPatch)
	}
	if SecretKeySeedSize != 32 || SharedSecretSize != 32 || SaltSize != 16 {
		t.Fatalf("unexpected common sizes: %d, %d, %d", SecretKeySeedSize, SharedSecretSize, SaltSize)
	}
	if HQC1PublicKeySize != 2241 || HQC1CiphertextSize != 4433 || HQC1CoinsSize != 32 || HQC1MessageSize != 16 {
		t.Fatalf("unexpected HQC-1 sizes")
	}
	if HQC3PublicKeySize != 4514 || HQC3CiphertextSize != 8978 || HQC3CoinsSize != 40 || HQC3MessageSize != 24 {
		t.Fatalf("unexpected HQC-3 sizes")
	}
	if HQC5PublicKeySize != 7237 || HQC5CiphertextSize != 14421 || HQC5CoinsSize != 48 || HQC5MessageSize != 32 {
		t.Fatalf("unexpected HQC-5 sizes")
	}
	for _, ps := range []ParamSet{HQC1, HQC3, HQC5} {
		if !ps.Valid() || ps.SecretKeySeedSize() != 32 || ps.SharedSecretSize() != 32 {
			t.Fatalf("invalid ParamSet metadata for %v", ps)
		}
	}
	if ParamSet(99).Valid() || ParamSet(99).PublicKeySize() != 0 || ParamSet(99).CiphertextSize() != 0 ||
		ParamSet(99).CoinsSize() != 0 || ParamSet(99).MessageSize() != 0 ||
		ParamSet(99).SecretKeySeedSize() != 0 || ParamSet(99).SharedSecretSize() != 0 {
		t.Fatal("expected invalid ParamSet(99) metadata to return false/0")
	}
}

func TestRSGeneratorsDerivation(t *testing.T) {
	checkGen := func(delta int, want []byte) {
		g := []byte{1}
		root := byte(1)
		for j := 1; j <= 2*delta; j++ {
			root = GF256Mul(root, 0x03)
			ng := make([]byte, len(g)+1)
			for i, c := range g {
				ng[i] ^= GF256Mul(c, root)
				ng[i+1] ^= c
			}
			g = ng
		}
		if !bytes.Equal(g, want) {
			t.Fatalf("RS generator mismatch for delta=%d: got %x, want %x", delta, g, want)
		}
	}
	checkGen(15, rsGen15[:])
	checkGen(16, rsGen16[:])
	checkGen(29, rsGen29[:])
}

func TestFIPS202PrimitivesAcrossTiers(t *testing.T) {
	orig := Tier()
	defer func() { _ = SetTier(orig) }()

	msg200 := make([]byte, 200)
	for i := range msg200 {
		msg200[i] = byte(i)
	}

	kats := []struct {
		name     string
		msg      []byte
		sha3_256 string
		sha3_512 string
		shake64  string
	}{
		{
			name:     "empty",
			msg:      nil,
			sha3_256: "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
			sha3_512: "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26",
			shake64:  "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be",
		},
		{
			name:     "abc",
			msg:      []byte("abc"),
			sha3_256: "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
			sha3_512: "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0",
			shake64:  "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4",
		},
		{
			name:     "seq200",
			msg:      msg200,
			sha3_256: "5f728f63bf5ee48c77f453c0490398fa645b8d4c4e56be9a41cfec344d6ca899",
			sha3_512: "ea5d05f19348dd589793354793a15f37a73b4c0bb4e750b9a00757dfce2f8b65a64191bb9b137de00feef6474cfd47abf7880efbc51614a5715df12cfe0caee3",
			shake64:  "4ee1ca03272b05d3bfb1e1c79a967f823b9fc5e4bb3987b1ba9e9cb5afb07a5ee3a07fbd457a94364964a841e7f466e5a022e21ab7f673c18ba98cdb1d5aecfa",
		},
	}

	for _, tier := range AvailableTiers() {
		t.Run("tier="+tier, func(t *testing.T) {
			if err := SetTier(tier); err != nil {
				t.Fatalf("SetTier(%s): %v", tier, err)
			}

			for _, tc := range kats {
				var d256 [32]byte
				var d512 [64]byte
				var x64 [64]byte
				sha3_256Into(&d256, tc.msg)
				sha3_512Into(&d512, tc.msg)
				shake256Into(x64[:], tc.msg)

				if got := hex.EncodeToString(d256[:]); got != tc.sha3_256 {
					t.Fatalf("[%s] SHA3-256(%s) = %s, want %s", tier, tc.name, got, tc.sha3_256)
				}
				if got := hex.EncodeToString(d512[:]); got != tc.sha3_512 {
					t.Fatalf("[%s] SHA3-512(%s) = %s, want %s", tier, tc.name, got, tc.sha3_512)
				}
				if got := hex.EncodeToString(x64[:]); got != tc.shake64 {
					t.Fatalf("[%s] SHAKE256(%s) = %s, want %s", tier, tc.name, got, tc.shake64)
				}
			}

			// Incremental write + multi-squeeze consistency across 136-byte rate boundaries
			const totalSqueeze = 4096
			fullStream := make([]byte, totalSqueeze)
			shake256Into(fullStream, msg200)

			var st shake256State
			for off := 0; off < len(msg200); {
				step := (off%17 + 1) * 7
				if off+step > len(msg200) {
					step = len(msg200) - off
				}
				st.write(msg200[off : off+step])
				off += step
			}
			chunkSizes := []int{0, 1, 15, 32, 88, 135, 136, 137, 272, 300, 1608, 1372}
			incStream := make([]byte, 0, totalSqueeze)
			for _, cs := range chunkSizes {
				buf := make([]byte, cs)
				st.squeeze(buf)
				incStream = append(incStream, buf...)
			}
			rem := totalSqueeze - len(incStream)
			if rem > 0 {
				buf := make([]byte, rem)
				st.squeeze(buf)
				incStream = append(incStream, buf...)
			}
			st.wipe()
			if !bytes.Equal(incStream, fullStream) {
				t.Fatalf("[%s] stateful incremental SHAKE256 mismatch against one-shot stream", tier)
			}

			// Rate-boundary padding (pos == rate - 1: 135 for SHA3-256/SHAKE256, 71 for SHA3-512),
			// chunk-swap, trailing-zero extension, and first-order non-affinity checks.
			for _, rate := range []int{72, 136} {
				var a256, b256, c256, abc256 [32]byte
				var a512, b512, c512, abc512 [64]byte
				inA := make([]byte, rate-1)
				inB := make([]byte, rate-1)
				inC := make([]byte, rate-1)
				inABC := make([]byte, rate-1)
				for i := 0; i < rate-1; i++ {
					inA[i] = byte(0x13 + i*3)
					inB[i] = byte(0x57 + i*11)
					inC[i] = byte(0xA9 + i*17)
					inABC[i] = inA[i] ^ inB[i] ^ inC[i]
				}
				sha3_256Into(&a256, inA)
				sha3_256Into(&b256, inB)
				sha3_256Into(&c256, inC)
				sha3_256Into(&abc256, inABC)
				var diff256 byte
				for i := range a256 {
					diff256 |= a256[i] ^ b256[i] ^ c256[i] ^ abc256[i]
				}
				if diff256 == 0 {
					t.Fatalf("[%s] SHA3-256 failed non-affinity at len=%d", tier, rate-1)
				}

				sha3_512Into(&a512, inA)
				sha3_512Into(&b512, inB)
				sha3_512Into(&c512, inC)
				sha3_512Into(&abc512, inABC)
				var diff512 byte
				for i := range a512 {
					diff512 |= a512[i] ^ b512[i] ^ c512[i] ^ abc512[i]
				}
				if diff512 == 0 {
					t.Fatalf("[%s] SHA3-512 failed non-affinity at len=%d", tier, rate-1)
				}

				// Trailing 0x00 extension and chunk swap
				inExt := append(append([]byte{}, inA...), 0x00)
				sha3_256Into(&b256, inExt)
				sha3_512Into(&b512, inExt)
				if a256 == b256 || a512 == b512 {
					t.Fatalf("[%s] SHA-3 collided on trailing 0x00 at len=%d", tier, rate-1)
				}

				blk1 := bytes.Repeat([]byte{0x3C}, rate)
				blk2 := bytes.Repeat([]byte{0xC3}, rate)
				sha3_256Into(&a256, blk1, blk2)
				sha3_256Into(&b256, blk2, blk1)
				sha3_512Into(&a512, blk1, blk2)
				sha3_512Into(&b512, blk2, blk1)
				if a256 == b256 || a512 == b512 {
					t.Fatalf("[%s] SHA-3 collided on %d-byte block swap", tier, rate)
				}
			}
		})
	}
}

func TestTierControlAndSelfTest(t *testing.T) {
	orig := Tier()
	defer func() { _ = SetTier(orig) }()

	tiers := AvailableTiers()
	if len(tiers) == 0 || tiers[0] != "purego" {
		t.Fatalf("AvailableTiers() must begin with purego, got %v", tiers)
	}

	if err := SetTier("nonexistent-tier"); err == nil {
		t.Fatal("expected error for unknown tier")
	}
	if err := SetTierCode(TierID(999)); err == nil {
		t.Fatal("expected error for unknown TierID")
	}

	for _, alias := range []string{"purego", "purec", "scalar", "gpr"} {
		if err := SetTier(alias); err != nil || Tier() != "purego" || TierCode() != TierPureGo {
			t.Fatalf("SetTier(%q) failed: tier=%s err=%v", alias, Tier(), err)
		}
	}
	if UseHardwareAcceleration() {
		t.Fatal("UseHardwareAcceleration() must be false in purego tier")
	}

	for _, tier := range tiers {
		if err := SetTier(tier); err != nil {
			t.Fatalf("SetTier(%s): %v", tier, err)
		}
		if got := Tier(); got != tier {
			t.Fatalf("Tier() = %s, want %s", got, tier)
		}
		if err := SelfTest(); err != nil {
			t.Fatalf("[%s] SelfTest() failed: %v", tier, err)
		}
	}

	if err := SetTierCode(TierAuto); err != nil {
		t.Fatalf("SetTierCode(TierAuto): %v", err)
	}
	if (hasPCLMUL || hasAVX2 || hasAVX512 || hasARM64) && !UseHardwareAcceleration() {
		t.Fatal("UseHardwareAcceleration() must be true when hardware tier is active")
	}
}

type kemKATVector struct {
	index        int
	skSeedHex    string
	coinsHex     string
	pkSHA256     string
	ctSHA256     string
	ssHex        string
	rejU0Hex     string
	rejUTrailHex string
	rejSaltHex   string
}

var embeddedKEMKATs = map[ParamSet][]kemKATVector{
	HQC1: {
		{
			index:        0,
			skSeedHex:    "05121f2c394653606d7a8794a1aebbc8d5e2effc091623303d4a5764717e8b98",
			coinsHex:     "102132435465768798a9bacbdcedfe0f2031425364758697a8b9cadbecfd0e1f",
			pkSHA256:     "5ce6040d862aa4899d436c7735f6ac58bde4587a8a4ae36b251dda3ff733514a",
			ctSHA256:     "3edfdc09dd50c8a6f0c6826d265976e2d3d86816c9c39425d5ad9fcc4565f7f1",
			ssHex:        "46e29b3a6bea0f0f112f39b36da9dfc7f770bbe51902bc35f61b2818fc5802ca",
			rejU0Hex:     "a54def68e69a57476b659d738f9904ebbfa3886f7c009ed92b3a3768cfbd64da",
			rejUTrailHex: "82556d5874ed4f4d3af3a0c11266b2031daf0da6bec59cbf615c05fb54ecc75f",
			rejSaltHex:   "5f99b33fd697c13e7583912fc842b18678016bd464f531316bb9f95a583a4061",
		},
		{
			index:        1,
			skSeedHex:    "2a3744515e6b7885929facb9c6d3e0edfa0714212e3b4855626f7c8996a3b0bd",
			coinsHex:     "45566778899aabbccddeef00112233445566778899aabbccddeeff1021324354",
			pkSHA256:     "8a2a167279459d37f8a5afb122cfc2930aff9f63188cdfbce8cdca90582adfa6",
			ctSHA256:     "372cc33ece736670cb55e51383f14afbd6c9ac306839e7ca6a632707c54ede63",
			ssHex:        "466dd15733fd9f6f04d26870cb3f19d349f111c114a872d4720a4f0af99e095a",
			rejU0Hex:     "65f4681446eb1035cbd86d8dff883f9cb94194419b2d1bbb1bd2b267cdf84fc0",
			rejUTrailHex: "d81b7633f3840a793ba18e6250b2873432ca725675840119966b7f38fef451fb",
			rejSaltHex:   "8560d1473e569baf47c8693ecee59735f193cfe3aabe827ee2310e08eff5aad4",
		},
	},
	HQC3: {
		{
			index:        0,
			skSeedHex:    "05121f2c394653606d7a8794a1aebbc8d5e2effc091623303d4a5764717e8b98",
			coinsHex:     "18293a4b5c6d7e8fa0b1c2d3e4f5061728394a5b6c7d8e9fb0c1d2e3f405162738495a6b7c8d9eaf",
			pkSHA256:     "7d4e5a4c4a4e62dc07caaf522ce0727a9261387fbd94fed034ea0e5160b4c9a4",
			ctSHA256:     "3164576e694b76b23f783abaaa06e96dbfc06e3827b07eb67982f5a5979cbc3b",
			ssHex:        "7179da0adb96967f9f19e9677d312617133a26854319423d8aa454ab466a2b1e",
			rejU0Hex:     "84afe989b75dc1ea6af0d8cfad41c78f8cbb604062b30569fd0f1003ac984b1c",
			rejUTrailHex: "4bc1f0ab7671ddd325b2f29e64ec46e2058c7ec8e6ba030caa3cc9da21e03f8b",
			rejSaltHex:   "9d1c74f059fd3512b783b32e00885c016eab35ff03cc663a2477c16ccaca4029",
		},
		{
			index:        1,
			skSeedHex:    "2a3744515e6b7885929facb9c6d3e0edfa0714212e3b4855626f7c8996a3b0bd",
			coinsHex:     "4d5e6f8091a2b3c4d5e6f708192a3b4c5d6e7f90a1b2c3d4e5f60718293a4b5c6d7e8fa0b1c2d3e4",
			pkSHA256:     "905de0af7795b63f414acc382425625d38f34f78530fc20f804b070d42baad81",
			ctSHA256:     "9d25af99a3f0f36a433fa747b694a0f9fedf598fea93e44830433531145cd574",
			ssHex:        "5693cf4b858862893c714447f34ac321341d4823330e9b0b825f19919816cc79",
			rejU0Hex:     "c3958253eff10b78f319c8011532735a1f5797c0d742a69ca394aab67dbda7d6",
			rejUTrailHex: "8d7b8a329aa2fabf62600526a0c41bdf4c0f0f4a26f5d4a388bfc33863d09c20",
			rejSaltHex:   "ab0b8bbefaccd7ef16e2d320e55b62703461b3f40a46519545fc6c4d2e698fb8",
		},
	},
	HQC5: {
		{
			index:        0,
			skSeedHex:    "05121f2c394653606d7a8794a1aebbc8d5e2effc091623303d4a5764717e8b98",
			coinsHex:     "2031425364758697a8b9cadbecfd0e1f30415263748596a7b8c9daebfc0d1e2f405162738495a6b7c8d9eafb0c1d2e3f",
			pkSHA256:     "3dcd8cccff6c4a947041fba21343d48597703ef06542b395e9881f85cf9946f1",
			ctSHA256:     "0ff46a7f91b8a6226d1e745b1639f4a34b80e154611dc86a29f04a116304ad31",
			ssHex:        "24c6ce88472079594d8ca803e645e488b9081e5cc5895aac6fe9553aba5b215d",
			rejU0Hex:     "78b4a79cdb2aedb1a341096863eb108c51ab24cb3eef163f006b24ae21c51eae",
			rejUTrailHex: "dbe36a19fb54986fc43f74f245ae880250a4668ecb8ea9812d4aa132980377bf",
			rejSaltHex:   "b8a3dca5f867dca01a27c102f51b6d029a14db38d093707b7d2b3a761aa78172",
		},
		{
			index:        1,
			skSeedHex:    "2a3744515e6b7885929facb9c6d3e0edfa0714212e3b4855626f7c8996a3b0bd",
			coinsHex:     "5566778899aabbccddeeff102132435465768798a9bacbdcedfe0f2031425364758697a8b9cadbecfd0e1f3041526374",
			pkSHA256:     "a41286b9d1607c83369f0c750fbcb87d7d38480fd61ba3c6463dabebd1a27197",
			ctSHA256:     "270e680a18e19095108287e793a9585d8c9ac6454bd02bf7f84c2487d8ffe154",
			ssHex:        "61f21390ae9837a9eff80a4d5b65d9fb70811d04023edd56fafc2d105feef767",
			rejU0Hex:     "216e72d43115e65bb5c50f18467308904769841272bacd6da5e215a4fb07737c",
			rejUTrailHex: "435f6832e901672a701fde2526ee7b5b05646445a2f70aa9367c359801c9991c",
			rejSaltHex:   "4a56b5bd6ae1be319363bb7a4897d26964a2e33fa205e09034d4712617e8dd89",
		},
	},
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex.DecodeString(%q): %v", s, err)
	}
	return b
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestCanonicalKATVectorsAcrossTiers(t *testing.T) {
	orig := Tier()
	defer func() { _ = SetTier(orig) }()

	for _, tier := range AvailableTiers() {
		t.Run("tier="+tier, func(t *testing.T) {
			if err := SetTier(tier); err != nil {
				t.Fatalf("SetTier(%s): %v", tier, err)
			}

			for _, ps := range []ParamSet{HQC1, HQC3, HQC5} {
				spec, _ := getSpec(ps)
				for _, v := range embeddedKEMKATs[ps] {
					dkSeed := mustHex(t, v.skSeedHex)
					coins := mustHex(t, v.coinsHex)
					wantSS := mustHex(t, v.ssHex)
					wantRejU0 := mustHex(t, v.rejU0Hex)
					wantRejUTrail := mustHex(t, v.rejUTrailHex)
					wantRejSalt := mustHex(t, v.rejSaltHex)

					pkBytes, gotDK, err := KeyGenDerand(ps, dkSeed)
					if err != nil {
						t.Fatalf("[%s] %s #%d KeyGenDerand: %v", tier, ps, v.index, err)
					}
					if !bytes.Equal(gotDK, dkSeed) {
						t.Fatalf("[%s] %s #%d dkSeed mismatch", tier, ps, v.index)
					}
					if gotHash := sha256Hex(pkBytes); gotHash != v.pkSHA256 {
						t.Fatalf("[%s] %s #%d pk SHA-256 = %s, want %s", tier, ps, v.index, gotHash, v.pkSHA256)
					}

					ctBytes, ssEnc, err := EncapsDerand(ps, pkBytes, coins)
					if err != nil {
						t.Fatalf("[%s] %s #%d EncapsDerand: %v", tier, ps, v.index, err)
					}
					if gotHash := sha256Hex(ctBytes); gotHash != v.ctSHA256 {
						t.Fatalf("[%s] %s #%d ct SHA-256 = %s, want %s", tier, ps, v.index, gotHash, v.ctSHA256)
					}
					if !bytes.Equal(ssEnc, wantSS) {
						t.Fatalf("[%s] %s #%d ssEnc = %x, want %x", tier, ps, v.index, ssEnc, wantSS)
					}

					sk, err := ExpandSecretKey(ps, dkSeed)
					if err != nil {
						t.Fatalf("[%s] %s #%d ExpandSecretKey: %v", tier, ps, v.index, err)
					}
					if !bytes.Equal(sk.PublicKey().Bytes(), pkBytes) {
						t.Fatalf("[%s] %s #%d ExpandSecretKey PublicKey mismatch", tier, ps, v.index)
					}
					ssDec, err := sk.Decaps(ctBytes)
					if err != nil || !bytes.Equal(ssDec, wantSS) {
						t.Fatalf("[%s] %s #%d Decaps = %x (err=%v), want %x", tier, ps, v.index, ssDec, err, wantSS)
					}

					ssFromSeed, err := DecapsFromSeed(ps, dkSeed, ctBytes)
					if err != nil || !bytes.Equal(ssFromSeed, wantSS) {
						t.Fatalf("[%s] %s #%d DecapsFromSeed = %x (err=%v), want %x", tier, ps, v.index, ssFromSeed, err, wantSS)
					}

					// Tamper 1: u[0] ^= 0x01
					ctTamperU := append([]byte(nil), ctBytes...)
					ctTamperU[0] ^= 0x01
					ssGot, err := sk.Decaps(ctTamperU)
					if err != nil || !bytes.Equal(ssGot, wantRejU0) {
						t.Fatalf("[%s] %s #%d tamper u[0]: got %x (err=%v), want %x", tier, ps, v.index, ssGot, err, wantRejU0)
					}

					// Tamper 2: non-canonical trailing bit of u (u[uBytes-1] ^= lsb_unused)
					lsbUnused := spec.unusedMask & -spec.unusedMask
					ctNonCanon := append([]byte(nil), ctBytes...)
					ctNonCanon[spec.uBytes-1] ^= lsbUnused
					ssGot, err = sk.Decaps(ctNonCanon)
					if err != nil || !bytes.Equal(ssGot, wantRejUTrail) {
						t.Fatalf("[%s] %s #%d non-canonical u: got %x (err=%v), want %x", tier, ps, v.index, ssGot, err, wantRejUTrail)
					}

					// Tamper 3: salt[0] ^= 0x01
					ctTamperSalt := append([]byte(nil), ctBytes...)
					ctTamperSalt[spec.uBytes+spec.vBytes] ^= 0x01
					ssGot, err = sk.Decaps(ctTamperSalt)
					if err != nil || !bytes.Equal(ssGot, wantRejSalt) {
						t.Fatalf("[%s] %s #%d tamper salt[0]: got %x (err=%v), want %x", tier, ps, v.index, ssGot, err, wantRejSalt)
					}

					sk.Close()
				}
			}
		})
	}
}

func TestSteadyStateZeroAllocations(t *testing.T) {
	if raceEnabled {
		t.Skip("skipping zero-allocation check under -race instrumentation")
	}

	var seed [SecretKeySeedSize]byte
	seed[0] = 0x42
	var coins1 [HQC1CoinsSize]byte
	var coins3 [HQC3CoinsSize]byte
	var coins5 [HQC5CoinsSize]byte

	sk1 := ExpandSecretKey1(&seed)
	defer sk1.Close()
	pk1 := sk1.PublicKey()
	ct1, _ := pk1.EncapsDerand(&coins1)

	sk3 := ExpandSecretKey3(&seed)
	defer sk3.Close()
	pk3 := sk3.PublicKey()
	ct3, _ := pk3.EncapsDerand(&coins3)

	sk5 := ExpandSecretKey5(&seed)
	defer sk5.Close()
	pk5 := sk5.PublicKey()
	ct5, _ := pk5.EncapsDerand(&coins5)

	checkZeroAllocs := func(name string, fn func()) {
		t.Helper()
		fn() // warm sync.Pool
		allocs := testing.AllocsPerRun(10, fn)
		if allocs != 0 {
			t.Fatalf("%s allocated %.2f allocs/op, want 0", name, allocs)
		}
	}

	checkZeroAllocs("KeyGenDerand1", func() { _, _ = KeyGenDerand1(&seed) })
	checkZeroAllocs("KeyGenDerand3", func() { _, _ = KeyGenDerand3(&seed) })
	checkZeroAllocs("KeyGenDerand5", func() { _, _ = KeyGenDerand5(&seed) })
	checkZeroAllocs("PublicKey1.EncapsDerand", func() { _, _ = pk1.EncapsDerand(&coins1) })
	checkZeroAllocs("PublicKey3.EncapsDerand", func() { _, _ = pk3.EncapsDerand(&coins3) })
	checkZeroAllocs("PublicKey5.EncapsDerand", func() { _, _ = pk5.EncapsDerand(&coins5) })
	checkZeroAllocs("ExpandedSecretKey1.Decaps", func() { _, _ = sk1.Decaps(ct1[:]) })
	checkZeroAllocs("ExpandedSecretKey3.Decaps", func() { _, _ = sk3.Decaps(ct3[:]) })
	checkZeroAllocs("ExpandedSecretKey5.Decaps", func() { _, _ = sk5.Decaps(ct5[:]) })
	checkZeroAllocs("DecapsFromSeed1", func() { _, _ = DecapsFromSeed1(&seed, ct1[:]) })
	checkZeroAllocs("DecapsFromSeed3", func() { _, _ = DecapsFromSeed3(&seed, ct3[:]) })
	checkZeroAllocs("DecapsFromSeed5", func() { _, _ = DecapsFromSeed5(&seed, ct5[:]) })
}

// polyMulReferenceSchoolbook computes exact carry-less multiplication mod (X^n - 1)
// bit-by-bit as an independent mathematical oracle verifying zero overflow.
func polyMulReferenceSchoolbook(a, b []uint64, wCount, nBits int) []uint64 {
	prod := make([]uint64, 2*wCount)
	for bi := 0; bi < nBits; bi++ {
		if ((b[bi>>6] >> uint(bi&63)) & 1) == 0 {
			continue
		}
		wordShift := bi >> 6
		bitShift := uint(bi & 63)
		if bitShift == 0 {
			for i := 0; i < wCount; i++ {
				prod[i+wordShift] ^= a[i]
			}
		} else {
			for i := 0; i < wCount; i++ {
				prod[i+wordShift] ^= a[i] << bitShift
				prod[i+wordShift+1] ^= a[i] >> (64 - bitShift)
			}
		}
	}
	out := make([]uint64, wCount)
	cyclicReduceModXnMinus1(out, prod, wCount, nBits)
	return out
}

func TestPolyMulModFullDegreeNoOverflow(t *testing.T) {
	orig := Tier()
	defer func() { _ = SetTier(orig) }()

	for _, tier := range AvailableTiers() {
		if err := SetTier(tier); err != nil {
			t.Fatalf("SetTier(%s): %v", tier, err)
		}
		for _, ps := range []ParamSet{HQC1, HQC3, HQC5} {
			spec, _ := getSpec(ps)
			a := make([]uint64, spec.w)
			b := make([]uint64, spec.w)
			// Test 1: All-ones full-degree polynomials (worst-case degree 2n - 2 and dense carries)
			for i := 0; i < spec.w; i++ {
				a[i] = 0xffffffffffffffff
				b[i] = 0xffffffffffffffff
			}
			a[spec.w-1] &= spec.topMask
			b[spec.w-1] &= spec.topMask

			got := make([]uint64, spec.w)
			dispatchPolyMulMod(got, a, b, spec.w, spec.n)
			want := polyMulReferenceSchoolbook(a, b, spec.w, spec.n)
			for i := 0; i < spec.w; i++ {
				if got[i] != want[i] {
					t.Fatalf("[%s] %s all-ones polyMul mismatch at word %d: got %#x, want %#x", tier, ps, i, got[i], want[i])
				}
			}

			// Test 2: Pseudorandom dense full-degree polynomials with top bit (n - 1) forced to 1
			var rawA, rawB [7208]byte
			shake256Into(rawA[:spec.w*8], []byte("POLY-TEST-A"), []byte(spec.name))
			shake256Into(rawB[:spec.w*8], []byte("POLY-TEST-B"), []byte(spec.name))
			for i := 0; i < spec.w; i++ {
				a[i] = binary.LittleEndian.Uint64(rawA[i*8 : i*8+8])
				b[i] = binary.LittleEndian.Uint64(rawB[i*8 : i*8+8])
			}
			a[spec.w-1] = (a[spec.w-1] & spec.topMask) | (uint64(1) << (spec.topBits - 1))
			b[spec.w-1] = (b[spec.w-1] & spec.topMask) | (uint64(1) << (spec.topBits - 1))

			dispatchPolyMulMod(got, a, b, spec.w, spec.n)
			want = polyMulReferenceSchoolbook(a, b, spec.w, spec.n)
			for i := 0; i < spec.w; i++ {
				if got[i] != want[i] {
					t.Fatalf("[%s] %s dense random polyMul mismatch at word %d: got %#x, want %#x", tier, ps, i, got[i], want[i])
				}
			}
		}
	}
}

func TestStrictCanonicalityTampersAndRSFailure(t *testing.T) {
	for _, ps := range []ParamSet{HQC1, HQC3, HQC5} {
		spec, _ := getSpec(ps)
		pkBytes, dkSeed, err := KeyGen(ps)
		if err != nil {
			t.Fatalf("%s KeyGen: %v", ps, err)
		}

		// 1. Every unused high bit in pkBytes[last] MUST be rejected by ParsePublicKey, Encaps, and EncapsDerand
		coins := make([]byte, spec.coinsBytes)
		for bit := uint(spec.n & 7); bit < 8; bit++ {
			badPK := append([]byte(nil), pkBytes...)
			badPK[len(badPK)-1] ^= byte(1 << bit)
			if _, err := ParsePublicKey(ps, badPK); err != ErrInvalidPublicKey {
				t.Fatalf("%s non-canonical pk bit %d: got err=%v, want ErrInvalidPublicKey", ps, bit, err)
			}
			if _, _, err := Encaps(ps, badPK); err != ErrInvalidPublicKey {
				t.Fatalf("%s Encaps on non-canonical pk bit %d: got err=%v, want ErrInvalidPublicKey", ps, bit, err)
			}
			if _, _, err := EncapsDerand(ps, badPK, coins); err != ErrInvalidPublicKey {
				t.Fatalf("%s EncapsDerand on non-canonical pk bit %d: got err=%v, want ErrInvalidPublicKey", ps, bit, err)
			}
		}

		// Also test all 2^r - 1 non-zero unused high-bit masks on pkBytes and uRaw
		for mask := 1; mask <= int(spec.unusedMask); mask++ {
			if (byte(mask) & spec.unusedMask) != byte(mask) {
				continue
			}
			badPK := append([]byte(nil), pkBytes...)
			badPK[len(badPK)-1] |= byte(mask)
			if _, err := ParsePublicKey(ps, badPK); err != ErrInvalidPublicKey {
				t.Fatalf("%s non-canonical pk mask %#02x not rejected: %v", ps, mask, err)
			}
		}

		// Wrong lengths
		if _, err := ParsePublicKey(ps, pkBytes[:len(pkBytes)-1]); err != ErrInvalidPublicKey {
			t.Fatalf("%s truncated pk not rejected: %v", ps, err)
		}

		sk, err := ExpandSecretKey(ps, dkSeed)
		if err != nil {
			t.Fatalf("%s ExpandSecretKey: %v", ps, err)
		}
		ct, ss, err := sk.PublicKey().Encaps()
		if err != nil {
			t.Fatalf("%s Encaps: %v", ps, err)
		}
		ssDec, err := sk.Decaps(ct)
		if err != nil || !bytes.Equal(ssDec, ss) {
			t.Fatalf("%s clean Decaps mismatch", ps)
		}

		// Wrong ct length
		if _, err := sk.Decaps(ct[:len(ct)-1]); err != ErrInvalidCiphertext {
			t.Fatalf("%s truncated ct should return ErrInvalidCiphertext, got %v", ps, err)
		}

		// 2. All 2^r - 1 non-zero unused high-bit patterns in uRaw[uBytes-1] trigger implicit rejection
		for mask := 1; mask <= int(spec.unusedMask); mask++ {
			if (byte(mask) & spec.unusedMask) != byte(mask) {
				continue
			}
			badCT := append([]byte(nil), ct...)
			badCT[spec.uBytes-1] |= byte(mask)
			rejSS, err := sk.Decaps(badCT)
			if err != nil {
				t.Fatalf("%s non-canonical ct mask %#02x returned error %v", ps, mask, err)
			}
			if bytes.Equal(rejSS, ss) {
				t.Fatalf("%s non-canonical ct mask %#02x collided with real shared secret", ps, mask)
			}
		}

		// 3. Bit-flip in v triggers implicit rejection
		badV := append([]byte(nil), ct...)
		for bIdx := 0; bIdx < spec.mDup*16; bIdx++ {
			badV[spec.uBytes+bIdx] ^= 0xff
		}
		rejV, err := sk.Decaps(badV)
		if err != nil || bytes.Equal(rejV, ss) {
			t.Fatalf("%s tampered v failed implicit rejection", ps)
		}

		// Even a single bit flip in v (which RS+RM corrects back to m!) MUST be rejected by FO re-encryption check!
		singleBitV := append([]byte(nil), ct...)
		singleBitV[spec.uBytes] ^= 0x01
		rejSingleV, err := sk.Decaps(singleBitV)
		if err != nil || bytes.Equal(rejSingleV, ss) {
			t.Fatalf("%s single-bit tampered v was NOT rejected by FO re-encryption!", ps)
		}

		// 4. Corrupt > delta RS symbols directly (testing rsOk == 0 path)
		corruptRSCT := append([]byte(nil), ct...)
		for sym := 0; sym <= spec.delta+2; sym++ {
			base := spec.uBytes + sym*spec.mDup*16
			for bIdx := 0; bIdx < spec.mDup*16; bIdx++ {
				corruptRSCT[base+bIdx] ^= 0xff
			}
		}
		rejRS, err := sk.Decaps(corruptRSCT)
		if err != nil || bytes.Equal(rejRS, ss) {
			t.Fatalf("%s >delta RS corruption failed implicit rejection", ps)
		}

		// 5. Direct RS decoder test: <= delta errors succeed (1), > delta errors fail (0)
		msg := make([]byte, spec.k)
		for i := range msg {
			msg[i] = byte(0x51 + i*7)
		}
		cw := make([]byte, spec.n1)
		dispatchRSEncode(cw, msg, spec.n1, spec.k, spec.delta, spec.rsGen)
		rx := append([]byte(nil), cw...)
		for e := 0; e < spec.delta; e++ {
			rx[e] ^= byte(0xA5 + e)
		}
		decMsg := make([]byte, spec.k)
		if ok := dispatchRSDecodeCT(decMsg, rx, spec.n1, spec.k, spec.delta); ok != 1 || !bytes.Equal(decMsg, msg) {
			t.Fatalf("%s RSDecodeCT failed at exact delta=%d errors (ok=%d)", ps, spec.delta, ok)
		}
		rxTooMany := append([]byte(nil), cw...)
		for e := 0; e <= spec.delta+1; e++ {
			rxTooMany[spec.n1-1-e] ^= byte(0x3C + 3*e)
		}
		if ok := dispatchRSDecodeCT(decMsg, rxTooMany, spec.n1, spec.k, spec.delta); ok != 0 {
			t.Fatalf("%s RSDecodeCT returned ok=1 with %d (> delta=%d) errors", ps, spec.delta+2, spec.delta)
		}

		sk.Close()
		if _, err := sk.Decaps(ct); err != ErrClosed {
			t.Fatalf("%s Decaps after Close() returned %v, want ErrClosed", ps, err)
		}
	}
}

func TestUnconditionalFOReencryptionInvariant(t *testing.T) {
	countReencrypts.Store(true)
	defer countReencrypts.Store(false)

	for _, ps := range []ParamSet{HQC1, HQC3, HQC5} {
		spec, _ := getSpec(ps)
		_, dkSeed, err := KeyGen(ps)
		if err != nil {
			t.Fatalf("%s KeyGen: %v", ps, err)
		}
		sk, err := ExpandSecretKey(ps, dkSeed)
		if err != nil {
			t.Fatalf("%s ExpandSecretKey: %v", ps, err)
		}
		ctValid, _, err := sk.PublicKey().Encaps()
		if err != nil {
			t.Fatalf("%s Encaps: %v", ps, err)
		}

		ctU := append([]byte(nil), ctValid...)
		ctU[0] ^= 0x01

		ctNonCanon := append([]byte(nil), ctValid...)
		ctNonCanon[spec.uBytes-1] ^= spec.unusedMask

		ctSingleV := append([]byte(nil), ctValid...)
		ctSingleV[spec.uBytes] ^= 0x01

		ctCorruptRS := append([]byte(nil), ctValid...)
		for i := 0; i < spec.vBytes; i++ {
			ctCorruptRS[spec.uBytes+i] ^= byte(0x5A + (i & 0xFF))
		}

		ctSalt := append([]byte(nil), ctValid...)
		ctSalt[len(ctSalt)-1] ^= 0x80

		cases := []struct {
			name string
			ct   []byte
		}{
			{"valid", ctValid},
			{"tamper_u", ctU},
			{"noncanon_u", ctNonCanon},
			{"single_bit_v", ctSingleV},
			{"corrupt_rs_v", ctCorruptRS},
			{"tamper_salt", ctSalt},
		}

		for _, tc := range cases {
			before := reencryptCalls.Load()
			if _, err := sk.Decaps(tc.ct); err != nil {
				t.Fatalf("%s/%s Decaps error: %v", ps, tc.name, err)
			}
			deltaCalls := reencryptCalls.Load() - before
			if deltaCalls != 1 {
				t.Fatalf("%s/%s executed %d re-encryptions, want unconditionally 1", ps, tc.name, deltaCalls)
			}
		}
		sk.Close()
	}
}

func TestStronglyTypedAPIsAndConcurrency(t *testing.T) {
	pk1Bytes, dk1, err := KeyGen1()
	if err != nil {
		t.Fatalf("KeyGen1: %v", err)
	}
	pk1, err := ParsePublicKey1(pk1Bytes[:])
	if err != nil || !bytes.Equal(pk1.Bytes(), pk1Bytes[:]) {
		t.Fatalf("ParsePublicKey1 failed: %v", err)
	}
	sk1 := ExpandSecretKey1(&dk1)
	if !bytes.Equal(sk1.PublicKeyBytes(), pk1Bytes[:]) {
		t.Fatal("sk1.PublicKeyBytes mismatch")
	}

	pk3Bytes, dk3, err := KeyGen3()
	if err != nil {
		t.Fatalf("KeyGen3: %v", err)
	}
	pk3, err := ParsePublicKey3(pk3Bytes[:])
	if err != nil || !bytes.Equal(pk3.Bytes(), pk3Bytes[:]) {
		t.Fatalf("ParsePublicKey3 failed: %v", err)
	}
	sk3 := ExpandSecretKey3(&dk3)
	ct3, ss3, err := pk3.Encaps()
	if err != nil {
		t.Fatalf("pk3.Encaps: %v", err)
	}
	dec3, err := DecapsFromSeed3(&dk3, ct3[:])
	if err != nil || dec3 != ss3 {
		t.Fatalf("DecapsFromSeed3 mismatch")
	}
	sk3.Close()

	pk5Bytes, dk5, err := KeyGen5()
	if err != nil {
		t.Fatalf("KeyGen5: %v", err)
	}
	pk5, err := ParsePublicKey5(pk5Bytes[:])
	if err != nil || !bytes.Equal(pk5.Bytes(), pk5Bytes[:]) {
		t.Fatalf("ParsePublicKey5 failed: %v", err)
	}
	ct5, ss5, err := pk5.Encaps()
	if err != nil {
		t.Fatalf("pk5.Encaps: %v", err)
	}
	dec5, err := DecapsFromSeed5(&dk5, ct5[:])
	if err != nil || dec5 != ss5 {
		t.Fatalf("DecapsFromSeed5 mismatch")
	}

	// Concurrent shared-handle Encaps + Decaps under -race
	workers := 8
	iters := 4
	if raceEnabled {
		workers = 4
		iters = 2
	}
	var wg sync.WaitGroup
	errCh := make(chan error, workers*iters)
	for g := 0; g < workers; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				ct, ssEnc, err := pk1.Encaps()
				if err != nil {
					errCh <- err
					return
				}
				ssDec, err := sk1.Decaps(ct[:])
				if err != nil {
					errCh <- err
					return
				}
				if ssDec != ssEnc {
					t.Errorf("concurrent HQC-1 Decaps mismatch")
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent worker error: %v", err)
	}

	// Concurrent Decaps racing with Close() must never trigger data race or panic
	ctFixed, _, err := pk1.Encaps()
	if err != nil {
		t.Fatalf("Encaps: %v", err)
	}
	var closeWG sync.WaitGroup
	for g := 0; g < 4; g++ {
		closeWG.Add(1)
		go func() {
			defer closeWG.Done()
			for i := 0; i < 4; i++ {
				_, _ = sk1.Decaps(ctFixed[:])
			}
		}()
	}
	closeWG.Add(1)
	go func() {
		defer closeWG.Done()
		sk1.Close()
	}()
	closeWG.Wait()
}

func TestFHT128SyndromeTieBreakCosetEquivarianceAndTierParity(t *testing.T) {
	orig := Tier()
	defer func() { _ = SetTier(orig) }()

	tiers := AvailableTiers()
	partners := []byte{
		0x01, 0x02, 0x03, 0x04, 0x07, 0x08, 0x0F, 0x10,
		0x15, 0x1F, 0x20, 0x2A, 0x33, 0x3F, 0x40, 0x55,
		0x69, 0x7E, 0x7F, 0x80, 0x81, 0x82, 0x96, 0xAA,
		0xC0, 0xCC, 0xD5, 0xE1, 0xF0, 0xFE, 0xFF,
	}

	var cw0, cw1 [256]uint64
	for b := 0; b < 256; b++ {
		cw0[b], cw1[b] = rm17EncodeByteCT(byte(b))
	}

	for _, mDup := range []int{2, 3, 5, 7} {
		var errPatterns [][]uint64

		// 1. Forced exact two-way ties (and val == 0 antipodal ties when mDup is even)
		for pIdx, delta := range partners {
			if delta == 0x80 && mDup%2 != 0 {
				continue
			}
			d0, d1 := cw0[delta], cw1[delta]
			var supp []int
			for rep := 0; rep < mDup; rep++ {
				for bit := 0; bit < 64; bit++ {
					if (d0>>uint(bit))&1 != 0 {
						supp = append(supp, rep*128+bit)
					}
				}
				for bit := 0; bit < 64; bit++ {
					if (d1>>uint(bit))&1 != 0 {
						supp = append(supp, rep*128+64+bit)
					}
				}
			}
			e := make([]uint64, 2*mDup)
			half := len(supp) / 2
			shufRng := uint64(0xD1B54A32D192ED03) ^ uint64(pIdx*257+mDup)
			for i := len(supp) - 1; i > 0; i-- {
				shufRng ^= shufRng << 13
				shufRng ^= shufRng >> 7
				shufRng ^= shufRng << 17
				j := int(shufRng % uint64(i+1))
				supp[i], supp[j] = supp[j], supp[i]
			}
			for _, idx := range supp[:half] {
				e[idx/64] |= uint64(1) << uint(idx%64)
			}
			errPatterns = append(errPatterns, e)
		}

		// 2. High-noise pseudo-random patterns (exercising multi-way ties and all 128 Walsh lanes).
		rng := uint64(0x9E3779B97F4A7C15) ^ uint64(mDup)
		nextU64 := func() uint64 {
			rng ^= rng << 13
			rng ^= rng >> 7
			rng ^= rng << 17
			return rng
		}
		for k := 0; k < 96; k++ {
			e := make([]uint64, 2*mDup)
			for w := range e {
				r0 := nextU64()
				r1 := nextU64()
				m := r0 & r1
				if k%2 == 1 {
					r2 := nextU64()
					r3 := nextU64()
					m |= r2 & r3
				}
				e[w] = m
			}
			errPatterns = append(errPatterns, e)
		}

		vWords := make([]uint64, 256*2*mDup)
		rxRef := make([]byte, 256)
		rxGot := make([]byte, 256)

		for eIdx, e := range errPatterns {
			for b := 0; b < 256; b++ {
				base := b * 2 * mDup
				for rep := 0; rep < mDup; rep++ {
					vWords[base+2*rep] = cw0[b] ^ e[2*rep]
					vWords[base+2*rep+1] = cw1[b] ^ e[2*rep+1]
				}
			}

			if err := SetTier("purego"); err != nil {
				t.Fatalf("SetTier(purego): %v", err)
			}
			dispatchFHT128Decode(rxRef, vWords, 256, mDup)

			// Verify exact coset equivariance: Decode(c_b ^ e) == b ^ Decode(e) for all b in 0..255.
			d0 := rxRef[0]
			for b := 0; b < 256; b++ {
				want := byte(b) ^ d0
				if rxRef[b] != want {
					t.Fatalf("mDup=%d pattern=%d b=%#02x: coset equivariance violated: got %#02x, want %#02x (d0=%#02x)",
						mDup, eIdx, b, rxRef[b], want, d0)
				}
			}

			// Verify bit-for-bit parity across every available SIMD tier.
			for _, tier := range tiers {
				if tier == "purego" {
					continue
				}
				if err := SetTier(tier); err != nil {
					t.Fatalf("SetTier(%s): %v", tier, err)
				}
				clear(rxGot)
				dispatchFHT128Decode(rxGot, vWords, 256, mDup)
				if !bytes.Equal(rxGot, rxRef) {
					for b := 0; b < 256; b++ {
						if rxGot[b] != rxRef[b] {
							t.Fatalf("mDup=%d pattern=%d tier=%s b=%#02x: mismatch got %#02x, purego %#02x",
								mDup, eIdx, tier, b, rxGot[b], rxRef[b])
						}
					}
				}
			}
		}
	}
}

func BenchmarkKeyGen(b *testing.B) {
	b.Run("HQC-1", func(b *testing.B) {
		var seed [32]byte
		seed[0] = 1
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, _ = KeyGenDerand1(&seed)
		}
	})
	b.Run("HQC-3", func(b *testing.B) {
		var seed [32]byte
		seed[0] = 3
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, _ = KeyGenDerand3(&seed)
		}
	})
	b.Run("HQC-5", func(b *testing.B) {
		var seed [32]byte
		seed[0] = 5
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, _ = KeyGenDerand5(&seed)
		}
	})
}

func BenchmarkEncaps(b *testing.B) {
	b.Run("HQC-1", func(b *testing.B) {
		var seed [32]byte
		var coins [HQC1CoinsSize]byte
		pk, _ := KeyGenDerand1(&seed)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, _, _ = EncapsDerand(HQC1, pk[:], coins[:])
		}
	})
	b.Run("HQC-3", func(b *testing.B) {
		var seed [32]byte
		var coins [HQC3CoinsSize]byte
		pk, _ := KeyGenDerand3(&seed)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, _, _ = EncapsDerand(HQC3, pk[:], coins[:])
		}
	})
	b.Run("HQC-5", func(b *testing.B) {
		var seed [32]byte
		var coins [HQC5CoinsSize]byte
		pk, _ := KeyGenDerand5(&seed)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, _, _ = EncapsDerand(HQC5, pk[:], coins[:])
		}
	})
}

func BenchmarkEncapsPK(b *testing.B) {
	b.Run("HQC-1", func(b *testing.B) {
		var seed [32]byte
		var coins [HQC1CoinsSize]byte
		sk := ExpandSecretKey1(&seed)
		defer sk.Close()
		pk := sk.PublicKey()
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, _ = pk.EncapsDerand(&coins)
		}
	})
	b.Run("HQC-3", func(b *testing.B) {
		var seed [32]byte
		var coins [HQC3CoinsSize]byte
		sk := ExpandSecretKey3(&seed)
		defer sk.Close()
		pk := sk.PublicKey()
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, _ = pk.EncapsDerand(&coins)
		}
	})
	b.Run("HQC-5", func(b *testing.B) {
		var seed [32]byte
		var coins [HQC5CoinsSize]byte
		sk := ExpandSecretKey5(&seed)
		defer sk.Close()
		pk := sk.PublicKey()
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, _ = pk.EncapsDerand(&coins)
		}
	})
}

func BenchmarkDecaps(b *testing.B) {
	b.Run("HQC-1", func(b *testing.B) {
		var seed [32]byte
		var coins [HQC1CoinsSize]byte
		sk := ExpandSecretKey1(&seed)
		defer sk.Close()
		ct, _ := sk.PublicKey().EncapsDerand(&coins)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, _ = sk.Decaps(ct[:])
		}
	})
	b.Run("HQC-3", func(b *testing.B) {
		var seed [32]byte
		var coins [HQC3CoinsSize]byte
		sk := ExpandSecretKey3(&seed)
		defer sk.Close()
		ct, _ := sk.PublicKey().EncapsDerand(&coins)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, _ = sk.Decaps(ct[:])
		}
	})
	b.Run("HQC-5", func(b *testing.B) {
		var seed [32]byte
		var coins [HQC5CoinsSize]byte
		sk := ExpandSecretKey5(&seed)
		defer sk.Close()
		ct, _ := sk.PublicKey().EncapsDerand(&coins)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, _ = sk.Decaps(ct[:])
		}
	})
}

func BenchmarkDecapsSeed(b *testing.B) {
	b.Run("HQC-1", func(b *testing.B) {
		var seed [32]byte
		var coins [HQC1CoinsSize]byte
		sk := ExpandSecretKey1(&seed)
		ct, _ := sk.PublicKey().EncapsDerand(&coins)
		sk.Close()
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, _ = DecapsFromSeed1(&seed, ct[:])
		}
	})
	b.Run("HQC-3", func(b *testing.B) {
		var seed [32]byte
		var coins [HQC3CoinsSize]byte
		sk := ExpandSecretKey3(&seed)
		ct, _ := sk.PublicKey().EncapsDerand(&coins)
		sk.Close()
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, _ = DecapsFromSeed3(&seed, ct[:])
		}
	})
	b.Run("HQC-5", func(b *testing.B) {
		var seed [32]byte
		var coins [HQC5CoinsSize]byte
		sk := ExpandSecretKey5(&seed)
		ct, _ := sk.PublicKey().EncapsDerand(&coins)
		sk.Close()
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, _ = DecapsFromSeed5(&seed, ct[:])
		}
	})
}

func BenchmarkPolyMulMod(b *testing.B) {
	for _, spec := range []*paramSpec{&specHQC1, &specHQC3, &specHQC5} {
		spec := spec
		b.Run(spec.name, func(b *testing.B) {
			a := make([]uint64, spec.w)
			c := make([]uint64, spec.w)
			out := make([]uint64, spec.w)
			for i := 0; i < spec.w; i++ {
				a[i] = uint64(i+1) * 0x9e3779b97f4a7c15
				c[i] = uint64(i+3) * 0xbf58476d1ce4e5b9
			}
			a[spec.w-1] &= spec.topMask
			c[spec.w-1] &= spec.topMask
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				dispatchPolyMulMod(out, a, c, spec.w, spec.n)
			}
		})
	}
}

func BenchmarkFHT128Decode(b *testing.B) {
	for _, spec := range []*paramSpec{&specHQC1, &specHQC3, &specHQC5} {
		spec := spec
		b.Run(spec.name, func(b *testing.B) {
			msg := make([]byte, spec.k)
			cw := make([]byte, spec.n1)
			vWords := make([]uint64, spec.vWords)
			rx := make([]byte, spec.n1)
			encodeRSRMIntoWords(vWords, msg, spec, cw)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				dispatchFHT128Decode(rx, vWords, spec.n1, spec.mDup)
			}
		})
	}
}

func BenchmarkRSDecodeCT(b *testing.B) {
	for _, spec := range []*paramSpec{&specHQC1, &specHQC3, &specHQC5} {
		spec := spec
		b.Run(spec.name, func(b *testing.B) {
			msg := make([]byte, spec.k)
			cw := make([]byte, spec.n1)
			dec := make([]byte, spec.k)
			for i := range msg {
				msg[i] = byte(i + 1)
			}
			dispatchRSEncode(cw, msg, spec.n1, spec.k, spec.delta, spec.rsGen)
			cw[0] ^= 0x5A
			cw[spec.n1/2] ^= 0xA5
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				_ = dispatchRSDecodeCT(dec, cw, spec.n1, spec.k, spec.delta)
			}
		})
	}
}

func referenceDirectScatter(words []uint64, wIdx []uint32, bitMask []uint64) {
	clear(words)
	for w := range words {
		wu := uint32(w)
		var acc uint64
		for k, idx := range wIdx {
			if idx == wu {
				acc |= bitMask[k]
			}
		}
		words[w] = acc
	}
}

func TestScatterSupportButterflyAdversarialAndRandomParity(t *testing.T) {
	orig := Tier()
	defer func() { _ = SetTier(orig) }()

	tiers := AvailableTiers()

	verifyCase := func(label string, wCount int, wIdx []uint32, bitMask []uint64) {
		t.Helper()
		want := make([]uint64, wCount)
		got := make([]uint64, wCount)
		referenceDirectScatter(want, wIdx, bitMask)

		sc := acquireKEMScratch()
		defer releaseKEMScratch(sc, nil)

		for _, tier := range tiers {
			if err := SetTier(tier); err != nil {
				t.Fatalf("SetTier(%s): %v", tier, err)
			}
			for i := range got {
				got[i] = 0xDEADBEEFCAFEBABE
			}
			dispatchScatterSupportCT(got, wIdx, bitMask, sc)
			for i := 0; i < wCount; i++ {
				if got[i] != want[i] {
					t.Fatalf("[%s] %s mismatch at word %d (wCount=%d omega=%d): got %#016x, want %#016x",
						tier, label, i, wCount, len(wIdx), got[i], want[i])
				}
			}
			for i := range sc.bfMask {
				if sc.bfMask[i] != 0 || sc.bfTag[i] != 0 {
					t.Fatalf("[%s] %s left non-zero bfMask/bfTag at %d", tier, label, i)
				}
			}
			for i := range sc.bfDist {
				if sc.bfDist[i] != 0 {
					t.Fatalf("[%s] %s left non-zero bfDist at %d", tier, label, i)
				}
			}
		}

		// Also test sc == nil standalone path in scatterSupportCTPureGo.
		for i := range got {
			got[i] = 0xA5A5A5A55A5A5A5A
		}
		scatterSupportCTPureGo(got, wIdx, bitMask, nil)
		for i := 0; i < wCount; i++ {
			if got[i] != want[i] {
				t.Fatalf("[purego nil-sc] %s mismatch at word %d: got %#016x, want %#016x",
					label, i, got[i], want[i])
			}
		}
	}

	// 1. Small/boundary/fallback sizes (wCount == 0, omega == 0, wCount <= 32, 512/513/1024/1025, omega > 256).
	dispatchScatterSupportCT(nil, nil, nil, nil)
	verifyCase("omega=0_w277", 277, nil, nil)
	verifyCase("omega=1_word0_bit0", 277, []uint32{0}, []uint64{1})
	verifyCase("omega=1_lastword_topbit", 901, []uint32{900}, []uint64{uint64(1) << 63})

	for _, wSmall := range []int{1, 4, 17, 32, 33, 512, 513, 1024, 1025} {
		wIdx := []uint32{0, uint32(wSmall / 2), uint32(wSmall / 2), uint32(wSmall - 1)}
		bm := []uint64{1, 1 << 7, 1 << 42, uint64(1) << 63}
		verifyCase("boundary_wCount", wSmall, wIdx, bm)
	}

	{
		wIdx257 := make([]uint32, 257)
		bm257 := make([]uint64, 257)
		for k := 0; k < 257; k++ {
			wIdx257[k] = uint32(k * 3)
			bm257[k] = uint64(1) << uint(k&63)
		}
		verifyCase("fallback_omega257", 901, wIdx257, bm257)
	}

	// 2. Adversarial word collisions across HQC-1 (277), HQC-3 (561), and HQC-5 (901).
	for _, tc := range []struct{ wCount, omega int }{
		{277, 66}, {277, 75},
		{561, 100}, {561, 114},
		{901, 131}, {901, 149},
	} {
		// (a) All omega bits packed into 2-3 adjacent 64-bit words (up to 64-way word collisions).
		for _, baseWord := range []uint32{0, uint32(tc.wCount/2 - 1), uint32(tc.wCount - 3)} {
			wIdx := make([]uint32, tc.omega)
			bm := make([]uint64, tc.omega)
			for k := 0; k < tc.omega; k++ {
				wIdx[k] = baseWord + uint32(k/64)
				bm[k] = uint64(1) << uint(k&63)
			}
			verifyCase("adjacent_64way_pack", tc.wCount, wIdx, bm)
		}

		// (b) 3-way collisions across boundary words (word 0 bit 0, interior, word wCount-1 top bit).
		{
			wIdx := make([]uint32, tc.omega)
			bm := make([]uint64, tc.omega)
			for k := 0; k < tc.omega; k++ {
				switch {
				case k < 3:
					wIdx[k] = 0
					bm[k] = uint64(1) << uint(k)
				case k >= tc.omega-3:
					wIdx[k] = uint32(tc.wCount - 1)
					bm[k] = uint64(1) << uint(63-(tc.omega-1-k))
				default:
					grp := (k - 3) / 3
					wIdx[k] = uint32(1 + grp)
					bm[k] = uint64(1) << uint((k*17)&63)
				}
			}
			batcherSortU32CT(wIdx)
			verifyCase("3way_boundary_collisions", tc.wCount, wIdx, bm)
		}

		// (c) All omega entries colliding on a single word (full omega-way coalescing to 1 active tag).
		{
			wIdx := make([]uint32, tc.omega)
			bm := make([]uint64, tc.omega)
			target := uint32(tc.wCount - 1)
			for k := 0; k < tc.omega; k++ {
				wIdx[k] = target
				bm[k] = uint64(1) << uint(k&63)
			}
			verifyCase("all_in_one_word", tc.wCount, wIdx, bm)
		}
	}

	// 3. 500 randomized sorted vectors across HQC-1, HQC-3, and HQC-5 parameters.
	rng := uint64(0x9E3779B97F4A7C15)
	nextU64 := func() uint64 {
		rng ^= rng << 13
		rng ^= rng >> 7
		rng ^= rng << 17
		return rng
	}
	suites := [][3]int{
		{17669, 277, 75},
		{35851, 561, 114},
		{57637, 901, 149},
	}
	for trial := 0; trial < 500; trial++ {
		st := suites[trial%len(suites)]
		nBits, wCount, omega := st[0], st[1], st[2]
		pos := make([]uint32, omega)
		for k := 0; k < omega; k++ {
			m := uint32(nBits - omega + k)
			r := uint32(nextU64() % uint64(m+1))
			for j := 0; j < k; j++ {
				if pos[j] == r {
					r = m
					break
				}
			}
			pos[k] = r
		}
		batcherSortU32CT(pos)
		wIdx := make([]uint32, omega)
		bm := make([]uint64, omega)
		for k := 0; k < omega; k++ {
			wIdx[k] = pos[k] >> 6
			bm[k] = uint64(1) << uint(pos[k]&63)
		}
		verifyCase("random500", wCount, wIdx, bm)
	}
}

func TestPureGoKernelAndTierBranches(t *testing.T) {
	// 1. PureGo scatter, Karatsuba, schoolbook, and scalar helper boundary branches.
	scatterSupportCTPureGo(nil, nil, nil, nil)
	z8 := make([]uint64, 8)
	z8[0] = 0xFF
	scatterSupportCTPureGo(z8, nil, nil, nil)
	if z8[0] != 0 {
		t.Fatalf("omega=0 failed to clear output slice")
	}

	small7 := make([]uint64, 7)
	scatterSupportCTPureGo(small7, []uint32{0, 5, 6}, []uint64{1, 4, 8}, nil)
	if small7[0] != 1 || small7[5] != 4 || small7[6] != 8 {
		t.Fatalf("small7 direct-sweep mismatch: %v", small7)
	}

	batcherSortU32CT(nil)
	one := []uint32{99}
	batcherSortU32CT(one)
	if one[0] != 99 {
		t.Fatalf("batcherSortU32CT single-element mutated value")
	}

	dstBytes := make([]byte, 8)
	if got := copyBytesScalar(dstBytes, []byte{0xAA, 0xBB, 0xCC}); got != 3 || dstBytes[0] != 0xAA || dstBytes[2] != 0xCC {
		t.Fatalf("copyBytesScalar short-src mismatch: got=%d dst=%x", got, dstBytes)
	}

	// Odd n > 5 branch in karatsubaMulRec.
	var kDst [14]uint64
	kA := [7]uint64{3, 0, 0, 0, 0, 0, 1}
	kB := [7]uint64{2, 0, 0, 0, 0, 0, 0}
	var kWS [64]uint64
	karatsubaMulRec(kDst[:], kA[:], kB[:], 7, kWS[:])
	if kDst[0] != 6 || kDst[6] != 2 {
		t.Fatalf("karatsubaMulRec(n=7) mismatch: %x", kDst)
	}

	// polyMulModPureGo: wCount <= 16 (r == 0 and r != 0) and m > 960 (wCount = 961).
	{
		a2 := [2]uint64{1, 1}
		b2 := [2]uint64{0, 1}
		var out2 [2]uint64
		polyMulModPureGo(out2[:], a2[:], b2[:], 2, 128)
		if out2[0] != 1 || out2[1] != 1 {
			t.Fatalf("polyMulModPureGo(wCount=2, nBits=128) mismatch: %x", out2)
		}

		a3 := [3]uint64{3, 0, 1}
		b3 := [3]uint64{2, 0, 0}
		var out3 [3]uint64
		polyMulModPureGo(out3[:], a3[:], b3[:], 3, 131)
		if out3[0] != 6 || out3[2] != 2 {
			t.Fatalf("polyMulModPureGo(wCount=3, nBits=131) mismatch: %x", out3)
		}

		aLarge := make([]uint64, 961)
		bLarge := make([]uint64, 961)
		outLarge := make([]uint64, 961)
		aLarge[0], aLarge[960] = 5, 1
		bLarge[0] = 2
		polyMulModPureGo(outLarge, aLarge, bLarge, 961, 961*64-3)
		if outLarge[0] != 10 || outLarge[960] != 2 {
			t.Fatalf("polyMulModPureGo(wCount=961) mismatch: [0]=%x [960]=%x", outLarge[0], outLarge[960])
		}

		// sampleFixedWeightFromXOF with omega > 160 fallback path + invalid PublicKey.Encaps guard.
		sc := acquireKEMScratch()
		defer releaseKEMScratch(sc, nil)
		var xof shake256State
		xof.write([]byte("hqc-large-omega-test"))
		fwWords := make([]uint64, 277)
		sampleFixedWeightFromXOF(fwWords, &xof, 17669, 165, 277, sc)
		xof.wipe()

		if _, _, err := (&PublicKey{ps: ParamSet(99)}).Encaps(); err == nil {
			t.Fatal("expected error from invalid PublicKey.Encaps")
		}
	}

	// 2. White-box Tier/SetTier/AvailableTiers flag combinations (purego-visible).
	origTier := Tier()
	origP, orig2, orig512, origARM := hasPCLMUL, hasAVX2, hasAVX512, hasARM64
	defer func() {
		hasPCLMUL, hasAVX2, hasAVX512, hasARM64 = origP, orig2, orig512, origARM
		_ = SetTier(origTier)
	}()

	hasPCLMUL, hasAVX2, hasAVX512, hasARM64 = true, true, true, true
	if av := AvailableTiers(); len(av) != 5 {
		t.Fatalf("AvailableTiers all-true len = %d, want 5", len(av))
	}
	for _, tc := range []struct {
		p, a2, a512, arm bool
		req              string
		wantName         string
		wantCode         TierID
	}{
		{false, false, true, false, "auto", "avx512", TierAVX512},
		{false, true, false, false, "auto", "avx2", TierAVX2},
		{true, false, false, false, "auto", "pclmul", TierPCLMUL},
		{false, false, false, true, "auto", "arm64", TierARM64},
		{false, false, false, false, "auto", "purego", TierPureGo},
		{false, false, true, false, "avx512", "avx512", TierAVX512},
		{false, true, false, false, "avx2", "avx2", TierAVX2},
		{true, false, false, false, "pclmul", "pclmul", TierPCLMUL},
		{false, false, false, true, "arm64", "arm64", TierARM64},
	} {
		hasPCLMUL, hasAVX2, hasAVX512, hasARM64 = tc.p, tc.a2, tc.a512, tc.arm
		if err := SetTier(tc.req); err != nil {
			t.Fatalf("SetTier(%q) failed: %v", tc.req, err)
		}
		if Tier() != tc.wantName || TierCode() != tc.wantCode {
			t.Fatalf("Tier()=(%q,%v), want (%q,%v)", Tier(), TierCode(), tc.wantName, tc.wantCode)
		}
	}
	hasPCLMUL, hasAVX2, hasAVX512, hasARM64 = false, false, false, false
	for _, unsupported := range []string{"avx512", "avx2", "pclmul", "arm64"} {
		if err := SetTier(unsupported); err == nil {
			t.Fatalf("expected error for unsupported tier %q", unsupported)
		}
	}
}
