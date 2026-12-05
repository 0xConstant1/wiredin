package tls

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"math/big"
	"testing"
)

func TestCustomKeyExchangesAgree(t *testing.T) {
	for _, id := range []CurveID{curveX448, 0x0100, 0x0101, 0x0102} {
		ke, err := keyExchangeForCurveID(id)
		if err != nil {
			t.Fatalf("%v: %v", id, err)
		}
		priv, shares, err := ke.keyShares(rand.Reader)
		if err != nil {
			t.Fatalf("%v: %v", id, err)
		}
		serverSecret, serverShare, err := ke.serverSharedSecret(rand.Reader, shares[0].data)
		if err != nil {
			t.Fatalf("%v: %v", id, err)
		}
		clientSecret, err := ke.clientSharedSecret(priv, serverShare.data)
		if err != nil {
			t.Fatalf("%v: %v", id, err)
		}
		if !bytes.Equal(serverSecret, clientSecret) {
			t.Fatalf("%v: secrets differ", id)
		}
		if _, err := ke.clientSharedSecret(priv.ToPublic().ToPrivate(), serverShare.data); err != nil {
			t.Fatalf("%v: after ToPublic/ToPrivate: %v", id, err)
		}
	}
}

func TestFFDHEPrimesArePrime(t *testing.T) {
	for id := CurveID(0x0100); id <= 0x0104; id++ {
		p := ffdhePrime(id)
		if p == nil || !p.ProbablyPrime(8) {
			t.Fatalf("%v: bad prime", id)
		}
	}
}

func TestDHGroupExpMatchesBig(t *testing.T) {
	grp := ffdheGroup(0x0100)
	for i := 0; i < 4; i++ {
		x, err := grp.newExponent(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if bl := new(big.Int).SetBytes(x).BitLen(); bl != grp.expBits {
			t.Fatalf("exponent has %d bits, want %d", bl, grp.expBits)
		}
		base := []byte{byte(3 + i)}
		got, err := grp.exp(base, x)
		if err != nil {
			t.Fatal(err)
		}
		want := new(big.Int).Exp(new(big.Int).SetBytes(base), new(big.Int).SetBytes(x), grp.pInt)
		if !bytes.Equal(got, want.FillBytes(make([]byte, grp.size()))) {
			t.Fatal("bigmod and math/big disagree")
		}
	}
}

// TestX448RFC7748 checks X448 against RFC 7748, Sections 5.2 and 6.2.
func TestX448RFC7748(t *testing.T) {
	h := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, v := range []struct{ scalar, u, out string }{
		{"3d262fddf9ec8e88495266fea19a34d28882acef045104d0d1aae121700a779c984c24f8cdd78fbff44943eba368f54b29259a4f1c600ad3",
			"06fce640fa3487bfda5f6cf2d5263f8aad88334cbd07437f020f08f9814dc031ddbdc38c19c6da2583fa5429db94ada18aa7a7fb4ef8a086",
			"ce3e4ff95a60dc6697da1db1d85e6afbdf79b50a2412d7546d5f239fe14fbaadeb445fc66a01b0779d98223961111e21766282f73dd96b6f"},
		{"203d494428b8399352665ddca42f9de8fef600908e0d461cb021f8c538345dd77c3e4806e25f46d3315c44e0a5b4371282dd2c8d5be3095f",
			"0fbcc2f993cd56d3305b0b7d9e55d4c1a8fb5dbb52f8e9a1e9b6201b165d015894e56c4d3570bee52fe205e28a78b91cdfbde71ce8d157db",
			"884a02576239ff7a2f2f63b2db6a9ff37047ac13568e1e30fe63c4a7ad1b3ee3a5700df34321d62077e63633c575c1c954514e99da7c179d"},
		// 6.2: Alice's private key with Bob's public key.
		{"9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28dd9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b",
			"3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b43027d8b972fc3e34fb4232a13ca706dcb57aec3dae07bdc1c67bf33609",
			"07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282bb60c0b56fd2464c335543936521c24403085d59a449a5037514a879d"},
	} {
		k := new(x448Key)
		copy(k.priv[:], h(v.scalar))
		got, err := k.shared(h(v.u))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, h(v.out)) {
			t.Errorf("X448(%s...) = %x, want %s", v.scalar[:8], got, v.out)
		}
	}
	// 6.2: Alice's public key.
	alice := new(x448Key)
	copy(alice.priv[:], h("9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28dd9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b"))
	five := make([]byte, 56)
	five[0] = 5
	pub, err := alice.shared(five)
	if err != nil || !bytes.Equal(pub, h("9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c22c5d9bbc836647241d953d40c5b12da88120d53177f80e532c41fa0")) {
		t.Errorf("Alice's public key %x, %v", pub, err)
	}
	// A low-order point gives all zeros, which must be refused.
	if _, err := alice.shared(make([]byte, 56)); err == nil {
		t.Error("u = 0 accepted")
	}
}
