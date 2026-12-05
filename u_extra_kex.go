package tls

// [uTLS] X448 (RFC 7748) and the RFC 7919 ffdhe groups.

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"sync"

	"filippo.io/bigmod"
	"github.com/cloudflare/circl/dh/x448"
)

const curveX448 CurveID = 0x001e

func isFFDHEGroup(id CurveID) bool { return id >= 0x0100 && id <= 0x0104 }

type customKeyShare interface {
	group() CurveID
	public() []byte
	shared(peer []byte) ([]byte, error)
}

type customKeyExchange struct{ id CurveID }

func newCustomKeyShare(rnd io.Reader, id CurveID) (customKeyShare, error) {
	switch {
	case id == curveX448:
		return newX448Key(rnd)
	case isFFDHEGroup(id):
		return newFFDHEKey(rnd, id)
	}
	return nil, errors.New("tls: unsupported key exchange")
}

func (ke *customKeyExchange) keyShares(rnd io.Reader) (*keySharePrivateKeys, []keyShare, error) {
	k, err := newCustomKeyShare(rnd, ke.id)
	if err != nil {
		return nil, nil, err
	}
	return &keySharePrivateKeys{custom: []customKeyShare{k}}, []keyShare{{ke.id, k.public()}}, nil
}

func (ke *customKeyExchange) serverSharedSecret(rnd io.Reader, clientKeyShare []byte) ([]byte, keyShare, error) {
	k, err := newCustomKeyShare(rnd, ke.id)
	if err != nil {
		return nil, keyShare{}, err
	}
	s, err := k.shared(clientKeyShare)
	if err != nil {
		return nil, keyShare{}, err
	}
	return s, keyShare{ke.id, k.public()}, nil
}

func (ke *customKeyExchange) clientSharedSecret(priv *keySharePrivateKeys, serverKeyShare []byte) ([]byte, error) {
	for _, k := range priv.custom {
		if k.group() == ke.id {
			return k.shared(serverKeyShare)
		}
	}
	return nil, errMissingKeySharePrivateKey
}

type x448Key struct{ priv, pub x448.Key }

func newX448Key(rnd io.Reader) (*x448Key, error) {
	k := new(x448Key)
	if _, err := io.ReadFull(rnd, k.priv[:]); err != nil {
		return nil, err
	}
	x448.KeyGen(&k.pub, &k.priv)
	return k, nil
}

func (k *x448Key) group() CurveID { return curveX448 }
func (k *x448Key) public() []byte { return append([]byte(nil), k.pub[:]...) }
func (k *x448Key) shared(peer []byte) ([]byte, error) {
	var p, s x448.Key
	if len(peer) != x448.Size {
		return nil, errors.New("tls: bad X448 public key")
	}
	copy(p[:], peer)
	if !x448.Shared(&s, &k.priv, &p) {
		return nil, errors.New("tls: X448 shared secret is zero")
	}
	return s[:], nil
}

// dhGroup is a finite-field DH group. Exponentiation is constant time.
type dhGroup struct {
	p       *bigmod.Modulus
	pInt    *big.Int
	g       []byte
	expBits int // private exponent length
}

func newDHGroup(p, g []byte, expBits int) (*dhGroup, error) {
	pInt := new(big.Int).SetBytes(p)
	if pInt.Bit(0) == 0 || pInt.BitLen() < 512 {
		return nil, errors.New("tls: bad DH prime")
	}
	m, err := bigmod.NewModulus(p)
	if err != nil {
		return nil, err
	}
	if expBits <= 0 || expBits >= pInt.BitLen() {
		expBits = pInt.BitLen() - 1
	}
	grp := &dhGroup{p: m, pInt: pInt, g: g, expBits: expBits}
	if err := grp.checkElement(g); err != nil {
		return nil, errors.New("tls: bad DH generator")
	}
	return grp, nil
}

func (grp *dhGroup) size() int { return grp.p.Size() }

// checkElement rejects 0, 1, p-1 and anything >= p.
func (grp *dhGroup) checkElement(y []byte) error {
	v := new(big.Int).SetBytes(y)
	pMinus1 := new(big.Int).Sub(grp.pInt, big.NewInt(1))
	if v.Cmp(big.NewInt(1)) <= 0 || v.Cmp(pMinus1) >= 0 {
		return errors.New("tls: bad DH public value")
	}
	return nil
}

// newExponent returns a random exponent of exactly expBits bits.
func (grp *dhGroup) newExponent(rnd io.Reader) ([]byte, error) {
	if rnd == nil {
		rnd = rand.Reader
	}
	x := make([]byte, (grp.expBits+7)/8)
	if _, err := io.ReadFull(rnd, x); err != nil {
		return nil, err
	}
	top := uint(grp.expBits-1) % 8
	x[0] &= byte(1<<(top+1)) - 1
	x[0] |= 1 << top
	return x, nil
}

// exp returns base^x mod p, zero-extended to the length of p.
func (grp *dhGroup) exp(base, x []byte) ([]byte, error) {
	b, err := bigmod.NewNat().SetBytes(base, grp.p)
	if err != nil {
		return nil, err
	}
	return bigmod.NewNat().Exp(b, x, grp.p).Bytes(grp.p), nil
}

type dhKey struct {
	grp *dhGroup
	x   []byte
	pub []byte
}

func (grp *dhGroup) generateKey(rnd io.Reader) (*dhKey, error) {
	x, err := grp.newExponent(rnd)
	if err != nil {
		return nil, err
	}
	pub, err := grp.exp(grp.g, x)
	if err != nil {
		return nil, err
	}
	return &dhKey{grp: grp, x: x, pub: pub}, nil
}

// shared returns peer^x mod p, zero-extended to the length of p.
func (k *dhKey) shared(peer []byte) ([]byte, error) {
	if err := k.grp.checkElement(peer); err != nil {
		return nil, err
	}
	return k.grp.exp(peer, k.x)
}

var (
	ffdheOnce   sync.Once
	ffdheGroups map[CurveID]*dhGroup
)

// Private exponent lengths from RFC 7919, Appendix A, as OpenSSL uses them.
var ffdheExponentBits = map[CurveID]int{0x0100: 225, 0x0101: 275, 0x0102: 325, 0x0103: 375, 0x0104: 400}

func ffdheGroup(id CurveID) *dhGroup {
	ffdheOnce.Do(func() {
		ffdheGroups = make(map[CurveID]*dhGroup)
		for g, h := range ffdhePrimesHex {
			p, err := hex.DecodeString(h)
			if err != nil {
				panic(err)
			}
			grp, err := newDHGroup(p, []byte{2}, ffdheExponentBits[g])
			if err != nil {
				panic(err)
			}
			ffdheGroups[g] = grp
		}
	})
	return ffdheGroups[id]
}

func ffdhePrime(id CurveID) *big.Int {
	if grp := ffdheGroup(id); grp != nil {
		return grp.pInt
	}
	return nil
}

type ffdheKey struct {
	id CurveID
	*dhKey
}

func newFFDHEKey(rnd io.Reader, id CurveID) (*ffdheKey, error) {
	grp := ffdheGroup(id)
	if grp == nil {
		return nil, errors.New("tls: unknown ffdhe group")
	}
	k, err := grp.generateKey(rnd)
	if err != nil {
		return nil, err
	}
	return &ffdheKey{id: id, dhKey: k}, nil
}

func (k *ffdheKey) group() CurveID { return k.id }
func (k *ffdheKey) public() []byte { return append([]byte(nil), k.pub...) }
func (k *ffdheKey) shared(peer []byte) ([]byte, error) {
	if len(peer) != k.grp.size() {
		return nil, errors.New("tls: bad ffdhe key share length")
	}
	return k.dhKey.shared(peer)
}

// x448ClientKeyExchange returns the TLS 1.2 premaster secret and our public key.
func x448ClientKeyExchange(rnd io.Reader, serverPublic []byte) (preMaster, ours []byte, err error) {
	k, err := newX448Key(rnd)
	if err != nil {
		return nil, nil, err
	}
	s, err := k.shared(serverPublic)
	if err != nil {
		return nil, nil, err
	}
	return s, k.public(), nil
}
