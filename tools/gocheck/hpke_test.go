package gocheck

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/binary"
	"errors"
)

// The sender side of HPKE for the suite of 1.2, with the encapsulation randomness as an
// input. crypto/hpke has no such input. This is a _test.go file because mlkemtest is only for
// known-answer tests: a sender that chooses its randomness is not safe to use.

const (
	mlkemPublicLen = 1184                           // ML-KEM-768 encapsulation key; the X25519 key follows it
	xwingLabel     = `\.//^\`                       // draft-connolly-cfrg-xwing-kem-06
	hpkeSuiteID    = "HPKE\x64\x7a\x00\x01\x00\x02" // RFC 9180, 5.1
)

// senderContext is what SetupBaseS returns (RFC 9180, 5.1). It seals one message, so there is
// no sequence number: the first nonce is baseNonce itself.
type senderContext struct {
	enc, key, baseNonce, exporterSecret []byte
}

// xwingEncapsulate is EncapsulateDerand of the X-Wing draft. The first 32 bytes of eseed are
// the ML-KEM randomness, the last 32 the ephemeral X25519 key.
func xwingEncapsulate(pkR, eseed []byte) (enc, shared []byte, err error) {
	if len(pkR) != mlkemPublicLen+32 || len(eseed) != 64 {
		return nil, nil, errors.New("wrong length of the public key or eseed")
	}
	pkM, err := mlkem.NewEncapsulationKey768(pkR[:mlkemPublicLen])
	if err != nil {
		return nil, nil, err
	}
	pkX, err := ecdh.X25519().NewPublicKey(pkR[mlkemPublicLen:])
	if err != nil {
		return nil, nil, err
	}
	ekX, err := ecdh.X25519().NewPrivateKey(eseed[32:])
	if err != nil {
		return nil, nil, err
	}
	ssM, ctM, err := mlkemtest.Encapsulate768(pkM, eseed[:32])
	if err != nil {
		return nil, nil, err
	}
	ssX, err := ekX.ECDH(pkX)
	if err != nil {
		return nil, nil, err
	}
	ctX := ekX.PublicKey().Bytes()
	ss := sha3.Sum256(concat(ssM, ssX, ctX, pkX.Bytes(), []byte(xwingLabel)))
	return concat(ctM, ctX), ss[:], nil
}

// setupBaseS is SetupBaseS with KeySchedule in base mode (RFC 9180, 5.1 and 5.1.1).
func setupBaseS(pkR, eseed, info []byte) (*senderContext, error) {
	enc, shared, err := xwingEncapsulate(pkR, eseed)
	if err != nil {
		return nil, err
	}
	pskIDHash, err := labeledExtract(nil, "psk_id_hash", nil)
	if err != nil {
		return nil, err
	}
	infoHash, err := labeledExtract(nil, "info_hash", info)
	if err != nil {
		return nil, err
	}
	schedule := concat([]byte{0x00}, pskIDHash, infoHash) // mode_base
	secret, err := labeledExtract(shared, "secret", nil)
	if err != nil {
		return nil, err
	}
	c := &senderContext{enc: enc}
	if c.key, err = labeledExpand(secret, "key", schedule, 32); err != nil {
		return nil, err
	}
	if c.baseNonce, err = labeledExpand(secret, "base_nonce", schedule, 12); err != nil {
		return nil, err
	}
	c.exporterSecret, err = labeledExpand(secret, "exp", schedule, 32)
	return c, err
}

// export is Context.Export (RFC 9180, 5.3).
func (c *senderContext) export(exporterContext string, length int) ([]byte, error) {
	return labeledExpand(c.exporterSecret, "sec", []byte(exporterContext), length)
}

// labeledExtract and labeledExpand are those of RFC 9180, section 4.
func labeledExtract(salt []byte, label string, ikm []byte) ([]byte, error) {
	return hkdf.Extract(sha256.New, concat([]byte("HPKE-v1"+hpkeSuiteID+label), ikm), salt)
}

func labeledExpand(prk []byte, label string, info []byte, length int) ([]byte, error) {
	prefix := binary.BigEndian.AppendUint16(nil, uint16(length))
	return hkdf.Expand(sha256.New, prk, string(concat(prefix, []byte("HPKE-v1"+hpkeSuiteID+label), info)), length)
}
