package gocheck

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
)

const (
	responseLabel    = "envelopeq response" // the exporter context of 1.4.2
	responseNonceLen = 32                   // L of 1.4.2
)

// sealedResponse is a response envelope with the values it was made from (1.4.2, 1.4.3).
type sealedResponse struct {
	aeadKey, aeadNonce, aad, body []byte
}

// sealResponse encrypts a response with the secret that the request's HPKE context exports.
func sealResponse(secret, enc, nonce []byte, status uint16, contentType string, plaintext []byte) (r sealedResponse, err error) {
	prk, err := hkdf.Extract(sha256.New, secret, concat(enc, nonce))
	if err != nil {
		return r, err
	}
	if r.aeadKey, err = hkdf.Expand(sha256.New, prk, "key", 32); err != nil {
		return r, err
	}
	if r.aeadNonce, err = hkdf.Expand(sha256.New, prk, "nonce", 12); err != nil {
		return r, err
	}
	r.aad = concat(binary.BigEndian.AppendUint16(nil, status), lp(contentType))
	ct, err := aesGCMSeal(r.aeadKey, r.aeadNonce, r.aad, plaintext)
	r.body = concat(nonce, ct)
	return r, err
}
