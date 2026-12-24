// Package gocheck is an independent implementation of the EnvelopeQ format that checks the
// test vectors. It is a test tool, not the Go binding: see README.md.
package gocheck

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
)

const (
	keyIDLen  = 16
	headerLen = 1 + keyIDLen + 6 // hdr of 1.3.1
	encLen    = 1120             // Nenc of X-Wing
)

// suite is the only suite of format version 1 (1.2): kem_id, kdf_id and aead_id.
var suite = []byte{0x64, 0x7a, 0x00, 0x01, 0x00, 0x02}

func concat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

// lp is x with a 2-byte length prefix (1.1).
func lp(x string) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(x))), x...)
}

// keyID derives the ID of a server key in a service (2.2).
func keyID(service string, publicKey []byte) []byte {
	sum := sha256.Sum256(concat([]byte("envelopeq key\x00"), lp(service), suite, publicKey))
	return sum[:keyIDLen]
}

// requestHeader is hdr of 1.3.1, for format version 1.
func requestHeader(keyID []byte) []byte { return concat([]byte{0x01}, keyID, suite) }

// requestInfo binds the envelope header into the HPKE key schedule (1.3.3).
func requestInfo(hdr []byte) []byte { return concat([]byte("envelopeq request\x00"), hdr) }

// requestAAD binds the HTTP message to the ciphertext (1.3.3).
func requestAAD(method, target, contentType string) []byte {
	return concat(lp(method), lp(target), lp(contentType))
}

// aesGCMSeal is the AEAD of the suite (1.2). The tag is at the end.
func aesGCMSeal(key, nonce, aad, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return aead.Seal(nil, nonce, plaintext, aad), nil
}
