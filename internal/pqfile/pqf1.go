package pqfile

import (
	"crypto/mlkem"
	"encoding/binary"
	"fmt"
)

const magicPQF1 = "PQF1"

// EncryptPQF1 wraps plaintext in the legacy PQF1 envelope: one AES-256-GCM
// message under a fresh data key, with that data key wrapped by ML-KEM-768.
// New files are written as PQF3; this encoder exists so tests can still
// produce PQF1 inputs for the compatibility path.
func EncryptPQF1(ek *mlkem.EncapsulationKey768, plaintext []byte) ([]byte, error) {
	if ek == nil {
		return nil, fmt.Errorf("missing encapsulation key")
	}
	dataKey, err := randomBytes(aesKeySize)
	if err != nil {
		return nil, err
	}
	defer clear(dataKey)

	iv, ct, tag, err := aesGCMEncrypt(dataKey, plaintext)
	if err != nil {
		return nil, err
	}

	sharedSecret, kemCT := ek.Encapsulate()
	defer clear(sharedSecret)
	wIV, wCT, wTag, err := aesGCMEncrypt(WrapKey(sharedSecret), dataKey)
	if err != nil {
		return nil, err
	}

	out := make([]byte, 0, 4+4+len(kemCT)+4+gcmIVSize+gcmTagSize+len(wCT)+gcmIVSize+gcmTagSize+len(ct))
	out = append(out, magicPQF1...)
	out = appendU32(out, uint32(len(kemCT)))
	out = append(out, kemCT...)
	out = appendU32(out, uint32(len(wCT)))
	out = append(out, wIV...)
	out = append(out, wTag...)
	out = append(out, wCT...)
	out = append(out, iv...)
	out = append(out, tag...)
	out = append(out, ct...)
	return out, nil
}

// DecryptPQF1 unwraps a PQF1 envelope. Authentication failure means a wrong
// key or tampered data.
func DecryptPQF1(dk *mlkem.DecapsulationKey768, buf []byte) ([]byte, error) {
	if dk == nil {
		return nil, fmt.Errorf("missing decapsulation key")
	}
	if len(buf) < 4 || string(buf[:4]) != magicPQF1 {
		return nil, fmt.Errorf("not a PQF1 file")
	}
	off := 4
	kemCT, off, err := readLenPrefixed(buf, off, 65536)
	if err != nil {
		return nil, fmt.Errorf("truncated PQF1 file")
	}
	if off+4+gcmIVSize+gcmTagSize > len(buf) {
		return nil, fmt.Errorf("truncated PQF1 file")
	}
	wrapLen := int(binary.BigEndian.Uint32(buf[off:]))
	off += 4
	if wrapLen <= 0 || wrapLen > 65536 || off+gcmIVSize+gcmTagSize+wrapLen > len(buf) {
		return nil, fmt.Errorf("truncated PQF1 file")
	}
	wIV := buf[off : off+gcmIVSize]
	off += gcmIVSize
	wTag := buf[off : off+gcmTagSize]
	off += gcmTagSize
	wCT := buf[off : off+wrapLen]
	off += wrapLen
	if off+gcmIVSize+gcmTagSize > len(buf) {
		return nil, fmt.Errorf("truncated PQF1 file")
	}
	fIV := buf[off : off+gcmIVSize]
	off += gcmIVSize
	fTag := buf[off : off+gcmTagSize]
	off += gcmTagSize
	fCT := buf[off:]

	sharedSecret, err := dk.Decapsulate(kemCT)
	if err != nil {
		return nil, err
	}
	defer clear(sharedSecret)
	dataKey, err := aesGCMDecrypt(WrapKey(sharedSecret), wIV, wTag, wCT)
	if err != nil {
		return nil, fmt.Errorf("authentication failed (wrong keypair or tampered data)")
	}
	defer clear(dataKey)
	plain, err := aesGCMDecrypt(dataKey, fIV, fTag, fCT)
	if err != nil {
		return nil, fmt.Errorf("authentication failed (wrong keypair or tampered data)")
	}
	return plain, nil
}

func appendU32(dst []byte, n uint32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], n)
	return append(dst, b[:]...)
}

func readLenPrefixed(buf []byte, off, max int) ([]byte, int, error) {
	if off+4 > len(buf) {
		return nil, off, fmt.Errorf("truncated")
	}
	n := int(binary.BigEndian.Uint32(buf[off:]))
	off += 4
	if n < 0 || n > max || off+n > len(buf) {
		return nil, off, fmt.Errorf("truncated")
	}
	return buf[off : off+n], off + n, nil
}
