package pqfile

import (
	"bufio"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const magicPQF3 = "PQF3"

// EncryptStream writes src to dst in the current PQF3 format.
// PQF3 uses HKDF-SHA256 with a purpose label and authenticates the header.
func EncryptStream(ek *mlkem.EncapsulationKey768, src io.Reader, dst io.Writer) error {
	return encryptStreamV3(ek, src, dst)
}

func encryptStreamV3(ek *mlkem.EncapsulationKey768, src io.Reader, dst io.Writer) error {
	if ek == nil {
		return fmt.Errorf("missing encapsulation key")
	}
	dataKey, err := randomBytes(aesKeySize)
	if err != nil {
		return err
	}
	defer clear(dataKey)

	gcm, err := newGCM(dataKey)
	if err != nil {
		return err
	}

	sharedSecret, kemCT := ek.Encapsulate()
	defer clear(sharedSecret)
	wrapKey, err := WrapKeyV3(sharedSecret)
	if err != nil {
		return err
	}
	defer clear(wrapKey)
	wrapAAD := append([]byte(magicPQF3), kemCT...)
	wIV, wCT, wTag, err := aesGCMEncryptAAD(wrapKey, dataKey, wrapAAD)
	if err != nil {
		return err
	}

	header := buildPQF3Header(kemCT, wIV, wTag, wCT)
	headerHash := sha256.Sum256(header)

	w := bufio.NewWriter(dst)
	if _, err := w.Write(header); err != nil {
		return err
	}

	buf := make([]byte, StreamChunkSize)
	next := make([]byte, StreamChunkSize)
	cur, err := readFullish(src, buf)
	if err != nil {
		return err
	}
	var counter uint64
	var n4 [4]byte
	for {
		nxt, err := readFullish(src, next)
		if err != nil {
			return err
		}
		last := nxt == 0
		sealed := gcm.Seal(nil, chunkNonce(counter), buf[:cur], chunkAADV3(headerHash[:], counter, last))
		flag := byte(0)
		if last {
			flag = 1
		}
		if err := w.WriteByte(flag); err != nil {
			return err
		}
		binary.BigEndian.PutUint32(n4[:], uint32(len(sealed)))
		if _, err := w.Write(n4[:]); err != nil {
			return err
		}
		if _, err := w.Write(sealed); err != nil {
			return err
		}
		if last {
			return w.Flush()
		}
		buf, next = next, buf
		cur = nxt
		counter++
	}
}

func buildPQF3Header(kemCT, wIV, wTag, wCT []byte) []byte {
	out := make([]byte, 0, 4+4+len(kemCT)+4+gcmIVSize+gcmTagSize+len(wCT)+4)
	out = append(out, magicPQF3...)
	out = appendU32(out, uint32(len(kemCT)))
	out = append(out, kemCT...)
	out = appendU32(out, uint32(len(wCT)))
	out = append(out, wIV...)
	out = append(out, wTag...)
	out = append(out, wCT...)
	out = appendU32(out, StreamChunkSize)
	return out
}

// DecryptStream reads a PQF3 stream from src and writes plaintext to dst.
func DecryptStream(dk *mlkem.DecapsulationKey768, src io.Reader, dst io.Writer) error {
	return decryptStreamV3(dk, src, dst)
}

func decryptStreamV3(dk *mlkem.DecapsulationKey768, src io.Reader, dst io.Writer) error {
	if dk == nil {
		return fmt.Errorf("missing decapsulation key")
	}
	r := bufio.NewReader(src)
	header, kemCT, wIV, wTag, wCT, chunkSize, err := readPQF3Header(r)
	if err != nil {
		return err
	}
	sharedSecret, err := dk.Decapsulate(kemCT)
	if err != nil {
		return err
	}
	defer clear(sharedSecret)
	wrapKey, err := WrapKeyV3(sharedSecret)
	if err != nil {
		return err
	}
	defer clear(wrapKey)
	wrapAAD := append([]byte(magicPQF3), kemCT...)
	dataKey, err := aesGCMDecryptAAD(wrapKey, wIV, wTag, wCT, wrapAAD)
	if err != nil {
		return errors.New("authentication failed (wrong keypair or tampered data)")
	}
	defer clear(dataKey)
	gcm, err := newGCM(dataKey)
	if err != nil {
		return err
	}
	headerHash := sha256.Sum256(header)

	w := bufio.NewWriter(dst)
	var counter uint64
	var n4 [4]byte
	for {
		flag, err := r.ReadByte()
		if err != nil {
			return errors.New("truncated PQF3 file (missing final chunk)")
		}
		if flag > 1 {
			return errors.New("invalid PQF3 chunk flag")
		}
		if err := readFull(r, n4[:]); err != nil {
			return errors.New("truncated PQF3 file")
		}
		ctLen := int(binary.BigEndian.Uint32(n4[:]))
		if ctLen < gcmTagSize || ctLen > chunkSize+gcmTagSize {
			return errors.New("invalid PQF3 chunk length")
		}
		sealed := make([]byte, ctLen)
		if err := readFull(r, sealed); err != nil {
			return errors.New("truncated PQF3 file")
		}
		last := flag == 1
		plain, err := gcm.Open(nil, chunkNonce(counter), sealed, chunkAADV3(headerHash[:], counter, last))
		if err != nil {
			return fmt.Errorf("authentication failed at chunk %d (wrong keypair or tampered data)", counter)
		}
		if _, err := w.Write(plain); err != nil {
			return err
		}
		if last {
			if _, err := r.ReadByte(); err != io.EOF {
				return errors.New("trailing data after final PQF3 chunk")
			}
			return w.Flush()
		}
		counter++
	}
}

func readPQF3Header(r *bufio.Reader) (header, kemCT, wIV, wTag, wCT []byte, chunkSize int, err error) {
	var magic [4]byte
	if err := readFull(r, magic[:]); err != nil || string(magic[:]) != magicPQF3 {
		return nil, nil, nil, nil, nil, 0, errors.New("not a PQF3 file")
	}
	var n4 [4]byte
	if err := readFull(r, n4[:]); err != nil {
		return nil, nil, nil, nil, nil, 0, errors.New("truncated PQF3 file")
	}
	kemLen := int(binary.BigEndian.Uint32(n4[:]))
	if kemLen <= 0 || kemLen > 65536 {
		return nil, nil, nil, nil, nil, 0, errors.New("invalid PQF3 header")
	}
	kemCT = make([]byte, kemLen)
	if err := readFull(r, kemCT); err != nil {
		return nil, nil, nil, nil, nil, 0, errors.New("truncated PQF3 file")
	}
	if err := readFull(r, n4[:]); err != nil {
		return nil, nil, nil, nil, nil, 0, errors.New("truncated PQF3 file")
	}
	wrapLen := int(binary.BigEndian.Uint32(n4[:]))
	if wrapLen <= 0 || wrapLen > 65536 {
		return nil, nil, nil, nil, nil, 0, errors.New("invalid PQF3 header")
	}
	wIV = make([]byte, gcmIVSize)
	wTag = make([]byte, gcmTagSize)
	wCT = make([]byte, wrapLen)
	if readFull(r, wIV) != nil || readFull(r, wTag) != nil || readFull(r, wCT) != nil {
		return nil, nil, nil, nil, nil, 0, errors.New("truncated PQF3 file")
	}
	if err := readFull(r, n4[:]); err != nil {
		return nil, nil, nil, nil, nil, 0, errors.New("truncated PQF3 file")
	}
	chunkSize = int(binary.BigEndian.Uint32(n4[:]))
	if chunkSize <= 0 || chunkSize > maxChunkSize {
		return nil, nil, nil, nil, nil, 0, errors.New("invalid PQF3 chunk size")
	}
	header = buildPQF3Header(kemCT, wIV, wTag, wCT)
	// Preserve the on-disk chunk size in the authenticated header.
	binary.BigEndian.PutUint32(header[len(header)-4:], uint32(chunkSize))
	return header, kemCT, wIV, wTag, wCT, chunkSize, nil
}

func chunkAADV3(headerHash []byte, counter uint64, last bool) []byte {
	a := make([]byte, 0, len(headerHash)+9)
	a = append(a, headerHash...)
	var c [8]byte
	binary.BigEndian.PutUint64(c[:], counter)
	a = append(a, c[:]...)
	if last {
		a = append(a, 1)
	} else {
		a = append(a, 0)
	}
	return a
}

// EncryptStreamPQF2 writes the legacy PQF2 format. New files use PQF3.
func EncryptStreamPQF2(ek *mlkem.EncapsulationKey768, src io.Reader, dst io.Writer) error {
	return encryptStreamPQF2(ek, src, dst)
}
