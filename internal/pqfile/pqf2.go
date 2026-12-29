package pqfile

import (
	"bufio"
	"crypto/mlkem"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	magicPQF2 = "PQF2"
	// StreamChunkSize is the PQF2 plaintext chunk size (1 MiB).
	StreamChunkSize = 1 << 20
	maxChunkSize    = 64 << 20
)

// EncryptStream writes src to dst in the PQF2 streaming format.
// Memory use stays constant because the payload is sealed in 1 MiB chunks.
func EncryptStream(ek *mlkem.EncapsulationKey768, src io.Reader, dst io.Writer) error {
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
	wIV, wCT, wTag, err := aesGCMEncrypt(WrapKey(sharedSecret), dataKey)
	if err != nil {
		return err
	}

	w := bufio.NewWriter(dst)
	if err := writePQF2Header(w, kemCT, wIV, wTag, wCT); err != nil {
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
		sealed := gcm.Seal(nil, chunkNonce(counter), buf[:cur], chunkAAD(counter, last))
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

func writePQF2Header(w *bufio.Writer, kemCT, wIV, wTag, wCT []byte) error {
	if _, err := w.WriteString(magicPQF2); err != nil {
		return err
	}
	var n4 [4]byte
	binary.BigEndian.PutUint32(n4[:], uint32(len(kemCT)))
	if _, err := w.Write(n4[:]); err != nil {
		return err
	}
	if _, err := w.Write(kemCT); err != nil {
		return err
	}
	binary.BigEndian.PutUint32(n4[:], uint32(len(wCT)))
	if _, err := w.Write(n4[:]); err != nil {
		return err
	}
	if _, err := w.Write(wIV); err != nil {
		return err
	}
	if _, err := w.Write(wTag); err != nil {
		return err
	}
	if _, err := w.Write(wCT); err != nil {
		return err
	}
	binary.BigEndian.PutUint32(n4[:], StreamChunkSize)
	_, err := w.Write(n4[:])
	return err
}

// DecryptStream reads a PQF2 stream from src and writes plaintext to dst.
// Callers should write to a temp file and move it into place only after
// DecryptStream returns nil, so a failed authentication never leaves
// partial plaintext at the destination.
func DecryptStream(dk *mlkem.DecapsulationKey768, src io.Reader, dst io.Writer) error {
	if dk == nil {
		return fmt.Errorf("missing decapsulation key")
	}
	r := bufio.NewReader(src)
	var magic [4]byte
	if err := readFull(r, magic[:]); err != nil || string(magic[:]) != magicPQF2 {
		return errors.New("not a PQF2 file")
	}
	var n4 [4]byte
	if err := readFull(r, n4[:]); err != nil {
		return errors.New("truncated PQF2 file")
	}
	kemLen := int(binary.BigEndian.Uint32(n4[:]))
	if kemLen <= 0 || kemLen > 65536 {
		return errors.New("invalid PQF2 header")
	}
	kemCT := make([]byte, kemLen)
	if err := readFull(r, kemCT); err != nil {
		return errors.New("truncated PQF2 file")
	}
	if err := readFull(r, n4[:]); err != nil {
		return errors.New("truncated PQF2 file")
	}
	wrapLen := int(binary.BigEndian.Uint32(n4[:]))
	if wrapLen <= 0 || wrapLen > 65536 {
		return errors.New("invalid PQF2 header")
	}
	wIV := make([]byte, gcmIVSize)
	wTag := make([]byte, gcmTagSize)
	wCT := make([]byte, wrapLen)
	if readFull(r, wIV) != nil || readFull(r, wTag) != nil || readFull(r, wCT) != nil {
		return errors.New("truncated PQF2 file")
	}

	sharedSecret, err := dk.Decapsulate(kemCT)
	if err != nil {
		return err
	}
	defer clear(sharedSecret)
	dataKey, err := aesGCMDecrypt(WrapKey(sharedSecret), wIV, wTag, wCT)
	if err != nil {
		return errors.New("authentication failed (wrong keypair or tampered data)")
	}
	defer clear(dataKey)
	gcm, err := newGCM(dataKey)
	if err != nil {
		return err
	}
	if err := readFull(r, n4[:]); err != nil {
		return errors.New("truncated PQF2 file")
	}
	chunkSize := int(binary.BigEndian.Uint32(n4[:]))
	if chunkSize <= 0 || chunkSize > maxChunkSize {
		return errors.New("invalid PQF2 chunk size")
	}

	w := bufio.NewWriter(dst)
	var counter uint64
	for {
		flag, err := r.ReadByte()
		if err != nil {
			return errors.New("truncated PQF2 file (missing final chunk)")
		}
		if flag > 1 {
			return errors.New("invalid PQF2 chunk flag")
		}
		if err := readFull(r, n4[:]); err != nil {
			return errors.New("truncated PQF2 file")
		}
		ctLen := int(binary.BigEndian.Uint32(n4[:]))
		if ctLen < gcmTagSize || ctLen > chunkSize+gcmTagSize {
			return errors.New("invalid PQF2 chunk length")
		}
		sealed := make([]byte, ctLen)
		if err := readFull(r, sealed); err != nil {
			return errors.New("truncated PQF2 file")
		}
		last := flag == 1
		plain, err := gcm.Open(nil, chunkNonce(counter), sealed, chunkAAD(counter, last))
		if err != nil {
			return fmt.Errorf("authentication failed at chunk %d (wrong keypair or tampered data)", counter)
		}
		if _, err := w.Write(plain); err != nil {
			return err
		}
		if last {
			if _, err := r.ReadByte(); err != io.EOF {
				return errors.New("trailing data after final PQF2 chunk")
			}
			return w.Flush()
		}
		counter++
	}
}

func chunkNonce(counter uint64) []byte {
	n := make([]byte, gcmIVSize)
	binary.BigEndian.PutUint64(n[4:], counter)
	return n
}

func chunkAAD(counter uint64, last bool) []byte {
	a := make([]byte, 13)
	copy(a, magicPQF2)
	binary.BigEndian.PutUint64(a[4:12], counter)
	if last {
		a[12] = 1
	}
	return a
}

func readFullish(r io.Reader, b []byte) (int, error) {
	n, err := io.ReadFull(r, b)
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		return n, nil
	}
	return n, err
}

func readFull(r io.Reader, b []byte) error {
	_, err := io.ReadFull(r, b)
	return err
}
