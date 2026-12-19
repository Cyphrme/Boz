package boz

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"

	"github.com/cyphrme/coz"
)

// DefaultMaxChunkSize is the largest stream chunk a [StreamReader] accepts
// unless [StreamReader.MaxChunkSize] is set. The cap keeps a hostile stream
// from making the reader allocate unbounded memory for one chunk.
const DefaultMaxChunkSize = 16 << 20

// StreamWriter writes a [KindStream] Boz message in one pass. It writes the
// header and `alg` prefix when created, writes content as chunks, hashes the
// content as it goes, and writes the terminator and the coz trailer on
// [StreamWriter.Close]. Memory use is bounded by the chunk size.
type StreamWriter struct {
	w      io.Writer
	h      hash.Hash
	alg    coz.SEAlg
	max    int
	err    error
	closed bool
}

// NewStreamWriter writes the [KindStream] header and the `alg` prefix for
// [coz.Key.Alg] of key to w, and returns a writer for the content. Chunks are
// at most [DefaultMaxChunkSize] bytes.
func NewStreamWriter(w io.Writer, key *coz.Key) (*StreamWriter, error) {
	if key == nil || key.Alg == "" {
		return nil, errors.New("boz: key alg must be set")
	}
	name := string(key.Alg)
	for i := 0; i < len(name); i++ {
		if name[i] > 0x7f {
			return nil, fmt.Errorf("%w: alg name is not ASCII", ErrAlg)
		}
	}
	h, err := contentHash("", key.Alg)
	if err != nil {
		return nil, err
	}
	b := appendHeader(nil, KindStream)
	b = appendField(b, []byte(name))
	if _, err := w.Write(b); err != nil {
		return nil, err
	}
	return &StreamWriter{w: w, h: h, alg: key.Alg, max: DefaultMaxChunkSize}, nil
}

// Write writes p as one or more chunks and adds it to the content digest.
func (sw *StreamWriter) Write(p []byte) (int, error) {
	if sw.closed {
		return 0, errors.New("boz: stream writer closed")
	}
	if sw.err != nil {
		return 0, sw.err
	}
	n := 0
	for len(p) > 0 {
		c := p
		if len(c) > sw.max {
			c = c[:sw.max]
		}
		// Performance: write the length and the chunk separately, so a chunk
		// of up to 16 MiB is not copied just to prepend its 4 length bytes.
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], uint32(len(c)))
		if _, err := sw.w.Write(hdr[:]); err != nil {
			sw.err = err
			return n, err
		}
		wn, err := sw.w.Write(c)
		if err == nil && wn != len(c) {
			err = io.ErrShortWrite
		}
		if err != nil {
			// Count only the chunk bytes that reached the writer.
			sw.h.Write(c[:wn])
			sw.err = err
			return n + wn, err
		}
		sw.h.Write(c)
		n += len(c)
		p = p[len(c):]
	}
	return n, nil
}

// Digest returns the digest of the content written so far.
func (sw *StreamWriter) Digest() coz.B64 {
	return sw.h.Sum(nil)
}

// Close sets `dig` in pay to the digest of the written content, signs pay with
// key, and writes the zero terminator and the coz trailer. It returns the coz,
// which is identical to the coz [SignContent] makes for the same pay and
// content. Close does not close the underlying writer.
func (sw *StreamWriter) Close(key *coz.Key, pay *coz.Pay) (*coz.Coz, error) {
	if sw.closed {
		return nil, errors.New("boz: stream writer closed")
	}
	sw.closed = true
	if sw.err != nil {
		return nil, sw.err
	}
	if key == nil || pay == nil {
		return nil, errors.New("boz: nil key or pay")
	}
	if key.Alg != sw.alg {
		return nil, fmt.Errorf("%w: key.alg %q, stream alg %q", ErrAlg, key.Alg, sw.alg)
	}
	if err := setDig(pay, string(b64(sw.Digest()))); err != nil {
		return nil, err
	}
	cz, err := key.SignPayRaw(pay)
	if err != nil {
		return nil, err
	}
	b, err := appendCoz([]byte{0, 0, 0, 0}, cz)
	if err != nil {
		return nil, err
	}
	_, err = sw.w.Write(b)
	return cz, err
}

// StreamReader reads a [KindStream] Boz message in one pass. Read returns the
// content chunks and hashes them as they pass. Bytes returned by Read are not
// authenticated: the caller MUST NOT trust them until [StreamReader.Verify]
// succeeds, which happens only after the content, the trailer, and the end of
// the message have been read.
type StreamReader struct {
	r    *bufio.Reader
	h    hash.Hash
	alg  string
	left int // Bytes left in the current chunk.
	cz   *coz.Coz
	err  error
	done bool // Trailer read.

	// MaxChunkSize is the largest chunk Read accepts. Zero means
	// [DefaultMaxChunkSize]. Set it before the first Read.
	MaxChunkSize int
}

// NewStreamReader reads and checks the [KindStream] header and `alg` prefix
// from r, and prepares the content hash for that `alg`.
func NewStreamReader(r io.Reader) (*StreamReader, error) {
	br := bufio.NewReader(r)
	k, err := ReadHeader(br)
	if err != nil {
		return nil, err
	}
	if k != KindStream {
		return nil, fmt.Errorf("%w: got %v, want %v", ErrKind, k, KindStream)
	}
	name, err := readField(br, 64)
	if err != nil {
		return nil, err
	}
	for _, c := range name {
		if c > 0x7f {
			return nil, fmt.Errorf("%w: alg name is not ASCII", ErrAlg)
		}
	}
	alg := coz.SEAlg(name)
	alg.Parse(string(name))
	if string(alg) != string(name) || alg == "" {
		return nil, fmt.Errorf("%w: unknown alg %q", ErrAlg, name)
	}
	h, err := contentHash("", alg)
	if err != nil {
		return nil, err
	}
	return &StreamReader{r: br, h: h, alg: string(name)}, nil
}

// readField reads a 4-byte length, rejecting lengths above max, then that many
// bytes.
func readField(r io.Reader, max uint32) ([]byte, error) {
	var l [4]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return nil, ErrTruncated
	}
	n := binary.BigEndian.Uint32(l[:])
	if n > max {
		return nil, fmt.Errorf("%w: %d > %d", ErrChunkSize, n, max)
	}
	// Grow the buffer as bytes arrive, so a huge declared length on a short
	// stream cannot force a huge allocation.
	var b bytes.Buffer
	if _, err := io.CopyN(&b, r, int64(n)); err != nil {
		return nil, ErrTruncated
	}
	return b.Bytes(), nil
}

// Alg returns the `alg` name from the stream prefix.
func (sr *StreamReader) Alg() string {
	return sr.alg
}

// Read reads content into p. It returns io.EOF after the zero terminator,
// having read the coz trailer. Content returned before Verify succeeds is not
// authenticated.
func (sr *StreamReader) Read(p []byte) (int, error) {
	if sr.err != nil {
		return 0, sr.err
	}
	if sr.done {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	for sr.left == 0 {
		var l [4]byte
		if _, err := io.ReadFull(sr.r, l[:]); err != nil {
			sr.err = ErrTruncated
			return 0, sr.err
		}
		n := binary.BigEndian.Uint32(l[:])
		if n == 0 {
			sr.err = sr.readTrailer()
			if sr.err != nil {
				return 0, sr.err
			}
			return 0, io.EOF
		}
		if uint64(n) > uint64(sr.maxChunk()) {
			sr.err = fmt.Errorf("%w: %d > %d", ErrChunkSize, n, sr.maxChunk())
			return 0, sr.err
		}
		sr.left = int(n)
	}
	if len(p) > sr.left {
		p = p[:sr.left]
	}
	n, err := io.ReadFull(sr.r, p)
	sr.left -= n
	sr.h.Write(p[:n])
	if err != nil {
		sr.err = ErrTruncated
		if n == 0 {
			return 0, sr.err
		}
		return n, nil
	}
	return n, nil
}

// readTrailer reads the coz trailer after the terminator and checks that no
// bytes follow it. Trailer `pay` and `sig` are capped at the chunk size
// limit, so a hostile stream cannot make the reader allocate unbounded
// memory after the terminator.
func (sr *StreamReader) readTrailer() error {
	pay, err := readField(sr.r, uint32(sr.maxChunk()))
	if err != nil {
		return err
	}
	sig, err := readField(sr.r, uint32(sr.maxChunk()))
	if err != nil {
		return err
	}
	if err := checkPay(pay); err != nil {
		return err
	}
	if len(sig) == 0 {
		return fmt.Errorf("%w: empty sig", ErrLength)
	}
	if _, err := sr.r.ReadByte(); err == nil {
		return ErrTrailing
	} else if err != io.EOF {
		return err
	}
	sr.cz = &coz.Coz{Pay: pay, Sig: sig}
	sr.done = true
	return nil
}

// Verify reads any remaining content, then checks that key signed the trailer
// coz, that `pay.alg` matches the stream `alg`, and that the content digest
// matches `pay.dig`. It returns the verified coz. On success, all content
// returned by Read is authenticated.
func (sr *StreamReader) Verify(key *coz.Key) (*coz.Coz, error) {
	if key == nil {
		return nil, errors.New("boz: nil key")
	}
	if _, err := io.Copy(io.Discard, sr); err != nil {
		return nil, err
	}
	if sr.err != nil {
		return nil, sr.err
	}
	if !sr.done {
		return nil, ErrUnverified
	}
	if ok, err := key.VerifyCoz(sr.cz); err != nil || !ok {
		if err == nil {
			err = errors.New("boz: signature verification failed")
		}
		return nil, err
	}
	dig, digAlg, payAlg, err := payDig(sr.cz.Pay)
	if err != nil {
		return nil, err
	}
	if payAlg == "" {
		payAlg = key.Alg
	}
	if string(payAlg) != sr.alg || string(key.Alg) != sr.alg {
		return nil, fmt.Errorf("%w: stream alg %q, pay.alg %q", ErrAlg, sr.alg, payAlg)
	}
	if digAlg != "" && digAlg.Hash() != coz.Alg(sr.alg).Hash() {
		// The content was hashed with the stream alg before the trailer was
		// read, so a `dig` labeled with a different hash cannot be checked.
		return nil, fmt.Errorf("%w: dig label %q", ErrAlg, digAlg)
	}
	if err := checkDigest(sr.h, dig); err != nil {
		return nil, err
	}
	return sr.cz, nil
}

// Coz returns the trailer coz once the content has been fully read, or nil.
// The coz is not verified until [StreamReader.Verify] succeeds.
func (sr *StreamReader) Coz() *coz.Coz {
	if !sr.done {
		return nil
	}
	return sr.cz
}

// maxChunk returns the chunk size limit in effect.
func (sr *StreamReader) maxChunk() int {
	if sr.MaxChunkSize > 0 {
		return sr.MaxChunkSize
	}
	return DefaultMaxChunkSize
}
