// Package boz implements Boz v1, a binary encoding of Coz.
//
// A Boz message carries the same canonical JSON `pay` bytes and the same `sig`
// as the Coz it encodes, so it has the same `cad`, `sig`, `czd`, and `tmb`,
// and a signature made in either encoding verifies in the other. Content kinds
// add raw binary content whose digest is signed in `pay` as `dig`.
// See the README for the wire format.
package boz

import (
	"bytes"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"hash"
	"io"

	"github.com/cyphrme/coz"
)

// Version is the Boz format version written and accepted by this package.
const Version = 1

// HeaderSize is the size in bytes of the fixed Boz header.
const HeaderSize = 8

// Kind identifies what a Boz message contains.
type Kind byte

// Boz kinds. Kinds 0 and 5 to 255 are reserved.
const (
	KindCoz     Kind = 1 // A coz in simplified form.
	KindKey     Kind = 2 // A Coz key.
	KindContent Kind = 3 // A coz and known-length binary content.
	KindStream  Kind = 4 // Chunked binary content followed by a coz trailer.
)

// String returns the name of Kind.
func (k Kind) String() string {
	switch k {
	case KindCoz:
		return "coz"
	case KindKey:
		return "key"
	case KindContent:
		return "content"
	case KindStream:
		return "stream"
	}
	return fmt.Sprintf("unknown(%d)", byte(k))
}

// Magic is the first four bytes of every Boz message.
const Magic = "boze"

// Errors reported when decoding Boz. Use [errors.Is] to test for them.
var (
	ErrMagic      = errors.New("boz: bad magic")
	ErrVersion    = errors.New("boz: unsupported version")
	ErrKind       = errors.New("boz: unexpected kind")
	ErrFlags      = errors.New("boz: non-zero flags")
	ErrTruncated  = errors.New("boz: truncated message")
	ErrTrailing   = errors.New("boz: trailing bytes")
	ErrLength     = errors.New("boz: invalid length")
	ErrCanonical  = errors.New("boz: pay is not canonical JSON")
	ErrDigest     = errors.New("boz: content does not match pay dig")
	ErrSig        = errors.New("boz: signature verification failed")
	ErrAlg        = errors.New("boz: alg mismatch")
	ErrChunkSize  = errors.New("boz: chunk exceeds maximum size")
	ErrUnverified = errors.New("boz: stream not fully read and verified")
)

// b64 returns the b64ut encoding of b, as Coz writes `pub`, `prv`, and `dig`.
func b64(b []byte) []byte {
	return base64.RawURLEncoding.AppendEncode(nil, b)
}

// appendHeader appends the 8-byte Boz header for kind k.
func appendHeader(b []byte, k Kind) []byte {
	b = append(b, Magic...)
	return append(b, Version, byte(k), 0, 0)
}

// appendField appends b as a 4-byte big-endian length followed by b.
func appendField(dst, b []byte) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(b)))
	return append(dst, b...)
}

// ReadHeader reads and validates the 8-byte Boz header and returns its kind.
// See [ParseHeader].
func ReadHeader(r io.Reader) (Kind, error) {
	var h [HeaderSize]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, fmt.Errorf("%w: header", ErrTruncated)
	}
	return ParseHeader(h[:])
}

// ParseHeader parses the 8-byte Boz header b and returns its kind. It errors
// with [ErrTruncated] if b is shorter than [HeaderSize], and with [ErrMagic],
// [ErrVersion], [ErrKind], or [ErrFlags] on bad magic, an unsupported version,
// a reserved or unknown kind, or non-zero flags.
func ParseHeader(b []byte) (Kind, error) {
	if len(b) < HeaderSize {
		return 0, fmt.Errorf("%w: header", ErrTruncated)
	}
	h := b[:HeaderSize]
	if string(h[:4]) != Magic {
		return 0, ErrMagic
	}
	if h[4] != Version {
		return 0, fmt.Errorf("%w: %d", ErrVersion, h[4])
	}
	k := Kind(h[5])
	if k < KindCoz || k > KindStream {
		return 0, fmt.Errorf("%w: %d", ErrKind, h[5])
	}
	if h[6] != 0 || h[7] != 0 {
		return 0, ErrFlags
	}
	return k, nil
}

// decoder reads length-prefixed fields from a Boz message held in memory.
type decoder struct {
	b   []byte
	off int
}

// take returns the next n bytes, or [ErrTruncated].
func (d *decoder) take(n uint64) ([]byte, error) {
	if n > uint64(len(d.b)-d.off) {
		return nil, ErrTruncated
	}
	s := d.b[d.off : d.off+int(n)]
	d.off += int(n)
	return s, nil
}

// field reads a 4-byte length followed by that many bytes.
func (d *decoder) field() ([]byte, error) {
	b, err := d.take(4)
	if err != nil {
		return nil, err
	}
	return d.take(uint64(binary.BigEndian.Uint32(b)))
}

// end errors if any bytes remain after the message.
func (d *decoder) end() error {
	if d.off != len(d.b) {
		return ErrTrailing
	}
	return nil
}

// open checks that b starts with a header of kind k and returns a decoder
// positioned after the header.
func open(b []byte, k Kind) (*decoder, error) {
	got, err := ParseHeader(b)
	if err != nil {
		return nil, err
	}
	if got != k {
		return nil, fmt.Errorf("%w: got %v, want %v", ErrKind, got, k)
	}
	return &decoder{b: b, off: HeaderSize}, nil
}

// checkPay errors unless pay is a canonical, compact Coz `pay` JSON object.
// Canonical means compact JSON in Coz's canonical form: fields stay in their
// order of appearance, as Coz writes and signs them, so each `pay` has
// exactly one valid byte representation.
func checkPay(pay []byte) error {
	if len(pay) == 0 || pay[0] != '{' {
		return errors.New("boz: pay must be a JSON object")
	}
	p := new(coz.Pay)
	if err := p.UnmarshalJSON(pay); err != nil {
		return fmt.Errorf("boz: invalid pay: %w", err)
	}
	c, err := coz.Marshal(p)
	if err != nil {
		return fmt.Errorf("boz: invalid pay: %w", err)
	}
	if !bytes.Equal(c, pay) {
		return ErrCanonical
	}
	return nil
}

// cozFields reads the "[u32 payLen][pay][u32 sigLen][sig]" body shared by
// [KindCoz], [KindContent], and the [KindStream] trailer.
func (d *decoder) cozFields() (*coz.Coz, error) {
	pay, err := d.field()
	if err != nil {
		return nil, err
	}
	sig, err := d.field()
	if err != nil {
		return nil, err
	}
	if err := checkPay(pay); err != nil {
		return nil, err
	}
	if len(sig) == 0 {
		return nil, fmt.Errorf("%w: empty sig", ErrLength)
	}
	return &coz.Coz{Pay: bytes.Clone(pay), Sig: bytes.Clone(sig)}, nil
}

// appendCoz appends "[u32 payLen][pay][u32 sigLen][sig]" for cz, checking that
// [coz.Coz.Pay] is canonical and [coz.Coz.Sig] is set.
func appendCoz(b []byte, cz *coz.Coz) ([]byte, error) {
	if cz == nil {
		return nil, errors.New("boz: nil coz")
	}
	if err := checkPay(cz.Pay); err != nil {
		return nil, err
	}
	if len(cz.Sig) == 0 {
		return nil, fmt.Errorf("%w: empty sig", ErrLength)
	}
	b = appendField(b, cz.Pay)
	return appendField(b, cz.Sig), nil
}

// MarshalCoz encodes cz as a [KindCoz] Boz message in simplified form: only
// [coz.Coz.Pay] and [coz.Coz.Sig] are carried. The verbose fields `cad`,
// `czd`, `can`, and `key` are derivable or travel separately, so dropping them
// does not change the identity of the coz.
func MarshalCoz(cz *coz.Coz) ([]byte, error) {
	return appendCoz(appendHeader(nil, KindCoz), cz)
}

// UnmarshalCoz decodes a [KindCoz] Boz message into a coz holding only
// [coz.Coz.Pay] and [coz.Coz.Sig]. Call [coz.Coz.Meta] to fill `cad`, `czd`,
// and `can`.
func UnmarshalCoz(b []byte) (*coz.Coz, error) {
	d, err := open(b, KindCoz)
	if err != nil {
		return nil, err
	}
	cz, err := d.cozFields()
	if err != nil {
		return nil, err
	}
	return cz, d.end()
}

// keyMembers splits a compact JSON object into its top-level members, each
// returned as raw "name":value bytes in order of appearance, with its name.
func keyMembers(js []byte) (members [][]byte, names []string, err error) {
	if len(js) < 2 || js[0] != '{' {
		return nil, nil, errors.New("boz: key metadata must be a JSON object")
	}
	d := jsontext.NewDecoder(bytes.NewReader(js))
	if _, err := d.ReadToken(); err != nil { // {
		return nil, nil, err
	}
	for d.PeekKind() != '}' {
		start := d.InputOffset()
		if js[start] == ',' {
			start++ // InputOffset points at the comma before this member.
		}
		name, err := d.ReadToken()
		if err != nil {
			return nil, nil, err
		}
		names = append(names, name.String())
		if _, err := d.ReadValue(); err != nil {
			return nil, nil, err
		}
		members = append(members, js[start:d.InputOffset()])
	}
	return members, names, nil
}

// MarshalKey encodes key as a [KindKey] Boz message. The key is first written
// as compact Coz JSON, then `pub` and `prv` are moved out of the JSON into raw
// byte fields, so the metadata keeps every other field and its order.
func MarshalKey(key *coz.Key) ([]byte, error) {
	if key == nil {
		return nil, errors.New("boz: nil key")
	}
	js, err := coz.Marshal(key)
	if err != nil {
		return nil, fmt.Errorf("boz: invalid key: %w", err)
	}
	members, names, err := keyMembers(js)
	if err != nil {
		return nil, err
	}
	meta := []byte{'{'}
	for i, name := range names {
		if name == "pub" || name == "prv" {
			continue
		}
		if len(meta) > 1 {
			meta = append(meta, ',')
		}
		meta = append(meta, members[i]...)
	}
	meta = append(meta, '}')

	b := appendHeader(nil, KindKey)
	b = appendField(b, meta)
	b = appendField(b, key.Pub)
	return appendField(b, key.Prv), nil
}

// UnmarshalKey decodes a [KindKey] Boz message into a key. An empty `pub` or
// `prv` field means the key JSON omits it. The rebuilt key JSON is decoded by
// Coz, so Coz key rules apply: decoding derives `pub` from `prv` and sets
// `tmb`, so a key stored with `prv` and without `pub` is returned with `pub`
// filled in, ready to use. The input must be in canonical Boz form. For that
// check, a derived `pub` is left out when the wire `pub` is empty, so each
// key has one valid Boz encoding per choice of storing `pub`.
func UnmarshalKey(b []byte) (*coz.Key, error) {
	d, err := open(b, KindKey)
	if err != nil {
		return nil, err
	}
	meta, err := d.field()
	if err != nil {
		return nil, err
	}
	pub, err := d.field()
	if err != nil {
		return nil, err
	}
	prv, err := d.field()
	if err != nil {
		return nil, err
	}
	if err := d.end(); err != nil {
		return nil, err
	}
	members, names, err := keyMembers(meta)
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		if name == "pub" || name == "prv" {
			return nil, fmt.Errorf("boz: key metadata must not contain %q", name)
		}
	}

	// Reinsert `prv` and `pub` where Coz orders them: `prv` second, `pub` last.
	js := []byte{'{'}
	add := func(m []byte) {
		if len(js) > 1 {
			js = append(js, ',')
		}
		js = append(js, m...)
	}
	b64Field := func(name string, v []byte) []byte {
		return append(append([]byte("\""+name+"\":\""), b64(v)...), '"')
	}
	prvAt := 0
	if len(names) > 0 && names[0] == "alg" {
		prvAt = 1
	}
	for i, m := range members {
		if i == prvAt && len(prv) > 0 {
			add(b64Field("prv", prv))
		}
		add(m)
	}
	if prvAt == len(members) && len(prv) > 0 {
		add(b64Field("prv", prv))
	}
	if len(pub) > 0 {
		add(b64Field("pub", pub))
	}
	js = append(js, '}')

	key := new(coz.Key)
	if err := key.UnmarshalJSON(js); err != nil {
		return nil, fmt.Errorf("boz: invalid key: %w", err)
	}
	// Compare against the wire form. Coz derives `pub` from `prv`, so when
	// the wire `pub` is empty, re-encode a copy without the derived `pub`.
	check := key
	if len(pub) == 0 && len(key.Pub) > 0 {
		c := *key
		c.Pub = nil
		check = &c
	}
	again, err := MarshalKey(check)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(again, b) {
		return nil, errors.New("boz: key is not in canonical Boz form")
	}
	return key, nil
}

// payDig returns `dig` and `alg` of pay. `dig` is a bare b64ut digest whose
// hash algorithm aligns with `alg`.
func payDig(pay []byte) (dig coz.B64, alg coz.SEAlg, err error) {
	p := new(coz.Pay)
	if err := p.UnmarshalJSON(pay); err != nil {
		return nil, "", fmt.Errorf("boz: invalid pay: %w", err)
	}
	if len(p.Dig) == 0 {
		return nil, "", fmt.Errorf("%w: pay has no dig", ErrDigest)
	}
	return p.Dig, p.Alg, nil
}

// contentHash returns a new streaming hash for content signed with alg. It
// uses [coz.HshAlg.NewStreamHash], so any hash that supports streaming works,
// including SHA-2, SHA-3, SHAKE, BLAKE3, and registered [coz.StreamHasher]
// hashes.
func contentHash(alg coz.SEAlg) (hash.Hash, error) {
	h := alg.Hash()
	sh := h.NewStreamHash()
	if sh == nil {
		return nil, fmt.Errorf("%w: no streaming hash for alg %q", ErrAlg, h)
	}
	return sh, nil
}

// checkDigest errors unless the digest in h matches dig.
func checkDigest(h hash.Hash, dig coz.B64) error {
	if subtle.ConstantTimeCompare(h.Sum(nil), dig) != 1 {
		return ErrDigest
	}
	return nil
}

// MarshalContent encodes cz and content as a [KindContent] Boz message. It
// does not check that content matches `pay.dig`; use [VerifyContent].
func MarshalContent(cz *coz.Coz, content []byte) ([]byte, error) {
	b, err := appendCoz(appendHeader(nil, KindContent), cz)
	if err != nil {
		return nil, err
	}
	b = binary.BigEndian.AppendUint64(b, uint64(len(content)))
	return append(b, content...), nil
}

// UnmarshalContent decodes a [KindContent] Boz message into its coz and
// content. It checks framing and that `pay` is canonical, but it does not
// verify the signature or the content digest; call [VerifyContent].
func UnmarshalContent(b []byte) (cz *coz.Coz, content []byte, err error) {
	d, err := open(b, KindContent)
	if err != nil {
		return nil, nil, err
	}
	if cz, err = d.cozFields(); err != nil {
		return nil, nil, err
	}
	n, err := d.take(8)
	if err != nil {
		return nil, nil, err
	}
	if content, err = d.take(binary.BigEndian.Uint64(n)); err != nil {
		return nil, nil, err
	}
	return cz, bytes.Clone(content), d.end()
}

// VerifyContent checks that key signed cz and that content matches `pay.dig`.
// content is hashed with the hash of [coz.Key.Alg], which `dig` aligns with.
// A bad signature returns [ErrSig].
func VerifyContent(key *coz.Key, cz *coz.Coz, content []byte) error {
	if key == nil || cz == nil {
		return errors.New("boz: nil key or coz")
	}
	if ok, err := key.VerifyCoz(cz); err != nil || !ok {
		if err == nil {
			err = ErrSig
		}
		return err
	}
	dig, _, err := payDig(cz.Pay)
	if err != nil {
		return err
	}
	h, err := contentHash(key.Alg)
	if err != nil {
		return err
	}
	h.Write(content)
	return checkDigest(h, dig)
}

// SignContent sets `dig` in pay to the bare b64ut digest of content, signs pay
// with key, and returns the [KindContent] Boz message and its coz. content is
// hashed with the hash of [coz.Key.Alg]. pay is updated in place.
func SignContent(key *coz.Key, pay *coz.Pay, content []byte) ([]byte, *coz.Coz, error) {
	if key == nil || pay == nil {
		return nil, nil, errors.New("boz: nil key or pay")
	}
	cz, err := signDigest(key, pay, content)
	if err != nil {
		return nil, nil, err
	}
	b, err := MarshalContent(cz, content)
	return b, cz, err
}

// signDigest sets `dig` in pay to the bare b64ut digest of content under the
// hash of [coz.Key.Alg] and signs pay with key.
func signDigest(key *coz.Key, pay *coz.Pay, content []byte) (*coz.Coz, error) {
	dig, err := coz.Hash(key.Alg.Hash(), content)
	if err != nil {
		return nil, err
	}
	if err := setDig(pay, dig); err != nil {
		return nil, err
	}
	return key.SignPayRaw(pay)
}

// setDig sets [coz.Pay.Dig] to dig, keeping any other fields and their order.
// A `dig` inside [coz.Pay.Struct] is removed so `dig` is not written twice. If
// pay came from JSON that had no `dig`, Coz keeps that field order and drops a
// newly set `dig`, so `dig` is appended and pay is decoded again.
func setDig(pay *coz.Pay, dig coz.B64) error {
	if err := dropStructDig(pay); err != nil {
		return err
	}
	pay.Dig = dig
	b, err := coz.Marshal(pay)
	if err != nil {
		return err
	}
	var m map[string]jsontext.Value
	if err := json.Unmarshal(b, &m); err != nil {
		return err
	}
	if _, ok := m["dig"]; ok {
		return nil
	}
	return pay.UnmarshalJSON(appendDig(b, dig))
}

// dropStructDig removes a `dig` member from [coz.Pay.Struct], if present.
func dropStructDig(pay *coz.Pay) error {
	switch m := pay.Struct.(type) {
	case nil:
		return nil
	case map[string]jsontext.Value:
		delete(m, "dig")
		return nil
	}
	b, err := coz.Marshal(pay.Struct)
	if err != nil {
		return err
	}
	var m map[string]jsontext.Value
	if err := json.Unmarshal(b, &m); err != nil {
		return err
	}
	if _, ok := m["dig"]; ok {
		delete(m, "dig")
		pay.Struct = m
	}
	return nil
}

// appendDig appends the member `dig` with value dig to the JSON object b.
func appendDig(b []byte, dig coz.B64) []byte {
	out := bytes.Clone(b[:len(b)-1])
	if len(b) > 2 {
		out = append(out, ',')
	}
	out = append(out, `"dig":"`...)
	out = append(out, b64(dig)...)
	return append(out, '"', '}')
}
