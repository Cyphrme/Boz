package boz

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/cyphrme/coz"
)

// testKey returns a new key for alg.
func testKey(t *testing.T, alg coz.SigAlg) *coz.Key {
	t.Helper()
	k, err := coz.NewKey(coz.SEAlg(alg))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// pubOnly returns a copy of k without `prv`.
func pubOnly(k *coz.Key) *coz.Key {
	c := *k
	c.Prv = nil
	return &c
}

// signPay signs pay with k without updating `now`.
func signPay(t *testing.T, k *coz.Key, pay *coz.Pay) *coz.Coz {
	t.Helper()
	cz, err := k.SignPayRaw(pay)
	if err != nil {
		t.Fatal(err)
	}
	return cz
}

// checkIDs errors the test unless a and b have the same `pay`, `sig`, `cad`,
// `czd`, and `tmb`, and key verifies both.
func checkIDs(t *testing.T, key *coz.Key, a, b *coz.Coz) {
	t.Helper()
	for _, cz := range []*coz.Coz{a, b} {
		if ok, err := key.VerifyCoz(cz); !ok || err != nil {
			t.Fatalf("verify: %v %v", ok, err)
		}
		if err := cz.Meta(); err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(a.Pay, b.Pay) || !bytes.Equal(a.Sig, b.Sig) ||
		!bytes.Equal(a.Cad, b.Cad) || !bytes.Equal(a.Czd, b.Czd) ||
		!bytes.Equal(a.Parsed.Tmb, b.Parsed.Tmb) {
		t.Fatalf("identity differs:\n%+v\n%+v", a, b)
	}
}

// TestCozRoundTrip checks that Coz -> Boz -> Coz returns the same compact Coz
// with identical `cad`, `sig`, `czd`, and `tmb`, and cross-verifies.
func TestCozRoundTrip(t *testing.T) {
	for _, alg := range []coz.SigAlg{coz.ES256, coz.ES512, coz.Ed25519} {
		t.Run(string(alg), func(t *testing.T) {
			k := testKey(t, alg)
			cz := signPay(t, k, &coz.Pay{Alg: coz.SEAlg(alg), Typ: "example/msg/create",
				Struct: map[string]any{"msg": "hello"}})
			compact, err := coz.Marshal(cz)
			if err != nil {
				t.Fatal(err)
			}
			b, err := MarshalCoz(cz)
			if err != nil {
				t.Fatal(err)
			}
			got, err := UnmarshalCoz(b)
			if err != nil {
				t.Fatal(err)
			}
			back, err := coz.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(back, compact) {
				t.Fatalf("round trip: got %s, want %s", back, compact)
			}
			checkIDs(t, pubOnly(k), cz, got)

			// A coz decoded from JSON verifies after encoding to Boz.
			var fromJSON coz.Coz
			if err := fromJSON.UnmarshalJSON(compact); err != nil {
				t.Fatal(err)
			}
			b2, err := MarshalCoz(&fromJSON)
			if err != nil || !bytes.Equal(b, b2) {
				t.Fatalf("re-encode differs: %v", err)
			}
		})
	}
}

// TestKeyRoundTrip checks Key -> Boz -> Key for public-only and private keys,
// including keys with empty `pub` or `prv`.
func TestKeyRoundTrip(t *testing.T) {
	full := testKey(t, coz.ES256)
	full.Tag = "laptop"
	prvOnly := *full
	prvOnly.Pub = nil
	cases := []struct {
		name string
		key  *coz.Key
	}{
		{"public", pubOnly(full)},
		{"private", full},
		{"prv only", &prvOnly},
		{"ed25519", testKey(t, coz.Ed25519)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			want, err := coz.Marshal(c.key)
			if err != nil {
				t.Fatal(err)
			}
			b, err := MarshalKey(c.key)
			if err != nil {
				t.Fatal(err)
			}
			got, err := UnmarshalKey(b)
			if err != nil {
				t.Fatal(err)
			}
			// Decoding matches Coz JSON decoding, which derives `pub`.
			fromJSON := new(coz.Key)
			if err := fromJSON.UnmarshalJSON(want); err != nil {
				t.Fatal(err)
			}
			js, err := coz.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			wantJS, err := coz.Marshal(fromJSON)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(js, wantJS) || !bytes.Equal(got.Pub, fromJSON.Pub) {
				t.Fatalf("got %s, want %s", js, wantJS)
			}
			if c.name == "prv only" {
				pubLen := binary.BigEndian.Uint32(b[HeaderSize+4+len(metaOf(b)):])
				if pubLen != 0 || len(got.Pub) == 0 || !bytes.Equal(got.Pub, full.Pub) {
					t.Fatalf("prv only: wire pubLen %d, decoded pub %x", pubLen, got.Pub)
				}
			}
			again, err := MarshalKey(got)
			if err != nil || (c.name != "prv only" && !bytes.Equal(again, b)) {
				t.Fatalf("re-encode differs: %v", err)
			}
		})
	}
}

// metaOf returns the metadata bytes of a [KindKey] message.
func metaOf(b []byte) []byte {
	return b[HeaderSize+4 : HeaderSize+4+binary.BigEndian.Uint32(b[HeaderSize:])]
}

// TestKeyReject checks that non-canonical key metadata is rejected, including
// for a key stored without `pub`.
func TestKeyReject(t *testing.T) {
	full := testKey(t, coz.ES256)
	prvOnly := *full
	prvOnly.Pub = nil
	for _, k := range []*coz.Key{full, &prvOnly} {
		b, err := MarshalKey(k)
		if err != nil {
			t.Fatal(err)
		}
		meta := metaOf(b)
		spaced := bytes.Replace(b, meta, append([]byte("{ "), meta[1:]...), 1)
		binary.BigEndian.PutUint32(spaced[HeaderSize:], uint32(len(meta)+1))
		if _, err := UnmarshalKey(spaced); err == nil {
			t.Fatal("non-canonical metadata accepted")
		}
	}
}

// content returns a signed [KindContent] message and its coz.
func content(t *testing.T, k *coz.Key, data []byte) ([]byte, *coz.Coz) {
	t.Helper()
	b, cz, err := SignContent(k, &coz.Pay{Alg: k.Alg, Typ: "example/file/create"}, data)
	if err != nil {
		t.Fatal(err)
	}
	return b, cz
}

// TestContent checks [KindContent] sign, marshal, unmarshal, verify, and
// tamper detection.
func TestContent(t *testing.T) {
	k := testKey(t, coz.ES256)
	data := []byte{0, 1, 2, 0xff, 'b', 'o', 'z'}
	b, cz := content(t, k, data)
	got, gotData, err := UnmarshalContent(b)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotData, data) {
		t.Fatal("content differs")
	}
	if err := VerifyContent(pubOnly(k), got, gotData); err != nil {
		t.Fatal(err)
	}
	checkIDs(t, pubOnly(k), cz, got)

	flip := func(i int) []byte {
		c := bytes.Clone(b)
		c[i] ^= 1
		return c
	}
	sigAt := HeaderSize + 4 + len(cz.Pay) + 4
	cases := []struct {
		name string
		msg  []byte
	}{
		{"content", flip(len(b) - 1)},
		{"sig", flip(sigAt)},
		{"digest", func() []byte {
			c := bytes.Clone(b)
			i := bytes.Index(c, []byte(`"dig":"`)) + len(`"dig":"`)
			if c[i] == 'A' {
				c[i] = 'B'
			} else {
				c[i] = 'A'
			}
			return c
		}()},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, gotData, err := UnmarshalContent(c.msg)
			if err == nil {
				err = VerifyContent(pubOnly(k), got, gotData)
			}
			if err == nil {
				t.Fatal("tampered message accepted")
			}
		})
	}
}

// stream writes data in writes of the given sizes and returns the message and
// its coz.
func stream(t *testing.T, k *coz.Key, data []byte, size int) ([]byte, *coz.Coz) {
	t.Helper()
	var buf bytes.Buffer
	sw, err := NewStreamWriter(&buf, k)
	if err != nil {
		t.Fatal(err)
	}
	for off := 0; off < len(data); off += size {
		end := min(off+size, len(data))
		if _, err := sw.Write(data[off:end]); err != nil {
			t.Fatal(err)
		}
	}
	cz, err := sw.Close(k, &coz.Pay{Alg: k.Alg, Typ: "example/file/create"})
	if err != nil {
		t.Fatal(err)
	}
	return buf.Bytes(), cz
}

// readStream reads a stream fully in small reads and verifies it.
func readStream(k *coz.Key, msg []byte) ([]byte, *coz.Coz, error) {
	sr, err := NewStreamReader(bytes.NewReader(msg))
	if err != nil {
		return nil, nil, err
	}
	var out bytes.Buffer
	buf := make([]byte, 3)
	for {
		n, err := sr.Read(buf)
		out.Write(buf[:n])
		if err == io.EOF {
			break
		}
		if err != nil {
			return out.Bytes(), nil, err
		}
	}
	cz, err := sr.Verify(pubOnly(k))
	return out.Bytes(), cz, err
}

// TestStream checks single-pass [KindStream] writing and reading, and that the
// coz matches [KindContent] for the same pay and content.
func TestStream(t *testing.T) {
	k := testKey(t, coz.ES256)
	big := bytes.Repeat([]byte("0123456789abcdef"), 5000)
	cases := []struct {
		name string
		data []byte
		size int
	}{
		{"empty", nil, 1},
		{"one chunk", []byte("hello"), 5},
		{"multi chunk", big, 7000},
		{"byte chunks", []byte("abcdef"), 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			msg, cz := stream(t, k, c.data, c.size)
			got, gotCz, err := readStream(k, msg)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, c.data) {
				t.Fatal("content differs")
			}
			// ECDSA signatures are randomized, so re-frame the same coz as
			// [KindContent] instead of signing the content again.
			wantMsg, err := MarshalContent(cz, c.data)
			if err != nil {
				t.Fatal(err)
			}
			want, wantData, err := UnmarshalContent(wantMsg)
			if err != nil || VerifyContent(pubOnly(k), want, wantData) != nil {
				t.Fatalf("content: %v", err)
			}
			checkIDs(t, pubOnly(k), want, gotCz)
			checkIDs(t, pubOnly(k), cz, gotCz)
		})
	}
}

// TestStreamReject checks rejection of a tampered chunk, a truncated stream,
// an `alg` mismatch, trailing bytes, and an oversized chunk.
func TestStreamReject(t *testing.T) {
	k := testKey(t, coz.ES256)
	msg, cz := stream(t, k, []byte("hello world"), 5)
	chunkAt := HeaderSize + 4 + len("ES256") + 4
	tampered := bytes.Clone(msg)
	tampered[chunkAt] ^= 1
	alg := bytes.Clone(msg)
	copy(alg[HeaderSize+4:], "ES384")
	over := bytes.Clone(msg)
	binary.BigEndian.PutUint32(over[chunkAt-4:], DefaultMaxChunkSize+1)
	bigPay := bytes.Clone(msg)
	binary.BigEndian.PutUint32(bigPay[len(msg)-len(cz.Sig)-4-len(cz.Pay)-4:], DefaultMaxChunkSize+1)
	bigSig := bytes.Clone(msg)
	binary.BigEndian.PutUint32(bigSig[len(msg)-len(cz.Sig)-4:], DefaultMaxChunkSize+1)
	cases := []struct {
		name string
		msg  []byte
		want error
	}{
		{"tampered chunk", tampered, nil},
		{"truncated", msg[:len(msg)-1], nil},
		{"no trailer", msg[:chunkAt+5+4+6+4], nil},
		{"alg mismatch", alg, nil},
		{"trailing", append(bytes.Clone(msg), 0), nil},
		{"oversized chunk", over, ErrChunkSize},
		{"oversized pay", bigPay, ErrChunkSize},
		{"oversized sig", bigSig, ErrChunkSize},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, _, err := readStream(k, c.msg)
			if err == nil || (c.want != nil && !errors.Is(err, c.want)) {
				t.Fatalf("got %v, want error %v", err, c.want)
			}
		})
	}
}

// TestHeader checks [Magic], [ParseHeader], and that [ReadHeader] agrees.
func TestHeader(t *testing.T) {
	if Magic != "boze" || string(appendHeader(nil, KindCoz)[:4]) != Magic {
		t.Fatalf("Magic = %q", Magic)
	}
	good := appendHeader(nil, KindStream)
	edit := func(i int, v byte) []byte { b := bytes.Clone(good); b[i] = v; return b }
	cases := []struct {
		name string
		h    []byte
		want error
	}{
		{"good", good, nil},
		{"short", good[:7], ErrTruncated},
		{"magic", edit(3, 'x'), ErrMagic},
		{"version", edit(4, 2), ErrVersion},
		{"kind", edit(5, 9), ErrKind},
		{"flags", edit(7, 1), ErrFlags},
	}
	for _, c := range cases {
		k, err := ParseHeader(c.h)
		rk, rerr := ReadHeader(bytes.NewReader(c.h))
		if !errors.Is(err, c.want) || !errors.Is(rerr, c.want) || k != rk {
			t.Fatalf("%s: got %v %v, read %v %v, want %v", c.name, k, err, rk, rerr, c.want)
		}
		if err == nil && k != KindStream {
			t.Fatalf("kind = %v", k)
		}
	}
}

// TestFramingReject checks strict header and framing rejection.
func TestFramingReject(t *testing.T) {
	k := testKey(t, coz.ES256)
	cz := signPay(t, k, &coz.Pay{Alg: k.Alg, Typ: "example/msg/create"})
	good, err := MarshalCoz(cz)
	if err != nil {
		t.Fatal(err)
	}
	edit := func(f func(b []byte) []byte) []byte { return f(bytes.Clone(good)) }
	spaced := &coz.Coz{Pay: append([]byte("{"), append([]byte(" "), cz.Pay[1:]...)...), Sig: cz.Sig}
	unsorted := &coz.Coz{Pay: []byte(`{"typ":"example/msg/create","alg":"ES256"}`), Sig: cz.Sig}
	cases := []struct {
		name string
		msg  []byte
		want error
	}{
		{"magic", edit(func(b []byte) []byte { b[3] = 'x'; return b }), ErrMagic},
		{"version", edit(func(b []byte) []byte { b[4] = 2; return b }), ErrVersion},
		{"kind", edit(func(b []byte) []byte { b[5] = 9; return b }), ErrKind},
		{"flags", edit(func(b []byte) []byte { b[7] = 1; return b }), ErrFlags},
		{"trailing", append(bytes.Clone(good), 0), ErrTrailing},
		{"truncated", good[:len(good)-1], ErrTruncated},
		{"whitespace pay", mustCoz(spaced), ErrCanonical},
		// Coz keeps `pay` fields in order of appearance, so this is canonical.
		{"reordered pay", mustCoz(unsorted), nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := UnmarshalCoz(c.msg); !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
	if _, err := UnmarshalKey(good); !errors.Is(err, ErrKind) {
		t.Fatalf("wrong kind: %v", err)
	}
}

// mustCoz frames cz as [KindCoz] without checking `pay`, for rejection tests.
func mustCoz(cz *coz.Coz) []byte {
	b := appendHeader(nil, KindCoz)
	b = appendField(b, cz.Pay)
	return appendField(b, cz.Sig)
}

// TestDig checks that signing sets a bare b64ut `pay.dig` on [coz.Pay.Dig],
// keeping other fields and their order, including a pay decoded from JSON,
// and that a labeled `dig` is rejected.
func TestDig(t *testing.T) {
	k := testKey(t, coz.ES256)
	data := []byte("hello")
	want, err := coz.Hash(k.Alg.Hash(), data)
	if err != nil {
		t.Fatal(err)
	}
	fromJSON := new(coz.Pay)
	if err := fromJSON.UnmarshalJSON([]byte(`{"typ":"x","alg":"ES256","n":1}`)); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		pay  *coz.Pay
		out  string
	}{
		{"struct", &coz.Pay{Alg: k.Alg, Typ: "x", Struct: map[string]any{"n": 1}},
			`{"alg":"ES256","typ":"x","dig":"%s","n":1}`},
		{"from JSON", fromJSON, `{"typ":"x","alg":"ES256","n":1,"dig":"%s"}`},
	}
	for _, c := range cases {
		_, cz, err := SignContent(k, c.pay, data)
		got := fmt.Sprintf(c.out, want)
		if err != nil || string(cz.Pay) != got || !bytes.Equal(c.pay.Dig, want) {
			t.Fatalf("%s: got %s, want %s (%v)", c.name, cz.Pay, got, err)
		}
		if err := VerifyContent(pubOnly(k), cz, data); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
	}

	// A labeled `<alg>:<b64ut>` dig is not valid bare b64ut.
	cz := signPay(t, k, &coz.Pay{Alg: k.Alg})
	labeled := &coz.Coz{Pay: []byte(`{"alg":"ES256","dig":"ES256:` + want.String() + `"}`), Sig: cz.Sig}
	if _, err := MarshalContent(labeled, data); err == nil {
		t.Fatal("labeled dig accepted")
	}
}

// TestErrSig checks that a bad signature returns [ErrSig] from
// [VerifyContent] and [StreamReader.Verify].
func TestErrSig(t *testing.T) {
	k := testKey(t, coz.ES256)
	other := pubOnly(testKey(t, coz.ES256))
	data := []byte("hello")
	_, cz := content(t, k, data)
	if err := VerifyContent(other, cz, data); !errors.Is(err, ErrSig) {
		t.Fatalf("content: got %v, want %v", err, ErrSig)
	}
	msg, _ := stream(t, k, data, 2)
	if _, _, err := readStream(other, msg); !errors.Is(err, ErrSig) {
		t.Fatalf("stream: got %v, want %v", err, ErrSig)
	}
}

// blake3Sig is a test-only signature alg whose hash is BLAKE3, used to check
// that [KindStream] streams BLAKE3. It is not secure: `pub` equals `prv`, and
// `sig` is the BLAKE3 digest of `prv` followed by the signed digest.
type blake3Sig struct{}

// Params implements [coz.SigAlgImpl].
func (blake3Sig) Params() coz.Params {
	return coz.Params{Name: "TESTBLAKE3", Genus: coz.BLAKE3Gen, Family: coz.BLAKE,
		Hash: coz.BLAKE3, PubSize: 32, PrvSize: 32, SigSize: 32}
}

// b3 returns the BLAKE3 digest of the concatenation of parts.
func b3(parts ...[]byte) coz.B64 {
	d, _ := coz.Hash(coz.BLAKE3, bytes.Join(parts, nil))
	return d
}

// Generate implements [coz.SigAlgImpl].
func (blake3Sig) Generate() (prv, pub coz.B64, err error) {
	prv = make([]byte, 32)
	if _, err := rand.Read(prv); err != nil {
		return nil, nil, err
	}
	return prv, blake3Sig{}.Pub(prv), nil
}

// Pub implements [coz.SigAlgImpl]. It returns `prv` itself, for testing only.
func (blake3Sig) Pub(prv coz.B64) coz.B64 { return bytes.Clone(prv) }

// Sign implements [coz.SigAlgImpl].
func (blake3Sig) Sign(prv, digest coz.B64) (coz.B64, error) { return b3(prv, digest), nil }

// Verify implements [coz.SigAlgImpl].
func (blake3Sig) Verify(pub, digest, sig coz.B64) bool {
	return subtle.ConstantTimeCompare(b3(pub, digest), sig) == 1
}

// TestStreamBLAKE3 checks that [KindStream] streams BLAKE3 through
// [coz.HshAlg.NewStreamHash], matching [KindContent], and detects tampering.
func TestStreamBLAKE3(t *testing.T) {
	coz.RegisterSigAlg(blake3Sig{})
	k := testKey(t, "TESTBLAKE3")
	data := bytes.Repeat([]byte("blake3 stream "), 1000)
	msg, cz := stream(t, k, data, 4096)
	got, gotCz, err := readStream(k, msg)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatal("content differs")
	}
	wantMsg, err := MarshalContent(cz, data)
	if err != nil {
		t.Fatal(err)
	}
	want, wantData, err := UnmarshalContent(wantMsg)
	if err != nil || VerifyContent(pubOnly(k), want, wantData) != nil {
		t.Fatalf("content: %v", err)
	}
	checkIDs(t, pubOnly(k), want, gotCz)

	msg[HeaderSize+4+len("TESTBLAKE3")+4] ^= 1
	if _, _, err := readStream(k, msg); !errors.Is(err, ErrDigest) {
		t.Fatalf("tampered chunk: got %v, want %v", err, ErrDigest)
	}
}

// ExampleStreamWriter writes content of unknown length as a [KindStream]
// message, then reads and verifies it while streaming.
func ExampleStreamWriter() {
	key, err := coz.NewKey(coz.SEAlg(coz.ES256))
	if err != nil {
		panic(err)
	}

	// Write: frame and hash content as it arrives, then sign the trailer.
	var msg bytes.Buffer
	sw, err := NewStreamWriter(&msg, key)
	if err != nil {
		panic(err)
	}
	src := strings.NewReader("hello, streamed world")
	if _, err := io.Copy(sw, src); err != nil {
		panic(err)
	}
	pay := &coz.Pay{Alg: key.Alg, Typ: "example/file/create"}
	if _, err := sw.Close(key, pay); err != nil {
		panic(err)
	}

	// Read: copy content out while hashing it, then verify the trailer.
	sr, err := NewStreamReader(&msg)
	if err != nil {
		panic(err)
	}
	var dst bytes.Buffer
	if _, err := io.Copy(&dst, sr); err != nil {
		panic(err)
	}
	pub := *key
	pub.Prv = nil
	cz, err := sr.Verify(&pub)
	if err != nil {
		panic(err)
	}
	fmt.Printf("%s\n", dst.String())
	fmt.Printf("%s\n", cz.Pay)

	// Output:
	// hello, streamed world
	// {"alg":"ES256","typ":"example/file/create","dig":"zjnLouT1vW1NUIcPznU2f6aPyRMX03s1Nk9qioxPfgc"}
}
