# Boz

Boz (Binary cOZ) is a binary encoding of
[Coz](https://github.com/Cyphrme/Coz). It works with Coz; it does not replace
it. Boz keeps Coz's cryptography exactly as it is and only changes the
container.

- **Same identity.** A Boz message has the same `cad`, `sig`, `czd`, and
  `tmb` as the Coz it came from. A signature made in either encoding verifies
  in the other.
- **Lossless round trip.** Coz to Boz and back returns the same compact Coz.
- **No data model mapping.** Boz carries the canonical JSON `pay` bytes
  directly, so there are no rules for mapping JSON to another data model.
- **One encoding.** Fixed-width big-endian lengths, strict checks, and a
  no-trailing-bytes rule mean each message of kinds 1 to 3 has exactly one
  valid byte representation. A kind 4 stream's bytes depend on how the
  content is split into chunks, but its trailer coz is identical.
- **Simple to parse.** A fixed 8-byte header and length prefixes, with no CBOR
  or MessagePack dependency.
- **Binary content travels with its signature.** Raw content rides in the
  same envelope as the coz that signs its digest (`dig`), with no base64.
- **Streaming.** Content of unknown length is written and read in one pass
  with bounded memory, and the coz follows the content as a trailer.

Storing `sig`, `pub`, and `prv` as raw bytes instead of b64ut saves about
25% of each value, putting Boz's wire size right alongside dedicated binary
signing formats with a fraction of the complexity. Coz's thesis still holds:
well-built human-readable Coz is close to binary efficiency for small
classical messages, while Boz earns its place with large signatures, large
keys, and binary content.

## Install

```sh
go get github.com/cyphrme/boz
```

## Wire format

All integers are unsigned and big-endian. `u32` is 4 bytes and `u64` is 8
bytes.

### Header

Every Boz message starts with the same 8-byte header.

| Offset | Size | Field   | Value                                        |
| ------ | ---- | ------- | -------------------------------------------- |
| 0      | 4    | magic   | `"boze"` (`0x62 0x6f 0x7a 0x65`)             |
| 4      | 1    | version | `1`                                          |
| 5      | 1    | kind    | `1` coz, `2` key, `3` content, `4` stream    |
| 6      | 2    | flags   | reserved, must be `0x0000` in version 1      |

### Kinds

**Kind 1, coz.** A coz in simplified form.

```text
[u32 payLen][pay: canonical JSON][u32 sigLen][sig: raw bytes]
```

**Kind 2, key.** A Coz key. The metadata is the compact canonical JSON of the
key with the `"pub"` and `"prv"` members removed. Every other field, such as
`alg`, `now`, `tag`, `rvk`, `tmb`, and `typ`, stays in the metadata in
its canonical order. `pub` and `prv` are raw bytes. A zero length means the
key omits that field. `pub` may be omitted for a `prv`-only key, which keeps
large post-quantum public keys off the wire. Decoding derives `pub` from
`prv` and returns it filled in, just like Coz JSON decoding.

```text
[u32 metaLen][meta: key JSON without pub/prv]
[u32 pubLen][pub: raw bytes][u32 prvLen][prv: raw bytes]
```

**Kind 3, content.** A coz whose `pay` carries `dig`, followed by the
known-length content that `dig` digests.

```text
[u32 payLen][pay: canonical JSON with dig][u32 sigLen][sig: raw bytes]
[u64 contentLen][content: raw bytes]
```

**Kind 4, stream.** Content whose length is not known when writing starts,
followed by the coz as a trailer.

```text
[u32 algLen][alg: ASCII alg name]
repeated: [u32 chunkLen > 0][chunk bytes]
[u32 0]                                  end of content
[u32 payLen][pay: canonical JSON with dig][u32 sigLen][sig: raw bytes]
```

The `alg` prefix names the signing `alg`, such as `"ES256"`. It lets a
streaming reader create the right hash before reading any chunk and hash
chunks as they arrive. After the zero terminator, the reader reads the
trailer and checks that:

- `pay.alg`, if present, equals the stream `alg`,
- the computed content digest equals `pay.dig`,
- the key verifies the trailer coz, and
- no bytes follow the trailer.

A writer can hash content as it is written, then set `dig`, sign, and write
the trailer. Both writer and reader use memory bounded by the chunk size.

For the same `pay` and content, kind 3 and kind 4 carry the same coz, so
`cad`, `sig`, `czd`, and `tmb` are identical.

Readers MUST NOT trust streamed bytes until verification succeeds at the end
of the stream. Readers MUST reject chunks larger than their chunk size limit,
16 MiB by default, so a hostile stream cannot force large allocations.

### Digests

`pay.dig` is a bare b64ut digest or a labeled digest, `<alg>:<b64ut>`, as
Coz defines it. A bare `dig` is the digest of the content under the hash of
`pay.alg`, or of the key's `alg` if `pay.alg` is absent. A labeled `dig`
uses the hash its label implies. In kind 4, a labeled `dig` must use the
same hash as the stream `alg`, because the content is hashed before the
trailer is read. Kind 4 streams any Coz hash for which
`HshAlg.NewStreamHash()` returns a streaming hash, including SHA-2, SHA-3,
SHAKE, BLAKE3, and registered `coz.StreamHasher` hashes.

### Validation

A decoder errors on:

- wrong magic, an unsupported version, an unknown or reserved kind, or
  non-zero flags,
- truncated input, a length past the end, or trailing bytes,
- `pay` that is not compact canonical Coz JSON, including duplicate names,
  unsorted keys, wrong standard field types, or empty `"cad":""` style
  fields,
- an empty `sig`,
- key metadata that is not an object, that contains `"pub"` or `"prv"`, or
  that is not in canonical form, and a key that Coz rejects,
- a stream chunk, or a trailer `pay` or `sig`, over the chunk size limit,
- a stream `alg` that is unknown or differs from `pay.alg`,
- content whose digest does not match `pay.dig`, and a coz the key does not
  verify.

Signature checks, including signature size and malleability, are Coz's.

### Coz and Boz mapping

- **Coz to Boz.** Take `pay` and `sig` and write kind 1. Version 1 uses the
  simplified form: verbose fields `cad`, `czd`, `can`, and `key` are
  derivable or looked up, and are not carried. Reserved flags and kinds leave
  room for verbose envelopes later.
- **Boz to Coz.** Check the header and `pay`, and emit
  `{"pay":...,"sig":"<b64ut>"}`.
- **Keys.** Write the canonical key JSON without `pub` and `prv`, then the
  raw `pub` and `prv`. Decoding rebuilds the canonical key JSON, so the
  key's `tmb` is unchanged. A `prv`-only key decodes with `pub` derived.

JSON5 is a separate track and is not part of Boz.

## Usage

Convert a coz:

```go
cz, err := key.SignPay(&coz.Pay{Typ: "example/msg/create"})
b, err := boz.MarshalCoz(cz)   // Coz -> Boz
got, err := boz.UnmarshalCoz(b) // Boz -> Coz
ok, err := key.VerifyCoz(got)
```

Convert a key:

```go
b, err := boz.MarshalKey(key)
got, err := boz.UnmarshalKey(b)
```

Sign content of known length:

```go
b, cz, err := boz.SignContent(key, &coz.Pay{Typ: "example/file/create"}, data)
got, content, err := boz.UnmarshalContent(b)
err = boz.VerifyContent(pub, got, content)
```

Stream content of unknown length:

```go
sw, err := boz.NewStreamWriter(w, key)
_, err = io.Copy(sw, src) // src length need not be known
cz, err := sw.Close(key, &coz.Pay{Typ: "example/file/create"})

sr, err := boz.NewStreamReader(r)
_, err = io.Copy(dst, sr) // dst holds unverified bytes until Verify
cz, err = sr.Verify(pub)  // only now is dst authenticated
```

The writer frames and hashes content as it arrives, then signs `dig` in the
trailer. The reader hashes content as it passes through and, after the
trailer, checks the signature and that `dig` matches the content. See
[ExampleStreamWriter][example] for a complete, runnable version.

`SignContent` and `StreamWriter.Close` sign with `SignPayRaw`, so `now`
is not changed. Set `now` before signing if it should be updated.

## Comparison

See [docs/boz_vs.md](docs/boz_vs.md) for size numbers and format comparisons.

## License

See [LICENSE](LICENSE).

[example]: https://pkg.go.dev/github.com/cyphrme/boz#ExampleStreamWriter
