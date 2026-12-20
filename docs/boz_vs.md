# Boz vs COSE

[Boz](../README.md) and [COSE](https://www.rfc-editor.org/rfc/rfc9052) (CBOR
Object Signing and Encryption, RFC 9052 and RFC 9053) both put signatures and
binary data in a compact binary container. This note compares them. On the
wire they are nearly the same size, and Boz gets there while keeping the
cryptography, identity, and human-readable JSON of
[Coz](https://github.com/Cyphrme/Coz).

## Philosophy

**Boz** is a thin binary framing layer around Coz. An 8-byte header
(`"boze"`, version, kind, flags) and big-endian length prefixes wrap the same
canonical JSON `pay` bytes and the same `sig` that Coz uses. Nothing about
signing or hashing changes, so a Boz message has the same `cad`, `sig`, `czd`,
and `tmb` as the Coz it came from, and a signature made in either encoding
verifies in the other. Boz needs no CBOR or MessagePack library, and version
1 includes a chunked stream kind for content whose length is not known ahead
of time.

**COSE** rebuilds JOSE (JSON Object Signing and Encryption) on CBOR, the
binary data model of RFC 8949. It defines its own message structures:
numeric algorithm and header labels from IANA registries, a protected header
map whose bytes are signed, an unprotected header map that is not signed, and
a `Sig_structure` array that wraps the payload and headers to form the bytes
that are signed. COSE is not signature compatible with JOSE, so moving a
message between the two means signing it again.

## Why Boz

- **Lossless, signature-identical conversion with Coz.** Coz to Boz and back
  returns the same compact Coz, with the same `cad`, `sig`, `czd`, and `tmb`.
  Systems that index by `czd` or `tmb` work unchanged, and a message can be
  shown as readable JSON for audit and stored or sent as Boz.
- **No CBOR or MessagePack dependency.** The format is an 8-byte header and
  length prefixes, so a parser can be written and audited in about 100 lines
  in any language that already handles Coz.
- **One encoding.** For kinds 1 to 3, fixed-width lengths, canonical `pay`,
  and a no-trailing-bytes rule mean each message has exactly one valid byte
  representation, with no deterministic-encoding profile to enforce.
- **Human-readable `alg` names.** Names such as `"ES256"` and
  `"MLDSA65-Ed25519"` appear as text in `pay`, with no registry lookup needed
  to know what signed a message.
- **Native streaming in v1.** Kind 4 signs and verifies content of unknown
  length in one pass with bounded memory, with the coz as a trailer.
- **Nearly the same size as COSE.** On the same JSON payload, Boz is within
  4 to 5 bytes of COSE_Sign1 (see Size).

## Side by side

| Topic          | Boz (v1)                    | COSE                        |
| -------------- | --------------------------- | --------------------------- |
| Encoding       | 8-byte header + lengths     | CBOR                        |
| Dependencies   | None beyond Coz             | CBOR codec                  |
| JSON sibling   | Same identity as Coz        | Not compatible with JWS     |
| Conversion     | Lossless, no re-signing     | Re-sign to or from JWS      |
| `alg` labels   | Names, e.g. `"ES256"`       | Numbers, e.g. -7            |
| Determinism    | One encoding, kinds 1 to 3  | Only if CDE is enforced     |
| Streaming      | Built in (kind 4)           | Not built in                |
| Signing        | Single signature            | Single and multiple         |
| Encryption     | Not in v1                   | Single and multi-recipient  |
| MACs           | Via Coz symmetric signing   | `COSE_Mac`                  |

The sections above and below explain these rows.

## Size

Sizes below are exact, in bytes. "COSE JSON" and "COSE CBOR" are
`COSE_Sign1` with a JSON payload and with a CBOR payload. Boz and Coz sizes
come from the Boz Go encoder. COSE sizes are for a tagged `COSE_Sign1`:
tag 18, an array of four items, a protected header `{1: alg}` encoded as a
byte string, an empty unprotected map, the payload as a byte string, and the
signature as a byte string. An untagged `COSE_Sign1` is 1 byte smaller.

The example payload is 59 bytes:

```json
{"alg":"ES256","now":1623132000,"typ":"example/msg/create"}
```

| Message               | Coz JSON | Boz kind 1 | COSE JSON | COSE CBOR |
| --------------------- | -------- | ---------- | --------- | --------- |
| ES256                 | 162      | 139        | 134       | 109       |
| `"MLDSA65-Ed25519"`   | 4,584    | 3,458      | 3,454     | 3,419     |

1 MiB of binary content, ES256:

| Format                   | Bytes     | Overhead |
| ------------------------ | --------- | -------- |
| Coz JSON (content apart) | 198       | n/a      |
| Boz kind 3               | 1,048,759 | 183      |
| Boz kind 4 (stream)      | 1,048,768 | 192      |
| COSE_Sign1               | 1,048,654 | 78       |

- **Same JSON payload, nearly the same size.** Carrying the same JSON
  payload, Boz is 5 bytes larger than COSE_Sign1 for ES256 (139 vs 134) and
  4 bytes larger for `"MLDSA65-Ed25519"` (3,458 vs 3,454). That is
  essentially the same wire size, without pulling in CBOR, giving up
  human-readable JSON, or giving up lossless conversion with Coz.
- **Where COSE is smaller.** COSE_Sign1 reaches 109 bytes for ES256 and
  3,419 bytes for `"MLDSA65-Ed25519"` only by replacing the JSON payload
  with an integer-keyed CBOR map (`{1:"ES256", 2:1623132000,
  3:"example/msg/create"}`, 34 bytes). That needs a CBOR schema shared by
  every reader and gives up JSON interoperability and readability.
- **Large signatures.** COSE does not yet register an algorithm ID for
  `"MLDSA65-Ed25519"`, so the COSE protected header is counted as if the ID
  fit in one byte; a two-byte ID adds 1 byte. Both formats save about 1.1 KB
  over Coz JSON, which spends about a third more on the b64ut `sig`.
- **Binary content.** Boz kind 3 carries the content together with the coz
  that signs its `dig`, so its 183 bytes of overhead include signed,
  structured metadata (`alg`, `typ`, and `dig`). The 78-byte COSE_Sign1
  overhead carries the content as its payload and no metadata beyond the
  numeric `alg`. Even so, both are within about 0.01% of 1 MiB, and Boz kind
  4 (192 bytes of overhead) adds single-pass streaming for content whose
  length is not known in advance.

Coz JSON is already compact for small classical messages: 162 bytes versus
139 bytes for Boz on ES256. Boz's biggest wins are large, post-quantum
signatures, where it saves about 1.1 KB on `"MLDSA65-Ed25519"`, and raw or
streamed binary content.

## Choosing between them

**Choose Boz** when:

- the same messages are also used as JSON Coz, and converting between the
  human-readable and binary forms should be lossless and should not require
  signing again,
- a small, easy-to-audit parser with no CBOR dependency is wanted,
- each message should have exactly one valid byte representation, which
  kinds 1 to 3 guarantee,
- human-readable `alg` names and signed metadata should stay readable after
  conversion back to Coz, or
- content of unknown length must be signed and verified while streaming, in
  one pass with bounded memory.

**When COSE makes sense:**

- the system is already CBOR-native, such as WebAuthn attestation, IoT, NFC,
  or Matter, and its payloads are CBOR rather than JSON, or
- IETF-standardized multiple signatures, MACs, or multi-recipient encryption
  are needed today.
