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

| Topic | Boz (v1) | COSE (RFC 9052, RFC 9053) |
| ----- | -------- | ------------------------- |
| Wire format and dependencies | 8-byte header, big-endian lengths, canonical JSON `pay`, raw `sig`. No external encoding library. | CBOR encoding; needs a CBOR encoder and decoder. |
| JSON sibling parity | Same `cad`, `sig`, `czd`, and `tmb` as Coz. A signature made in either encoding verifies in the other, and Coz to Boz and back is lossless. | Not signature compatible with JOSE/JWS. The signed bytes (`Sig_structure`) differ, so converting to or from JWS means signing again. |
| Alg and header labels | Human-readable `alg` names in `pay`, such as `"ES256"` and `"MLDSA65-Ed25519"`. | Numeric labels, such as -7 for ES256 and -8 for EdDSA, in protected and unprotected header maps. Compact, but opaque without the registry. |
| Determinism | Kinds 1 to 3 have exactly one valid byte representation. Kind 4 depends on chunk boundaries, but its trailer coz is identical. | CBOR allows several encodings of the same value unless deterministic encoding is enforced. Unprotected headers can change without breaking the signature. |
| Unknown-length streaming | Built in (kind 4): `alg` prefix, length-prefixed chunks, a zero terminator, and a coz trailer. One pass, bounded memory. | Not built in. The payload is a CBOR byte string whose length is written before its bytes, so streaming needs detached payloads or application framing. |
| Built-in features | Signed cozies, keys, attached binary content, and streaming. Encryption and multiple signatures are not part of v1. | Single and multiple signatures (`COSE_Sign1`, `COSE_Sign`), MACs, single and multiple recipients for encryption, and countersignatures. |

## Size

Sizes below are exact. Boz and Coz sizes come from the Boz Go encoder. COSE
sizes are for a tagged `COSE_Sign1`: tag 18, an array of four items, a
protected header `{1: alg}` encoded as a byte string, an empty unprotected
map, the payload as a byte string, and the signature as a byte string. An
untagged `COSE_Sign1` is 1 byte smaller.

The example payload is 59 bytes:

```json
{"alg":"ES256","now":1623132000,"typ":"example/msg/create"}
```

| Message | Coz JSON | Boz | COSE_Sign1, JSON payload | COSE_Sign1, CBOR payload |
| ------- | -------- | --- | ------------------------ | ------------------------ |
| ES256, 64-byte `sig` | 162 | 139 (kind 1) | 134 | 109 |
| `"MLDSA65-Ed25519"`, 3,373-byte `sig` | 4,584 | 3,458 (kind 1) | 3,454 | 3,419 |
| 1 MiB binary content, ES256 | 198 (content separate) | 1,048,759 (kind 3); 1,048,768 (kind 4) | 1,048,654 (content as payload) | n/a |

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
