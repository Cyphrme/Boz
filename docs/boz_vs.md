# Boz vs COSE

[COSE](https://www.rfc-editor.org/rfc/rfc9052) (CBOR Object Signing and
Encryption, RFC 9052 and RFC 9053) and [Boz](../README.md) both put signatures
and binary data in a compact binary container. They start from different
ideas, and each fits some uses better than the other. This note compares
them.

## Philosophy

**COSE** rebuilds JOSE (JSON Object Signing and Encryption) on CBOR, the
binary data model of RFC 8949. It defines its own message structures:
numeric algorithm and header labels from IANA registries, a protected header
map whose bytes are signed, an unprotected header map that is not signed, and
a `Sig_structure` array that wraps the payload and headers to form the bytes
that are signed. COSE payloads may be any bytes, including CBOR.

**Boz** is a thin binary framing layer around
[Coz](https://github.com/Cyphrme/Coz).
An 8-byte header (`"boze"`, version, kind, flags) and big-endian length
prefixes wrap the same canonical JSON `pay` bytes and the same `sig` that
Coz uses. Nothing about signing or hashing changes, so a Boz message has the
same `cad`, `sig`, `czd`, and `tmb` as the Coz it came from. Boz needs no
CBOR or MessagePack library, and version 1 includes a chunked stream kind for
content whose length is not known ahead of time.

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

Notes on the numbers:

- **Small messages.** With the JSON payload, COSE_Sign1 is 5 bytes smaller
  than Boz kind 1 for ES256. With the same data encoded as CBOR with integer
  keys (`{1:"ES256", 2:1623132000, 3:"example/msg/create"}`, 34 bytes),
  COSE_Sign1 is 109 bytes, 30 bytes smaller than Boz. This is where COSE is
  clearly smaller.
- **Large signatures.** For `"MLDSA65-Ed25519"`, Boz (3,458) and COSE with
  the JSON payload (3,454) are 4 bytes apart. COSE does not yet register an
  algorithm ID for this composite signature, so the COSE protected header is
  counted as if the ID fit in one byte; a two-byte ID adds 1 byte. The CBOR
  payload saves 35 bytes. Both save about 1.1 KB over Coz JSON, which spends
  about a third more on the b64ut `sig`.
- **Binary content.** Boz kind 3 carries the content plus the coz that signs
  its `dig`, an overhead of 183 bytes for this `pay`. COSE_Sign1 carries the
  content as its payload and signs it directly, an overhead of 78 bytes.
  Boz kind 4 adds 9 more bytes for the `alg` prefix, one chunk length, and
  the terminator, for 192 bytes of overhead, and works when the content
  length is not known in advance. Relative to 1 MiB, all of these are within
  about 0.01%.

## When each fits best

**COSE fits best** when:

- the system is already CBOR-native and very constrained, such as WebAuthn
  attestation, IoT, NFC, or Matter, and saving tens of bytes on small
  messages matters,
- numeric algorithm IDs and CBOR payloads are acceptable, or
- IETF-standardized multiple signatures, MACs, or multi-recipient encryption
  are needed today.

**Boz fits best** when:

- the same messages are also used as JSON Coz, and converting between the
  human-readable and binary forms must be lossless and must not require
  signing again,
- a small parser with no CBOR dependency is wanted,
- each message should have exactly one valid byte representation, which
  kinds 1 to 3 guarantee, or
- content of unknown length must be signed and verified while streaming, in
  one pass with bounded memory.
