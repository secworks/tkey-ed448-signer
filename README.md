# TKey Ed448ph Signer

This device app signs with Ed448ph and an empty EdDSA context. It is
based on Tillitis's Ed25519 device signer at `50ebbf905ba5` and runs on
the existing iCE40/PicoRV32 TKey. The client computes
`SHAKE256(original_message, 64 bytes)` and sends those 64 bytes to the
TKey. The device app passes the digest to libdecaf with the Ed448ph
flag set and waits for touch before signing. It returns a raw 57-byte
public key and a raw 114-byte signature. A verifier can use the original
message directly.

- [Tillitis tkey-device-signer](https://github.com/tillitis/tkey-device-signer/tree/50ebbf905ba5617d490a6c29dc3ebc2a279573f7)
- [RFC 8032, Ed448 and Ed448ph](https://www.rfc-editor.org/rfc/rfc8032.html#section-5.2)
- [FIPS 186-5, Digital Signature Standard](https://csrc.nist.gov/pubs/fips/186-5/final)
- [SP 800-186, curve parameters](https://csrc.nist.gov/pubs/sp/800/186/final)
- [FIPS 202, SHAKE256](https://csrc.nist.gov/pubs/fips/202/final)
- [libdecaf 1.0.5 and upstream license](vendor/libdecaf/README.md)

## Attribution and licenses

- **Tillitis AB** developed the original Ed25519 device signer. This
  project reuses its device app structure and framing code and preserves
  the original copyright notices and BSD-2-Clause license terms.
  [Original tkey-device-signer](https://github.com/tillitis/tkey-device-signer/tree/50ebbf905ba5617d490a6c29dc3ebc2a279573f7)
- **This project** develops the Ed448ph device app and host client,
  including the CDI-based KMAC256 key derivation, the Ed448ph
  integration, and the verification and timing tools.
- **Libdecaf 1.0.5** is third-party code by Mike Hamburg and other
  libdecaf contributors. The vendored Ed448 and Keccak code retains its
  upstream notices and license terms, including the MIT license for the
  core implementation. [Vendor attribution](vendor/libdecaf/README.md)
  · [Upstream license notices](vendor/libdecaf/LICENSE.txt)

## CDI and key derivation

At startup the device app serializes the 32-byte CDI in little-endian
word order. It computes KMAC256 with the CDI as the key, an empty
message, the ASCII customization string `tkey-ed448-signer/seed/v1`
without a trailing NUL, and an output length of 456 bits. The 57-byte
output is the private Ed448 seed. KMAC256 uses the same software Keccak
permutation as libdecaf's SHAKE256. The device app erases the CDI copy,
the KMAC sponge and the temporary seed.

The same CDI gives the same key pair. The CDI depends on the device,
the app image and any user-supplied secret, so changing those inputs
can change the exported key. The customization string belongs to the
KMAC derivation. Ed448ph uses the empty context. The CDI-derived key
lifecycle is project-specific and has no FIPS validation claim.
[NIST SP 800-185, KMAC256](https://csrc.nist.gov/pubs/sp/800/185/final)

## Build

The device app uses Clang with RV32 support, LLD and LLVM objcopy.
Build the pinned Tillitis SDK from the repository root:

```sh
./build.sh
make hardware-client
```

`build.sh` uses `.deps/tkey-libs` and fetches SDK commit
`4b9af40e9ad08e24640ea589a5b1ec222ab8e7b0` on first use. To use an
already built SDK, run `make LIBDIR=/path/to/tkey-libs`. Use the same
LLVM toolchain for the SDK and the device app. The host client needs
Go 1.24 or later and fetches its pinned Go dependencies on first use.

The device app is `build/tkey-ed448-signer.bin` and the client is
`build/tkey-ed448-sign`. The app linker reserves at least 8 KiB for
stack within the 128 KiB RAM budget.

## Sign and verify

Plug in a TKey in loader mode. From the repository root:

```sh
./build/tkey-ed448-sign message.txt
python3 tests/interop.py message.txt ed448-public.key message.txt.sig
```

Touch when the LED flashes green. The client exports the raw public key
to `ed448-public.key` and writes the detached signature next to the
message. Pass `-port /dev/cu.usbmodem…` to select a device
explicitly. Existing signatures are protected from overwrite. The
client accepts an existing public key file only if it matches the
device key.

The verifier uses the Ed448ph instance of OpenSSL on the original
message, with an empty context. OpenSSL 3.5.9 was tested. Set the
`OPENSSL` environment variable if the system `openssl` is LibreSSL or
another version without Ed448ph support.

## Tests and measurements

```sh
make test
make test-rv32
make test-interop OPENSSL=/path/to/openssl
(cd client && go test ./...)
```

The crypto tests compare public keys and signatures separately against
RFC 8032 §7.4 and §7.5, cover the SHAKE256 empty and 1600-bit examples,
check KMAC256 against an OpenSSL reference, and recreate a key and
signature from the same CDI. The interop test verifies on the original
message and rejects a changed message and pure Ed448. Verification of
a signature from a physical TKey has also passed using this procedure.

| Measurement | Result |
| --- | ---: |
| Regular device app image | 32,228 bytes |
| Regular device app BSS | 8 bytes |
| QEMU crypto test observed stack use | 2,976 bytes |
| QEMU KMAC256 | 58,415 instructions |
| QEMU Ed448 key generation after KMAC256 | 4,391,596 instructions |
| QEMU Ed448ph signing | 4,575,463 instructions |
| Physical TKey key generation including KMAC256, host clock | 1.48 s |
| Physical TKey Ed448ph signing mean, host clock, 7 runs | 1.51 s |
| Physical TKey Ed448ph signing median, host clock, 7 runs | 1.51 s |

These are elapsed times on the host's monotonic clock, measured
between the device's start and result frames. Signing was measured
after touch. The same
run reported 13,032,895 device timer ticks for key generation and
13,385,497 ticks for the last signing. The host measurements are
independent of the TKey clock frequency.

The QEMU test prints the three instruction counts and the observed
stack use in hexadecimal. QEMU counts retired instructions, and the
stack measurement covers the RV32 crypto test.

A hardware restart test reproduced the same exported public key.
To repeat it, replug the same TKey, then check the exported key
against the file from the earlier signing run:

```sh
./build/tkey-ed448-sign -public-key-only -public-key ed448-public.key
```

For physical timing, build the separate measurement app and replug
the TKey before loading it. The measurement image has a different CDI,
so use a separate public key and signature file.

```sh
make measure hardware-client
./build/tkey-ed448-sign -timings -repetitions 7 -public-key measure-public.key \
  -signature measure.sig message.txt
```

One touch authorizes the measurement batch for the same prehash. The
client uses the host's monotonic clock to measure the interval between
a start frame and a result frame of equal size. Key generation includes
KMAC and key derivation. The first signing start frame comes after
touch. The result reports each signing, the mean and median in
seconds, rounded to two decimal places. USB scheduling and receive latency can
add variation. The measurement app also uses the TKey's timer to
report timer ticks for key generation and the last signing.
[TKey timer](https://dev.tillitis.se/hw/#timer)

The private operations use libdecaf's constant-time scalar paths. The
device image links without a heap allocator. Physical side-channel
resistance has not been evaluated.

## Device protocol

The regular device app reports `tk1 e448`, version 1. The measurement app
reports `tk1 e44m`, version 2. Both use the Tillitis Framing Protocol.

| Command | Code | Request frame | Response |
| --- | --- | ---: | --- |
| Get public key | `0x01` | 1 | `0x02`, 57-byte key in a 128-byte frame |
| Set input size | `0x03` | 32 | `0x04`, status in a 4-byte frame. Size must be 64. |
| Load prehash | `0x05` | 128 | `0x06`, status in a 4-byte frame |
| Sign | `0x07` | 1 (regular), 4 (measurement) | `0x08`, status and 114-byte signature in a 128-byte frame |
| Get app name and version | `0x09` | 1 | `0x0a`, identity in a 32-byte frame |
| Get ROM firmware hash | `0x0b` | 32 | `0x0c`, status and SHA-512 digest in a 128-byte frame |
| Get cycle counts, measurement app only | `0x0d` | 1 | `0x0e`, two little-endian 32-bit counters in a 32-byte frame |
| Measure key generation, measurement app only | `0x0f` | 1 | `0x10` followed by `0x11`, both 128-byte frames |

Frame sizes exclude the framing header byte. Set size encodes 64 as a
little-endian 32-bit integer. Load prehash contains exactly 64 digest
bytes followed by zero padding. For the measurement app, the first
byte after the Sign command is the number of trials (1–32). It sends
`0x10` immediately before each signing and `0x08` when done. The legacy ROM hash command retains
its SHA-512 response. Key derivation and signing use the Keccak family.
