# anywhere-crypto

The BoringSSL primitives that [`boring`](https://crates.io/crates/boring) does not expose through its
safe interface, for the Rust crates of Anywhere on Linux and Android. Each one is a thin wrapper around
the BoringSSL function; no cryptography is implemented here.

This is the one crate of the family that contains `unsafe` code, so that the others can forbid it.

## ChaCha20

`chacha20::xor(key, nonce, counter, data)` XORs `data` in place with the ChaCha20 keystream of RFC 8439,
starting at block `counter`. Encryption and decryption are the same call, and XORing zeros yields the
keystream itself, which is how QUIC header protection takes its mask.

```rust
use anywhere_crypto::chacha20;

let mut mask = [0u8; 5];
chacha20::xor(&key, &nonce, counter, &mut mask);
```

The key is 32 bytes (`chacha20::KEY_LEN`) and the nonce 12 (`chacha20::NONCE_LEN`). The block counter
is 32 bits and wraps on overflow. Nothing is authenticated: use the ChaCha20-Poly1305 AEAD of `boring`
for anything that is not a keystream by specification.

## QUIC handshakes

`quic::ServerHandshake` runs the server side of a TLS 1.3 handshake for QUIC. `quic::enable` prepares
the `SslContextBuilder` of `boring`. `receive(level, data)` takes CRYPTO data and returns the traffic
secrets and the data to send as `Output`s, or the alert that closes the connection.

## Requirements

Rust 1.88 or later. `boring-sys` builds BoringSSL from source, which needs CMake, a C and C++ compiler
and libclang. For Android, set `ANDROID_NDK_HOME` to the NDK and leave `CC_aarch64_linux_android` unset.
A crate that also depends on `boring` shares the same BoringSSL build.
