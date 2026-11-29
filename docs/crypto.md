# Crypto module

Namespace `Burrow::Crypto`. Files: `include/burrow/crypto/{crypto,error,replay_window}.hpp`, `src/crypto/{crypto,replay_window}.cpp`.

This module is a small, typed wrapper around libsodium. It knows about keys, nonces, buffers and errors. It does **not** know about packets, sessions, sockets or the handshake order. Those live in the modules above it (`protocol`, `channel`, `server`, `client`).

Depends on: `core` (`Byte`, `Result`, `fail`) and libsodium.

---

## 1. Where the crypto is used

Two different constructions are used, one for each phase of the protocol.

| Phase | Primitive | Keys | Functions |
|---|---|---|---|
| Handshake (HELLO / REPLY boxes) | `crypto_box` = X25519 + XSalsa20 + Poly1305 | static keys of client and server | `cryptoBoxEasy`, `cryptoBoxOpenEasy` |
| Session key agreement | `crypto_kx` = X25519 + BLAKE2b | ephemeral keys, one pair per handshake | `generateEphermalKeyPair`, `deriveClientSessionKeys`, `deriveServerSessionKeys` |
| Data packets | XChaCha20-Poly1305 (IETF AEAD) | the two session keys (`rx`, `tx`) | `sealPacket`, `openPacket` |
| Anti-replay | sliding bitmap | none | `ReplayWindow` |

```
CLIENT                                                     SERVER
 generate ephemeral pair (e_pk, e_sk)
 HELLO  = [clientPk][nonce] + box( e_pk | timestamp )   -->   open box with static keys
        (static keys, crypto_box)                             generate ephemeral pair (es_pk, es_sk)
                                                              derive rx/tx from (es_sk, e_pk), wipe es_sk
 open box, derive rx/tx from (e_sk, es_pk), wipe e_sk  <--   REPLY = [nonce] + box( es_pk | sid | ip | ... )

 DATA = [header = AD][ciphertext][tag]   <------------->     DATA   (XChaCha20-Poly1305 with rx/tx)
```

The static keys only protect and authenticate the two handshake messages. The session keys come from the ephemeral keys alone. After the ephemeral secrets are wiped, a later leak of a static private key does not reveal old traffic (forward secrecy). It does allow impersonation from that point on.

---

## 2. Types and sizes

| Name | Size (bytes) | libsodium constant | Meaning |
|---|---|---|---|
| `PK_LEN` | 32 | `crypto_box_PUBLICKEYBYTES` | public key |
| `SK_LEN` | 32 | `crypto_box_SECRETKEYBYTES` | secret key |
| `NONCE_LEN` | 24 | `crypto_box_NONCEBYTES` | nonce (box and data packets) |
| `MAC_LEN` | 16 | `crypto_box_MACBYTES` | authentication tag |
| `KEY_LEN` | 32 | `crypto_kx_SESSIONKEYBYTES` | one directional session key |

```cpp
using PK = std::array<Byte, PK_LEN>;        using SK  = std::array<Byte, SK_LEN>;
using EPK = PK;                             using ESK = SK;          // ephemeral
using Nonce = std::array<Byte, NONCE_LEN>;
using SessionKey = std::array<Byte, KEY_LEN>;

struct EKeyPair   { EPK e_pk; ESK e_sk; };
struct SessionKeys { SessionKey rx; SessionKey tx; };   // wiped in the destructor
```

`SessionKeys` wipes `rx` and `tx` when it is destroyed. Copies are allowed, and each copy wipes itself, so keep copies to a minimum.

The tag is 16 bytes in both constructions (`crypto_box` and XChaCha20-Poly1305), so `MAC_LEN` is used for both.

---

## 3. Error handling

Every function that can fail returns `Result<T>`, which is `std::expected<T, std::error_code>`. Success is a value (or `{}` for `Result<void>`). Failure carries a `std::error_code` from the `crypto` category.

```cpp
auto r = Crypto::openPacket(key, buf, ad, nonce);
if (!r) {
    if (r.error() == Crypto::Error::DecryptionFailed) { /* forged or corrupted */ }
    return std::unexpected(r.error());      // pass up unchanged
}
size_t plainLen = *r;
```

| `Error` | Returned by | When |
|---|---|---|
| `InitFailed` | `init` | libsodium could not be initialised |
| `InvalidHexLength` | `decodeHex` | string length is not `2 * length` |
| `HexDecodeFailed` | `decodeHex` | a character is not hex |
| `InvalidDecodedSize` | `decodeHex` | decoded size differs from `length` |
| `KeypairFailed` | `generateEphermalKeyPair` | key generation failed |
| `BoxEncryptFailed` | `cryptoBoxEasy` | libsodium refused (weak public key) |
| `DecryptionFailed` | `cryptoBoxOpenEasy`, `openPacket` | tag did not verify (see below) |
| `InvalidCiphertextLength` | `cryptoBoxOpenEasy`, `openPacket`, `cryptoBoxEasy` (span form) | input shorter than a tag, or output buffer too small |
| `InvalidPlaintext` | `cryptoBoxOpenEasy` (span form), `sealPacket` | output buffer too small |
| `KeyDerivationFailed` | `deriveClientSessionKeys`, `deriveServerSessionKeys` | the peer public key is a weak point (for example all zeros) |
| `EncryptionFailed` | `sealPacket` | libsodium returned an error |

`FileOpenFailed`, `FileReadFailed`, `InvalidNonceLength`, `InvalidPublicKeyLength`, `InvalidSecretKeyLength` and `InvalidKey` are declared but no function in this module returns them now. They are kept so the numeric values of the enum stay the same as in the old `Status` enum.

**`DecryptionFailed` is deliberately vague.** A wrong key, a wrong nonce, a changed header, a changed byte and a corrupted packet all give the same error. Do not tell the network why a packet was rejected.

Enum values start at 1. Value 0 is "no error" in `std::error_code`.

---

## 4. Function reference

### `Result<void> init()`
Initialises libsodium. Call it once at startup before any other function here.
It fails whenever `sodium_init()` returns anything other than 0. libsodium returns `1` when it was already initialised, so a second call reports `InitFailed`.

### `Result<Bytes> decodeHex(std::string_view hex, size_t length)`
Decodes a hex string into exactly `length` bytes. It accepts upper and lower case and rejects every other character, including spaces. It does not read files. Typical use: parsing keys from the config.
The caller should wipe the source string afterwards if it held a secret.

### `Result<EKeyPair> generateEphermalKeyPair()`
Creates a fresh ephemeral pair (`crypto_kx_keypair`) for one handshake. Send `e_pk` to the peer. Never send `e_sk`, and wipe it right after the session keys are derived.

### `void addRandomBytes(void* buf, size_t size)`
Fills `buf` with cryptographically secure random bytes. Use it for handshake nonces. It is not for data packets (see section 6).

### `void clearBuffer(void* buf, size_t size)`
`sodium_memzero`. The compiler cannot optimise it away, unlike `memset`. Use it for any secret: keys, ephemeral secrets, plaintext you no longer need.

### `Nonce makeNonce(uint64_t counter)`
Builds the 24-byte nonce for a data packet: the counter is copied into the first 8 bytes and the remaining 16 bytes are zero. The copy uses the host byte order, so both ends must have the same endianness (every x86-64 and ARM Linux target is little-endian). If you ever need a mixed network, store the counter explicitly as little-endian.

### `cryptoBoxEasy` / `cryptoBoxOpenEasy` (handshake boxes)

```cpp
Result<void>  cryptoBoxEasy    (ConstByteSpan plaintext,  const Nonce&, const PK& pk, const SK& sk, ByteSpan ciphertext);
Result<void>  cryptoBoxOpenEasy(ConstByteSpan ciphertext, const Nonce&, const PK& pk, const SK& sk, ByteSpan plaintext);
Result<Bytes> cryptoBoxEasy    (ConstByteSpan plaintext,  const Nonce&, const PK& pk, const SK& sk);   // allocates
Result<Bytes> cryptoBoxOpenEasy(ConstByteSpan box,        const Nonce&, const PK& pk, const SK& sk);   // allocates
```

* `pk` is always the **other** side's public key. `sk` is always **your own** secret key. The same rule applies when sealing and when opening.
* Layout of the box: `[ tag 16 ][ ciphertext n ]`. The tag comes first. The nonce is not in the box and travels next to it.
* The output buffer must be at least `plaintext.size() + MAC_LEN` for sealing, and `ciphertext.size() - MAC_LEN` for opening.
* Opening checks the tag first and decrypts only if it is valid.
* **In place:** opening works with the same buffer as input and output (the plaintext lands at the start of the buffer). The server uses this for the HELLO box, and the tests cover it.
* The nonce must be unique for every box made with the same key pair. Use `addRandomBytes`.
* `crypto_box` has no associated data, so the plaintext header of the HELLO is **not** covered by the tag.

### `deriveClientSessionKeys` / `deriveServerSessionKeys`

```cpp
Result<SessionKeys> deriveClientSessionKeys(const EKeyPair& own, const EPK& serverEpk);
Result<SessionKeys> deriveServerSessionKeys(const EKeyPair& own, const EPK& clientEpk);
```

Argument order: your own pair first, then the **other** side's ephemeral public key. Swapping them gives different keys and every packet fails authentication.

Inside, both sides compute `S = X25519(own_sk, peer_pk)` and then `BLAKE2b-512(S || client_pk || server_pk)`. The hash input is always client first, then server, so both sides get the same 64 bytes. These split into two 32-byte halves, K1 and K2, which are assigned in opposite order on the two sides:

| | `rx` | `tx` |
|---|---|---|
| client | K1 | K2 |
| server | K2 | K1 |

So `client.tx == server.rx` and `client.rx == server.tx`. One key per direction means a message from the server cannot be replayed back to the server as if it came from the client.

The functions take the pair by `const&`, so **the caller wipes `e_sk`** after a successful call.

### `sealPacket` / `openPacket` (data packets)

```cpp
Result<size_t> sealPacket(const SessionKey& txKey, ByteSpan buffer, size_t plaintextLen,
                          ConstByteSpan ad, const Nonce& nonce);
Result<size_t> openPacket(const SessionKey& rxKey, ByteSpan buffer,
                          ConstByteSpan ad, const Nonce& nonce);
```

XChaCha20-Poly1305 in place. The buffers are fixed-size spans and are never resized, so they can be used directly on io_uring buffers.

```
sealPacket   before: [ plaintext n ][ spare >= 16 ]      after: [ ciphertext n ][ tag 16 ]   returns n + 16
openPacket   before: [ ciphertext n ][ tag 16 ]          after: [ plaintext n ][ stale 16 ]  returns n
```

* `ad` is the packet header. It is authenticated but not encrypted, and it is not part of `buffer`. The receiver must pass the exact bytes it received. One changed byte makes the check fail.
* For a received packet `[ header 13 ][ ciphertext n ][ tag 16 ]`, `ad` is the 13 header bytes and `buffer` is everything after them.
* `plaintextLen` may be 0. A packet of exactly 16 bytes (the tag only) opens to an empty plaintext. The protocol uses this as a **keep-alive**.
* The tag comes **last** here, unlike `crypto_box`, where it comes first.
* **On failure the whole buffer is wiped**, including the plaintext in `sealPacket`. If you want to try a second key on the same packet, copy the packet first.

---

## 5. `ReplayWindow`

Sliding bitmap over the last 64 counters.

```cpp
bool check(uint64_t counter);   // true: new, now recorded.  false: duplicate or older than 64
void reset();
```

* The first counter after construction or `reset()` is always accepted, whatever its value.
* A counter ahead of the highest slides the window. A jump of 64 or more replaces the whole bitmap.
* A counter behind the highest is accepted once if it is within 63 of the highest and has not been seen. A distance of 64 or more is rejected.
* **Call it only after `openPacket` succeeded.** A forged packet must never move the window.
* Not thread-safe. Use one window per session, owned by the loop thread.
* Reset it when new session keys start, because the counters start again from 0 with the new keys.
* Copying is deleted.

**Order in the receiver:**
1. `openPacket(...)` must succeed first
2. then `replayWindow.check(counter)`
3. only then use the plaintext and update the session

---

## 6. Rules the callers must follow

1. **A nonce must never repeat under one key.** Data packets use the tx counter as the nonce. The counter starts at 0 with every new pair of session keys and must increase by exactly one for every packet sent. When it reaches the maximum value, stop sending and run a new handshake. Never use random nonces for data packets, because with a 24-byte nonce a counter is simpler and cannot collide.
2. **Each direction has its own key.** Seal with `tx`, open with `rx`. Never the other way round.
3. **Wipe secrets** as soon as they are not needed: `e_sk` after key derivation, plaintext hex strings after parsing, session keys when the session ends. `SessionKeys` and `Session::RxKey` / `Tx` wipe themselves, but plain `std::array` copies do not.
4. **Never log keys, nonces tied to keys, or the reason a decryption failed.**
5. **Reject an all-zero or otherwise weak peer key.** `derive*SessionKeys` and `cryptoBoxEasy` already do this and report an error. Do not continue the handshake after that.
6. **Check the error of every call.** All functions are `[[nodiscard]]`-style in intent. Ignoring a failed `openPacket` would mean using a wiped buffer.


---

## 7. Tests

`test/crypto_test.cpp` and `test/replay_window_test.cpp`. They cover hex decoding, box round trips and every failure mode, the in-place box open, the key agreement (`client.tx == server.rx`, a weak key is refused), data packet seal and open (wrong key, nonce, header, tampering, wiped buffer), the empty keep-alive, nonce construction, and all the replay window edges.

```bash
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```