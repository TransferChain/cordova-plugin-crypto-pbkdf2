# Usage and API

All examples run inside an async function after Cordova `deviceready`. They call
the public JavaScript module registered by plugin.xml. Consumer functions such
as consumeKey are placeholders supplied by the caller.

## Interface

`CryptoKit.PBKDF2.derive({ password, salt, iterations, keyLength, hash })`
returns Promise<Uint8Array>. password is a valid Unicode string (up to 1024
UTF-16 units; empty is accepted); salt is Uint8Array or ArrayBuffer (0–1024
bytes). iterations and keyLength are integer counts; keyLength is bytes. Select
hash explicitly as SHA256 or SHA512.

```js
const salt = await CryptoKit.Random.randomBytes(16)
let key
try {
  key = await CryptoKit.PBKDF2.derive({
    password,
    salt,
    iterations: 310000,
    keyLength: 32,
    hash: 'SHA256'
  })
  await consumeKey(key)
} finally {
  key?.fill(0)
  salt.fill(0)
}
```

password and consumeKey belong to the calling application; Random is a separate
plugin. Choose a work factor for the application's security policy, not from
this illustrative value alone. The immutable password string cannot be
overwritten by fill(0). Do not cache or log it. Keep input bytes unchanged until
the call settles. See the developer guide for native bounds.

## Errors and lifecycle

Handle rejected promises or failure callbacks explicitly. Do not substitute
plaintext, predictable keys or weaker algorithms after failure. Keep caller
buffers valid until async work completes, and wipe only buffers you own.

[Developer guide](../DEVELOPMENT.md) · [Security policy](../SECURITY.md) ·
[README](../README.md)

## Binary input extension

deriveBytes({password, salt, iterations, keyLength, hash}) accepts arbitrary
password bytes (0..4096), including invalid UTF-8, through Uint8Array or
ArrayBuffer. Salt is 1..1024 bytes in derive and 0..1024 bytes in deriveBytes; use
an empty salt only for an existing format that has none. derive retains its
Unicode string semantics. deriveBytes transports metadata, salt and password as
separate arguments. Owned snapshots are wiped after native settlement; caller
buffers are preserved. Wrong-length binary results are wiped before rejection.
CommonCrypto receives a nonnull pointer for empty passwords.

Android dependency: org.bouncycastle:bcprov-jdk18on:1.87, MIT license in
vendor/LICENSE.bc.html. The host runner pins the jar SHA256. Output profiles are
not silently changed; SHA256/SHA512 and existing Unicode/NUL vectors remain
required. Admission/reset tests live in the shared native crypto suite.
