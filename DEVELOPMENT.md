# TransferChain PBKDF2 — developer guide

**Version:** 1.0.0. Derives a key of a specified length from a password and
salt. PBKDF2 is not encryption; the same password, salt, hash, iteration and
keyLength produce the same result. [Installation and usage](README.md).

## Source map

| File                               | Responsibility                                 |
| ---------------------------------- | ---------------------------------------------- |
| [www/PBKDF2.js](www/PBKDF2.js)     | Password Unicode checks, binary salt transport |
| [Android](src/android/PBKDF2.java) | BC lightweight, per-call byte buffers          |
| [iOS](src/ios/PBKDF2.swift)        | CommonCrypto, background execution             |
| [plugin.xml](plugin.xml)           | PBKDF2 service / CryptoKit.PBKDF2 global       |

## API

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

The example runs after deviceready. Inputs and consumer functions are supplied
by the caller; owned secret buffers are cleared when the operation finishes.
Details: [API](docs/API.md).

The example cost parameter demonstrates the API; choose application policy
through measurement on target devices. Do not copy the example as a performance
or security recommendation.

| Parameter  | Unit and accepted value                         |
| ---------- | ----------------------------------------------- |
| password   | Required string; at most 1024 UTF-16 code units |
| salt       | Uint8Array/ArrayBuffer; 0–1024 bytes            |
| iterations | Required integer; 1–2,000,000                   |
| keyLength  | Required integer; 1–1024 **bytes**              |
| hash       | SHA256 or SHA512; SHA256 if omitted             |
| Result     | Promise<Uint8Array>; keyLength bytes            |

Empty passwords are supported for test/protocol compatibility; this does not
mean the application should allow them. The salt lower bound does not replace
password policy either. Generate random salts for new records; persist salt,
hash, iterations and keyLength with the encrypted data format.

## Native flow and text equality

Cordova action derive, service PBKDF2. Args[0] is the password, iterations,
keyLength and hash metadata object; args[1] is the salt ArrayBuffer. There is no
custom Base64 layer.

Android uses the pinned BC1.87 lightweight API; it does not globally register a
JCA provider. keyLength × 8 exists only at the native BC boundary. iOS
CommonCrypto uses byte lengths. Empty passwords are supported. derive requires a
salt of at least one byte; only deriveBytes accepts an empty salt.

Passwords are neither normalized nor trimmed. Unicode scalar checks reject lone
surrogates. iOS UTF-8 and Android provider behavior are compared using
Unicode/NUL/empty-password vectors. Adding normalization derives a different key
for stored data.

Android SHA256/SHA512 uses the pinned BC lightweight implementation. There is no
API-level-dependent JCA selection or fallback to another hash algorithm.

## Concurrency and memory

Android uses the Cordova thread pool; iOS uses GCD through Cordova
run(inBackground:). Native admission allows at most max(1, processorCount - 1)
concurrent jobs; additional jobs reject with BUSY. Each call uses its own
context and buffers. Reset/destroy suppresses old results with CANCELLED;
buffers are not wiped before the running provider finishes.

The caller limits concurrent derivations and the resource budget. The plugin
does not provide transactions or a JS work queue. Started derivations cannot be
cancelled.

Preserve mutable byte cleanup and Swift temporary-data cleanup. Reliable wiping
of immutable JS/Java strings is not guaranteed. Do not log passwords or derived
keys.

## Errors and development

INVALID_ARGUMENT: parameter type/range or Unicode error. RESOURCE_LIMIT:
insufficient memory. BUSY: native capacity full. CANCELLED: lifecycle ended.
OPERATION_FAILED: other native error.

Errors are Promise rejections with code and message fields. Successful results
are Uint8Array.

When adding hash support, update the JS allowlist, both native algorithm
mappings, error contract and native vectors together. Do not silently clamp
parameters to lower/upper bounds; reject unsupported values.

[Bridge tests](tests/js/bridge.test.js),
[Java tests](tests/native/PBKDF2Tests.java) and
[fixtures](tests/fixtures/pbkdf2-vectors.json) are included in the plugin.
Preserve boundary, Unicode/NUL, SHA256/SHA512 known-answer, concurrent-call and
recovery-after-error scenarios. Platform setup: [TESTING](docs/TESTING.md).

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

For the host suites, the user may acquire the pinned JAR from Maven Central in
the application root. The versioned filename keeps the baseline cache intact:

```sh
jar=bcprov-jdk18on-1.87.jar
mkdir -p .build-cache/crypto
curl -fL "https://repo.maven.apache.org/maven2/org/bouncycastle/bcprov-jdk18on/1.87/$jar" -o ".build-cache/crypto/$jar"
printf '%s  %s\n' 12d2d3dd82a9ec15e92ec7c7943ee64f6097c6dc12c07e984f1693b77565b9aa ".build-cache/crypto/$jar" | sha256sum -c -
```

The application host's `pnpm test:plugins:native` runs the JVM integration
suite. It and the iOS XCTest read the same [frozen OpenSSL reference
fixture](tests/fixtures/pbkdf2-aes.json): SHA256 with Unicode/NUL, SHA512 with
raw non-UTF-8 bytes and empty salt, a fixed GCM nonce/AAD/tag, and a stored V1
CTR/HMAC message. Decrypt the fixture itself, not a fresh round trip. The JVM
also checks new V1 ciphertext and MAC using its emitted IV, without changing
the public API. The same fixture must pass with both providers; a host pass
does not establish device or iOS acceptance.

The Android install/prepare hook adds only bcprov-jdk18on to the Jetifier
ignorelist field in gradle.properties and preserves existing values. BC does not
use Android support-library APIs; multi-release Java25 classes do not pass
through the Jetifier parser. The jar is unchanged and Jetifier is not disabled
globally. Verify the Android build with this configuration.

The Gradle reference excludes only the duplicate OSGi metadata path
META-INF/versions/9/OSGI-INF/MANIFEST.MF from Android packaging. This addresses
the BC/jspecify collision; executable classes and license resources remain.
