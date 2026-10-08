# TransferChain PBKDF2 — geliştirici kılavuzu

**Sürüm:** 1.0.0. Parola ve salt'tan belirlenen uzunlukta anahtar türetir.
PBKDF2 şifreleme değildir; aynı parola, salt, hash, iteration ve keyLength aynı
sonucu üretir. [Kurulum ve kullanım](README.md).

## Kaynak haritası

| Dosya                              | Sorumluluk                                      |
| ---------------------------------- | ----------------------------------------------- |
| [www/PBKDF2.js](www/PBKDF2.js)     | Password Unicode kontrolü, salt binary taşıması |
| [Android](src/android/PBKDF2.java) | SecretKeyFactory/PBEKeySpec, çağrıya özel durum |
| [iOS](src/ios/PBKDF2.swift)        | CommonCrypto, background execution              |
| [plugin.xml](plugin.xml)           | PBKDF2 service / CryptoKit.PBKDF2 global        |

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

Örnek deviceready sonrasında çalışır. Girdi ve consumer fonksiyonları çağıran
tarafından sağlanır; sahip olunan secret bufferlar işlem bitince temizlenir.
Ayrıntılar: [API](docs/API.md).

Örnek maliyet parametresi API'yi gösterir; uygulama politikasını hedef cihazda
ölçerek seçin. Örneği bir performans veya güvenlik önerisi olarak kopyalamayın.

| Parametre  | Birim ve kabul edilen değer                    |
| ---------- | ---------------------------------------------- |
| password   | Zorunlu string; en fazla 1024 UTF-16 code unit |
| salt       | Uint8Array/ArrayBuffer; 1–1024 byte            |
| iterations | Zorunlu integer; 1–2.000.000                   |
| keyLength  | Zorunlu integer; 1–1024 **byte**               |
| hash       | SHA256 veya SHA512; verilmezse SHA256          |
| Sonuç      | Promise<Uint8Array>; keyLength byte            |

Boş parola test/protokol uyumluluğu için desteklenir; bu uygulamanın boş
parolaya izin vermesi gerektiği anlamına gelmez. Salt alt sınırı da parola
politikasının yerine geçmez. Yeni kayıt için rastgele salt üretin; salt, hash,
iterations ve keyLength'i şifreli verinin formatıyla birlikte saklayın.

## Native akış ve metin eşitliği

Cordova action derive, service PBKDF2'dir. Args[0] password, iterations,
keyLength ve hash metadata nesnesi; args[1] salt ArrayBuffer'dır. Kendi Base64
katmanımız yoktur.

Android doğrudan SDK SecretKeyFactory ve PBEKeySpec kullanır. PBEKeySpec bit
beklediği için yalnızca native sınırda keyLength × 8 yapılır. JS API'sindeki
keyLength birimi değiştirilmez. iOS CommonCrypto byte uzunluğu kullanır.

Parola normalize edilmez, trim edilmez. Unicode scalar kontrolü tek başına
surrogate karakterleri reddeder. iOS UTF-8 ve Android provider davranışı
Unicode/NUL/boş parola vektörleriyle karşılaştırılır. Yeni normalizasyon eklemek
saklanmış verinin farklı anahtarla türetilmesine neden olur.

Android SHA256/SHA512 provider desteği API seviyesine bağlıdır. Bu uygulamada
istenen algoritma bulunamazsa UNSUPPORTED_ALGORITHM döner; SHA1'e veya başka
algoritmaya fallback yapılmaz.

## Eşzamanlılık ve bellek

Android Cordova thread pool, iOS Cordova run(inBackground:) üzerinden GCD
kullanır. Global BUSY guard ve algoritmaya özel JS Mutex yoktur. Her çağrı kendi
key spec, context ve buffer'larını kullanır. Bağımsız çağrılar paraleldir.

Çağıran eşzamanlı türetme sayısını ve kaynak bütçesini sınırlar. Plugin
transaction veya JS iş kuyruğu sunmaz. Başlamış türetme iptal edilemez.

PBEKeySpec.clearPassword, mutable char/byte temizliği ve Swift geçici veri
temizliği korunur. JS/Java immutable string'i güvenilir biçimde sıfırlama
garantisi verilmez. Parola ve türetilen key loglanmaz.

## Hatalar ve geliştirme

INVALID_ARGUMENT: parametre türü/aralığı veya Unicode hatası. RESOURCE_LIMIT:
bellek yetersizliği. UNSUPPORTED_ALGORITHM: Android provider yok.
OPERATION_FAILED: diğer native hata.

Hatalar code ve message alanlarıyla Promise rejection olarak iletilir. Başarılı
sonuç Uint8Array olarak döner.

Yeni hash desteğinde JS kabul listesi, iki native algoritma eşlemesi, hata
sözleşmesi ve native vektörler birlikte güncellenir. Parametreyi sessizce
alt/üst sınıra kırpmayın; kabul edilmeyen değeri reddedin.

[Bridge testleri](tests/js/bridge.test.js),
[Java testleri](tests/native/PBKDF2Tests.java) ve
[fixture](tests/fixtures/pbkdf2-vectors.json) plugin içinde bulunur. Sınır,
Unicode/NUL, SHA256/SHA512 bilinen sonuç, paralel çağrı ve hata sonrası tekrar
çalışabilme senaryolarını koruyun. Platform kurulumu:
[TESTING](docs/TESTING.md).
