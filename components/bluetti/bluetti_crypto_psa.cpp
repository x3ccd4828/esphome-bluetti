#include "esphome/core/defines.h"

#ifdef USE_BLUETTI_PSA
#include "bluetti_crypto.h"
#include "esphome/core/log.h"

#include <cstring>
#include <psa/crypto.h>

namespace esphome::bluetti::crypto {
namespace {
constexpr const char *TAG = "bluetti_encryption";
constexpr auto P256_PAIR = PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1);
constexpr auto P256_PUBLIC =
    PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1);
constexpr auto ECDSA_SHA256 = PSA_ALG_ECDSA(PSA_ALG_SHA_256);

bool ok(psa_status_t status, const char *operation) {
    if (status != PSA_SUCCESS)
        ESP_LOGE(TAG, "%s failed (PSA status=%d)", operation,
                 static_cast<int>(status));
    return status == PSA_SUCCESS;
}

// ESP-IDF initializes PSA at startup. Only hold a volatile key for the
// duration of each operation, including on early returns.
class Key {
  public:
    Key(psa_key_type_t type, size_t bits, psa_key_usage_t usage,
        psa_algorithm_t algorithm) {
        psa_set_key_type(&attributes_, type);
        psa_set_key_bits(&attributes_, bits);
        psa_set_key_usage_flags(&attributes_, usage);
        psa_set_key_algorithm(&attributes_, algorithm);
    }
    ~Key() {
        psa_destroy_key(id_);
        psa_reset_key_attributes(&attributes_);
    }
    Key(const Key &) = delete;
    Key &operator=(const Key &) = delete;
    psa_key_id_t id() const { return id_; }
    bool generate() {
        return ok(psa_generate_key(&attributes_, &id_), "Key generation");
    }
    bool load(const uint8_t *data, size_t size) {
        return ok(psa_import_key(&attributes_, data, size, &id_), "Key import");
    }

  private:
    psa_key_attributes_t attributes_ = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t id_ = PSA_KEY_ID_NULL;
};
} // namespace

bool md5(const uint8_t *data, size_t len, uint8_t output[16]) {
    size_t size;
    return ok(psa_hash_compute(PSA_ALG_MD5, data, len, output, 16, &size),
              "MD5") &&
           size == 16;
}
bool sha256(const uint8_t *data, size_t len, uint8_t output[32]) {
    size_t size;
    return ok(psa_hash_compute(PSA_ALG_SHA_256, data, len, output, 32, &size),
              "SHA-256") &&
           size == 32;
}
bool cbc(bool encrypt, const uint8_t *data, size_t len, const uint8_t *key,
         unsigned key_bits, const uint8_t iv[16], uint8_t *output) {
    if (len % 16 != 0 || (key_bits != 128 && key_bits != 256))
        return false;
    // Bluetti frames already contain padding and supply their own IV.
    constexpr auto algorithm = PSA_ALG_CBC_NO_PADDING;
    Key aes(PSA_KEY_TYPE_AES, key_bits,
            encrypt ? PSA_KEY_USAGE_ENCRYPT : PSA_KEY_USAGE_DECRYPT, algorithm);
    if (!aes.load(key, key_bits / 8))
        return false;
    psa_cipher_operation_t operation = PSA_CIPHER_OPERATION_INIT;
    size_t written, final;
    const auto status =
        encrypt ? psa_cipher_encrypt_setup(&operation, aes.id(), algorithm)
                : psa_cipher_decrypt_setup(&operation, aes.id(), algorithm);
    const bool success =
        ok(status, "AES-CBC setup") &&
        ok(psa_cipher_set_iv(&operation, iv, 16), "AES-CBC IV") &&
        ok(psa_cipher_update(&operation, data, len, output, len, &written),
           "AES-CBC update") &&
        ok(psa_cipher_finish(&operation, output + written, len - written,
                             &final),
           "AES-CBC finish") &&
        written + final == len;
    psa_cipher_abort(&operation);
    return success;
}
bool generate_keypair(uint8_t private_key[32], uint8_t public_key[64]) {
    Key key(P256_PAIR, 256, PSA_KEY_USAGE_EXPORT, PSA_ALG_ECDH);
    // PSA uses uncompressed SEC1 points. The device sends only X || Y.
    uint8_t encoded[65];
    size_t size;
    if (!key.generate() ||
        !ok(psa_export_key(key.id(), private_key, 32, &size),
            "Private key export") ||
        size != 32 ||
        !ok(psa_export_public_key(key.id(), encoded, sizeof(encoded), &size),
            "Public key export") ||
        size != sizeof(encoded) || encoded[0] != 4)
        return false;
    std::memcpy(public_key, encoded + 1, 64);
    return true;
}
bool verify(const uint8_t public_key[65], const uint8_t hash[32],
            const uint8_t signature[64]) {
    Key key(P256_PUBLIC, 256, PSA_KEY_USAGE_VERIFY_HASH, ECDSA_SHA256);
    return key.load(public_key, 65) &&
           ok(psa_verify_hash(key.id(), ECDSA_SHA256, hash, 32, signature, 64),
              "Peer signature");
}
bool sign(const uint8_t private_key[32], const uint8_t hash[32],
          uint8_t signature[64]) {
    Key key(P256_PAIR, 256, PSA_KEY_USAGE_SIGN_HASH, ECDSA_SHA256);
    size_t size;
    return key.load(private_key, 32) &&
           ok(psa_sign_hash(key.id(), ECDSA_SHA256, hash, 32, signature, 64,
                            &size),
              "Local signature") &&
           size == 64;
}
bool shared_secret(const uint8_t private_key[32], const uint8_t public_key[64],
                   uint8_t secret[32]) {
    Key key(P256_PAIR, 256, PSA_KEY_USAGE_DERIVE, PSA_ALG_ECDH);
    uint8_t encoded[65] = {4};
    std::memcpy(encoded + 1, public_key, 64);
    size_t size;
    return key.load(private_key, 32) &&
           ok(psa_raw_key_agreement(PSA_ALG_ECDH, key.id(), encoded,
                                    sizeof(encoded), secret, 32, &size),
              "ECDH") &&
           size == 32;
}
} // namespace esphome::bluetti::crypto
#endif
