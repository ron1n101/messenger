#pragma once
#include "types.h"
#include "openssl_raii.h"

namespace CryptoUtils {
    // HMAC-SHA256 output size in bytes.
    constexpr size_t kHmacSha256Len = 32;

    // HMAC-SHA256 of data with the given key.
    // Always returns 32 bytes.
    Bytes hmacSha256(const Bytes &key, const Bytes &data);

    class HmacSha256
    {
        public:
        // constructor
        explicit HmacSha256(const Bytes &key);

        // update (many times if need)
        void update (const uint8_t *data, size_t len);

        // only one callback Final
        Bytes final();

        private:
        CryptoInternal::EvpMacCtxPtr m_ctx;
        bool m_finished = false;
    };

    // Checks that HMAC-SHA256(key, data) equals expectedMac.
    // Uses a constant-time comparison.
    bool hmacSha256Verify(const Bytes &key, const Bytes &data, const Bytes &expectedMac);
}