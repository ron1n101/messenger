#include "catch_amalgamated.hpp"
#include "crypto/aes_cbc.h"
#include "crypto/crypto_exception.h"
#include "crypto/keys.h"      // secureRandomBytes
#include "crypto/helper.h"    // bytesFromHex
#include <cstddef>
#include <initializer_list>

// ---------------------------------------------------------------------
// Test data from NIST SP 800-38A, F.2.5 (AES-256-CBC).
// Kept in functions so the long hex strings live in one place.
// ---------------------------------------------------------------------
namespace {
    Bytes nistKey()
    {
        return bytesFromHex("603deb1015ca71be2b73aef0857d7781"
                            "1f352c073b6108d72d9810a30914dff4");
    }

    Bytes nistIv()
    {
        return bytesFromHex("000102030405060708090a0b0c0d0e0f");
    }

    // 64 bytes = 4 blocks.
    Bytes nistPlainText()
    {
        return bytesFromHex("6bc1bee22e409f96e93d7e117393172a"
                            "ae2d8a571e03ac9c9eb76fac45af8e51"
                            "30c81c46a35ce411e5fbc1191a0a52ef"
                            "f69f2445df4f9b17ad2b417be66c3710");
    }

    // 80 bytes = the 4 NIST blocks + 1 block of padding.
    // The first 64 bytes are from the NIST document, the last 16 are PKCS#7 padding.
    Bytes nistCipherText()
    {
        return bytesFromHex("f58c4c04d6e5f1ba779eabfb5f7bfbd6"
                            "9cfc4e967edb808d679f777bc6702c7d"
                            "39f23369a9d9bacfa530e26304231461"
                            "b2eb05e2c39be9fcda6c19078c6a9d1b"
                            "3f461796d6b0d6b2e0c2a72b4d80e644");
    }
}

// =====================================================================
// Known-answer tests: encrypt, compare with the expected output,
// and decrypt back to the original.
// =====================================================================

TEST_CASE("AES-CBC matches NIST vector (64 bytes)", "[aes_cbc]")
{
    const Bytes key = nistKey();
    const Bytes iv = nistIv();
    const Bytes plainText = nistPlainText();

    const Bytes result = CryptoUtils::aesCbcEncrypt(key, iv, plainText);

    // compare with the known answer
    REQUIRE(result == nistCipherText());
    // 64 bytes of data + 16 of padding
    REQUIRE(result.size() == 80);
    REQUIRE(CryptoUtils::aesCbcDecrypt(key, iv, result) == plainText);
}

TEST_CASE("AES-CBC matches vector (one full block)", "[aes_cbc]")
{
    const Bytes key = nistKey();
    const Bytes iv = nistIv();
    // The first NIST block, exactly 16 bytes.
    const Bytes plainText = bytesFromHex("6bc1bee22e409f96e93d7e117393172a");
    const Bytes expected = bytesFromHex("f58c4c04d6e5f1ba779eabfb5f7bfbd6"
                                        "485a5c81519cf378fa36d42b8547edc0");

    const Bytes result = CryptoUtils::aesCbcEncrypt(key, iv, plainText);
    REQUIRE(result == expected);
    REQUIRE(CryptoUtils::aesCbcDecrypt(key, iv, result) == plainText);
}

TEST_CASE("AES-CBC matches vector (empty plaintext)", "[aes_cbc][edge]")
{
    const Bytes key = nistKey();
    const Bytes iv = nistIv();
    const Bytes plainText;   // empty
    // Even an empty message gets one full block of padding.
    const Bytes expected = bytesFromHex("7e9248e5d829ca7593f0c549db2f5b8c");

    const Bytes result = CryptoUtils::aesCbcEncrypt(key, iv, plainText);
    REQUIRE(result == expected);
    REQUIRE(result.size() == 16);
    REQUIRE(CryptoUtils::aesCbcDecrypt(key, iv, result).empty());
}

TEST_CASE("AES-CBC matches vector (5 bytes, partial block)", "[aes_cbc][edge]")
{
    const Bytes key = nistKey();
    const Bytes iv = nistIv();
    const Bytes plainText = bytesFromHex("6bc1bee22e");   // 5 bytes
    const Bytes expected = bytesFromHex("117fb057f4728629cee1de6a7afe3370");

    const Bytes result = CryptoUtils::aesCbcEncrypt(key, iv, plainText);
    REQUIRE(result == expected);
    REQUIRE(CryptoUtils::aesCbcDecrypt(key, iv, result) == plainText);
}

// =====================================================================
// Round trips with random data.
// Sizes around the block boundary (15, 16, 17) are where padding bugs usually show up.
// =====================================================================

TEST_CASE("AES-CBC roundtrip for sizes around block boundary", "[aes_cbc]")
{
    const Bytes key = CryptoUtils::secureRandomBytes(32);
    const Bytes iv = CryptoUtils::secureRandomBytes(16);

    for (const std::size_t length : {0, 1, 15, 16, 17, 100})
    {
        // Random text of the given length. For 0 we just use an empty vector,
        // secureRandomBytes(0) isn't something to rely on.
        const Bytes plainText = (length == 0)
            ? Bytes{}
            : CryptoUtils::secureRandomBytes(static_cast<int>(length));

        const Bytes cipherText = CryptoUtils::aesCbcEncrypt(key, iv, plainText);
        // always whole blocks
        REQUIRE(cipherText.size() % 16 == 0);
        // bytes survive the round trip unchanged
        REQUIRE(CryptoUtils::aesCbcDecrypt(key, iv, cipherText) == plainText);
    }
}

TEST_CASE("AES-CBC ciphertext length includes padding", "[aes_cbc]")
{
    const Bytes key = CryptoUtils::secureRandomBytes(32);
    const Bytes iv = CryptoUtils::secureRandomBytes(16);

    // 15 bytes -> 1 byte of padding -> 16.
    REQUIRE(CryptoUtils::aesCbcEncrypt(key, iv, Bytes(15, 0x00)).size() == 16);

    // 16 bytes -> padding is still added, a whole extra block -> 32.
    // Otherwise decrypt couldn't tell padding from data.
    REQUIRE(CryptoUtils::aesCbcEncrypt(key, iv, Bytes(16, 0x00)).size() == 32);
}

// =====================================================================
// Bad input: everything here must throw.
// =====================================================================

TEST_CASE("AES-CBC rejects wrong key and IV length", "[aes_cbc][negative]")
{
    const Bytes goodKey(32, 0x01);
    const Bytes goodIv(16, 0x02);
    const Bytes plainText(10, 0x03);
    const Bytes cipherText = CryptoUtils::aesCbcEncrypt(goodKey, goodIv, plainText);

    for (const std::size_t keyLength : {16, 31, 33})
    {
        const Bytes badKey(keyLength, 0x01);
        REQUIRE_THROWS_AS(CryptoUtils::aesCbcEncrypt(badKey, goodIv, plainText), CryptoException);
        REQUIRE_THROWS_AS(CryptoUtils::aesCbcDecrypt(badKey, goodIv, cipherText), CryptoException);
    }

    for (const std::size_t ivLength : {0, 12, 17})
    {
        const Bytes badIv(ivLength, 0x02);
        REQUIRE_THROWS_AS(CryptoUtils::aesCbcEncrypt(goodKey, badIv, plainText), CryptoException);
        REQUIRE_THROWS_AS(CryptoUtils::aesCbcDecrypt(goodKey, badIv, cipherText), CryptoException);
    }
}

TEST_CASE("AES-CBC decrypt rejects wrong ciphertext length", "[aes_cbc][negative]")
{
    const Bytes key(32, 0x01);
    const Bytes iv(16, 0x02);

    // 0 is empty; 15 and 17 aren't multiples of 16.
    for (const std::size_t length : {0, 15, 17})
    {
        const Bytes badCipherText(length, 0xAA);
        REQUIRE_THROWS_AS(CryptoUtils::aesCbcDecrypt(key, iv, badCipherText), CryptoException);
    }
}

// =====================================================================
// Corrupted data.
// =====================================================================

TEST_CASE("AES-CBC decrypt rejects corrupted padding", "[aes_cbc][negative]")
{
    Bytes cipherText = nistCipherText();
    // Flip the last byte of the PREVIOUS block: after decryption the last padding byte
    // becomes 0x11 instead of 0x10, so the padding check is guaranteed to fail.
    cipherText[cipherText.size() - 17] ^= 0x01;

    REQUIRE_THROWS_AS(CryptoUtils::aesCbcDecrypt(nistKey(), nistIv(), cipherText), CryptoException);
}

TEST_CASE("AES-CBC decrypt with wrong key fails", "[aes_cbc][negative]")
{
    Bytes wrongKey = nistKey();
    wrongKey[0] ^= 0x01;

    REQUIRE_THROWS_AS(CryptoUtils::aesCbcDecrypt(wrongKey, nistIv(), nistCipherText()), CryptoException);
}

// =====================================================================
// CBC on its own does NOT notice tampering.
// This is why Signal always pairs it with an HMAC.
// =====================================================================

TEST_CASE("AES-CBC alone does NOT detect tampering in first block", "[aes_cbc][lesson]")
{
    Bytes cipherText = nistCipherText();
    // Flip the first byte of the ciphertext.
    cipherText[0] ^= 0x01;

    // No error: the padding in the last block is untouched.
    Bytes result;
    REQUIRE_NOTHROW(result = CryptoUtils::aesCbcDecrypt(nistKey(), nistIv(), cipherText));

    // Length is correct, so the change can't be spotted by size.
    REQUIRE(result.size() == 64);

    // But the text is different - the first block is garbage now.
    REQUIRE(result != nistPlainText());

    // And the last two blocks (bytes 32..63) are untouched, so an attacker
    // can change exactly the part they want.
    const Bytes original = nistPlainText();
    for (std::size_t i = 32; i < 64; ++i)
    {
        REQUIRE(result[i] == original[i]);
    }

    // CBC alone happily decrypts modified ciphertext.
    // An HMAC over the ciphertext is what lets us detect and reject it.
}