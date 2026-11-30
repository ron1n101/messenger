#include "catch_amalgamated.hpp"
#include "crypto/aead.h"
#include "crypto/aead_internal.h"
#include "crypto/keys.h"
#include "crypto/crypto_exception.h"
#include "crypto/helper.h"   // bytesFromHex
#include <cstddef>

// Known-answer tests from the GCM spec (McGrew & Viega).
// Fixed key and IV so the output is the same every run.
TEST_CASE("AES-GCM matches Test Case 13 (empty plaintext)", "[aead]")
{
	// Test Case 13: zero key and IV, empty plaintext and AAD.
	const Bytes key(32, 0x00);
	const Bytes iv(12, 0x00);
	const Bytes plainText;
	const Bytes aad;
	// Empty plaintext -> empty ciphertext, only the tag is checked.
	const Bytes expectedTag = bytesFromHex("530f8afbc74536b9a963b4f1c4cb738b");

	// WithIv lets us pass a fixed IV instead of a random one.
	const CryptoUtils::AeadCipherText result =
		CryptoInternal::aesGcmEncryptWithIv(key, iv, plainText, aad);

	// IV kept, ciphertext empty, tag matches.
	REQUIRE(result.iv == iv);
	REQUIRE(result.cipherText.empty());
	REQUIRE(result.tag == expectedTag);
}

// One block of plaintext.
TEST_CASE("AES-GCM matches Test Case 14", "[aead]")
{
	// Test Case 14: 32-byte key, 12-byte IV, 16 zero bytes of plaintext.
	const Bytes key(32, 0x00);
	const Bytes iv(12, 0x00);
	const Bytes plainText(16, 0x00);
	const Bytes aad;
	// Expected values straight from the test vector.
	const Bytes expectedCipherText = bytesFromHex("cea7403d4d606b6e074ec5d3baf39d18");
	const Bytes expectedTag = bytesFromHex("d0d1c8a799996bf0265b98b5d48ab919");

	// Same fixed parameters as the vector.
	const CryptoUtils::AeadCipherText result =
		CryptoInternal::aesGcmEncryptWithIv(key, iv, plainText, aad);

	// Exact match against the vector, then decrypt it back.
	REQUIRE(result.cipherText == expectedCipherText);
	REQUIRE(result.tag == expectedTag);
	REQUIRE(CryptoUtils::aesGcmDecrypt(key, result, aad) == plainText);
}

// Longer plaintext plus AAD.
TEST_CASE("AES-GCM matches Test Case 16 (with AAD)", "[aead]")
{
	// Key, IV, plaintext and AAD all come from the vector.
	const Bytes key = bytesFromHex(
		"feffe9928665731c6d6a8f9467308308"
		"feffe9928665731c6d6a8f9467308308"
	);
	const Bytes iv = bytesFromHex("cafebabefacedbaddecaf888");
	const Bytes plainText = bytesFromHex(
		"d9313225f88406e5a55909c5aff5269a"
		"86a7a9531534f7da2e4c303d8a318a72"
		"1c3c0c95956809532fcf0e2449a6b525"
		"b16aedf5aa0de657ba637b39"
	);
	const Bytes aad = bytesFromHex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
	const Bytes expectedCipherText = bytesFromHex(
		"522dc1f099567d07f47f37a32a84427d"
		"643a8cdcbfe5c0c97598a2bd2555d1aa"
		"8cb08e48590dbb3da7b08b1056828838"
		"c5f61e6393ba7a0abcc9f662"
	);
	const Bytes expectedTag = bytesFromHex("76fc6ece0f4e1768cddf8853bb2d551b");

	// Fixed IV again so we can compare with the vector.
	const CryptoUtils::AeadCipherText result =
		CryptoInternal::aesGcmEncryptWithIv(key, iv, plainText, aad);

	// Ciphertext and tag match, and decrypt with the same key/AAD gives the text back.
	REQUIRE(result.cipherText == expectedCipherText);
	REQUIRE(result.tag == expectedTag);
	REQUIRE(CryptoUtils::aesGcmDecrypt(key, result, aad) == plainText);
}

// Normal use: random key, encrypt, decrypt.
TEST_CASE("AES-GCM roundtrip with random key", "[aead]")
{
	// AES-256 key + some data to protect.
	const Bytes key = CryptoUtils::secureRandomBytes(32);
	const Bytes plainText = bytesFromHex("00112233445566778899aabbccddeeff");
	const Bytes aad = bytesFromHex("a0a1a2a3a4a5");

	// The public function makes its own random IV.
	const CryptoUtils::AeadCipherText encrypted =
		CryptoUtils::aesGcmEncrypt(key, plainText, aad);

	// Round trip gives the original bytes.
	REQUIRE(CryptoUtils::aesGcmDecrypt(key, encrypted, aad) == plainText);
}

// Edge case: nothing to encrypt, but there's still an IV and a tag.
TEST_CASE("AES-GCM roundtrip with empty plaintext and empty AAD", "[aead]")
{
	const Bytes key = CryptoUtils::secureRandomBytes(32);
	const Bytes plainText;
	const Bytes aad;

	const CryptoUtils::AeadCipherText encrypted =
		CryptoUtils::aesGcmEncrypt(key, plainText, aad);

	// Empty ciphertext, empty plaintext back.
	REQUIRE(encrypted.cipherText.empty());
	REQUIRE(CryptoUtils::aesGcmDecrypt(key, encrypted, aad).empty());
}

// Encrypting the same thing twice must use a new IV each time.
TEST_CASE("AES-GCM two encryptions of same data differ (fresh IV)", "[aead]")
{
	const Bytes key = CryptoUtils::secureRandomBytes(32);
	const Bytes plainText = bytesFromHex("0102030405060708090a0b0c0d0e0f");
	const Bytes aad = bytesFromHex("10111213");

	// Same data, same key, twice.
	const CryptoUtils::AeadCipherText first =
		CryptoUtils::aesGcmEncrypt(key, plainText, aad);
	const CryptoUtils::AeadCipherText second =
		CryptoUtils::aesGcmEncrypt(key, plainText, aad);

	// Different IVs -> different ciphertexts.
	REQUIRE(first.iv != second.iv);
	REQUIRE(first.cipherText != second.cipherText);
}

// Decrypt must refuse anything that was changed.
TEST_CASE("AES-GCM decrypt rejects tampering", "[aead][negative]")
{
	const Bytes key = CryptoUtils::secureRandomBytes(32);
	const Bytes plainText = bytesFromHex("00112233445566778899aabbccddeeff");
	const Bytes aad = bytesFromHex("a0a1a2a3a4a5");
	const CryptoUtils::AeadCipherText encrypted =
		CryptoUtils::aesGcmEncrypt(key, plainText, aad);

	// Catch2 runs each SECTION separately, starting from a fresh valid ciphertext.
	SECTION("modified ciphertext")
	{
		CryptoUtils::AeadCipherText modified = encrypted;
		// flip one bit - the tag check has to fail
		modified.cipherText[0] ^= 0x01;
		REQUIRE_THROWS_AS(CryptoUtils::aesGcmDecrypt(key, modified, aad), CryptoException);
	}

	SECTION("modified tag")
	{
		CryptoUtils::AeadCipherText modified = encrypted;
		// one bit of the tag
		modified.tag[0] ^= 0x01;
		REQUIRE_THROWS_AS(CryptoUtils::aesGcmDecrypt(key, modified, aad), CryptoException);
	}

	SECTION("different AAD")
	{
		Bytes modifiedAad = aad;
		// AAD isn't encrypted but it is authenticated
		modifiedAad[0] ^= 0x01;
		REQUIRE_THROWS_AS(CryptoUtils::aesGcmDecrypt(key, encrypted, modifiedAad), CryptoException);
	}

	SECTION("different key")
	{
		Bytes modifiedKey = key;
		// one bit of the key
		modifiedKey[0] ^= 0x01;
		REQUIRE_THROWS_AS(CryptoUtils::aesGcmDecrypt(modifiedKey, encrypted, aad), CryptoException);
	}
}

// The tag is 16 bytes; shorter or longer must be rejected.
TEST_CASE("AES-GCM decrypt rejects truncated or extended tag", "[aead][negative]")
{
	const Bytes key = CryptoUtils::secureRandomBytes(32);
	const Bytes plainText = bytesFromHex("0011223344556677");
	const Bytes aad;
	const CryptoUtils::AeadCipherText encrypted =
		CryptoUtils::aesGcmEncrypt(key, plainText, aad);

	// too short and too long
	for (const std::size_t tagLength : {1, 8, 15, 17})
	{
		CryptoUtils::AeadCipherText malformed = encrypted;
		// truncate or extend a copy of the tag
		malformed.tag.resize(tagLength);
		REQUIRE_THROWS_AS(CryptoUtils::aesGcmDecrypt(key, malformed, aad), CryptoException);
	}
}

// Key must be 32 bytes and IV 12 bytes, for both encrypt and decrypt.
TEST_CASE("AES-GCM rejects wrong key and IV length", "[aead][negative]")
{
	const Bytes key(32, 0x2a);
	const Bytes iv(12, 0x3b);
	const Bytes plainText = bytesFromHex("01020304");
	const Bytes aad;
	const CryptoUtils::AeadCipherText encrypted =
		CryptoInternal::aesGcmEncryptWithIv(key, iv, plainText, aad);

	// 16 and 31 byte keys must throw
	for (const std::size_t keyLength : {16, 31})
	{
		const Bytes invalidKey(keyLength, 0x2a);
		REQUIRE_THROWS_AS(CryptoUtils::aesGcmEncrypt(invalidKey, plainText, aad), CryptoException);
		REQUIRE_THROWS_AS(CryptoUtils::aesGcmDecrypt(invalidKey, encrypted, aad), CryptoException);
	}

	// 8 and 16 byte IVs must throw
	for (const std::size_t ivLength : {8, 16})
	{
		const Bytes invalidIv(ivLength, 0x3b);
		REQUIRE_THROWS_AS(
			CryptoInternal::aesGcmEncryptWithIv(key, invalidIv, plainText, aad),
			CryptoException
		);

		// same bad IV on the decrypt side
		CryptoUtils::AeadCipherText malformed = encrypted;
		malformed.iv = invalidIv;
		REQUIRE_THROWS_AS(CryptoUtils::aesGcmDecrypt(key, malformed, aad), CryptoException);
	}
}