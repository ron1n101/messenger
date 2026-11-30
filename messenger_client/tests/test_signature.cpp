#include "catch_amalgamated.hpp"
#include <string>
#include "crypto/signature.h"
#include "crypto/crypto_exception.h"
#include "crypto/keys.h"
#include "crypto/helper.h"


TEST_CASE ("ED25519 sign and verify roundtrip with the generarated keys", "[signature]")
{

    // Generate keys, sign "Hello, World!", verify with the public key.

    KeyPair kp = CryptoUtils::generateEd25519keyPair();
    std::string hex = "48656c6c6f2c20576f726c6421";
    Bytes message = bytesFromHex(hex);
    Bytes signature = CryptoUtils::ed25519Sign(kp.privateKey, message);

    // bool isTrue = CryptoUtils_Signature::ed25519Verify(kp.publicKey, message, signature);
    // REQUIRE(isTrue == true);
    REQUIRE (CryptoUtils::ed25519Verify(kp.publicKey, message, signature));
    
}

TEST_CASE("Ed25519 signature matches RFC 8032 test vector", "[signature]")
{
    // RFC 8032 test vector 1: empty message. Sign it and compare
    // the signature with the RFC byte by byte.

    Bytes secretKey   = bytesFromHex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    Bytes emptyMessage = {};
    Bytes expectedSignature = bytesFromHex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
    Bytes result = CryptoUtils::ed25519Sign(secretKey, emptyMessage);

    REQUIRE(result == expectedSignature);
}

TEST_CASE("Ed25519 verify returns true for valid RFC 8032 signature", "[signature]")
{
    // Verify the RFC signature with the RFC public key.

    Bytes publicKey = bytesFromHex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    Bytes message = {};
    Bytes signature = bytesFromHex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");

    REQUIRE(CryptoUtils::ed25519Verify(publicKey, message, signature));
}

TEST_CASE("Ed25519 verify returns false for tampered signature", "[signature][negative]")
{
    // Sign, flip one byte of the signature, verify must return false.


    KeyPair kp = CryptoUtils::generateEd25519keyPair();
    Bytes message = bytesFromHex("48656c6c6f2c20576f726c6421");
    Bytes signature = CryptoUtils::ed25519Sign(kp.privateKey, message);
    signature[0] ^=0xff;
    Bytes incorrect_signature = signature;
    bool isValid = CryptoUtils::ed25519Verify(kp.publicKey, message, incorrect_signature);

    REQUIRE(isValid == false);
}


TEST_CASE("Ed25519 verify returns false when using wrong public key", "[signature][negative]")
{
    // Signature from key pair 1 must not verify with the public key of key pair 2.

    KeyPair kp1 = CryptoUtils::generateEd25519keyPair();
    KeyPair kp2 = CryptoUtils::generateEd25519keyPair();

    Bytes message = bytesFromHex("48656c6c6f2c20576f726c6421");
    Bytes signature = CryptoUtils::ed25519Sign(kp1.privateKey, message);
    bool isValid = CryptoUtils::ed25519Verify(kp2.publicKey, message, signature);

    REQUIRE(isValid == false);

}
