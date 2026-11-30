#include "catch_amalgamated.hpp"
#include "core/key_generation_service.h"
#include "core/keybundle_adapter.h"
#include "core/message_cipher.h"
#include "core/protocol_store_context.h"
#include "core/session_establisher.h"
#include "core/store/in_memory_identity_store.h"
#include "core/store/in_memory_prekey_store.h"
#include "core/store/in_memory_session_store.h"
#include "crypto/signal_context_manager.h"
#include "net/json_codec.h"
#include "net/ws_client.h"
#include <QJsonArray>
#include <QJsonDocument>
#include <QUrlQuery>

// JSON between client and server. Field names match messenger_server/app/schemas.

namespace {
    signal_context *appContext()
    {
        REQUIRE(SignalContextManager::instance().initialize());
        return SignalContextManager::instance().rawContext();
    }

    // What the server would return on GET /keys/{username}/bundle for these keys.
    QJsonObject serverBundleFor(const RegisterKeysPayload &keys, bool withOneTimeKey)
    {
        const QJsonObject request = JsonCodec::registerRequest("bob", "password123", keys);
        QJsonObject bundle {
            {"user_id", "00000000-0000-0000-0000-000000000001"},
            {"username", "bob"},
            {"registration_id", request.value("registration_id")},
            {"device_id", 1},
            {"identity_key", request.value("identity_key_public")},
            {"signed_prekey", request.value("signed_prekey")},
        };
        bundle.insert("one_time_prekey", withOneTimeKey
                                             ? request.value("one_time_prekeys").toArray().first()
                                             : QJsonValue(QJsonValue::Null));
        return bundle;
    }

    QJsonObject validBundle()
    {
        return QJsonObject {
            {"registration_id", 42},
            {"device_id", 1},
            {"identity_key", "BQ=="},
            {"signed_prekey", QJsonObject {{"key_id", 1}, {"public_key", "BQ=="}, {"signature", "AA=="}}},
            {"one_time_prekey", QJsonObject {{"key_id", 7}, {"public_key", "BQ=="}}},
        };
    }
}

TEST_CASE("Register request uses the server field names and only public keys", "[json]")
{
    KeyGenerationService generator(appContext());
    const GeneratedIdentity identity = generator.generateNewIdentity(5);
    const RegisterKeysPayload keys = KeyBundleAdapter::toRegisterPayload(identity);

    const QJsonObject json = JsonCodec::registerRequest("alice", "password123", keys);

    REQUIRE(json.value("username").toString() == "alice");
    REQUIRE(json.value("password").toString() == "password123");
    REQUIRE(json.value("identity_key_public").toString().toStdString() == keys.identityKeyPublic);
    REQUIRE(json.value("registration_id").toInteger() == keys.registrationId);
    const QJsonObject signedPreKey = json.value("signed_prekey").toObject();
    REQUIRE(signedPreKey.value("key_id").toInteger() == keys.signedPreKey.keyId);
    REQUIRE(signedPreKey.value("public_key").toString().toStdString() == keys.signedPreKey.publicKey);
    REQUIRE(signedPreKey.value("signature").toString().toStdString() == keys.signedPreKey.signature);
    const QJsonArray oneTime = json.value("one_time_prekeys").toArray();
    REQUIRE(oneTime.size() == 5);
    REQUIRE(oneTime.first().toObject().value("key_id").toInteger() == keys.oneTimePreKeys.front().keyId);

    // Nothing that looks like a private key in the request.
    const QByteArray text = QJsonDocument(json).toJson();
    REQUIRE_FALSE(text.contains("private"));
}

TEST_CASE("Bundle from the server JSON establishes a real session", "[json][session]")
{
    signal_context *context = appContext();
    KeyGenerationService generator(context);
    const GeneratedIdentity bob = generator.generateNewIdentity(3);
    const GeneratedIdentity alice = generator.generateNewIdentity(3);

    const bool withOneTimeKey = GENERATE(true, false);
    const PreKeyBundlePayload parsed =
        JsonCodec::parseBundle(serverBundleFor(KeyBundleAdapter::toRegisterPayload(bob), withOneTimeKey));
    REQUIRE(parsed.oneTimePreKey.has_value() == withOneTimeKey);

    InMemorySessionStore sessions;
    InMemoryPreKeyStore preKeys;
    InMemoryIdentityStore identities(alice.identityKeyPair.get(), alice.registrationId);
    ProtocolStoreContext stores(context, sessions, identities, &preKeys);

    SignalPtr<session_pre_key_bundle> bundle = KeyBundleAdapter::toSessionPreKeyBundle(parsed, context);
    SessionEstablisher(context, stores).establishSession("bob", 1, bundle.get());
    REQUIRE(stores.hasSession("bob", 1));
}

TEST_CASE("Bundle parser rejects malformed server data", "[json][negative]")
{
    REQUIRE_NOTHROW(JsonCodec::parseBundle(validBundle()));

    QJsonObject bundle = validBundle();
    SECTION("missing identity key")
    {
        bundle.remove("identity_key");
    }
    SECTION("number sent as a string")
    {
        bundle.insert("registration_id", "42");
    }
    SECTION("fractional key id")
    {
        bundle.insert("signed_prekey", QJsonObject {{"key_id", 1.5}, {"public_key", "BQ=="}, {"signature", "AA=="}});
    }
    SECTION("negative key id")
    {
        bundle.insert("one_time_prekey", QJsonObject {{"key_id", -1}, {"public_key", "BQ=="}});
    }
    SECTION("key id above the 24-bit libsignal range")
    {
        bundle.insert("one_time_prekey", QJsonObject {{"key_id", 0x1000000}, {"public_key", "BQ=="}});
    }
    SECTION("one-time prekey of the wrong type")
    {
        bundle.insert("one_time_prekey", "BQ==");
    }
    SECTION("empty signature")
    {
        bundle.insert("signed_prekey", QJsonObject {{"key_id", 1}, {"public_key", "BQ=="}, {"signature", ""}});
    }
    REQUIRE_THROWS_AS(JsonCodec::parseBundle(bundle), ProtocolFormatError);
}

TEST_CASE("Missing one-time prekey and device id are accepted", "[json]")
{
    QJsonObject bundle = validBundle();
    bundle.remove("one_time_prekey");
    bundle.remove("device_id");
    const PreKeyBundlePayload parsed = JsonCodec::parseBundle(bundle);
    REQUIRE_FALSE(parsed.oneTimePreKey.has_value());
    REQUIRE(parsed.deviceId == 1);
}

TEST_CASE("Send frame and incoming frame carry the same ciphertext", "[json]")
{
    EncryptedMessage message;
    message.type = MessageCipher::kSignalMessage;
    message.body = {0x33, 0x0a, 0xff, 0x00, 0x10};

    const QJsonObject send = JsonCodec::sendRequest("bob", message, "client-1");
    REQUIRE(send.value("type").toString() == "send");
    REQUIRE(send.value("to").toString() == "bob");
    REQUIRE(send.value("message_type").toInt() == 2);
    REQUIRE(send.value("client_message_id").toString() == "client-1");

    // The server forwards the ciphertext as is, adding an id and the sender.
    const QJsonObject delivered {
        {"type", "message"}, {"id", "6b1f..."}, {"from", "alice"},
        {"message_type", send.value("message_type")}, {"ciphertext", send.value("ciphertext")},
        {"timestamp", "2026-12-01T10:00:00+00:00"},
    };
    const IncomingMessage incoming = JsonCodec::parseIncoming(delivered);
    REQUIRE(incoming.from == "alice");
    REQUIRE(incoming.id == "6b1f...");
    REQUIRE(incoming.message.type == message.type);
    REQUIRE(incoming.message.body == message.body);

    REQUIRE(JsonCodec::ackRequest("6b1f...") == QJsonObject {{"type", "ack"}, {"id", "6b1f..."}});
}

TEST_CASE("Incoming frame parser rejects bad frames", "[json][negative]")
{
    QJsonObject frame {{"type", "message"}, {"id", "1"}, {"from", "alice"}, {"message_type", 2},
                       {"ciphertext", "AAEC"}};
    REQUIRE_NOTHROW(JsonCodec::parseIncoming(frame));

    SECTION("not base64")
    {
        frame.insert("ciphertext", "not base64!");
    }
    SECTION("wrong frame type")
    {
        frame.insert("type", "sent");
    }
    SECTION("no sender")
    {
        frame.remove("from");
    }
    REQUIRE_THROWS_AS(JsonCodec::parseIncoming(frame), ProtocolFormatError);
}

TEST_CASE("WebSocket URL is derived from the server URL", "[json]")
{
    const QUrl plain = WsClient::makeUrl(QUrl("http://127.0.0.1:8000"), "abc.def");
    REQUIRE(plain.scheme() == "ws");
    REQUIRE(plain.port() == 8000);
    REQUIRE(plain.path() == "/ws");
    REQUIRE(QUrlQuery(plain).queryItemValue("token") == "abc.def");

    REQUIRE(WsClient::makeUrl(QUrl("https://example.org"), "t").scheme() == "wss");
}
