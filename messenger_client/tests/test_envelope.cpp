#include "catch_amalgamated.hpp"
#include "app/envelope.h"
#include "net/json_codec.h"
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

// The envelope inside the ciphertext (src/app/envelope.h).
// Run only these:  ./build/tests/net_tests "[envelope]"

namespace {
    Bytes bytes(const QByteArray &raw) { return Bytes(raw.begin(), raw.end()); }
    Bytes bytes(const char *utf8) { return bytes(QByteArray(utf8)); }

    QJsonObject asJson(const Bytes &encoded)
    {
        const QJsonDocument doc = QJsonDocument::fromJson(
            QByteArray(reinterpret_cast<const char *>(encoded.data()), static_cast<int>(encoded.size())));
        REQUIRE(doc.isObject());
        return doc.object();
    }

    GroupInfo diplomaGroup()
    {
        return GroupInfo {"5f0c2a7e-1111-4b4b-9c9c-000000000001", "Диплом", {"alice", "bob", "carol"}, "alice"};
    }
}

TEST_CASE("Direct message: encoded as {v, text}, no group key", "[envelope]")
{
    const QJsonObject json = asJson(EnvelopeCodec::encode(Envelope {"Привіт, Бобе!", std::nullopt}));
    CHECK(json.value("v").toInt() == EnvelopeCodec::kVersion);
    CHECK(json.value("text").toString() == "Привіт, Бобе!");
    CHECK_FALSE(json.contains("group"));
}

TEST_CASE("Direct message survives encode -> decode", "[envelope]")
{
    const Envelope back = EnvelopeCodec::decode(EnvelopeCodec::encode(Envelope {"Hello 👋", std::nullopt}));
    CHECK(back.text == "Hello 👋");
    CHECK_FALSE(back.group.has_value());
}

TEST_CASE("Group message keeps id, name and member order", "[envelope]")
{
    const Envelope back = EnvelopeCodec::decode(EnvelopeCodec::encode(Envelope {"Всім привіт", diplomaGroup()}));
    CHECK(back.text == "Всім привіт");
    REQUIRE(back.group.has_value());
    CHECK(*back.group == diplomaGroup());
}

TEST_CASE("Group goes into the JSON as an object with a members array", "[envelope]")
{
    const QJsonObject group = asJson(EnvelopeCodec::encode(Envelope {"x", diplomaGroup()})).value("group").toObject();
    CHECK(group.value("id").toString() == diplomaGroup().id);
    CHECK(group.value("name").toString() == "Диплом");
    CHECK(group.value("members").toArray().size() == 3);
}

TEST_CASE("Old format: plain text (not JSON) is the whole message", "[envelope]")
{
    const Envelope back = EnvelopeCodec::decode(bytes("Привіт, це старий клієнт"));
    CHECK(back.text == "Привіт, це старий клієнт");
    CHECK_FALSE(back.group.has_value());
}

TEST_CASE("Old format: JSON without \"v\" is also just text", "[envelope]")
{
    const Envelope back = EnvelopeCodec::decode(bytes(R"({"text":"hi"})"));
    CHECK(back.text == R"({"text":"hi"})");
    CHECK_FALSE(back.group.has_value());
}

TEST_CASE("Broken envelopes are rejected", "[envelope]")
{
    SECTION("no text")
    {
        CHECK_THROWS_AS(EnvelopeCodec::decode(bytes(R"({"v":1})")), ProtocolFormatError);
    }
    SECTION("group without id")
    {
        CHECK_THROWS_AS(EnvelopeCodec::decode(bytes(
            R"({"v":1,"text":"x","group":{"name":"g","members":["a","b"]}})")), ProtocolFormatError);
    }
    SECTION("group with one member")
    {
        CHECK_THROWS_AS(EnvelopeCodec::decode(bytes(
            R"({"v":1,"text":"x","group":{"id":"g1","name":"g","members":["alice"]}})")), ProtocolFormatError);
    }
    SECTION("empty member name")
    {
        CHECK_THROWS_AS(EnvelopeCodec::decode(bytes(
            R"({"v":1,"text":"x","group":{"id":"g1","name":"g","members":["alice",""]}})")), ProtocolFormatError);
    }
}
TEST_CASE("Group owner travels with the group; without it the first member is the owner", "[envelope]")
{
    GroupInfo group = diplomaGroup();
    group.owner = "bob";
    CHECK(EnvelopeCodec::decode(EnvelopeCodec::encode(Envelope {"x", group})).group->owner == "bob");

    const Envelope old = EnvelopeCodec::decode(bytes(
        R"({"v":1,"text":"x","group":{"id":"g1","name":"g","members":["alice","bob"]}})"));
    CHECK(old.group->owner == "alice");
}

TEST_CASE("Group events survive encode -> decode", "[envelope]")
{
    for (const GroupEvent::Type type : {GroupEvent::Type::Add, GroupEvent::Type::Remove, GroupEvent::Type::Leave})
    {
        const Envelope sent {QString(), diplomaGroup(), GroupEvent {type, {"carol"}}};
        const Envelope got = EnvelopeCodec::decode(EnvelopeCodec::encode(sent));
        REQUIRE(got.event.has_value());
        CHECK(*got.event == *sent.event);
        CHECK(got.text.isEmpty());
    }
    CHECK_FALSE(EnvelopeCodec::decode(EnvelopeCodec::encode(Envelope {"x", diplomaGroup()})).event.has_value());
}

TEST_CASE("Broken group events are rejected", "[envelope]")
{
    SECTION("unknown type")
    {
        CHECK_THROWS_AS(EnvelopeCodec::decode(bytes(
            R"({"v":1,"text":"","group":{"id":"g1","name":"g","members":["a","b"]},"event":{"type":"ban","members":["b"]}})")),
            ProtocolFormatError);
    }
    SECTION("no members")
    {
        CHECK_THROWS_AS(EnvelopeCodec::decode(bytes(
            R"({"v":1,"text":"","group":{"id":"g1","name":"g","members":["a","b"]},"event":{"type":"leave","members":[]}})")),
            ProtocolFormatError);
    }
    SECTION("an event without a group")
    {
        CHECK_THROWS_AS(EnvelopeCodec::decode(bytes(R"({"v":1,"text":"","event":{"type":"leave","members":["b"]}})")),
                        ProtocolFormatError);
    }
}
