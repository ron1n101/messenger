#include "net/json_codec.h"
#include "crypto/base64.h"
#include "crypto/crypto_exception.h"
#include <QJsonArray>
#include <QJsonValue>
#include <cmath>

namespace {
    // JSON numbers are doubles. Only accept whole numbers within range.
    qint64 requireInt(const QJsonObject &json, const char *field, qint64 min, qint64 max)
    {
        const QJsonValue value = json.value(QLatin1String(field));
        if (!value.isDouble())
        {
            throw ProtocolFormatError(std::string("field '") + field + "' must be a number");
        }
        const double number = value.toDouble();
        if (std::floor(number) != number || number < static_cast<double>(min) || number > static_cast<double>(max))
        {
            throw ProtocolFormatError(std::string("field '") + field + "' is out of range");
        }
        return static_cast<qint64>(number);
    }

    std::string requireString(const QJsonObject &json, const char *field)
    {
        const QJsonValue value = json.value(QLatin1String(field));
        if (!value.isString() || value.toString().isEmpty())
        {
            throw ProtocolFormatError(std::string("field '") + field + "' must be a non-empty string");
        }
        return value.toString().toStdString();
    }

    QJsonObject requireObject(const QJsonObject &json, const char *field)
    {
        const QJsonValue value = json.value(QLatin1String(field));
        if (!value.isObject())
        {
            throw ProtocolFormatError(std::string("field '") + field + "' must be an object");
        }
        return value.toObject();
    }

    QString qs(const std::string &value) { return QString::fromStdString(value); }

    // libsignal prekey ids are 24-bit (KeyGenerationService::kMaxPreKeyId).
    constexpr qint64 kMaxKeyId = KeyGenerationService::kMaxPreKeyId;
}

QJsonObject JsonCodec::registerRequest(const QString &username, const QString &password,
                                       const RegisterKeysPayload &keys)
{
    QJsonObject signedPreKey {
        {"key_id", static_cast<qint64>(keys.signedPreKey.keyId)},
        {"public_key", qs(keys.signedPreKey.publicKey)},
        {"signature", qs(keys.signedPreKey.signature)},
    };

    QJsonArray oneTime;
    for (const OneTimePreKeyPayload &preKey : keys.oneTimePreKeys)
    {
        oneTime.append(QJsonObject {
            {"key_id", static_cast<qint64>(preKey.keyId)},
            {"public_key", qs(preKey.publicKey)},
        });
    }

    return QJsonObject {
        {"username", username},
        {"password", password},
        {"identity_key_public", qs(keys.identityKeyPublic)},
        {"registration_id", static_cast<qint64>(keys.registrationId)},
        {"signed_prekey", signedPreKey},
        {"one_time_prekeys", oneTime},
    };
}

PreKeyBundlePayload JsonCodec::parseBundle(const QJsonObject &json)
{
    PreKeyBundlePayload bundle;
    bundle.registrationId = static_cast<uint32_t>(requireInt(json, "registration_id", 1, 0xFFFFFFFF));
    bundle.deviceId = json.contains("device_id")
        ? static_cast<int>(requireInt(json, "device_id", 1, 0x7FFFFFFF)) : 1;
    bundle.identityKey = requireString(json, "identity_key");

    const QJsonObject signedPreKey = requireObject(json, "signed_prekey");
    bundle.signedPreKey.keyId = static_cast<uint32_t>(requireInt(signedPreKey, "key_id", 0, kMaxKeyId));
    bundle.signedPreKey.publicKey = requireString(signedPreKey, "public_key");
    bundle.signedPreKey.signature = requireString(signedPreKey, "signature");

    const QJsonValue oneTime = json.value("one_time_prekey");
    if (oneTime.isObject())
    {
        OneTimePreKeyPayload preKey;
        preKey.keyId = static_cast<uint32_t>(requireInt(oneTime.toObject(), "key_id", 0, kMaxKeyId));
        preKey.publicKey = requireString(oneTime.toObject(), "public_key");
        bundle.oneTimePreKey = preKey;
    }
    else if (!oneTime.isNull() && !oneTime.isUndefined())
    {
        throw ProtocolFormatError("field 'one_time_prekey' must be an object or null");
    }
    return bundle;
}

QJsonObject JsonCodec::sendRequest(const QString &to, const EncryptedMessage &message, const QString &clientMessageId)
{
    return QJsonObject {
        {"type", "send"},
        {"to", to},
        {"message_type", message.type},
        {"ciphertext", qs(CryptoUtils::base64Encode(message.body))},
        {"client_message_id", clientMessageId},
    };
}

QJsonObject JsonCodec::ackRequest(const QString &messageId)
{
    return QJsonObject {{"type", "ack"}, {"id", messageId}};
}

IncomingMessage JsonCodec::parseIncoming(const QJsonObject &json)
{
    if (json.value("type").toString() != QLatin1String("message"))
    {
        throw ProtocolFormatError("not a 'message' frame");
    }
    IncomingMessage incoming;
    incoming.id = qs(requireString(json, "id"));
    incoming.from = qs(requireString(json, "from"));
    incoming.message.type = static_cast<int>(requireInt(json, "message_type", 0, 255));
    try
    {
        incoming.message.body = CryptoUtils::base64Decode(requireString(json, "ciphertext"));
    }
    catch (const CryptoException &)
    {
        throw ProtocolFormatError("field 'ciphertext' is not valid base64");
    }
    incoming.timestamp = json.value("timestamp").toString();
    return incoming;
}
