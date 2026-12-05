#pragma once
#include <QJsonObject>
#include <QString>
#include <stdexcept>
#include "core/keybundle_adapter.h"
#include "core/message_cipher.h"

// Converts between client structs and the server's JSON (see messenger_server/app/schemas).
// No networking and no crypto in here, just the format - which makes it easy to unit test.

// The server sent something in the wrong format.
class ProtocolFormatError : public std::runtime_error
{
public:
    explicit ProtocolFormatError(const std::string &message) : std::runtime_error(message) {}
};

// Incoming WebSocket message: {"type":"message", ...}.
struct IncomingMessage
{
    QString id;          // uuid in the server queue - we send it back in the ack
    QString from;        // sender's username
    EncryptedMessage message;
    QString timestamp;
};

namespace JsonCodec
{
    // POST /auth/register: name, password and ONLY the public keys (RegisterRequest).
    QJsonObject registerRequest(const QString &username, const QString &password,
                                const RegisterKeysPayload &keys);

    // GET /keys/{username}/bundle -> bundle for X3DH (PreKeyBundleResponse).
    // one_time_prekey can be null when the peer has run out of them.
    PreKeyBundlePayload parseBundle(const QJsonObject &json);

    // Client -> server: {"type":"send", "to", "message_type", "ciphertext", "client_message_id"}.
    QJsonObject sendRequest(const QString &to, const EncryptedMessage &message, const QString &clientMessageId);

    // Client -> server: {"type":"ack", "id"}.
    QJsonObject ackRequest(const QString &messageId);

    // Server -> client: {"type":"message", ...}. The ciphertext gets decoded from base64.
    IncomingMessage parseIncoming(const QJsonObject &json);
}
