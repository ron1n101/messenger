#include "app/chat_engine.h"
#include "app/i18n.h"
#include "core/session_establisher.h"
#include "core/signal_exception.h"
#include "crypto/base64.h"
#include "crypto/crypto_exception.h"
#include "crypto/signal_context_manager.h"
#include "protocol.h"
#include <QUuid>
#include <algorithm>

namespace {
    constexpr int kDeviceId = 1;               // one device per user, keeps things simple for now
    constexpr unsigned int kPreKeyCount = 100; // one-time prekeys uploaded at registration

    // Tail of the base64 for the log. Type 3 messages all start the same (key header),
    // but the end (ciphertext + MAC) is unique, and the server logs the full ciphertext,
    // so this is enough to match a client line with a server line.
    QString preview(const Bytes &body)
    {
        const QString b64 = QString::fromStdString(CryptoUtils::base64Encode(body));
        return b64.size() > 24 ? QStringLiteral("…") + b64.right(24) : b64;
    }

    QString typeName(int type)
    {
        if (type == MessageCipher::kPreKeyMessage) return I18n::t("тип 3 (PreKeySignalMessage)", "type 3 (PreKeySignalMessage)");
        if (type == MessageCipher::kSignalMessage) return I18n::t("тип 2 (SignalMessage)", "type 2 (SignalMessage)");
        return I18n::t("тип %1", "type %1").arg(type);
    }

    // Where the actual AES-CBC ciphertext sits. In a SignalMessage it's the last field right
    // before the 8-byte MAC. A PreKeySignalMessage wraps a SignalMessage, so we find the inner
    // one first. Returns the index of the last ciphertext byte.
    std::optional<size_t> lastCiphertextByte(const EncryptedMessage &message, signal_context *context)
    {
        constexpr size_t kMacLength = 8;
        size_t innerStart = 0;
        size_t innerLength = message.body.size();

        if (message.type == MessageCipher::kPreKeyMessage)
        {
            pre_key_signal_message *raw = nullptr;
            if (pre_key_signal_message_deserialize(&raw, message.body.data(), message.body.size(), context) < 0)
            {
                return std::nullopt;
            }
            SignalPtr<pre_key_signal_message> outer(raw);
            const signal_buffer *inner = ciphertext_message_get_serialized(
                reinterpret_cast<ciphertext_message *>(pre_key_signal_message_get_signal_message(outer.get())));
            const uint8_t *innerData = signal_buffer_data(const_cast<signal_buffer *>(inner));
            innerLength = signal_buffer_len(const_cast<signal_buffer *>(inner));
            const auto found = std::search(message.body.begin(), message.body.end(), innerData, innerData + innerLength);
            if (found == message.body.end())
            {
                return std::nullopt;
            }
            innerStart = static_cast<size_t>(found - message.body.begin());
        }

        if (innerLength <= kMacLength + 1)
        {
            return std::nullopt;
        }
        return innerStart + innerLength - kMacLength - 1;
    }
}

QString describeSignalError(int code)
{
    switch (code)
    {
    case SG_ERR_DUPLICATE_MESSAGE:
        return I18n::t("повтор вже отриманого повідомлення (SG_ERR_DUPLICATE_MESSAGE)",
                       "replay of an already received message (SG_ERR_DUPLICATE_MESSAGE)");
    case SG_ERR_INVALID_MAC:
        return I18n::t("код автентичності не збігся (SG_ERR_INVALID_MAC)", "MAC mismatch (SG_ERR_INVALID_MAC)");
    case SG_ERR_INVALID_MESSAGE:
        return I18n::t("перевірка цілісності не пройшла: MAC не збігся або повідомлення пошкоджене "
                       "(SG_ERR_INVALID_MESSAGE)",
                       "integrity check failed: MAC mismatch or corrupted message (SG_ERR_INVALID_MESSAGE)");
    case SG_ERR_INVALID_PROTO_BUF:
        return I18n::t("пошкоджена структура повідомлення (SG_ERR_INVALID_PROTO_BUF)",
                       "malformed message structure (SG_ERR_INVALID_PROTO_BUF)");
    case SG_ERR_NO_SESSION:
        return I18n::t("немає сесії з відправником (SG_ERR_NO_SESSION)", "no session with the sender (SG_ERR_NO_SESSION)");
    case SG_ERR_UNTRUSTED_IDENTITY:
        return I18n::t("ключ особи відправника змінився (SG_ERR_UNTRUSTED_IDENTITY)",
                       "the sender's identity key has changed (SG_ERR_UNTRUSTED_IDENTITY)");
    case SG_ERR_INVALID_KEY_ID:
        return I18n::t("невідомий передключ (SG_ERR_INVALID_KEY_ID)", "unknown prekey (SG_ERR_INVALID_KEY_ID)");
    case SG_ERR_INVALID_KEY:
        return I18n::t("некоректний ключ (SG_ERR_INVALID_KEY)", "invalid key (SG_ERR_INVALID_KEY)");
    case SG_ERR_INVALID_VERSION:
        return I18n::t("невідома версія протоколу (SG_ERR_INVALID_VERSION)",
                       "unknown protocol version (SG_ERR_INVALID_VERSION)");
    default:
        return I18n::t("помилка libsignal, код %1", "libsignal error, code %1").arg(code);
    }
}


namespace {
    // Pauses between reconnect attempts, in seconds.
    constexpr int kRetryDelays[] = {2, 4, 8, 15, 30};
    constexpr int kConnectTimeoutMs = 8000;
}

ChatEngine::ChatEngine(const QUrl &serverUrl, const QString &username, const QString &password, QObject *parent)
    : QObject(parent), m_username(username), m_password(password), m_groups(username), m_api(serverUrl, this), m_ws(this)
{
    m_retryTimer.setSingleShot(true);
    connect(&m_retryTimer, &QTimer::timeout, this, &ChatEngine::reconnectNow);

    // If the server doesn't answer, QWebSocket can sit in "connecting" for a long time - cut it short.
    m_connectTimeout.setSingleShot(true);
    m_connectTimeout.setInterval(kConnectTimeoutMs);
    connect(&m_connectTimeout, &QTimer::timeout, this, [this]() {
        if (m_connecting)
        {
            m_ws.close();
        }
    });

    connect(&m_ws, &WsClient::connected, this, [this]() {
        m_connectTimeout.stop();
        m_connecting = false;
        m_ready = true;
        m_retryStep = 0;
        log(QStringLiteral("net"), m_everConnected ? I18n::t("WebSocket знову підключено", "WebSocket reconnected")
                                                   : I18n::t("WebSocket підключено, чекаю повідомлень",
                                                             "WebSocket connected, waiting for messages"));
        emit connectionChanged(true, -1);
        if (!m_everConnected)
        {
            m_everConnected = true;
            emit ready();
        }
    });
    connect(&m_ws, &WsClient::disconnected, this, &ChatEngine::handleDisconnect);
    connect(&m_ws, &WsClient::frameReceived, this, &ChatEngine::handleFrame);
    connect(&m_ws, &WsClient::protocolError, this, [this](const QString &reason) {
        log(QStringLiteral("net"), reason);
    });
}

void ChatEngine::log(const QString &tag, const QString &text)
{
    constexpr int kHistoryLimit = 2000;
    if (m_history.size() >= kHistoryLimit)
    {
        m_history.remove(0, kHistoryLimit / 4);
    }
    m_history.push_back(LogEntry {QDateTime::currentDateTime(), tag, text});
    emit logLine(tag, text);
}

ChatEngine::~ChatEngine()
{
    // Members die in reverse order, so the timers go before the socket. While closing, the socket
    // emits disconnected() - without this line that signal would land in a half-destroyed object.
    disconnect(&m_ws, nullptr, this, nullptr);
    m_retryTimer.stop();
    m_connectTimeout.stop();
}

void ChatEngine::start()
{
    // ---- 1. libsignal context (with our OpenSSL provider from src/crypto) ----
    if (!SignalContextManager::instance().initialize())
    {
        emit failed(I18n::t("не вдалося ініціалізувати libsignal", "failed to initialize libsignal"));
        return;
    }
    m_context = SignalContextManager::instance().rawContext();

    // ---- 2. Keys: identity, signed prekey, one-time prekeys ----
    RegisterKeysPayload keys;
    try
    {
        KeyGenerationService generator(m_context);
        m_identity = generator.generateNewIdentity(kPreKeyCount);
        m_identities = std::make_unique<InMemoryIdentityStore>(m_identity.identityKeyPair.get(),
                                                               m_identity.registrationId);
        m_stores = std::make_unique<ProtocolStoreContext>(m_context, m_sessions, *m_identities, &m_preKeys);
        m_stores->savePreKeys(m_identity);
        m_cipher = std::make_unique<MessageCipher>(m_context, *m_stores);
        keys = KeyBundleAdapter::toRegisterPayload(m_identity);
    }
    catch (const CryptoException &error)
    {
        emit failed(I18n::t("генерація ключів: ", "key generation: ") + QString::fromUtf8(error.what()));
        return;
    }
    log(QStringLiteral("keys"),
        I18n::t("згенеровано: ключ особи %1…, registrationId %2, підписаний передключ #%3, "
                "одноразових передключів: %4",
                "generated: identity key %1…, registrationId %2, signed prekey #%3, one-time prekeys: %4")
            .arg(QString::fromStdString(keys.identityKeyPublic).left(16))
            .arg(keys.registrationId)
            .arg(keys.signedPreKey.keyId)
            .arg(keys.oneTimePreKeys.size()));

    // ---- 3. Registration: ONLY public keys go to the server ----
    m_api.registerUser(JsonCodec::registerRequest(m_username, m_password, keys),
                       [this](const QString &error, int status) {
        if (!error.isEmpty())
        {
            emit failed(error, status);
            return;
        }
        log(QStringLiteral("server"),
            I18n::t("зареєстровано як %1, на сервер передано лише публічні ключі",
                    "registered as %1, only public keys were sent to the server").arg(m_username));

        // ---- 4. WebSocket for messages ----
        m_connecting = true;
        m_connectTimeout.start();
        m_ws.open(m_api.serverUrl(), m_api.accessToken());
    });
}

bool ChatEngine::hasSession(const QString &peer) const
{
    return m_stores && m_stores->hasSession(peer.toStdString(), kDeviceId);
}

void ChatEngine::findUser(const QString &username, std::function<void(bool, const QString &)> done)
{
    m_api.findUser(username, std::move(done));
}

// ------------------------------------------------------------------ X3DH

void ChatEngine::ensureSession(const QString &peer, SessionDone done)
{
    if (hasSession(peer))
    {
        done(true, QString());
        return;
    }

    emit sessionSetup(peer, true);
    log(QStringLiteral("X3DH"), I18n::t("сесії з %1 немає, запитую його пакет ключів",
                                        "no session with %1, asking for their key bundle").arg(peer));
    m_api.fetchBundle(peer, [this, peer, done](std::optional<PreKeyBundlePayload> bundle, const QString &error) {
        emit sessionSetup(peer, false);
        if (!bundle)
        {
            log(QStringLiteral("X3DH"), I18n::t("не вдалося отримати пакет ключів %1: %2",
                                            "couldn't get the key bundle of %1: %2").arg(peer, error));
            done(false, error);
            return;
        }
        // While we were waiting, the peer might have written first - then the session already exists.
        if (hasSession(peer))
        {
            done(true, QString());
            return;
        }
        try
        {
            log(QStringLiteral("X3DH"),
                I18n::t("пакет %1: ключ особи %2…, підписаний передключ #%3, %4",
                        "bundle of %1: identity key %2…, signed prekey #%3, %4")
                    .arg(peer, QString::fromStdString(bundle->identityKey).left(16))
                    .arg(bundle->signedPreKey.keyId)
                    .arg(bundle->oneTimePreKey
                             ? I18n::t("одноразовий передключ #%1", "one-time prekey #%1").arg(bundle->oneTimePreKey->keyId)
                             : I18n::t("без одноразового передключа", "no one-time prekey")));

            SignalPtr<session_pre_key_bundle> signalBundle = KeyBundleAdapter::toSessionPreKeyBundle(*bundle, m_context);
            SessionEstablisher establisher(m_context, *m_stores);
            // Inside: check the signed prekey signature + four Diffie-Hellman operations.
            establisher.establishSession(peer.toStdString(), kDeviceId, signalBundle.get());
            log(QStringLiteral("X3DH"),
                I18n::t("підпис перевірено, спільний секрет обчислено, сесію з %1 встановлено",
                        "signature verified, shared secret computed, session with %1 established").arg(peer));
            emit sessionEstablished(peer);
            done(true, QString());
        }
        catch (const CryptoException &error)
        {
            const QString reason = QString::fromUtf8(error.what());
            log(QStringLiteral("X3DH"), I18n::t("сесію з %1 не встановлено: %2", "no session with %1: %2").arg(peer, reason));
            done(false, I18n::t("не вдалося встановити захищену сесію", "couldn't set up a secure session"));
        }
    });
}

// ------------------------------------------------------------------ sending

std::optional<EncryptedMessage> ChatEngine::encryptFor(const QString &peer, const Envelope &envelope, QString *error)
{
    try
    {
        EncryptedMessage message = m_cipher->encrypt(peer.toStdString(), kDeviceId, EnvelopeCodec::encode(envelope));
        ++m_outgoingNumber;
        const QString where = envelope.group ? QStringLiteral(" [%1]").arg(envelope.group->name) : QString();
        log(QStringLiteral("encrypt"),
            I18n::t("№%1 → %2%7: «%3» → %4, %5 байт, base64 %6", "#%1 → %2%7: «%3» → %4, %5 bytes, base64 %6")
                .arg(m_outgoingNumber).arg(peer, envelope.text, typeName(message.type))
                .arg(message.body.size()).arg(preview(message.body)).arg(where));
        return message;
    }
    catch (const CryptoException &exception)
    {
        log(QStringLiteral("encrypt"), I18n::t("не вдалося зашифрувати: ", "encryption failed: ") + QString::fromUtf8(exception.what()));
        if (error)
        {
            *error = I18n::t("не вдалося зашифрувати", "encryption failed");
        }
        return std::nullopt;
    }
}

void ChatEngine::transmit(const QString &peer, const EncryptedMessage &message, const QString &localId)
{
    // client_message_id = our local id: the server echoes it back in "sent" or in an error.
    m_ws.sendJson(JsonCodec::sendRequest(peer, message, localId));
    m_lastSent = LastSent {peer, message};
}

void ChatEngine::markFailed(const QString &localId, const QString &reason)
{
    if (m_pending.contains(localId))
    {
        report(localId, Outgoing::Failed, reason);
    }
}

void ChatEngine::deliver(const QString &localId)
{
    const auto it = m_pending.constFind(localId);
    if (it == m_pending.constEnd())
    {
        return;
    }
    const QString peer = it->peer;
    const Envelope envelope {it->text, it->group, it->event};
    report(localId, Outgoing::Pending, QString());

    if (!m_ready)
    {
        markFailed(localId, I18n::t("немає з'єднання з сервером", "no connection to the server"));
        return;
    }
    ensureSession(peer, [this, localId, peer, envelope](bool ok, const QString &error) {
        if (!ok)
        {
            markFailed(localId, error);
            return;
        }
        if (!m_ready)
        {
            markFailed(localId, I18n::t("немає з'єднання з сервером", "no connection to the server"));
            return;
        }
        QString encryptError;
        const std::optional<EncryptedMessage> message = encryptFor(peer, envelope, &encryptError);
        if (!message)
        {
            markFailed(localId, encryptError);
            return;
        }
        transmit(peer, *message, localId);
    });
}

QString ChatEngine::sendMessage(const QString &peer, const QString &text)
{
    const QString localId = QUuid::createUuid().toString(QUuid::WithoutBraces);
    m_pending.insert(localId, Pending {peer, text, QString(), std::nullopt});
    // Send on the next event loop turn, so the caller has the localId before any
    // outgoingChanged arrives (even an instant "no connection").
    QTimer::singleShot(0, this, [this, localId]() { deliver(localId); });
    return localId;
}

void ChatEngine::retryMessage(const QString &localId)
{
    // A group message: retry each members copy that hasnt been delivered yet
    const auto group = m_groupSends.constFind(localId);
    if(group != m_groupSends.constEnd())
    {
        for(auto copy = group->copies.constBegin(); copy != group->copies.constEnd(); ++copy)
        {
            if (copy.value() == Outgoing::Failed)
            {
                retryMessage(copy.key());
            }
        }
        return;
    }
    const auto it = m_pending.find(localId);
    if (it == m_pending.end())
    {
        return;
    }
    if (!it->serverId.isEmpty())
    {
        m_serverToLocal.remove(it->serverId);
        it->serverId.clear();
    }
    log(QStringLiteral("net"), I18n::t("повторна спроба надіслати повідомлення для %1",
                                       "retrying a message to %1").arg(it->peer));
    deliver(localId);
}

void ChatEngine::sendText(const QString &peer, const QString &text, Done done)
{
    if (!m_ready)
    {
        log(QStringLiteral("net"), I18n::t("немає з'єднання з сервером", "no connection to the server"));
        done(false);
        return;
    }
    ensureSession(peer, [this, peer, text, done](bool ok, const QString &) {
        if (!ok)
        {
            done(false);
            return;
        }
        const std::optional<EncryptedMessage> message = encryptFor(peer, Envelope {text, std::nullopt});
        if (!message)
        {
            done(false);
            return;
        }
        transmit(peer, *message, QUuid::createUuid().toString(QUuid::WithoutBraces));
        done(true);
    });
}


// ------------------------------------------------------------------ groups

GroupInfo ChatEngine::createGroup(const QString &name, const QStringList &members)
{
    const GroupInfo group = m_groups.create(name, members);
    log(QStringLiteral("group"), I18n::t("створено групу «%1» (id %3): %2", "created group «%1» (id %3): %2")
                                     .arg(group.name, group.members.join(QStringLiteral(", ")), group.id));
    return group;
}

QString ChatEngine::sendGroupMessage(const QString &groupId, const QString &text)
{
    const std::optional<GroupInfo> group = m_groups.find(groupId);
    if (!group || !group->members.contains(m_username))
    {
        return QString();
    }
    // One local id for the window, one more per member for the copy that goes to them.
    const QString groupLocalId = QUuid::createUuid().toString(QUuid::WithoutBraces);
    GroupSend &send = m_groupSends[groupLocalId];
    for (const QString &member : group->members)
    {
        if (member == m_username)
        {
            continue;
        }
        const QString copyId = QUuid::createUuid().toString(QUuid::WithoutBraces);
        m_pending.insert(copyId, Pending {member, text, QString(), group});
        m_copyToGroup.insert(copyId, groupLocalId);
        send.copies.insert(copyId, Outgoing::Pending);
        QTimer::singleShot(0, this, [this, copyId]() { deliver(copyId); });
    }
    return groupLocalId;
}

bool ChatEngine::addGroupMembers(const QString &groupId, const QStringList &names)
{
    const std::optional<GroupInfo> before = m_groups.find(groupId);
    const std::optional<GroupInfo> group = m_groups.addMembers(groupId, names);
    if (!before || !group)
    {
        return false;
    }
    QStringList added;
    for (const QString &member : group->members)
    {
        if (!before->members.contains(member)) added << member;
    }
    log(QStringLiteral("group"), I18n::t("додаємо до «%1»: %2; учасники: %3", "adding to «%1»: %2; members: %3")
                                     .arg(group->name, added.join(QStringLiteral(", ")),
                                          group->members.join(QStringLiteral(", "))));

    // The update goes to everyone; the new members learn about the group from it.
    sendGroupEvent(group->members, *group, GroupEvent {GroupEvent::Type::Add, added});
    emit groupChanged(groupId);
    emit groupMembersAdded(groupId, m_username, added);
    return true;
}

bool ChatEngine::removeGroupMember(const QString &groupId, const QString &member)
{
    const std::optional<GroupInfo> before = m_groups.find(groupId);
    if (!before || !m_groups.removeMember(groupId, member))
    {
        return false;  // not the owner, not a member, or ourselves
    }
    log(QStringLiteral("group"), I18n::t("видаляємо %1 з «%2»", "removing %1 from «%2»").arg(member, before->name));
    // Everyone in the old list gets it, the removed one included: the list in the envelope is the
    // one before the change, so it still has the sender and the recipient in it.
    sendGroupEvent(before->members, *before, GroupEvent {GroupEvent::Type::Remove, {member}});
    emit groupChanged(groupId);
    emit groupMembersRemoved(groupId, m_username, {member});
    return true;
}

bool ChatEngine::leaveGroup(const QString &groupId)
{
    const std::optional<GroupInfo> before = m_groups.find(groupId);
    if (!before || !m_groups.leave(groupId))
    {
        return false;
    }
    log(QStringLiteral("group"), I18n::t("виходимо з «%1»", "leaving «%1»").arg(before->name));
    sendGroupEvent(before->members, *before, GroupEvent {GroupEvent::Type::Leave, {m_username}});
    emit groupChanged(groupId);
    emit groupMembersRemoved(groupId, m_username, {m_username});
    return true;
}

void ChatEngine::sendGroupEvent(const QStringList &peers, const GroupInfo &group, const GroupEvent &event)
{
    // An ordinary pairwise message with an empty text, through the same queue as normal messages
    // (X3DH with new members, "no connection" while offline). Its ticks aren't shown anywhere.
    for (const QString &peer : peers)
    {
        if (peer == m_username)
        {
            continue;
        }
        const QString copyId = QUuid::createUuid().toString(QUuid::WithoutBraces);
        m_pending.insert(copyId, Pending {peer, QString(), QString(), group, event});
        QTimer::singleShot(0, this, [this, copyId]() { deliver(copyId); });
    }
}

void ChatEngine::sendGroupText(const QString &groupId, const QString &text, Done done)
{
    const std::optional<GroupInfo> group = m_groups.find(groupId);
    if (!group || !group->members.contains(m_username) || !m_ready)
    {
        done(false);
        return;
    }
    QStringList others = group->members;
    others.removeAll(m_username);
    sendEnvelopeTo(others, Envelope {text, group}, done);
}

void ChatEngine::sendEnvelopeTo(QStringList peers, const Envelope &envelope, Done done)
{
    // One member after another: X3DH if needed, encrypt, send, then the next one.
    if (peers.isEmpty())
    {
        done(true);
        return;
    }
    const QString peer = peers.takeFirst();
    ensureSession(peer, [this, peer, peers, envelope, done](bool ok, const QString &) {
        const std::optional<EncryptedMessage> message = ok ? encryptFor(peer, envelope) : std::nullopt;
        if (!message)
        {
            done(false);
            return;
        }
        transmit(peer, *message, QUuid::createUuid().toString(QUuid::WithoutBraces));
        sendEnvelopeTo(peers, envelope, done);
    });
}

void ChatEngine::report(const QString &localId, Outgoing state, const QString &detail)
{
    const QString groupLocalId = m_copyToGroup.value(localId);
    if (groupLocalId.isEmpty())
    {
        emit outgoingChanged(localId, state, detail);  // an ordinary one-to-one message
        return;
    }

    // A member's copy of a group message: remember its state, then work out the state of the whole.
    GroupSend &send = m_groupSends[groupLocalId];
    send.copies[localId] = state;

    int sent = 0;
    int delivered = 0;
    bool failed = false;
    for (const Outgoing copy : send.copies)
    {
        failed = failed || copy == Outgoing::Failed;
        sent += (copy == Outgoing::Sent || copy == Outgoing::Delivered) ? 1 : 0;
        delivered += copy == Outgoing::Delivered ? 1 : 0;
    }
    const int total = send.copies.size();
    const Outgoing whole = failed              ? Outgoing::Failed
                           : delivered == total ? Outgoing::Delivered
                           : sent == total      ? Outgoing::Sent
                                                : Outgoing::Pending;

    if (whole != send.shown || whole == Outgoing::Failed)
    {
        send.shown = whole;
        emit outgoingChanged(groupLocalId, whole,
                             whole == Outgoing::Failed ? I18n::t("не всім учасникам: ", "not to every member: ") + detail
                                                       : QString());
    }
    if (whole == Outgoing::Delivered)
    {
        // Everyone has it: nothing left to track.
        for (const QString &copyId : send.copies.keys())
        {
            m_copyToGroup.remove(copyId);
        }
        m_groupSends.remove(groupLocalId);
    }
}


// ------------------------------------------------------------------ lab actions

void ChatEngine::labForgeRemove(const QString &groupId, const QString &member, Done done)
{
    const std::optional<GroupInfo> group = m_groups.find(groupId);
    if (!group || !m_ready)
    {
        done(false);
        return;
    }
    log(QStringLiteral("LAB"), I18n::t("видалення %1 з «%2» без прав творця", "removing %1 from «%2» without being the owner")
                                   .arg(member, group->name));
    QStringList others = group->members;
    others.removeAll(m_username);
    sendEnvelopeTo(others, Envelope {QString(), group, GroupEvent {GroupEvent::Type::Remove, {member}}}, done);
}

void ChatEngine::labSendForgedGroup(const QString &peer, const GroupInfo &group, const QString &text, Done done)
{
    // Pretend to write into a group with a member list we made up ourselves.
    log(QStringLiteral("LAB"), I18n::t("підроблений опис групи «%1» для %2: %3", "forged group «%1» for %2: %3")
                                   .arg(group.name, peer, group.members.join(QStringLiteral(", "))));
    sendEnvelopeTo({peer}, Envelope {text, group}, done);
}


void ChatEngine::labReplayLast(Done done)
{
    if (!m_lastSent)
    {
        log(QStringLiteral("LAB"), I18n::t("ще нічого не надіслано — повторювати нічого", "nothing sent yet, nothing to replay"));
        done(false);
        return;
    }
    log(QStringLiteral("LAB"),
        I18n::t("повторна доставка: надсилаю %1 той самий шифротекст ще раз, байт у байт (base64 %2)",
                "replay: sending %1 the very same ciphertext again, byte for byte (base64 %2)")
            .arg(m_lastSent->peer, preview(m_lastSent->message.body)));
    const LastSent copy = *m_lastSent;
    transmit(copy.peer, copy.message, QUuid::createUuid().toString(QUuid::WithoutBraces));
    done(true);
}

void ChatEngine::labSendTampered(const QString &peer, const QString &text, Done done)
{
    ensureSession(peer, [this, peer, text, done](bool ok, const QString &) {
        if (!ok)
        {
            done(false);
            return;
        }
        std::optional<EncryptedMessage> message = encryptFor(peer, Envelope {text, std::nullopt});
        if (!message)
        {
            done(false);
            return;
        }
        const std::optional<size_t> index = lastCiphertextByte(*message, m_context);
        if (!index)
        {
            log(QStringLiteral("LAB"), I18n::t("не вдалося знайти шифротекст у повідомленні", "couldn't locate the ciphertext"));
            done(false);
            return;
        }
        const uint8_t before = message->body[*index];
        message->body[*index] ^= 0x01;
        log(QStringLiteral("LAB"),
            I18n::t("зміна шифротексту: байт №%1 з %2 (зона шифротексту AES-CBC) 0x%3 → 0x%4, "
                    "інвертовано 1 біт; тепер base64 %5",
                    "tampering: byte #%1 of %2 (AES-CBC ciphertext) 0x%3 → 0x%4, one bit flipped; now base64 %5")
                .arg(*index).arg(message->body.size())
                .arg(static_cast<unsigned>(before), 2, 16, QLatin1Char('0'))
                .arg(static_cast<unsigned>(message->body[*index]), 2, 16, QLatin1Char('0'))
                .arg(preview(message->body)));
        transmit(peer, *message, QUuid::createUuid().toString(QUuid::WithoutBraces));
        done(true);
    });
}

void ChatEngine::labSendReordered(const QString &peer, const QStringList &texts, Done done)
{
    ensureSession(peer, [this, peer, texts, done](bool ok, const QString &) {
        if (!ok || texts.isEmpty())
        {
            done(false);
            return;
        }
        std::vector<EncryptedMessage> messages;
        for (const QString &text : texts)
        {
            std::optional<EncryptedMessage> message = encryptFor(peer, Envelope {text, std::nullopt});
            if (!message)
            {
                done(false);
                return;
            }
            messages.push_back(*message);
        }
        log(QStringLiteral("LAB"),
            I18n::t("порушений порядок: зашифровано %1 повідомлень по черзі, надсилаю у зворотному порядку",
                    "reordering: encrypted %1 messages in order, sending them in reverse")
                .arg(messages.size()));
        for (auto it = messages.rbegin(); it != messages.rend(); ++it)
        {
            transmit(peer, *it, QUuid::createUuid().toString(QUuid::WithoutBraces));
        }
        done(true);
    });
}

// ------------------------------------------------------------------ receiving

void ChatEngine::handleFrame(const QJsonObject &frame)
{
    const QString kind = frame.value("type").toString();
    if (kind == QLatin1String("message"))
    {
        try
        {
            handleIncoming(JsonCodec::parseIncoming(frame));
        }
        catch (const ProtocolFormatError &error)
        {
            log(QStringLiteral("net"), I18n::t("некоректне повідомлення від сервера: ", "malformed frame from the server: ")
                                              + QString::fromUtf8(error.what()));
            // Can't ack without an id; with one we ack, so the server doesn't keep resending it.
            const QString id = frame.value("id").toString();
            if (!id.isEmpty())
            {
                m_ws.sendJson(JsonCodec::ackRequest(id));
            }
        }
    }
    else if (kind == QLatin1String("sent"))
    {
        // The server queued it - one tick.
        const QString localId = frame.value("client_message_id").toString();
        const QString serverId = frame.value("id").toString();
        const auto it = m_pending.find(localId);
        if (it != m_pending.end() && !serverId.isEmpty())
        {
            it->serverId = serverId;
            m_serverToLocal.insert(serverId, localId);
            report(localId, Outgoing::Sent, QString());
        }
    }
    else if (kind == QLatin1String("delivered"))
    {
        // The recipient processed it and acked - two ticks. Nothing left to track.
        const QString localId = m_serverToLocal.take(frame.value("id").toString());
        if (m_pending.remove(localId) > 0)
        {
            report(localId, Outgoing::Delivered, QString());
        }
    }
    else if (kind == QLatin1String("error"))
    {
        const QString detail = frame.value("detail").toString();
        const QString localId = frame.value("client_message_id").toString();
        log(QStringLiteral("server"), I18n::t("помилка: ", "error: ") + detail);
        if (m_pending.contains(localId))
        {
            markFailed(localId, detail == QLatin1String("Recipient not found")
                                    ? I18n::t("користувача не знайдено", "user not found")
                                    : I18n::t("сервер відхилив: ", "rejected by the server: ") + detail);
        }
    }
}

void ChatEngine::handleIncoming(const IncomingMessage &incoming)
{
    const std::string from = incoming.from.toStdString();
    const bool hadSession = m_stores->hasSession(from, kDeviceId);
    const size_t preKeysBefore = m_preKeys.preKeyCount();

    try
    {
        const Bytes plain = m_cipher->decrypt(from, kDeviceId, incoming.message);
        const Envelope envelope = EnvelopeCodec::decode(plain);  // throws on a broken envelope
        const QString text = envelope.text;

        if (!hadSession)
        {
            log(QStringLiteral("X3DH"),
                I18n::t("сесію з %1 створено з вхідного повідомлення типу 3; одноразових передключів: "
                        "%2 → %3 (використаний видалено)",
                        "session with %1 created from an incoming type 3 message; one-time prekeys: "
                        "%2 → %3 (the used one is deleted)")
                    .arg(incoming.from).arg(preKeysBefore).arg(m_preKeys.preKeyCount()));
            emit sessionEstablished(incoming.from);
        }
        if (envelope.group)
        {
            // Is the sender allowed to speak for this group? (see GroupStore::accept)
            const std::optional<GroupInfo> before = m_groups.find(envelope.group->id);
            const GroupStore::Verdict verdict = m_groups.accept(incoming.from, *envelope.group, envelope.event);
            const bool weLeft = before && !before->members.contains(m_username);
            if (verdict == GroupStore::Verdict::NotForMe && weLeft)
            {
                // A group we left or were removed from; the sender hasn't heard yet. Not an attack.
                log(QStringLiteral("group"), I18n::t("← %1: повідомлення в «%2», де нас уже немає, пропущено",
                                                     "← %1: a message to «%2», which we're no longer in, skipped")
                                                 .arg(incoming.from, before->name));
            }
            else if (!isAccepted(verdict))
            {
                QString reason;
                switch (verdict)
                {
                case GroupStore::Verdict::NotForMe:
                    reason = I18n::t("групове повідомлення, але нас немає серед учасників",
                                     "a group message, but we are not a member");
                    break;
                case GroupStore::Verdict::NotTheOwner:
                    reason = I18n::t("лише творець групи «%1» може видаляти учасників",
                                     "only the owner of group «%1» may remove members").arg(envelope.group->name);
                    break;
                default:
                    reason = I18n::t("відправник не є учасником групи «%1»",
                                     "the sender is not a member of group «%1»").arg(envelope.group->name);
                }
                log(QStringLiteral("REJECTED"), QStringLiteral("← %1: %2").arg(incoming.from, reason));
                emit messageRejected(incoming.from, reason);
            }
            else
            {
                if (verdict == GroupStore::Verdict::Created || verdict == GroupStore::Verdict::Updated)
                {
                    const GroupInfo group = *m_groups.find(envelope.group->id);
                    log(QStringLiteral("group"), I18n::t("група «%1»: %2", "group «%1»: %2")
                                                     .arg(group.name, group.members.join(QStringLiteral(", "))));
                    emit groupChanged(group.id);

                    // Who is new: everyone we didn't have; for a group we've just learned about
                    // from a membership update, that's us (we were added to an existing group).
                    QStringList added;
                    QStringList removed;
                    if (envelope.event && envelope.event->type != GroupEvent::Type::Add)
                    {
                        removed = envelope.event->members;
                    }
                    else if (before)
                    {
                        for (const QString &member : group.members)
                        {
                            if (!before->members.contains(member)) added << member;
                        }
                    }
                    else if (text.isEmpty())
                    {
                        added << m_username;
                    }
                    if (!added.isEmpty())
                    {
                        log(QStringLiteral("group"), I18n::t("%1 додає до «%2»: %3", "%1 adds to «%2»: %3")
                                                         .arg(incoming.from, group.name,
                                                              added.join(QStringLiteral(", "))));
                        emit groupMembersAdded(group.id, incoming.from, added);
                    }
                    if (!removed.isEmpty())
                    {
                        const bool left = envelope.event->type == GroupEvent::Type::Leave;
                        log(QStringLiteral("group"), left ? I18n::t("%1 виходить з «%2»", "%1 leaves «%2»")
                                                                .arg(incoming.from, group.name)
                                                          : I18n::t("%1 видаляє з «%2»: %3", "%1 removes from «%2»: %3")
                                                                .arg(incoming.from, group.name,
                                                                     removed.join(QStringLiteral(", "))));
                        emit groupMembersRemoved(group.id, incoming.from, removed);
                    }
                }
                if (text.isEmpty())
                {
                    // A membership update only: nothing to show as a message.
                    log(QStringLiteral("decrypt"),
                        I18n::t("← %1 [%4]: %2, %3 байт → оновлення складу групи",
                                "← %1 [%4]: %2, %3 bytes → group membership update")
                            .arg(incoming.from, typeName(incoming.message.type))
                            .arg(incoming.message.body.size()).arg(envelope.group->name));
                }
                else
                {
                    log(QStringLiteral("decrypt"),
                        I18n::t("← %1 [%5]: %2, %3 байт → «%4»", "← %1 [%5]: %2, %3 bytes → «%4»")
                            .arg(incoming.from, typeName(incoming.message.type))
                            .arg(incoming.message.body.size()).arg(text, envelope.group->name));
                    emit groupMessageReceived(envelope.group->id, incoming.from, text);
                }
            }
        }
        else
        {
            log(QStringLiteral("decrypt"),
                I18n::t("← %1: %2, %3 байт → «%4»", "← %1: %2, %3 bytes → «%4»")
                    .arg(incoming.from, typeName(incoming.message.type))
                    .arg(incoming.message.body.size()).arg(text));
            emit messageReceived(incoming.from, text);
        }
    }
    catch (const ProtocolFormatError &error)
    {
        // Decrypted fine, but the envelope inside is broken: a buggy or a malicious sender.
        const QString reason = I18n::t("некоректний конверт: ", "malformed envelope: ") + QString::fromUtf8(error.what());
        log(QStringLiteral("REJECTED"), QStringLiteral("← %1: %2").arg(incoming.from, reason));
        emit messageRejected(incoming.from, reason);
    }
    catch (const SignalException &error)
    {
        const QString reason = describeSignalError(error.code());
        log(QStringLiteral("REJECTED"),
            I18n::t("← %1: %2, %3 байт: %4", "← %1: %2, %3 bytes: %4")
                .arg(incoming.from, typeName(incoming.message.type))
                .arg(incoming.message.body.size()).arg(reason));
        emit messageRejected(incoming.from, reason);
    }
    catch (const CryptoException &error)
    {
        const QString reason = QString::fromUtf8(error.what());
        log(QStringLiteral("REJECTED"), QStringLiteral("← %1: %2").arg(incoming.from, reason));
        emit messageRejected(incoming.from, reason);
    }

    // Ack in any case: rejected messages must leave the server queue too,
    // otherwise they would come back on every reconnect.
    m_ws.sendJson(JsonCodec::ackRequest(incoming.id));
}

// ------------------------------------------------------------------ connection

void ChatEngine::handleDisconnect(int code, const QString &reason)
{
    m_connectTimeout.stop();
    const bool wasOnline = m_ready;
    m_ready = false;
    m_connecting = false;

    if (!m_everConnected)
    {
        // The very first connect after registration failed - nothing to work with.
        // Status -1: registration itself went through, only the WebSocket didn't.
        if (code == 1008)
        {
            emit failed(I18n::t("сервер не прийняв токен", "the server rejected the token"), -1);
        }
        else if (reason.contains(QLatin1String("404")))
        {
            emit failed(I18n::t("Сервер прийняв реєстрацію, але не відкрив WebSocket (HTTP 404). Схоже, на сервері "
                                "не встановлено бібліотеку websockets: pip install -r requirements.txt",
                                "The server accepted the registration but refused the WebSocket (HTTP 404). "
                                "Most likely the websockets package isn't installed on the server: "
                                "pip install -r requirements.txt"),
                        -1);
        }
        else
        {
            emit failed(I18n::t("не вдалося підключитися до сервера", "couldn't connect to the server")
                            + (reason.isEmpty() ? QString() : QStringLiteral(": ") + reason),
                        -1);
        }
        return;
    }

    if (wasOnline)
    {
        log(QStringLiteral("net"), I18n::t("WebSocket закрито (код %1%2)", "WebSocket closed (code %1%2)")
                                          .arg(code).arg(reason.isEmpty() ? QString() : QStringLiteral(", ") + reason));
    }

    // Anything the server hasn't accepted yet counts as not sent - the user can retry it.
    for (auto it = m_pending.begin(); it != m_pending.end(); ++it)
    {
        if (it->serverId.isEmpty())
        {
            report(it.key(), Outgoing::Failed, I18n::t("з'єднання втрачено", "connection lost"));
        }
    }

    // 4000 - the server closed us because this user connected from somewhere else.
    if (code == 4000)
    {
        log(QStringLiteral("net"), I18n::t("цей акаунт підключився в іншому місці", "this account connected from somewhere else"));
        emit connectionChanged(false, -1);
        return;
    }
    scheduleReconnect();
}

void ChatEngine::scheduleReconnect()
{
    const int count = static_cast<int>(sizeof(kRetryDelays) / sizeof(kRetryDelays[0]));
    const int delay = kRetryDelays[std::min(m_retryStep, count - 1)];
    ++m_retryStep;
    log(QStringLiteral("net"), I18n::t("нова спроба підключення через %1 с", "reconnecting in %1 s").arg(delay));
    emit connectionChanged(false, delay);
    m_retryTimer.start(delay * 1000);
}

void ChatEngine::reconnectNow()
{
    if (m_ready || m_connecting || !m_everConnected)
    {
        return;
    }
    m_retryTimer.stop();
    m_connecting = true;
    emit connectionChanged(false, 0);
    // The access token only lives 15 minutes, so grab a fresh one before reconnecting.
    m_api.refresh([this](bool ok) {
        if (!ok)
        {
            log(QStringLiteral("net"), I18n::t("сервер недоступний", "server unreachable"));
            m_connecting = false;
            scheduleReconnect();
            return;
        }
        m_connectTimeout.start();
        m_ws.open(m_api.serverUrl(), m_api.accessToken());
    });
}
