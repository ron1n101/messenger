#pragma once
#include <QDateTime>
#include <QHash>
#include <QVector>
#include <QObject>
#include <QString>
#include <QStringList>
#include <QTimer>
#include <QUrl>
#include <functional>
#include <memory>
#include <optional>
#include "core/key_generation_service.h"
#include "core/message_cipher.h"
#include "core/protocol_store_context.h"
#include "core/store/in_memory_identity_store.h"
#include "core/store/in_memory_prekey_store.h"
#include "core/store/in_memory_session_store.h"
#include "net/api_client.h"
#include "net/json_codec.h"
#include "net/ws_client.h"
#include "app/envelope.h"
#include "app/group_store.h"

// Glues the crypto core and the network together for one user. Knows nothing about the UI:
// the console client and the Qt windows just call its methods and listen to its signals.
//
// Where things happen:
//   start()            - key generation, registration, WebSocket connect;
//   ensureSession()    - X3DH: peer's key bundle from the server -> SessionEstablisher;
//   encryptFor()       — Double Ratchet: MessageCipher::encrypt;
//   handleIncoming()   - Double Ratchet: MessageCipher::decrypt, then ack to the server.
class ChatEngine : public QObject
{
    Q_OBJECT
public:
    using Done = std::function<void(bool ok)>;

    // What happened to an outgoing message (the ticks in the chat window).
    enum class Outgoing { Pending, Sent, Delivered, Failed };
    Q_ENUM(Outgoing)

    ChatEngine(const QUrl &serverUrl, const QString &username, const QString &password,
               QObject *parent = nullptr);
    ~ChatEngine() override;

    // Keys -> registration -> WebSocket. Ends with either ready() or failed().
    void start();

    // For the GUI: send a text. Returns a local message id; progress comes via outgoingChanged.
    QString sendMessage(const QString &peer, const QString &text);
    // Retry a failed message (fresh ciphertext, same local id).
    void retryMessage(const QString &localId);

    // For the console: same thing with a done callback, so commands run strictly one by one.
    void sendText(const QString &peer, const QString &text, Done done);

    // ---- Groups: pairwise fan-out, the server never learns a group exists ----
    // A new group made by us (we + `members`). Nothing is sent until the first message.
    GroupInfo createGroup(const QString &name, const QStringList &members);
    QList<GroupInfo> groups() const { return m_groups.all(); }
    std::optional<GroupInfo> findGroup(const QString &groupId) const { return m_groups.find(groupId); }

    // For the GUI: one local id for the whole group message; the ticks are for all members together
    // (one tick - the server took every copy, two ticks - every member acked).
    QString sendGroupMessage(const QString &groupId, const QString &text);

    // for the console: same thing with a done callback, so commands run strictly one by one.
    void sendGroupText(const QString &groupId, const QString &text, Done done);
    // We add people to a group. Every member, old and new, gets a message with an empty text and
    // the new member list (a membership update, not shown as a message). Returns false if the
    // group is unknown or nobody in `names` is new. Anyone in the group may add people.
    bool addGroupMembers(const QString &groupId, const QStringList &names);
    // Only the owner removes people. The removed one gets the news too and is out after that:
    // nobody sends him the group's messages any more (pairwise copies - nothing to re-key).
    bool removeGroupMember(const QString &groupId, const QString &member);
    // We leave: everyone gets the news; the group stays in our list, read-only.
    bool leaveGroup(const QString &groupId);
    // Are we still in this group (we may have left or been removed)?
    bool isGroupMember(const QString &groupId) const
    {
        const std::optional<GroupInfo> group = m_groups.find(groupId);
        return group && group->members.contains(m_username);
    }



    // Does this user exist on the server? (the "New chat" dialog)
    void findUser(const QString &username, std::function<void(bool found, const QString &error)> done);

    bool isOnline() const { return m_ready; }
    bool hasSession(const QString &peer) const;
    // Reconnect right away instead of waiting for the timer.
    void reconnectNow();

    // ---- Lab actions for the experiments (replay / tamper / reorder), not for normal use ----
    void labReplayLast(Done done);
    void labSendTampered(const QString &peer, const QString &text, Done done);
    void labSendReordered(const QString &peer, const QStringList &texts, Done done);
    // A group message with a member list the sender made up (to show GroupStore rejecting it).
    void labSendForgedGroup(const QString &peer, const GroupInfo &group, const QString &text, Done done);
    // A "remove" from someone who isn't the owner (to show GroupStore rejecting it): sent to all
    // members, without asking our own GroupStore first.
    void labForgeRemove(const QString &groupId, const QString &member, Done done);

    QString username() const { return m_username; }

    // Everything logged so far (the chat window opens after keys and registration are already done).
    struct LogEntry
    {
        QDateTime time;
        QString tag;
        QString text;
    };
    const QVector<LogEntry> &logHistory() const { return m_history; }

signals:
    void ready();
    // httpStatus: 409 - name taken, 422 - server rejected the data, 0 - server unreachable.
    void failed(const QString &reason, int httpStatus = 0);
    void logLine(const QString &tag, const QString &text);
    void messageReceived(const QString &from, const QString &text);
    void messageRejected(const QString &from, const QString &reason);

    void groupMessageReceived(const QString &groupId, const QString &from, const QString &text);
    // A group we didn't know appeared, or a member renamed it / changed the members.
    void groupChanged(const QString &groupId);
    // `by` added `added` to the group (by may be us; added may be just us: we were invited).
    void groupMembersAdded(const QString &groupId, const QString &by, const QStringList &added);
    // `by` removed `removed` (the owner), or left (then removed == [by]).
    void groupMembersRemoved(const QString &groupId, const QString &by, const QStringList &removed);

    void outgoingChanged(const QString &localId, ChatEngine::Outgoing state, const QString &detail);
    // X3DH with this peer started (true) / finished (false).
    void sessionSetup(const QString &peer, bool inProgress);
    void sessionEstablished(const QString &peer);
    // online = true - connected; otherwise the next attempt is in retryInSeconds.
    void connectionChanged(bool online, int retryInSeconds);

private:
    struct Pending
    {
        QString peer;
        QString text;
        QString serverId;
        std::optional <GroupInfo> group;    // set for one member's copy of a group message
        std::optional <GroupEvent> event {}; // a membership change (then the text is empty)
    };
    // one group message = one copy per member. Their states make up the ticks of the whole message.
    struct GroupSend
    {
        QHash <QString, Outgoing> copies;
        Outgoing shown = Outgoing::Pending;
    };
    struct LastSent
    {
        QString peer;
        EncryptedMessage message;
    };
    using SessionDone = std::function<void(bool ok, const QString &error)>;

    void ensureSession(const QString &peer, SessionDone done);
    std::optional<EncryptedMessage> encryptFor(const QString &peer, const Envelope &envelope, QString *error = nullptr);
    // A membership change goes to `peers` through the normal queue (X3DH, offline handling).
    void sendGroupEvent(const QStringList &peers, const GroupInfo &group, const GroupEvent &event);
    void sendEnvelopeTo(QStringList peers, const Envelope &envelope, Done done);
    // Every state change of an outgoing message goes through here (group copies are summed up)
    void report(const QString &localId, Outgoing state, const QString &detail);
    void transmit(const QString &peer, const EncryptedMessage &message, const QString &localId);
    void deliver(const QString &localId);
    void markFailed(const QString &localId, const QString &reason);
    void handleFrame(const QJsonObject &frame);
    void handleIncoming(const IncomingMessage &incoming);
    void handleDisconnect(int code, const QString &reason);
    void scheduleReconnect();
    void log(const QString &tag, const QString &text);

    QString m_username;
    QString m_password;
    QVector<LogEntry> m_history;
    signal_context *m_context = nullptr;
    int m_outgoingNumber = 0;
    std::optional<LastSent> m_lastSent;
    QHash<QString, Pending> m_pending;          // local id -> message (until it's delivered)
    QHash<QString, QString> m_serverToLocal;    // server queue id -> local id

    GroupStore m_groups;
    QHash <QString, GroupSend> m_groupSends;
    QHash <QString, QString> m_copyToGroup;

    // Member order matters: everything the stores and the cipher point to is declared
    // before them, so it gets destroyed after them.
    GeneratedIdentity m_identity;
    InMemorySessionStore m_sessions;
    InMemoryPreKeyStore m_preKeys;
    std::unique_ptr<InMemoryIdentityStore> m_identities;
    std::unique_ptr<ProtocolStoreContext> m_stores;
    std::unique_ptr<MessageCipher> m_cipher;

    ApiClient m_api;
    WsClient m_ws;
    bool m_ready = false;          // WebSocket is up
    bool m_everConnected = false;  // connected at least once (anything after that is a reconnect)
    bool m_connecting = false;
    int m_retryStep = 0;
    QTimer m_retryTimer;
    QTimer m_connectTimeout;
};

// libsignal error code -> constant name plus a short explanation (for the log).
QString describeSignalError(int code);
