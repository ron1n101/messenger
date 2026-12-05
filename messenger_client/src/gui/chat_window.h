#pragma once
#include <QDateTime>
#include <QHash>
#include <QList>
#include <QPointer>
#include <QStringList>
#include <QTimer>
#include <QVector>
#include <QWidget>
#include <memory>
#include <optional>
#include "app/chat_engine.h"

class Avatar;
class ChatRow;
class IconWidget;
class LinkLabel;
class MessageBubble;
class NoticePill;
class Panel;
class PillLineEdit;
class QLabel;
class QPlainTextEdit;
class QScrollArea;
class QStackedWidget;
class QVBoxLayout;
class SoonTag;

// Chat window (mockups "1:1 chat", "Chat: states", "New chat by name").
// Owns the ChatEngine: everything on screen is a reaction to its signals.
// A conversation is keyed by the peer's username, or by "group:<id>" for a group
// (usernames can't contain ':', so the two never clash).
class ChatWindow : public QWidget
{
    Q_OBJECT
public:
    explicit ChatWindow(ChatEngine *engine, QWidget *parent = nullptr);
    ~ChatWindow() override;

protected:
    void paintEvent(QPaintEvent *) override;

private:
    struct Message
    {
        QString localId;     // only for our own messages
        bool mine = false;
        bool notice = false; // a service line (rejected message)
        QString text;
        QDateTime time;
        ChatEngine::Outgoing state = ChatEngine::Outgoing::Pending;
        QString detail;
        QString sender;      // in a group: who wrote an incoming message
        bool event = false;  // a line about the chat itself ("bob adds dave"), not a message
    };
    struct Conversation
    {
        QString key;         // username, or "group:<id>"
        QString title;       // what's shown: the username or the group name
        QString groupId;     // empty for a one-to-one chat
        QVector<Message> messages;
        int unread = 0;
        QDateTime lastActivity;
    };

    QWidget *buildNav();
    QWidget *buildList();
    QWidget *buildEmptyState();
    QWidget *buildChatView();
    QWidget *buildAside();

    static QString groupKey(const QString &groupId) { return QStringLiteral("group:") + groupId; }
    Conversation &conversation(const QString &key);
    std::optional<GroupInfo> currentGroup() const;
    bool currentInvolves(const QString &peer) const;  // the open chat is with `peer`, or a group they're in
    void openChat(const QString &key);
    void refreshList();
    void updateHeader();
    void renderMessages();
    void appendToView(const Message &message);
    void scrollToBottom();
    void sendCurrent();
    void updateAside();
    void updateOffline();
    void showNewChat();
    void showNewGroup();
    void showAddMembers();
    void confirmLeave();
    void confirmRemove(const QString &member);
    void showAbout();
    void appendLog(const QDateTime &time, const QString &tag, const QString &text);

    void onReceived(const QString &from, const QString &text);
    void onGroupReceived(const QString &groupId, const QString &from, const QString &text);
    void onGroupChanged(const QString &groupId);
    void onGroupMembersAdded(const QString &groupId, const QString &by, const QStringList &added);
    void onGroupMembersRemoved(const QString &groupId, const QString &by, const QStringList &removed);
    void addGroupEvent(const QString &groupId, const QString &text);
    void addIncoming(const QString &key, const Message &message);
    void onRejected(const QString &from, const QString &reason);
    void onOutgoing(const QString &localId, ChatEngine::Outgoing state, const QString &detail);
    void onSessionSetup(const QString &peer, bool inProgress);
    void onConnection(bool online, int retryInSeconds);

    std::unique_ptr<ChatEngine> m_engine;
    QHash<QString, Conversation> m_conversations;
    QHash<QString, QString> m_localToChat;        // local id of an outgoing message -> conversation key
    QString m_current;                            // key of the open conversation
    QString m_settingUp;                          // who we're doing X3DH with right now
    bool m_online = true;
    bool m_groupsOnly = false;                    // the "Groups" filter in the list
    int m_retryIn = -1;
    QTimer m_countdown;

    // Chat list
    QWidget *m_listHost = nullptr;
    QVBoxLayout *m_listLayout = nullptr;
    QLabel *m_listEmpty = nullptr;
    PillLineEdit *m_search = nullptr;
    QHash<QString, ChatRow *> m_rows;

    // Middle
    QStackedWidget *m_center = nullptr;
    QWidget *m_emptyState = nullptr;
    QWidget *m_chatView = nullptr;
    Avatar *m_headerAvatar = nullptr;
    QLabel *m_headerName = nullptr;
    QLabel *m_headerNote = nullptr;
    QWidget *m_offlineBar = nullptr;
    QLabel *m_offlineText = nullptr;
    QScrollArea *m_scroll = nullptr;
    QWidget *m_messagesHost = nullptr;
    QVBoxLayout *m_messagesLayout = nullptr;
    QPointer<NoticePill> m_sessionPill;
    QHash<QString, MessageBubble *> m_bubbles;    // local id -> bubble in the open chat
    PillLineEdit *m_composer = nullptr;

    // Right column
    Panel *m_aside = nullptr;
    QStackedWidget *m_asidePages = nullptr;
    Avatar *m_asideAvatar = nullptr;
    QLabel *m_asideName = nullptr;
    QLabel *m_asideHandle = nullptr;
    Panel *m_sessionCard = nullptr;
    IconWidget *m_sessionIcon = nullptr;
    QLabel *m_sessionTitle = nullptr;
    QLabel *m_sessionNote = nullptr;
    Panel *m_membersCard = nullptr;
    QLabel *m_membersList = nullptr;
    QWidget *m_addMembers = nullptr;
    QWidget *m_leaveGroup = nullptr;
    QWidget *m_safetyCard = nullptr;
    QPlainTextEdit *m_log = nullptr;
};
