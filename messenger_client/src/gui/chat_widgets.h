#pragma once
#include "gui/theme.h"
#include <QDateTime>
#include <QLabel>
#include <QWidget>
#include "app/chat_engine.h"

class Avatar;
class LinkLabel;
class QVBoxLayout;

// Chat list row: avatar, name, last message, time, unread counter.
// `key` is what the row reports on click: a username, or "group:<id>" for a group.
class ChatRow : public QWidget
{
    Q_OBJECT
public:
    ChatRow(const QString &key, const QString &title, bool group, QWidget *parent = nullptr);
    QString key() const { return m_key; }
    void setTitle(const QString &title);
    void setPreview(const QString &text, const QDateTime &time);
    void setUnread(int count) { m_unread = count; update(); }
    void setSelected(bool selected);

signals:
    void clicked(const QString &key);

protected:
    void paintEvent(QPaintEvent *) override;
    void mouseReleaseEvent(QMouseEvent *event) override;
    void keyPressEvent(QKeyEvent *event) override;

private:
    QString m_key;
    QString m_title;
    bool m_group = false;
    QString m_preview;
    QDateTime m_time;
    int m_unread = 0;
    bool m_selected = false;
    qreal m_select = 0;               // 0..1, eased: the white "selected" card fades in and out
    QVariantAnimation m_selectAnimation;
    HoverFader *m_fader = nullptr;
};

// Message bubble. Ours are black on the right with ticks; theirs are white on the left.
class MessageBubble : public QWidget
{
    Q_OBJECT
public:
    MessageBubble(bool mine, const QString &text, const QDateTime &time, QWidget *parent = nullptr);
    void setState(ChatEngine::Outgoing state, const QString &detail = QString());
    // In a group: who wrote it, shown above an incoming bubble.
    void setSender(const QString &name);

signals:
    void retryRequested();

protected:
    void paintEvent(QPaintEvent *) override;

private:
    bool m_mine;
    QVBoxLayout *m_column = nullptr;
    ChatEngine::Outgoing m_state = ChatEngine::Outgoing::Pending;
    QLabel *m_text = nullptr;
    QWidget *m_body = nullptr;
    QLabel *m_time = nullptr;
    QWidget *m_status = nullptr;  // ticks
    QWidget *m_failed = nullptr;  // "Not sent · Retry"
};

// Centered pill in the message list: the day, "setting up a secure session…", a rejected message.
class NoticePill : public QWidget
{
public:
    enum class Kind { Day, Progress, Warning, Info };
    NoticePill(Kind kind, const QString &text, QWidget *parent = nullptr);
    QSize sizeHint() const override;
    bool hasHeightForWidth() const override { return m_kind == Kind::Warning; }
    int heightForWidth(int width) const override;

protected:
    void paintEvent(QPaintEvent *) override;

private:
    Kind m_kind;
    QString m_text;
    QWidget *m_spinner = nullptr;
};

// Status ticks (one = the server got it, two = delivered).
class StatusTicks : public QWidget
{
public:
    explicit StatusTicks(QWidget *parent = nullptr);
    void setState(ChatEngine::Outgoing state);  // the old mark fades out, the new one fades in

protected:
    void paintEvent(QPaintEvent *) override;

private:
    void paintState(QPainter &painter, ChatEngine::Outgoing state);

    ChatEngine::Outgoing m_state = ChatEngine::Outgoing::Pending;
    ChatEngine::Outgoing m_previous = ChatEngine::Outgoing::Pending;
    qreal m_progress = 1;
    QVariantAnimation m_animation;
};
