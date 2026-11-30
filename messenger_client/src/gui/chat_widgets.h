#pragma once
#include <QDateTime>
#include <QLabel>
#include <QWidget>
#include "app/chat_engine.h"

class Avatar;
class LinkLabel;

// Chat list row: avatar, name, last message, time, unread counter.
class ChatRow : public QWidget
{
    Q_OBJECT
public:
    ChatRow(const QString &peer, QWidget *parent = nullptr);
    QString peer() const { return m_peer; }
    void setPreview(const QString &text, const QDateTime &time);
    void setUnread(int count) { m_unread = count; update(); }
    void setSelected(bool selected) { m_selected = selected; update(); }

signals:
    void clicked(const QString &peer);

protected:
    void paintEvent(QPaintEvent *) override;
    void mouseReleaseEvent(QMouseEvent *event) override;
    void keyPressEvent(QKeyEvent *event) override;
    void enterEvent(QEnterEvent *) override { m_hover = true; update(); }
    void leaveEvent(QEvent *) override { m_hover = false; update(); }

private:
    QString m_peer;
    QString m_preview;
    QDateTime m_time;
    int m_unread = 0;
    bool m_selected = false;
    bool m_hover = false;
};

// Message bubble. Ours are black on the right with ticks; theirs are white on the left.
class MessageBubble : public QWidget
{
    Q_OBJECT
public:
    MessageBubble(bool mine, const QString &text, const QDateTime &time, QWidget *parent = nullptr);
    void setState(ChatEngine::Outgoing state, const QString &detail = QString());

signals:
    void retryRequested();

protected:
    void paintEvent(QPaintEvent *) override;

private:
    bool m_mine;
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
    void setState(ChatEngine::Outgoing state) { m_state = state; update(); }

protected:
    void paintEvent(QPaintEvent *) override;

private:
    ChatEngine::Outgoing m_state = ChatEngine::Outgoing::Pending;
};
