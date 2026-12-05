#pragma once
#include <QGraphicsOpacityEffect>
#include <QTimer>
#include <QVariantAnimation>
#include <QWidget>
#include <functional>

class Avatar;
class IconButton;
class Panel;
class PillButton;
struct GroupInfo;
class PillLineEdit;
class QLabel;
class QVBoxLayout;
class Spinner;

// Dims the window and shows a card in the middle (like the "New chat" dialog in the mockup).
// Closes with the X button, Esc, or a click outside the card.
class Overlay : public QWidget
{
    Q_OBJECT
public:
    Overlay(const QString &title, int cardWidth, QWidget *host);
    void open();

signals:
    void closed();

protected:
    QVBoxLayout *body() const { return m_body; }
    void paintEvent(QPaintEvent *) override;
    void mousePressEvent(QMouseEvent *event) override;
    void keyPressEvent(QKeyEvent *event) override;
    bool eventFilter(QObject *watched, QEvent *event) override;
    void closeOverlay();

private:
    void placeCard();
    void animateTo(qreal target);

    Panel *m_card = nullptr;
    QVBoxLayout *m_body = nullptr;
    int m_cardWidth;
    // Opening and closing are animated: the dim fades, the card fades in and rises a little.
    qreal m_progress = 0;
    bool m_closing = false;
    QVariantAnimation m_animation;
    QGraphicsOpacityEffect *m_cardOpacity = nullptr;
};

// "New chat": exact username -> check on the server -> "Message".
class NewChatOverlay : public Overlay
{
    Q_OBJECT
public:
    using Finder = std::function<void(const QString &username, std::function<void(bool, const QString &)>)>;
    NewChatOverlay(const QString &ownName, Finder finder, QWidget *host);

signals:
    void chatRequested(const QString &username);
    void groupRequested();  // the "New group" card was clicked

private:
    void lookup();
    void showResult(const QString &name, bool found, const QString &error);

    QString m_ownName;
    Finder m_finder;
    PillLineEdit *m_input = nullptr;
    QWidget *m_resultCard = nullptr;
    Avatar *m_resultAvatar = nullptr;
    QLabel *m_resultName = nullptr;
    QLabel *m_resultNote = nullptr;
    QWidget *m_writeButton = nullptr;
    QLabel *m_status = nullptr;
    Spinner *m_spinner = nullptr;
    QTimer m_debounce;
    QString m_found;
    int m_request = 0;
};

// "New group": a name and the members' usernames. Every member is checked on the server
// before the group is created; nothing is sent until the first message.
// With `existing` it's "Add members" to that group instead: no name, only people not in it yet.
class NewGroupOverlay : public Overlay
{
    Q_OBJECT
public:
    using Finder = NewChatOverlay::Finder;
    NewGroupOverlay(const QString &ownName, Finder finder, QWidget *host, const GroupInfo *existing = nullptr);

signals:
    void groupCreated(const QString &name, const QStringList &members);

private:
    void submit();
    void checkNext(int request);
    void fail(const QString &text);

    QString m_ownName;
    Finder m_finder;
    QStringList m_existing;  // members already in the group ("Add members"), else empty
    PillLineEdit *m_name = nullptr;
    PillLineEdit *m_members = nullptr;
    QLabel *m_status = nullptr;
    Spinner *m_spinner = nullptr;
    PillButton *m_create = nullptr;
    QStringList m_toCheck;   // members still to look up
    QStringList m_checked;   // members the server knows
    int m_request = 0;
};

// A yes/no question in the same style ("Leave the group?"). `confirmed` when the black button is pressed.
class ConfirmOverlay : public Overlay
{
    Q_OBJECT
public:
    ConfirmOverlay(const QString &title, const QString &text, const QString &confirm, QWidget *host);

signals:
    void confirmed();
};

// "About": what this is, what it's built on, licenses (libsignal is GPL-3.0).
class AboutOverlay : public Overlay
{
public:
    explicit AboutOverlay(QWidget *host);
};
