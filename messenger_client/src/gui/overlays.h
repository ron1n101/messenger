#pragma once
#include <QTimer>
#include <QWidget>
#include <functional>

class Avatar;
class IconButton;
class Panel;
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

    Panel *m_card = nullptr;
    QVBoxLayout *m_body = nullptr;
    int m_cardWidth;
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

// "About": what this is, what it's built on, licenses (libsignal is GPL-3.0).
class AboutOverlay : public Overlay
{
public:
    explicit AboutOverlay(QWidget *host);
};
