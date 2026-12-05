#pragma once
class QScrollArea;
#include <QLabel>
#include <QUrl>
#include <QWidget>
#include <memory>

class AsciiStatue;
class ChatEngine;
class ErrorBanner;
class LinkLabel;
class PillButton;
class PillLineEdit;
class SegmentedControl;
class Panel;

// Sign in / sign up window (mockups "Login / registration" and "Login: states and errors").
// Sign up works end to end: field checks -> key generation -> server -> WebSocket.
// The "Sign in" tab is marked "To be soon…": without a local key store you could log in
// after a restart, but there would be nothing to decrypt your messages with.
class LoginWindow : public QWidget
{
    Q_OBJECT
public:
    explicit LoginWindow(const QUrl &serverUrl, QWidget *parent = nullptr);
    ~LoginWindow() override;

signals:
    // Keys created, user registered, WebSocket connected.
    void authenticated(ChatEngine *engine);
    void aboutRequested();
    // The user picked another language; main() rebuilds the window with it.
    void languageChanged();

protected:
    bool eventFilter(QObject *watched, QEvent *event) override;
    void paintEvent(QPaintEvent *) override;
    void resizeEvent(QResizeEvent *) override;
    void keyPressEvent(QKeyEvent *event) override;

private:
    void setMode(int mode);
    void submit();
    void setBusy(bool busy, const QString &text = QString());
    void clearErrors();
    void showUsernameError(const QString &text);
    void showPasswordError(const QString &text);
    void updateServerLabel();
    void layoutCard();

    QUrl m_serverUrl;
    std::unique_ptr<ChatEngine> m_engine; // only while signing up

    Panel *m_card = nullptr;
    QWidget *m_form = nullptr;
    AsciiStatue *m_statue = nullptr;
    SegmentedControl *m_tabs = nullptr;
    QLabel *m_title = nullptr;
    QLabel *m_subtitle = nullptr;
    ErrorBanner *m_banner = nullptr;
    PillLineEdit *m_username = nullptr;
    QLabel *m_usernameHint = nullptr;
    PillLineEdit *m_password = nullptr;
    QLabel *m_passwordHint = nullptr;
    PillLineEdit *m_repeat = nullptr;
    QLabel *m_note = nullptr;
    PillButton *m_submit = nullptr;
    QScrollArea *m_formScroll = nullptr;
    QWidget *m_others = nullptr;      // "other ways" (phone, Google, Apple); hidden when the window is low
    QWidget *m_loginSoon = nullptr;
    QLabel *m_prompt = nullptr;
    LinkLabel *m_promptLink = nullptr;
    QLabel *m_serverLabel = nullptr;
    int m_mode = 1; // 0 - sign in, 1 - sign up
};
