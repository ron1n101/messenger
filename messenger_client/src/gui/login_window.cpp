#include "gui/login_window.h"
#include "app/i18n.h"
#include "app/chat_engine.h"
#include "gui/ascii_statue.h"
#include "gui/theme.h"
#include "gui/widgets.h"
#include <QHBoxLayout>
#include <QInputDialog>
#include <QKeyEvent>
#include <QPainter>
#include <QPainterPath>
#include <QRegularExpression>
#include <QScrollArea>
#include <QFrame>
#include <QTimer>
#include <QVBoxLayout>

namespace {
    // Same rules as the server (RegisterRequest), so the user sees the problem before any request.
    const QRegularExpression kUsernamePattern(QStringLiteral("^[A-Za-z0-9_.-]{3,64}$"));
    constexpr int kMinPassword = 8;
    constexpr int kMaxPassword = 128;
    constexpr int kCardRadius = 24;

    QLabel *makeLabel(const QString &text, const QFont &font, const QColor &color, QWidget *parent)
    {
        auto *label = new QLabel(text, parent);
        label->setFont(font);
        QPalette palette = label->palette();
        palette.setColor(QPalette::WindowText, color);
        label->setPalette(palette);
        return label;
    }

    // Dashed "other ways to sign in" tile marked "To be soon…".
    QWidget *soonTile(const QString &name, QWidget *parent)
    {
        auto *tile = new Panel(20, Qt::transparent, Theme::faint, parent);
        tile->setDashed(true);
        tile->setFixedHeight(52);
        tile->setToolTip(I18n::t("Цього способу входу ще немає: його заплановано після MVP",
                                 "This way of signing in isn't there yet: planned after the MVP"));
        auto *layout = new QVBoxLayout(tile);
        layout->setContentsMargins(4, 8, 4, 8);
        layout->setSpacing(2);
        auto *title = makeLabel(name, Theme::sans(12), Theme::ink, tile);
        auto *soon = makeLabel(QStringLiteral("To be soon…"), Theme::mono(10), Theme::muted, tile);
        title->setAlignment(Qt::AlignCenter);
        soon->setAlignment(Qt::AlignCenter);
        layout->addWidget(title);
        layout->addWidget(soon);
        tile->setWindowOpacity(0.85);
        return tile;
    }
}

LoginWindow::LoginWindow(const QUrl &serverUrl, QWidget *parent) : QWidget(parent), m_serverUrl(serverUrl)
{
    setWindowTitle(I18n::t("Tirelys — вхід", "Tirelys — sign in"));
    // Small enough for three windows side by side on 1920x1080: the statue steps aside in a narrow
    // window, and the form scrolls in a low one (layoutCard).
    setMinimumSize(520, 520);

    m_card = new Panel(kCardRadius, Qt::white, Qt::transparent, this);
    m_card->installEventFilter(this);
    auto *cardLayout = new QHBoxLayout(m_card);
    cardLayout->setContentsMargins(0, 0, 0, 0);
    cardLayout->setSpacing(0);

    // ---------------- left half: the form ----------------
    m_form = new QWidget(m_card);
    auto *formLayout = new QVBoxLayout(m_form);
    formLayout->setContentsMargins(48, 44, 48, 36);
    formLayout->setSpacing(0);

    // Logo in the middle, language switch on the right (an equal spacer on the left keeps the logo centered).
    auto *languages = new SegmentedControl({QStringLiteral("УКР"), QStringLiteral("ENG")}, {52, 52}, m_form);
    languages->setCurrent(I18n::language() == I18n::Language::English ? 1 : 0, false);
    languages->setToolTip(I18n::t("Мова інтерфейсу", "Interface language"));
    auto *brand = new QHBoxLayout();
    brand->setSpacing(10);
    brand->addSpacing(languages->width());
    brand->addStretch();
    brand->addWidget(new IconWidget(QStringLiteral("logo"), 28, Theme::ink, 1, m_form));
    brand->addWidget(makeLabel(QStringLiteral("Tirelys"), Theme::mono(17, QFont::Medium), Theme::ink, m_form));
    brand->addStretch();
    brand->addWidget(languages);
    connect(languages, &SegmentedControl::changed, this, [this](int index) {
        // Let the slider finish moving, then rebuild the window in the new language.
        QTimer::singleShot(250, this, [this, index]() {
            I18n::setLanguage(index == 1 ? I18n::Language::English : I18n::Language::Ukrainian);
            emit languageChanged();
        });
    });
    formLayout->addLayout(brand);
    formLayout->addStretch(1);

    auto *column = new QWidget(m_form);
    column->setMaximumWidth(400);
    auto *content = new QVBoxLayout(column);
    content->setContentsMargins(0, 0, 0, 0);
    content->setSpacing(20);

    m_tabs = new SegmentedControl({I18n::t("Вхід", "Sign in"), I18n::t("Реєстрація", "Sign up")}, {110, 140}, column);
    content->addWidget(m_tabs, 0, Qt::AlignHCenter);

    auto *heading = new QVBoxLayout();
    heading->setSpacing(10);
    m_title = makeLabel(QString(), Theme::sans(38), Theme::ink, column);
    m_title->setAlignment(Qt::AlignCenter);
    m_title->setWordWrap(true); // some titles are longer than in the mockup
    m_subtitle = makeLabel(QString(), Theme::sans(14), Theme::muted, column);
    m_subtitle->setAlignment(Qt::AlignCenter);
    m_subtitle->setWordWrap(true);
    m_subtitle->setMinimumHeight(41);
    heading->addWidget(m_title);
    heading->addWidget(m_subtitle);
    content->addLayout(heading);

    m_banner = new ErrorBanner(column);
    content->addWidget(m_banner);

    auto *fields = new QVBoxLayout();
    fields->setSpacing(12);
    m_username = new PillLineEdit(I18n::t("Ім'я користувача", "Username"), true, column);
    m_username->setMaxLength(64);
    m_usernameHint = makeLabel(QString(), Theme::sans(12), Theme::error, column);
    m_usernameHint->setWordWrap(true);
    m_usernameHint->setContentsMargins(22, 0, 22, 0);
    m_password = new PillLineEdit(I18n::t("Пароль", "Password"), false, column);
    m_password->setEchoMode(QLineEdit::Password);
    m_password->setMaxLength(kMaxPassword);
    m_passwordHint = makeLabel(QString(), Theme::sans(12), Theme::error, column);
    m_passwordHint->setWordWrap(true);
    m_passwordHint->setContentsMargins(22, 0, 22, 0);
    m_repeat = new PillLineEdit(I18n::t("Повторіть пароль", "Repeat password"), false, column);
    m_repeat->setEchoMode(QLineEdit::Password);
    m_repeat->setMaxLength(kMaxPassword);
    m_note = makeLabel(I18n::t("Мінімум 8 символів. Ключі шифрування створюються на вашому пристрої.",
                               "At least 8 characters. Encryption keys are created on your device."),
                       Theme::sans(12), Theme::muted, column);
    m_note->setWordWrap(true);
    m_note->setContentsMargins(22, 0, 22, 0);
    m_submit = new PillButton(QString(), column);

    // Sign in: no local key store yet, so an honest note instead of a working button.
    m_loginSoon = new QWidget(column);
    auto *soonRow = new QHBoxLayout(m_loginSoon);
    soonRow->setContentsMargins(22, 0, 22, 0);
    soonRow->setSpacing(10);
    auto *soonText = makeLabel(I18n::t("Вхід за паролем з'явиться разом із захищеним сховищем ключів.",
                                       "Password sign-in comes together with the encrypted key store."),
                               Theme::sans(12), Theme::muted, m_loginSoon);
    soonText->setWordWrap(true);
    soonRow->addWidget(soonText, 1);
    soonRow->addWidget(new SoonTag(QStringLiteral("To be soon…"), m_loginSoon), 0, Qt::AlignVCenter);

    fields->addWidget(m_username);
    fields->addWidget(m_usernameHint);
    fields->addWidget(m_password);
    fields->addWidget(m_passwordHint);
    fields->addWidget(m_repeat);
    fields->addWidget(m_note);
    fields->addWidget(m_loginSoon);
    fields->addWidget(m_submit);
    content->addLayout(fields);

    // "Other ways" - phone, Google, Apple: marked "To be soon…" in the mockup.
    m_others = new QWidget(column);
    auto *others = new QVBoxLayout(m_others);
    others->setContentsMargins(0, 0, 0, 0);
    others->setSpacing(8);
    auto *separator = new QHBoxLayout();
    separator->setSpacing(14);
    auto lineLeft = new QFrame(column);
    auto lineRight = new QFrame(column);
    for (QFrame *line : {lineLeft, lineRight})
    {
        line->setFixedHeight(1);
        line->setStyleSheet(QStringLiteral("background: #e3e3e6; border: none;"));
    }
    separator->addWidget(lineLeft, 1);
    separator->addWidget(makeLabel(I18n::t("інші способи", "other ways"), Theme::sans(12), Theme::muted, column));
    separator->addWidget(lineRight, 1);
    others->addLayout(separator);
    auto *tiles = new QHBoxLayout();
    tiles->setSpacing(8);
    tiles->addWidget(soonTile(I18n::t("Телефон", "Phone"), column));
    tiles->addWidget(soonTile(QStringLiteral("Google"), column));
    tiles->addWidget(soonTile(QStringLiteral("Apple"), column));
    others->addLayout(tiles);
    content->addWidget(m_others);

    auto *promptRow = new QHBoxLayout();
    promptRow->setSpacing(6);
    promptRow->addStretch();
    m_prompt = makeLabel(QString(), Theme::sans(13), Theme::muted, column);
    m_promptLink = new LinkLabel(QString(), Theme::sans(13), Theme::ink, column);
    promptRow->addWidget(m_prompt);
    promptRow->addWidget(m_promptLink);
    promptRow->addStretch();
    content->addLayout(promptRow);

    auto *centered = new QHBoxLayout();
    centered->addStretch();
    centered->addWidget(column, 100);
    centered->addStretch();
    formLayout->addLayout(centered);
    formLayout->addStretch(1);
    formLayout->addSpacing(16);

    // Bottom: server address (can be changed) and "About" instead of the mockup's empty links.
    auto *footer = new QHBoxLayout();
    footer->setSpacing(10);
    footer->addStretch();
    m_serverLabel = makeLabel(QString(), Theme::mono(11), Theme::muted, m_form);
    auto *changeServer = new LinkLabel(I18n::t("змінити", "change"), Theme::sans(12), Theme::muted, m_form);
    auto *slash = makeLabel(QStringLiteral("/"), Theme::sans(12), Theme::muted, m_form);
    auto *about = new LinkLabel(I18n::t("Про програму", "About"), Theme::sans(12), Theme::muted, m_form);
    footer->addWidget(m_serverLabel);
    footer->addWidget(changeServer);
    footer->addWidget(slash);
    footer->addWidget(about);
    footer->addStretch();
    formLayout->addLayout(footer);

    m_formScroll = new QScrollArea(m_card);
    m_formScroll->setWidgetResizable(true);
    m_formScroll->setFrameShape(QFrame::NoFrame);
    m_formScroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    m_formScroll->setStyleSheet(QStringLiteral(
        "QScrollArea { background: transparent; } QScrollArea > QWidget > QWidget { background: transparent; }"
        "QScrollBar:vertical { width: 8px; background: transparent; margin: 24px 2px; }"
        "QScrollBar::handle:vertical { background: rgba(11,11,11,0.18); border-radius: 3px; min-height: 30px; }"
        "QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }"
        "QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical { background: none; }"));
    m_formScroll->setWidget(m_form);
    cardLayout->addWidget(m_formScroll, 1);

    // ---------------- right half: the ASCII statue ----------------
    m_statue = new AsciiStatue(m_card);
    m_statue->setCornerRadius(kCardRadius);
    m_statue->setMinimumWidth(380);
    m_statue->setToolTip(I18n::t("Статуя, намальована ASCII-символами; повільно «дихає»",
                                 "A statue drawn with ASCII characters, slowly \"breathing\""));
    cardLayout->addWidget(m_statue, 1);

    // ---------------- behaviour ----------------
    connect(m_tabs, &SegmentedControl::changed, this, &LoginWindow::setMode);
    connect(m_promptLink, &LinkLabel::clicked, this, [this]() { m_tabs->setCurrent(m_mode == 0 ? 1 : 0); });
    connect(m_submit, &PillButton::clicked, this, &LoginWindow::submit);
    connect(about, &LinkLabel::clicked, this, &LoginWindow::aboutRequested);
    connect(changeServer, &LinkLabel::clicked, this, [this]() {
        bool ok = false;
        const QString value = QInputDialog::getText(this, I18n::t("Адреса сервера", "Server address"),
                                                    I18n::t("Наприклад, http://192.168.0.10:8000",
                                                            "For example, http://192.168.0.10:8000"),
                                                    QLineEdit::Normal, m_serverUrl.toString(), &ok).trimmed();
        const QUrl url(value);
        if (ok && url.isValid() && !url.host().isEmpty()
            && (url.scheme() == QLatin1String("http") || url.scheme() == QLatin1String("https")))
        {
            m_serverUrl = url;
            updateServerLabel();
        }
    });
    for (PillLineEdit *field : {m_username, m_password, m_repeat})
    {
        connect(field, &QLineEdit::textEdited, this, &LoginWindow::clearErrors);
    }

    updateServerLabel();
    m_tabs->setCurrent(1, false);
    setMode(1);
    m_username->setFocus();
}

LoginWindow::~LoginWindow() = default;

void LoginWindow::updateServerLabel()
{
    m_serverLabel->setText(I18n::t("Сервер: %1", "Server: %1").arg(m_serverUrl.toString(QUrl::RemoveUserInfo)));
}

void LoginWindow::setMode(int mode)
{
    m_mode = mode;
    const bool signup = mode == 1;
    m_title->setText(signup ? I18n::t("Створіть акаунт", "Create an account") : I18n::t("З поверненням!", "Welcome back!"));
    m_subtitle->setText(signup ? I18n::t("Придумайте ім'я користувача та пароль. Ми створимо ваші ключі.",
                                         "Pick a username and a password. We'll create your keys.")
                               : I18n::t("Увійдіть, щоб продовжити захищене листування.",
                                         "Sign in to continue your encrypted conversations."));
    m_repeat->setVisible(signup);
    m_note->setVisible(signup);
    m_loginSoon->setVisible(!signup);
    m_submit->setText(signup ? I18n::t("Створити акаунт", "Create account") : I18n::t("Увійти", "Sign in"));
    m_submit->setAvailable(signup);
    m_submit->setToolTip(signup ? QString() : I18n::t("Вхід з'явиться разом із захищеним сховищем ключів",
                                                      "Sign-in comes together with the encrypted key store"));
    m_prompt->setText(signup ? I18n::t("Вже є акаунт?", "Already have an account?")
                             : I18n::t("Немає акаунта?", "No account yet?"));
    m_promptLink->setText(signup ? I18n::t("Увійти", "Sign in") : I18n::t("Зареєструватися", "Sign up"));
    clearErrors();
}

void LoginWindow::clearErrors()
{
    m_banner->showMessage(QString());
    m_usernameHint->hide();
    m_passwordHint->hide();
    m_username->setError(false);
    m_password->setError(false);
    m_repeat->setError(false);
}

void LoginWindow::showUsernameError(const QString &text)
{
    m_usernameHint->setText(text);
    m_usernameHint->show();
    m_username->setError(true);
    m_username->setFocus();
}

void LoginWindow::showPasswordError(const QString &text)
{
    m_passwordHint->setText(text);
    m_passwordHint->show();
    m_password->setError(true);
    m_password->setFocus();
}

void LoginWindow::setBusy(bool busy, const QString &text)
{
    for (QWidget *field : {static_cast<QWidget *>(m_username), static_cast<QWidget *>(m_password),
                           static_cast<QWidget *>(m_repeat), static_cast<QWidget *>(m_tabs),
                           static_cast<QWidget *>(m_promptLink)})
    {
        field->setEnabled(!busy);
    }
    m_submit->setLoading(busy);
    m_submit->setText(busy ? text : (m_mode == 1 ? I18n::t("Створити акаунт", "Create account") : I18n::t("Увійти", "Sign in")));
}

void LoginWindow::submit()
{
    if (m_mode != 1 || m_engine)
    {
        return;
    }
    clearErrors();
    const QString username = m_username->text().trimmed();
    const QString password = m_password->text();

    if (!kUsernamePattern.match(username).hasMatch())
    {
        showUsernameError(I18n::t("Ім'я: від 3 до 64 символів — латинські літери, цифри, «_», «.», «-».",
                                  "Username: 3 to 64 characters - Latin letters, digits, \"_\", \".\", \"-\"."));
        return;
    }
    if (password.size() < kMinPassword)
    {
        showPasswordError(I18n::t("Пароль занадто короткий: потрібно щонайменше 8 символів.",
                                  "Password is too short: at least 8 characters."));
        return;
    }
    if (m_repeat->text() != password)
    {
        m_repeat->setError(true);
        showPasswordError(I18n::t("Паролі не збігаються.", "Passwords don't match."));
        return;
    }

    setBusy(true, I18n::t("Генеруємо ключі шифрування…", "Generating encryption keys…"));
    m_engine = std::make_unique<ChatEngine>(m_serverUrl, username, password);
    ChatEngine *engine = m_engine.get();

    connect(engine, &ChatEngine::ready, this, [this]() {
        ChatEngine *done = m_engine.release();
        done->disconnect(this);
        setBusy(false);
        emit authenticated(done);
    });
    connect(engine, &ChatEngine::failed, this, [this, username](const QString &reason, int status) {
        // Can't delete the engine from inside its own signal - let the event loop do it.
        m_engine.release()->deleteLater();
        setBusy(false);
        if (status == 409)
        {
            showUsernameError(I18n::t("Ім'я «%1» уже зайняте. Спробуйте %1_92.",
                                      "\"%1\" is already taken. Try %1_92.").arg(username));
        }
        else if (status == 0)
        {
            m_banner->showMessage(I18n::t("Немає з'єднання з сервером. Перевірте мережу та адресу сервера "
                                          "і спробуйте ще раз.",
                                          "Can't reach the server. Check your network and the server address, "
                                          "then try again."));
        }
        else
        {
            m_banner->showMessage(reason);
        }
    });

    // Let the window paint the "Generating keys…" state first, then do the actual work.
    QTimer::singleShot(30, engine, [engine]() { engine->start(); });
}

void LoginWindow::keyPressEvent(QKeyEvent *event)
{
    if (event->key() == Qt::Key_Return || event->key() == Qt::Key_Enter)
    {
        submit();
        return;
    }
    QWidget::keyPressEvent(event);
}

void LoginWindow::layoutCard()
{
    // The card fills the window minus the margins; the margins shrink in a small window.
    // Narrow window: no statue, the form takes the whole card. Low window: the decorative
    // "other ways" row goes first, and if the form still doesn't fit it scrolls.
    const bool narrow = width() < 900;
    if (m_statue->isHidden() != narrow)
    {
        m_statue->setVisible(!narrow);
    }
    const int pad = narrow ? 24 : 48;
    m_form->layout()->setContentsMargins(pad, narrow ? 28 : 44, pad, narrow ? 20 : 36);

    // How tall the form wants to be at the width it will get (wrapped labels grow taller when narrow).
    const int cardWidthGuess = qMin(1200, width() - 2 * (width() < 1000 ? 8 : qBound(24, (width() - 1200) / 2, 120)));
    const int formWidth = narrow ? cardWidthGuess : cardWidthGuess / 2;
    const int formHeight = m_form->hasHeightForWidth() ? m_form->heightForWidth(formWidth)
                                                       : m_form->minimumSizeHint().height();
    const int othersHeight = m_others->sizeHint().height() + 20;  // + the column's spacing
    const int full = qMax(formHeight, m_form->minimumSizeHint().height()) + (m_others->isHidden() ? othersHeight : 0) + 2;
    const int compact = full - othersHeight;
    const bool roomForOthers = height() - 2 * 24 >= full;
    if (m_others->isHidden() == roomForOthers)
    {
        m_others->setVisible(roomForOthers);
    }
    const int needed = roomForOthers ? full : compact;

    // The vertical margin gives up space before the form starts to scroll.
    const int marginX = width() < 1000 ? 8 : qBound(24, (width() - 1200) / 2, 120);
    const int marginY = qBound(8, qMin(height() / 12, (height() - needed) / 2), 70);
    const int cardWidth = qMin(1200, width() - 2 * marginX);
    m_card->setGeometry((width() - cardWidth) / 2, marginY, cardWidth, height() - 2 * marginY);
}

bool LoginWindow::eventFilter(QObject *watched, QEvent *event)
{
    // Something on the card appeared or disappeared (mode switch, an error line): re-check the size.
    if (watched == m_card && event->type() == QEvent::LayoutRequest)
    {
        QTimer::singleShot(0, this, &LoginWindow::layoutCard);
    }
    return QWidget::eventFilter(watched, event);
}

void LoginWindow::resizeEvent(QResizeEvent *)
{
    layoutCard();
}

void LoginWindow::paintEvent(QPaintEvent *)
{
    QPainter painter(this);
    painter.fillRect(rect(), QColor(0xbc, 0xbc, 0xbe));
    // Soft card shadow (box-shadow: 0 30px 80px rgba(0,0,0,.18)).
    painter.setRenderHint(QPainter::Antialiasing);
    painter.setPen(Qt::NoPen);
    const QRectF card = QRectF(m_card->geometry()).translated(0, 30);
    for (int i = 0; i < 16; ++i)
    {
        const qreal grow = 80.0 * (16 - i) / 16;
        painter.setBrush(QColor(0, 0, 0, 3));
        painter.drawRoundedRect(card.adjusted(-grow / 2, -grow / 2, grow / 2, grow / 2), kCardRadius + grow / 2,
                                kCardRadius + grow / 2);
    }
}
