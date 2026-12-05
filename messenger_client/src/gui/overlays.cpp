#include "gui/overlays.h"
#include "app/envelope.h"
#include "app/i18n.h"
#include "gui/theme.h"
#include "gui/widgets.h"
#include <QEvent>
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QLabel>
#include <QMouseEvent>
#include <QPainter>
#include <QPointer>
#include <QRegularExpression>
#include <QVBoxLayout>

namespace {
    QLabel *label(const QString &text, const QFont &font, const QColor &color, QWidget *parent, bool wrap = false)
    {
        auto *result = new QLabel(text, parent);
        result->setFont(font);
        result->setWordWrap(wrap);
        QPalette palette = result->palette();
        palette.setColor(QPalette::WindowText, color);
        result->setPalette(palette);
        return result;
    }

    const QRegularExpression kUsernamePattern(QStringLiteral("^[A-Za-z0-9_.-]{3,64}$"));

    // A panel that reacts to a click (the "New group" card).
    class ClickablePanel : public Panel
    {
    public:
        ClickablePanel(std::function<void()> onClick, QWidget *parent)
            : Panel(22, QColor(11, 11, 11, 10), Qt::transparent, parent), m_onClick(std::move(onClick))
        {
        }

    protected:
        void enterEvent(QEnterEvent *) override { setFill(QColor(11, 11, 11, 20)); }
        void leaveEvent(QEvent *) override { setFill(QColor(11, 11, 11, 10)); }
        void mouseReleaseEvent(QMouseEvent *event) override
        {
            if (event->button() == Qt::LeftButton && rect().contains(event->position().toPoint()))
            {
                m_onClick();
            }
        }

    private:
        std::function<void()> m_onClick;
    };
}

// ---- Overlay ----------------------------------------------------------------------------

Overlay::Overlay(const QString &title, int cardWidth, QWidget *host) : QWidget(host), m_cardWidth(cardWidth)
{
    setFocusPolicy(Qt::StrongFocus);
    host->installEventFilter(this);

    m_card = new Panel(32, QColor(255, 255, 255, 250), Qt::white, this);
    m_card->installEventFilter(this);
    auto *layout = new QVBoxLayout(m_card);
    layout->setContentsMargins(28, 28, 28, 28);
    layout->setSpacing(16);

    auto *header = new QHBoxLayout();
    header->addWidget(label(title, Theme::sans(26), Theme::ink, m_card));
    header->addStretch();
    auto *close = new IconButton(QStringLiteral("close"), 40, false, m_card);
    close->setToolTip(I18n::t("Закрити", "Close"));
    header->addWidget(close);
    layout->addLayout(header);
    connect(close, &IconButton::clicked, this, &Overlay::closeOverlay);

    m_body = new QVBoxLayout();
    m_body->setSpacing(16);
    layout->addLayout(m_body);

    m_cardOpacity = new QGraphicsOpacityEffect(m_card);
    m_cardOpacity->setOpacity(0);
    m_card->setGraphicsEffect(m_cardOpacity);
    m_animation.setEasingCurve(QEasingCurve::OutCubic);
    connect(&m_animation, &QVariantAnimation::valueChanged, this, [this](const QVariant &value) {
        m_progress = value.toReal();
        m_cardOpacity->setOpacity(m_progress);
        placeCard();
        update();
    });
    connect(&m_animation, &QVariantAnimation::finished, this, [this]() {
        if (m_closing)
        {
            hide();
            emit closed();
            deleteLater();
        }
        else
        {
            m_card->setGraphicsEffect(nullptr);  // no effect while it's just standing there (crisper text)
            m_cardOpacity = nullptr;
        }
    });
    hide();
}

void Overlay::animateTo(qreal target)
{
    m_animation.stop();
    m_animation.setStartValue(m_progress);
    m_animation.setEndValue(target);
    m_animation.setDuration(target > m_progress ? 220 : 160);
    m_animation.start();
}

void Overlay::open()
{
    setGeometry(parentWidget()->rect());
    raise();
    show();
    placeCard();
    setFocus();
    animateTo(1);
}

void Overlay::closeOverlay()
{
    if (m_closing)
    {
        return;
    }
    m_closing = true;
    if (!m_cardOpacity)
    {
        m_cardOpacity = new QGraphicsOpacityEffect(m_card);
        m_cardOpacity->setOpacity(m_progress);
        m_card->setGraphicsEffect(m_cardOpacity);
    }
    setAttribute(Qt::WA_TransparentForMouseEvents);
    animateTo(0);
}

void Overlay::placeCard()
{
    // As wide as designed, but never wider than the window allows (small windows).
    m_card->setFixedWidth(qMin(m_cardWidth, width() - 24));
    m_card->adjustSize();
    const int rise = static_cast<int>((1 - m_progress) * 24);
    m_card->move((width() - m_card->width()) / 2, qMax(12, (height() - m_card->height()) / 2) + rise);
}

bool Overlay::eventFilter(QObject *watched, QEvent *event)
{
    if (watched == parentWidget() && event->type() == QEvent::Resize && isVisible())
    {
        setGeometry(parentWidget()->rect());
        placeCard();
    }
    if (event->type() == QEvent::LayoutRequest && watched == m_card)
    {
        placeCard();
    }
    return QWidget::eventFilter(watched, event);
}

void Overlay::paintEvent(QPaintEvent *)
{
    QPainter painter(this);
    painter.setRenderHint(QPainter::Antialiasing);
    painter.setPen(Qt::NoPen);
    // Dim rgba(11,11,11,.38) and a card shadow of 0 40px 100px rgba(0,0,0,.28), both fading with m_progress.
    painter.fillRect(rect(), QColor(11, 11, 11, static_cast<int>(97 * m_progress)));
    const QRectF card = QRectF(m_card->geometry()).translated(0, 40);
    for (int i = 0; i < 14; ++i)
    {
        const qreal grow = 100.0 * (14 - i) / 14;
        painter.setBrush(QColor(0, 0, 0, static_cast<int>(5 * m_progress)));
        painter.drawRoundedRect(card.adjusted(-grow / 2, -grow / 2, grow / 2, grow / 2), 32 + grow / 2, 32 + grow / 2);
    }
}

void Overlay::mousePressEvent(QMouseEvent *event)
{
    if (!m_card->geometry().contains(event->position().toPoint()))
    {
        closeOverlay();
    }
}

void Overlay::keyPressEvent(QKeyEvent *event)
{
    if (event->key() == Qt::Key_Escape)
    {
        closeOverlay();
        return;
    }
    QWidget::keyPressEvent(event);
}

// ---- NewChatOverlay ---------------------------------------------------------------------

NewChatOverlay::NewChatOverlay(const QString &ownName, Finder finder, QWidget *host)
    : Overlay(I18n::t("Новий чат", "New chat"), 540, host), m_ownName(ownName), m_finder(std::move(finder))
{
    QWidget *card = body()->parentWidget();
    body()->addWidget(label(I18n::t("Введіть точне ім'я користувача. Ми знайдемо його та встановимо захищену сесію.",
                                    "Type the exact username. We'll find them and set up a secure session."),
                            Theme::sans(14), Theme::muted, card, true));

    m_input = new PillLineEdit(I18n::t("ім'я користувача", "username"), true, card);
    m_input->setMaxLength(64);
    m_input->setTextMargins(28, 0, 0, 0);
    auto *icon = new IconWidget(QStringLiteral("search"), 18, Theme::ink, 1.7, m_input);
    icon->move(20, (52 - 18) / 2);
    body()->addWidget(m_input);

    // Search result: a card with a "Message" button, or an explanation.
    m_resultCard = new Panel(20, QColor(11, 11, 11, 10), Qt::transparent, card);
    auto *resultRow = new QHBoxLayout(m_resultCard);
    resultRow->setContentsMargins(8, 8, 8, 8);
    resultRow->setSpacing(14);
    m_resultAvatar = new Avatar(44, m_resultCard);
    auto *names = new QVBoxLayout();
    names->setSpacing(2);
    m_resultName = label(QString(), Theme::sans(15, QFont::Medium), Theme::ink, m_resultCard);
    m_resultNote = label(I18n::t("Користувач Tirelys", "Tirelys user"), Theme::sans(12), Theme::muted, m_resultCard);
    names->addWidget(m_resultName);
    names->addWidget(m_resultNote);
    auto *write = new PillButton(I18n::t("Написати", "Message"), m_resultCard);
    write->setFixedSize(112, 38);
    m_writeButton = write;
    resultRow->addWidget(m_resultAvatar);
    resultRow->addLayout(names, 1);
    resultRow->addWidget(write);
    m_resultCard->hide();
    body()->addWidget(m_resultCard);

    auto *statusRow = new QHBoxLayout();
    statusRow->setContentsMargins(8, 0, 8, 0);
    statusRow->setSpacing(10);
    m_spinner = new Spinner(14, Theme::softLine, Theme::ink, card);
    m_spinner->hide();
    m_status = label(QString(), Theme::sans(13), Theme::muted, card, true);
    m_status->hide();
    statusRow->addWidget(m_spinner);
    statusRow->addWidget(m_status, 1);
    body()->addLayout(statusRow);

    // "New group": opens its own dialog.
    auto *group = new ClickablePanel([this]() {
        emit groupRequested();
        closeOverlay();
    }, card);
    group->setCursor(Qt::PointingHandCursor);
    group->setToolTip(I18n::t("Створити групу з кількох користувачів", "Create a group of several users"));
    auto *groupLayout = new QHBoxLayout(group);
    groupLayout->setContentsMargins(16, 14, 16, 14);
    groupLayout->setSpacing(14);
    auto *groupIcon = new Panel(22, Theme::ink, Qt::transparent, group);
    groupIcon->setFixedSize(44, 44);
    auto *usersIcon = new IconWidget(QStringLiteral("users"), 20, Qt::white, 1.7, groupIcon);
    usersIcon->move(12, 12);
    groupLayout->addWidget(groupIcon);
    auto *groupTexts = new QVBoxLayout();
    groupTexts->setSpacing(2);
    groupTexts->addWidget(label(I18n::t("Нова група", "New group"), Theme::sans(15, QFont::Medium), Theme::ink, group));
    groupTexts->addWidget(label(I18n::t("Кожен учасник отримує власну копію, зашифровану його сесією",
                                        "Every member gets their own copy, encrypted with their session"),
                                Theme::sans(12), Theme::muted, group, true));
    groupLayout->addLayout(groupTexts, 1);
    groupLayout->addWidget(new IconWidget(QStringLiteral("plus"), 18, Theme::ink, 1.7, group));
    body()->addWidget(group);

    m_debounce.setSingleShot(true);
    m_debounce.setInterval(350);
    connect(&m_debounce, &QTimer::timeout, this, &NewChatOverlay::lookup);
    connect(m_input, &QLineEdit::textEdited, this, [this]() {
        m_found.clear();
        m_resultCard->hide();
        m_debounce.start();
    });
    connect(m_input, &QLineEdit::returnPressed, this, [this]() {
        if (!m_found.isEmpty())
        {
            emit chatRequested(m_found);
            closeOverlay();
        }
        else
        {
            m_debounce.stop();
            lookup();
        }
    });
    connect(write, &PillButton::clicked, this, [this]() {
        if (!m_found.isEmpty())
        {
            emit chatRequested(m_found);
            closeOverlay();
        }
    });
}

void NewChatOverlay::lookup()
{
    const QString name = m_input->text().trimmed();
    m_resultCard->hide();
    m_spinner->hide();
    if (name.isEmpty())
    {
        m_status->hide();
        return;
    }
    if (!kUsernamePattern.match(name).hasMatch())
    {
        m_status->setText(I18n::t("Ім'я: від 3 до 64 символів — латинські літери, цифри, «_», «.», «-».",
                                  "Username: 3 to 64 characters - Latin letters, digits, \"_\", \".\", \"-\"."));
        m_status->show();
        return;
    }
    if (name == m_ownName)
    {
        m_status->setText(I18n::t("Це ваше ім'я. Писати самому собі поки не можна.",
                                  "That's you. Messaging yourself isn't supported yet."));
        m_status->show();
        return;
    }
    m_status->setText(I18n::t("Шукаємо…", "Searching…"));
    m_status->show();
    m_spinner->show();
    const int request = ++m_request;
    QPointer<NewChatOverlay> self(this);
    m_finder(name, [self, request, name](bool found, const QString &error) {
        // The dialog may be closed or the text changed by now - then this answer is stale.
        if (self && request == self->m_request)
        {
            self->showResult(name, found, error);
        }
    });
}

void NewChatOverlay::showResult(const QString &name, bool found, const QString &error)
{
    m_spinner->hide();
    if (found)
    {
        m_found = name;
        m_status->hide();
        m_resultAvatar->setName(name);
        m_resultName->setText(name);
        m_resultCard->show();
        return;
    }
    m_found.clear();
    m_status->setText(error.isEmpty() ? I18n::t("Користувача «%1» не знайдено.", "User \"%1\" not found.").arg(name)
                                      : I18n::t("Не вдалося перевірити: %1", "Couldn't check: %1").arg(error));
    m_status->show();
}

// ---- NewGroupOverlay --------------------------------------------------------------------

NewGroupOverlay::NewGroupOverlay(const QString &ownName, Finder finder, QWidget *host, const GroupInfo *existing)
    : Overlay(existing ? I18n::t("Додати учасників", "Add members") : I18n::t("Нова група", "New group"), 540, host),
      m_ownName(ownName), m_finder(std::move(finder))
{
    QWidget *card = body()->parentWidget();
    const QString about =
        existing ? I18n::t("Нові учасники отримають склад групи й лише ті повідомлення, що надіслані після "
                           "додавання: попередні зашифровані сесіями, до яких у них немає ключів.",
                           "New members get the member list and only the messages sent after they were added: "
                           "the earlier ones are encrypted with sessions they have no keys for.")
                 : I18n::t("Сервер не знає про групу: кожне повідомлення шифрується окремо для кожного "
                           "учасника його власною сесією, а склад групи передається всередині шифротексту.",
                           "The server doesn't know about the group: every message is encrypted separately "
                           "for each member with their own session, and the member list travels inside "
                           "the ciphertext.");
    body()->addWidget(label(about, Theme::sans(14), Theme::muted, card, true));

    m_name = new PillLineEdit(I18n::t("назва групи", "group name"), false, card);
    m_name->setMaxLength(64);
    body()->addWidget(m_name);
    if (existing)
    {
        m_existing = existing->members;
        m_name->setText(existing->name);
        m_name->hide();
    }

    m_members = new PillLineEdit(I18n::t("учасники через кому: bob, carol", "members, comma separated: bob, carol"),
                                 true, card);
    m_members->setMaxLength(1024);
    body()->addWidget(m_members);

    auto *statusRow = new QHBoxLayout();
    statusRow->setContentsMargins(8, 0, 8, 0);
    statusRow->setSpacing(10);
    m_spinner = new Spinner(14, Theme::softLine, Theme::ink, card);
    m_spinner->hide();
    m_status = label(QString(), Theme::sans(13), Theme::muted, card, true);
    m_status->hide();
    statusRow->addWidget(m_spinner);
    statusRow->addWidget(m_status, 1);
    body()->addLayout(statusRow);

    m_create = new PillButton(existing ? I18n::t("Додати", "Add") : I18n::t("Створити групу", "Create group"), card);
    m_create->setFixedHeight(48);
    body()->addWidget(m_create);

    connect(m_create, &PillButton::clicked, this, &NewGroupOverlay::submit);
    connect(m_name, &QLineEdit::returnPressed, this, [this]() { m_members->setFocus(); });
    connect(m_members, &QLineEdit::returnPressed, this, &NewGroupOverlay::submit);
    for (PillLineEdit *field : {m_name, m_members})
    {
        connect(field, &QLineEdit::textEdited, this, [this, field]() {
            field->setError(false);
            ++m_request;  // an answer for the old text no longer counts
            m_spinner->hide();
            m_create->setLoading(false);
            m_status->hide();
        });
    }
    QTimer::singleShot(0, existing ? m_members : m_name, qOverload<>(&QWidget::setFocus));
}

void NewGroupOverlay::fail(const QString &text)
{
    m_spinner->hide();
    m_create->setLoading(false);
    m_status->setText(text);
    m_status->setStyleSheet(QStringLiteral("color: #b3261e;"));
    m_status->show();
}

void NewGroupOverlay::submit()
{
    const QString name = m_name->text().simplified();
    if (name.isEmpty())
    {
        m_name->setError(true);
        fail(I18n::t("Вкажіть назву групи.", "Give the group a name."));
        return;
    }

    // "bob, carol dave" -> [bob, carol, dave]; repeats and our own name are dropped.
    QStringList members;
    const QStringList parts = m_members->text().split(QRegularExpression(QStringLiteral("[,;\\s]+")), Qt::SkipEmptyParts);
    for (const QString &part : parts)
    {
        if (!kUsernamePattern.match(part).hasMatch())
        {
            m_members->setError(true);
            fail(I18n::t("«%1» — не ім'я користувача: від 3 до 64 символів, латинські літери, цифри, «_», «.», «-».",
                         "\"%1\" isn't a username: 3 to 64 characters, Latin letters, digits, \"_\", \".\", \"-\".")
                     .arg(part));
            return;
        }
        if (part != m_ownName && !members.contains(part) && !m_existing.contains(part))
        {
            members.append(part);
        }
    }
    if (members.isEmpty())
    {
        m_members->setError(true);
        fail(m_existing.isEmpty() ? I18n::t("Додайте хоча б одного учасника, крім себе.",
                                            "Add at least one member besides yourself.")
                                  : I18n::t("Усі вони вже в групі.", "They are all in the group already."));
        return;
    }

    m_toCheck = members;
    m_checked.clear();
    m_create->setLoading(true);
    m_spinner->show();
    checkNext(++m_request);
}

void NewGroupOverlay::checkNext(int request)
{
    if (m_toCheck.isEmpty())
    {
        emit groupCreated(m_name->text().simplified(), m_checked);
        closeOverlay();
        return;
    }
    const QString member = m_toCheck.takeFirst();
    m_status->setText(I18n::t("Перевіряємо %1…", "Checking %1…").arg(member));
    m_status->setStyleSheet(QString());
    m_status->show();
    QPointer<NewGroupOverlay> self(this);
    m_finder(member, [self, request, member](bool found, const QString &error) {
        if (!self || request != self->m_request)
        {
            return;  // the dialog was closed or the text changed
        }
        if (!found)
        {
            self->m_members->setError(true);
            self->fail(error.isEmpty() ? I18n::t("Користувача «%1» не знайдено.", "User \"%1\" not found.").arg(member)
                                       : I18n::t("Не вдалося перевірити %1: %2", "Couldn't check %1: %2").arg(member, error));
            return;
        }
        self->m_checked.append(member);
        self->checkNext(request);
    });
}

// ---- ConfirmOverlay --------------------------------------------------------------------

ConfirmOverlay::ConfirmOverlay(const QString &title, const QString &text, const QString &confirm, QWidget *host)
    : Overlay(title, 460, host)
{
    QWidget *card = body()->parentWidget();
    body()->addWidget(label(text, Theme::sans(14), Theme::muted, card, true));
    auto *button = new PillButton(confirm, card);
    button->setFixedHeight(48);
    body()->addWidget(button);
    connect(button, &PillButton::clicked, this, [this]() {
        emit confirmed();
        closeOverlay();
    });
}

// ---- AboutOverlay -----------------------------------------------------------------------

AboutOverlay::AboutOverlay(QWidget *host) : Overlay(I18n::t("Про програму", "About"), 560, host)
{
    QWidget *card = body()->parentWidget();

    auto *brand = new QHBoxLayout();
    brand->setSpacing(10);
    brand->addWidget(new IconWidget(QStringLiteral("logo"), 28, Theme::ink, 1, card));
    brand->addWidget(label(QStringLiteral("Tirelys"), Theme::mono(17, QFont::Medium), Theme::ink, card));
    brand->addWidget(label(QStringLiteral("MVP"), Theme::mono(11), Theme::muted, card));
    brand->addStretch();
    body()->addLayout(brand);

    body()->addWidget(label(
        I18n::t("Месенджер з наскрізним шифруванням на протоколі Signal: ключі створюються на вашому пристрої, "
                "сесія встановлюється через X3DH, кожне повідомлення шифрується новим ключем (Double Ratchet). "
                "Сервер пересилає лише шифротекст і прочитати його не може.",
                "An end-to-end encrypted messenger built on the Signal Protocol: keys are created on your device, "
                "sessions are set up with X3DH, and every message gets a fresh key (Double Ratchet). "
                "The server only relays ciphertext and can't read it."),
        Theme::sans(14), Theme::muted, card, true));

    auto *list = new Panel(20, QColor(11, 11, 11, 10), Qt::transparent, card);
    auto *rows = new QVBoxLayout(list);
    rows->setContentsMargins(18, 14, 18, 14);
    rows->setSpacing(8);
    rows->addWidget(label(I18n::t("СКЛАДОВІ ТА ЛІЦЕНЗІЇ", "COMPONENTS AND LICENSES"), Theme::mono(11), Theme::muted, list));
    const QList<QPair<QString, QString>> parts = {
        {QStringLiteral("libsignal-protocol-c 2.3.3 — X3DH, Double Ratchet"), QStringLiteral("GPL-3.0")},
        {I18n::t("OpenSSL 3 — криптографічні примітиви", "OpenSSL 3 — crypto primitives"), QStringLiteral("Apache-2.0")},
        {I18n::t("Qt 6 — інтерфейс і мережа", "Qt 6 — UI and networking"), QStringLiteral("LGPL-3.0")},
        {I18n::t("Шрифти Onest і JetBrains Mono", "Onest and JetBrains Mono fonts"), QStringLiteral("SIL OFL 1.1")},
    };
    for (const auto &part : parts)
    {
        auto *row = new QHBoxLayout();
        row->addWidget(label(part.first, Theme::sans(13), Theme::ink, list), 1);
        row->addWidget(label(part.second, Theme::mono(11), Theme::muted, list));
        rows->addLayout(row);
    }
    body()->addWidget(list);

    body()->addWidget(label(I18n::t("Бібліотека libsignal-protocol-c поширюється за ліцензією GPL-3.0; її умови "
                                    "поширюються і на цей клієнт.",
                                    "libsignal-protocol-c is licensed under GPL-3.0, and its terms apply to this "
                                    "client as well."),
                            Theme::sans(12), Theme::muted, card, true));
}
