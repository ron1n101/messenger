#include "gui/chat_window.h"
#include "app/i18n.h"
#include "gui/chat_widgets.h"
#include "gui/overlays.h"
#include "gui/theme.h"
#include "gui/widgets.h"
#include <QAbstractButton>
#include <QFile>
#include <QFrame>
#include <QGraphicsOpacityEffect>
#include <QKeyEvent>
#include <QPointer>
#include <QPropertyAnimation>
#include <QResizeEvent>
#include <QSettings>
#include <QHBoxLayout>
#include <QLabel>
#include <QMouseEvent>
#include <QPainter>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRadialGradient>
#include <QScrollArea>
#include <QScrollBar>
#include <QStackedWidget>
#include <QTextStream>
#include <QVBoxLayout>
#include <algorithm>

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

    QColor alpha(const QColor &color, int value)
    {
        QColor result = color;
        result.setAlpha(value);
        return result;
    }

    QFrame *divider(QWidget *parent)
    {
        auto *line = new QFrame(parent);
        line->setFixedHeight(1);
        line->setStyleSheet(QStringLiteral("background: rgba(0,0,0,0.08); border: none;"));
        return line;
    }

    constexpr int kListMin = 260;        // the chat list can be dragged between these
    constexpr int kListMax = 420;
    constexpr int kListCollapsed = 76;   // avatars only
    constexpr int kAsideWidth = 300;

    // Fade a widget in (new message, another chat, the list / chat page in one-column mode).
    // `rise`: also let it come up from a few pixels lower (messages).
    void fadeIn(QWidget *widget, int ms = 200, int rise = 0)
    {
        // A fade that is still running on this widget (fast clicks through the chats) is stopped
        // first: installing a new effect deletes the old one, and the old animation must not
        // touch it after that (that was a use-after-free -> crash).
        const QString name = QStringLiteral("fadeIn");
        const QMargins margins = widget->property("fadeMargins").isValid()
                                     ? widget->property("fadeMargins").value<QMargins>()
                                     : widget->contentsMargins();
        for (QVariantAnimation *old : widget->findChildren<QVariantAnimation *>(name, Qt::FindDirectChildrenOnly))
        {
            old->disconnect();
            old->stop();
            old->deleteLater();
        }
        widget->setProperty("fadeMargins", QVariant::fromValue(margins));
        widget->setContentsMargins(margins);

        auto *effect = new QGraphicsOpacityEffect(widget);
        effect->setOpacity(0);
        widget->setGraphicsEffect(effect);
        QPointer<QGraphicsOpacityEffect> guard(effect);
        auto *animation = new QVariantAnimation(widget);
        animation->setObjectName(name);
        animation->setDuration(ms);
        animation->setStartValue(0.0);
        animation->setEndValue(1.0);
        animation->setEasingCurve(QEasingCurve::OutCubic);
        QObject::connect(animation, &QVariantAnimation::valueChanged, widget, [widget, guard, rise, margins](const QVariant &v) {
            const qreal t = v.toReal();
            if (guard)
            {
                guard->setOpacity(t);
            }
            if (rise > 0)
            {
                widget->setContentsMargins(margins.left(), margins.top() + static_cast<int>(rise * (1 - t)),
                                           margins.right(), margins.bottom());
            }
        });
        QObject::connect(animation, &QVariantAnimation::finished, widget, [widget, guard, margins]() {
            widget->setContentsMargins(margins);
            widget->setProperty("fadeMargins", QVariant());
            if (guard && widget->graphicsEffect() == guard)
            {
                widget->setGraphicsEffect(nullptr);  // crisp text again
            }
        });
        animation->start(QAbstractAnimation::DeleteWhenStopped);
    }

    // "All" / "Groups" in the chat list: a pill that turns black when selected; both the hover
    // and the selection fade.
    class Chip : public QAbstractButton
    {
    public:
        Chip(const QString &text, QWidget *parent) : QAbstractButton(parent)
        {
            setText(text);
            setCheckable(true);
            setAutoExclusive(true);
            setCursor(Qt::PointingHandCursor);
            setFont(Theme::sans(13, QFont::Medium));
            setFixedHeight(36);
            m_fader = new HoverFader(this);
            m_animation.setDuration(200);
            m_animation.setEasingCurve(QEasingCurve::OutCubic);
            connect(&m_animation, &QVariantAnimation::valueChanged, this, [this](const QVariant &v) {
                m_on = v.toReal();
                update();
            });
            connect(this, &QAbstractButton::toggled, this, [this](bool on) {
                m_animation.stop();
                m_animation.setStartValue(m_on);
                m_animation.setEndValue(on ? 1.0 : 0.0);
                m_animation.start();
            });
        }
        QSize sizeHint() const override
        {
            return QSize(qMax(58, QFontMetrics(font()).horizontalAdvance(text()) + 32), 36);
        }

    protected:
        void paintEvent(QPaintEvent *) override
        {
            QPainter painter(this);
            painter.setRenderHint(QPainter::Antialiasing);
            const QRectF area = QRectF(rect()).adjusted(0.5, 0.5, -0.5, -0.5);
            const QColor border = HoverFader::mix(QColor(0xd3, 0xd3, 0xd7), Theme::ink, qMax(m_on, m_fader->hover()));
            painter.setPen(QPen(border, 1));
            painter.setBrush(QColor(11, 11, 11, static_cast<int>(255 * m_on)));
            painter.drawRoundedRect(area, area.height() / 2, area.height() / 2);
            painter.setPen(HoverFader::mix(Theme::ink, Qt::white, m_on));
            painter.setFont(font());
            painter.drawText(rect(), Qt::AlignCenter, text());
        }

    private:
        HoverFader *m_fader = nullptr;
        qreal m_on = 0;
        QVariantAnimation m_animation;
    };

    // The edge between the chat list and the chat: drag it to resize the list (like in Telegram),
    // double-click to collapse / expand it. A thin line shows up on hover.
    class ListHandle : public QWidget
    {
    public:
        std::function<void()> onPress;
        std::function<void(int)> onDrag;  // dx from the press
        std::function<void()> onRelease;
        std::function<void()> onDoubleClick;

        explicit ListHandle(QWidget *parent) : QWidget(parent)
        {
            setCursor(Qt::SplitHCursor);
            setToolTip(I18n::t("Потягніть, щоб змінити ширину; подвійний клік — згорнути",
                               "Drag to resize; double-click to collapse"));
            m_fader = new HoverFader(this);
        }

    protected:
        void paintEvent(QPaintEvent *) override
        {
            const qreal t = qMax(m_fader->hover(), m_dragging ? 1.0 : 0.0);
            if (t <= 0) return;
            QPainter painter(this);
            painter.setRenderHint(QPainter::Antialiasing);
            painter.setPen(Qt::NoPen);
            painter.setBrush(QColor(11, 11, 11, static_cast<int>(70 * t)));
            const qreal h = qMin<qreal>(56, height() * 0.3);
            painter.drawRoundedRect(QRectF(width() / 2.0 - 1.5, (height() - h) / 2, 3, h), 1.5, 1.5);
        }
        void mousePressEvent(QMouseEvent *event) override
        {
            if (event->button() != Qt::LeftButton) return;
            m_dragging = true;
            m_pressX = event->globalPosition().x();
            if (onPress) onPress();
            update();
        }
        void mouseMoveEvent(QMouseEvent *event) override
        {
            if (m_dragging && onDrag) onDrag(static_cast<int>(event->globalPosition().x() - m_pressX));
        }
        void mouseReleaseEvent(QMouseEvent *) override
        {
            if (!m_dragging) return;
            m_dragging = false;
            if (onRelease) onRelease();
            update();
        }
        void mouseDoubleClickEvent(QMouseEvent *) override
        {
            if (onDoubleClick) onDoubleClick();
        }

    private:
        HoverFader *m_fader = nullptr;
        bool m_dragging = false;
        qreal m_pressX = 0;
    };

    QScrollArea *transparentScroll(QWidget *parent)
    {
        auto *scroll = new QScrollArea(parent);
        scroll->setWidgetResizable(true);
        scroll->setFrameShape(QFrame::NoFrame);
        scroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
        scroll->setStyleSheet(QStringLiteral(
            "QScrollArea { background: transparent; } QScrollArea > QWidget > QWidget { background: transparent; }"
            "QScrollBar:vertical { width: 8px; background: transparent; margin: 4px 0; }"
            "QScrollBar::handle:vertical { background: rgba(11,11,11,0.18); border-radius: 4px; min-height: 30px; }"
            "QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }"
            "QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical { background: none; }"));
        return scroll;
    }

    // Left menu item marked "To be soon…" (contacts, folders, settings).
    QWidget *soonNavItem(const QString &icon, QWidget *parent)
    {
        auto *item = new QWidget(parent);
        item->setToolTip(I18n::t("Цього розділу ще немає: його заплановано після MVP", "Not there yet: planned after the MVP"));
        auto *layout = new QVBoxLayout(item);
        layout->setContentsMargins(0, 0, 0, 0);
        layout->setSpacing(2);
        auto *iconWidget = new IconWidget(icon, 22, alpha(Theme::ink, 128), 1.6, item);
        auto *iconBox = new QWidget(item);
        iconBox->setFixedSize(44, 40);
        iconWidget->setParent(iconBox);
        iconWidget->move(11, 9);
        auto *text = label(QStringLiteral("To be\nsoon…"), Theme::mono(8), alpha(Theme::muted, 140), item);
        text->setAlignment(Qt::AlignCenter);
        layout->addWidget(iconBox, 0, Qt::AlignHCenter);
        layout->addWidget(text, 0, Qt::AlignHCenter);
        return item;
    }

    // Right column row marked "To be soon…".
    QWidget *soonRow(const QString &text, QWidget *parent)
    {
        auto *row = new QWidget(parent);
        auto *layout = new QHBoxLayout(row);
        layout->setContentsMargins(4, 0, 0, 0);
        layout->setSpacing(8);
        layout->addWidget(label(text, Theme::sans(13), QColor(0x2a, 0x2a, 0x2e), row, true), 1);
        layout->addWidget(new SoonTag(QStringLiteral("To be soon…"), row));
        return row;
    }

    // Clickable avatar (our own avatar in the left menu opens "About").
    class ClickableAvatar : public Avatar
    {
    public:
        ClickableAvatar(int size, std::function<void()> onClick, QWidget *parent)
            : Avatar(size, parent), m_onClick(std::move(onClick))
        {
            setCursor(Qt::PointingHandCursor);
        }

    protected:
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

    // ASCII picture for the empty state (11px font, 11px line height, like the mockup).
    class AsciiPicture : public QWidget
    {
    public:
        explicit AsciiPicture(QWidget *parent) : QWidget(parent)
        {
            QFile file(":/art/empty_art.txt");
            if (file.open(QIODevice::ReadOnly | QIODevice::Text))
            {
                m_lines = QTextStream(&file).readAll().split('\n');
            }
            while (!m_lines.isEmpty() && m_lines.last().trimmed().isEmpty())
            {
                m_lines.removeLast();
            }
            int columns = 0;
            for (const QString &line : m_lines) columns = qMax(columns, static_cast<int>(line.size()));
            const qreal charWidth = QFontMetricsF(Theme::mono(11)).horizontalAdvance(QLatin1Char('#'));
            setFixedSize(static_cast<int>(columns * charWidth) + 2, static_cast<int>(m_lines.size()) * 11 + 2);
        }

    protected:
        void paintEvent(QPaintEvent *) override
        {
            QPainter painter(this);
            painter.setFont(Theme::mono(11));
            painter.setPen(Theme::ink);
            for (int i = 0; i < m_lines.size(); ++i)
            {
                painter.drawText(QPointF(0, (i + 1) * 11 - 2), m_lines.at(i));
            }
        }

    private:
        QStringList m_lines;
    };
}

ChatWindow::ChatWindow(ChatEngine *engine, QWidget *parent) : QWidget(parent), m_engine(engine)
{
    m_engine->setParent(nullptr);
    setWindowTitle(QStringLiteral("Tirelys — %1").arg(m_engine->username()));
    // Small enough for three windows side by side on 1920x1080 (or a 2x2 grid).
    setMinimumSize(560, 520);
    resize(1280, 820);

    // The "glass" frame with four columns inside: menu, chat list, conversation, peer info.
    // How many of them are shown, and how, depends on the width (relayout()).
    auto *outer = new QVBoxLayout(this);
    outer->setContentsMargins(32, 32, 32, 32);
    m_outer = outer;
    auto *frame = new Panel(40, QColor(255, 255, 255, 89), QColor(255, 255, 255, 217), this);
    m_frame = frame;
    outer->addWidget(frame);
    auto *columns = new QHBoxLayout(frame);
    m_columns = columns;
    columns->setContentsMargins(16, 16, 16, 16);
    columns->setSpacing(16);
    m_nav = buildNav();
    columns->addWidget(m_nav);
    columns->addWidget(buildList());

    auto *main = new Panel(28, QColor(255, 255, 255, 153), Qt::white, frame);
    m_main = main;
    auto *mainLayout = new QVBoxLayout(main);
    mainLayout->setContentsMargins(1, 1, 1, 1);
    m_center = new QStackedWidget(main);
    m_emptyState = buildEmptyState();
    m_chatView = buildChatView();
    m_center->addWidget(m_emptyState);
    m_center->addWidget(m_chatView);
    mainLayout->addWidget(m_center);
    columns->addWidget(main, 1);
    columns->addWidget(buildAside());
    m_aside->hide();

    // The list's edge can be dragged; the width and "collapsed" are remembered.
    QSettings settings;
    m_listWidth = qBound(kListMin, settings.value(QStringLiteral("chatListWidth"), 300).toInt(), kListMax);
    m_listCollapsed = settings.value(QStringLiteral("chatListCollapsed"), false).toBool();
    auto *handle = new ListHandle(frame);
    m_listHandle = handle;
    handle->onPress = [this]() { m_dragStartWidth = m_listPanel->width(); };
    handle->onDrag = [this](int dx) {
        const int wanted = m_dragStartWidth + dx;
        if (m_listCompact)
        {
            if (wanted > 160 && !m_listAnimation.state())
            {
                m_listCollapsed = false;
                m_listWidth = kListMin;
                relayout();
            }
            return;
        }
        if (wanted < 200)
        {
            m_listCollapsed = true;  // pulled past the edge: snap to avatars
            relayout();
            return;
        }
        m_listWidth = qBound(kListMin, wanted, kListMax);
        m_listAnimation.stop();
        setListWidth(m_listWidth);
    };
    handle->onRelease = [this]() { saveListState(); };
    handle->onDoubleClick = [this]() {
        m_listCollapsed = !m_listCompact;
        relayout();
        saveListState();
    };
    m_listPanel->installEventFilter(this);
    m_main->installEventFilter(this);
    m_chatView->installEventFilter(this);

    m_listAnimation.setDuration(240);
    m_listAnimation.setEasingCurve(QEasingCurve::OutCubic);
    connect(&m_listAnimation, &QVariantAnimation::valueChanged, this,
            [this](const QVariant &value) { setListWidth(value.toInt()); });
    m_asideAnimation.setDuration(240);
    m_asideAnimation.setEasingCurve(QEasingCurve::OutCubic);
    connect(&m_asideAnimation, &QVariantAnimation::valueChanged, this, [this](const QVariant &value) {
        m_aside->move(value.toInt(), m_aside->y());
    });
    connect(&m_asideAnimation, &QVariantAnimation::finished, this, [this]() {
        if (!m_asideOpen) m_aside->hide();
    });

    // Engine signals.
    ChatEngine *e = m_engine.get();
    connect(e, &ChatEngine::messageReceived, this, &ChatWindow::onReceived);
    connect(e, &ChatEngine::groupMessageReceived, this, &ChatWindow::onGroupReceived);
    connect(e, &ChatEngine::groupChanged, this, &ChatWindow::onGroupChanged);
    connect(e, &ChatEngine::groupMembersAdded, this, &ChatWindow::onGroupMembersAdded);
    connect(e, &ChatEngine::groupMembersRemoved, this, &ChatWindow::onGroupMembersRemoved);
    connect(e, &ChatEngine::messageRejected, this, &ChatWindow::onRejected);
    connect(e, &ChatEngine::outgoingChanged, this, &ChatWindow::onOutgoing);
    connect(e, &ChatEngine::sessionSetup, this, &ChatWindow::onSessionSetup);
    connect(e, &ChatEngine::sessionEstablished, this, [this](const QString &peer) {
        if (currentInvolves(peer)) updateAside();
    });
    connect(e, &ChatEngine::connectionChanged, this, &ChatWindow::onConnection);
    connect(e, &ChatEngine::logLine, this, [this](const QString &tag, const QString &text) {
        appendLog(QDateTime::currentDateTime(), tag, text);
    });
    for (const ChatEngine::LogEntry &entry : m_engine->logHistory())
    {
        appendLog(entry.time, entry.tag, entry.text);
    }

    m_countdown.setInterval(1000);
    connect(&m_countdown, &QTimer::timeout, this, [this]() {
        if (m_retryIn > 0) --m_retryIn;
        updateOffline();
    });

    refreshList();
}

ChatWindow::~ChatWindow() = default;

// ------------------------------------------------------------------ building the UI

QWidget *ChatWindow::buildNav()
{
    auto *nav = new Panel(28, QColor(255, 255, 255, 179), Qt::white, this);
    nav->setFixedWidth(84);
    nav->setAccessibleName(I18n::t("Основна навігація", "Main navigation"));
    auto *layout = new QVBoxLayout(nav);
    layout->setContentsMargins(0, 20, 0, 20);
    layout->setSpacing(10);
    layout->setAlignment(Qt::AlignHCenter);

    auto *chats = new IconButton(QStringLiteral("chat"), 56, true, nav);
    chats->setToolTip(I18n::t("Чати", "Chats"));
    layout->addWidget(chats, 0, Qt::AlignHCenter);
    layout->addWidget(soonNavItem(QStringLiteral("users"), nav), 0, Qt::AlignHCenter);
    layout->addWidget(soonNavItem(QStringLiteral("folder"), nav), 0, Qt::AlignHCenter);
    layout->addStretch();
    layout->addWidget(soonNavItem(QStringLiteral("sliders"), nav), 0, Qt::AlignHCenter);

    auto *me = new ClickableAvatar(44, [this]() { showAbout(); }, nav);
    me->setName(m_engine->username(), I18n::t("ВИ", "ME"));
    me->setColors(Theme::ink, Qt::white);
    me->setToolTip(I18n::t("Ви: %1 · Про програму", "You: %1 · About").arg(m_engine->username()));
    layout->addSpacing(6);
    layout->addWidget(me, 0, Qt::AlignHCenter);
    return nav;
}

QWidget *ChatWindow::buildList()
{
    auto *section = new Panel(28, QColor(255, 255, 255, 153), Qt::white, this);
    m_listPanel = section;
    section->setFixedWidth(300);
    auto *layout = new QVBoxLayout(section);
    m_listPanelLayout = layout;
    layout->setContentsMargins(16, 28, 16, 16);
    layout->setSpacing(18);

    auto *header = new QHBoxLayout();
    m_listHeader = header;
    header->setContentsMargins(8, 0, 8, 0);
    m_listTitle = label(I18n::t("Чати", "Chats"), Theme::sans(28), Theme::ink, section);
    header->addWidget(m_listTitle);
    header->addStretch();
    auto *add = new IconButton(QStringLiteral("plus"), 44, true, section);
    add->setToolTip(I18n::t("Новий чат", "New chat"));
    header->addWidget(add);
    layout->addLayout(header);
    connect(add, &IconButton::clicked, this, &ChatWindow::showNewChat);

    // Chat search: "To be soon…" in the mockup, but here it works (filters by name).
    m_search = new PillLineEdit(I18n::t("Пошук", "Search"), false, section);
    m_search->setFixedHeight(48);
    m_search->setTextMargins(28, 0, 0, 0);
    auto *searchIcon = new IconWidget(QStringLiteral("search"), 18, Theme::ink, 1.7, m_search);
    searchIcon->move(18, 15);
    layout->addWidget(m_search);
    connect(m_search, &QLineEdit::textChanged, this, &ChatWindow::refreshList);

    m_filtersBox = new QWidget(section);
    auto *filters = new QHBoxLayout(m_filtersBox);
    filters->setContentsMargins(4, 0, 4, 0);
    filters->setSpacing(8);
    // "All" / "Groups": the selected chip is black.
    auto chip = [this](const QString &text) { return new Chip(text, m_filtersBox); };
    auto *all = chip(I18n::t("Усі", "All"));
    auto *groups = chip(I18n::t("Групи", "Groups"));
    all->setChecked(true);
    filters->addWidget(all);
    filters->addWidget(groups);
    filters->addStretch();
    connect(groups, &QAbstractButton::toggled, this, [this](bool checked) {
        m_groupsOnly = checked;
        refreshList();
    });
    layout->addWidget(m_filtersBox);

    auto *scroll = transparentScroll(section);
    m_listHost = new QWidget(scroll);
    m_listLayout = new QVBoxLayout(m_listHost);
    m_listLayout->setContentsMargins(0, 0, 0, 0);
    m_listLayout->setSpacing(4);
    m_listLayout->addStretch();
    scroll->setWidget(m_listHost);
    layout->addWidget(scroll, 1);

    m_listEmpty = label(I18n::t("Поки немає чатів.\nНатисніть «+», щоб знайти друга за ім'ям або створити групу.",
                                "No chats yet.\nPress \"+\" to find a friend by username or create a group."),
                        Theme::sans(13), Theme::muted, section, true);
    m_listEmpty->setAlignment(Qt::AlignCenter);
    m_listEmpty->setContentsMargins(12, 0, 12, 0);
    layout->addWidget(m_listEmpty, 1);
    return section;
}

QWidget *ChatWindow::buildEmptyState()
{
    auto *page = new QWidget(this);
    auto *layout = new QVBoxLayout(page);
    layout->setAlignment(Qt::AlignCenter);
    layout->setSpacing(24);
    layout->addStretch();
    layout->addWidget(new AsciiPicture(page), 0, Qt::AlignHCenter);

    auto *texts = new QVBoxLayout();
    texts->setSpacing(8);
    auto *title = label(I18n::t("Тут поки тихо", "It's quiet here"), Theme::sans(30), Theme::ink, page);
    title->setAlignment(Qt::AlignCenter);
    auto *text = label(I18n::t("Знайдіть друга за ім'ям користувача і почніть захищене листування.",
                               "Find a friend by username and start an encrypted conversation."),
                       Theme::sans(15), Theme::muted, page, true);
    text->setAlignment(Qt::AlignCenter);
    text->setFixedWidth(340);
    texts->addWidget(title);
    texts->addWidget(text, 0, Qt::AlignHCenter);
    layout->addLayout(texts);

    auto *button = new PillButton(I18n::t("Новий чат", "New chat"), page);
    button->setFixedWidth(button->sizeHint().width());
    layout->addWidget(button, 0, Qt::AlignHCenter);
    layout->addStretch();
    connect(button, &PillButton::clicked, this, &ChatWindow::showNewChat);
    return page;
}

QWidget *ChatWindow::buildChatView()
{
    auto *view = new QWidget(this);
    auto *layout = new QVBoxLayout(view);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(0);

    // Header: the peer, "end-to-end encrypted", calls (To be soon…).
    auto *header = new QWidget(view);
    auto *headerRow = new QHBoxLayout(header);
    m_headerBox = header;
    headerRow->setContentsMargins(24, 16, 24, 16);
    headerRow->setSpacing(14);
    // one-column mode: back to the list
    m_backButton = new IconButton(QStringLiteral("back"), 40, false, header);
    m_backButton->setToolTip(I18n::t("До списку чатів", "Back to the chats"));
    m_backButton->hide();
    headerRow->addWidget(m_backButton);
    connect(m_backButton, &IconButton::clicked, this, [this]() { showListPage(true); });
    m_headerAvatar = new Avatar(52, header);
    headerRow->addWidget(m_headerAvatar);
    auto *who = new QVBoxLayout();
    who->setSpacing(3);
    m_headerName = label(QString(), Theme::sans(20, QFont::Medium), Theme::ink, header);
    who->addWidget(m_headerName);
    auto *secure = new QHBoxLayout();
    secure->setSpacing(8);
    secure->addWidget(new IconWidget(QStringLiteral("lock"), 13, Theme::muted, 1.8, header));
    m_headerNote = label(I18n::t("наскрізне шифрування", "end-to-end encrypted"), Theme::sans(13), Theme::muted, header);
    secure->addWidget(m_headerNote);
    secure->addStretch();
    who->addLayout(secure);
    headerRow->addLayout(who, 1);
    m_callsBox = new QWidget(header);
    auto *calls = new QVBoxLayout(m_callsBox);
    calls->setContentsMargins(0, 0, 0, 0);
    calls->setSpacing(6);
    calls->setAlignment(Qt::AlignRight);
    auto *buttons = new QHBoxLayout();
    buttons->setSpacing(8);
    buttons->addStretch();
    for (const QString &icon : {QStringLiteral("phone"), QStringLiteral("video")})
    {
        auto *button = new IconButton(icon, 44, false, header);
        button->setInert(true);
        button->setToolTip(I18n::t("Дзвінків ще немає: їх заплановано після MVP", "No calls yet: planned after the MVP"));
        buttons->addWidget(button);
    }
    calls->addLayout(buttons);
    calls->addWidget(new SoonTag(I18n::t("Дзвінки · To be soon…", "Calls · To be soon…"), header), 0, Qt::AlignRight);
    headerRow->addWidget(m_callsBox);
    // the right column: hide / show it (or slide it over the chat in a narrow window)
    m_infoButton = new IconButton(QStringLiteral("info"), 44, false, header);
    m_infoButton->setToolTip(I18n::t("Про чат", "Chat info"));
    headerRow->addWidget(m_infoButton, 0, Qt::AlignTop);
    connect(m_infoButton, &IconButton::clicked, this, &ChatWindow::toggleAside);
    layout->addWidget(header);
    layout->addWidget(divider(view));

    // Black "No connection…" bar (mockup "Chat: states" -> "Offline").
    m_offlineBar = new QWidget(view);
    m_offlineBar->setAutoFillBackground(true);
    QPalette dark = m_offlineBar->palette();
    dark.setColor(QPalette::Window, Theme::ink);
    m_offlineBar->setPalette(dark);
    auto *offline = new QHBoxLayout(m_offlineBar);
    offline->setContentsMargins(28, 12, 28, 12);
    offline->setSpacing(12);
    offline->addWidget(new Spinner(14, QColor(255, 255, 255, 77), Qt::white, m_offlineBar));
    m_offlineText = label(QString(), Theme::sans(13), Qt::white, m_offlineBar);
    offline->addWidget(m_offlineText, 1);
    auto *retryNow = new LinkLabel(I18n::t("Повторити зараз", "Retry now"), Theme::sans(13), Qt::white, m_offlineBar);
    offline->addWidget(retryNow);
    connect(retryNow, &LinkLabel::clicked, this, [this]() { m_engine->reconnectNow(); });
    m_offlineBar->hide();
    layout->addWidget(m_offlineBar);

    // Message list.
    m_scroll = transparentScroll(view);
    m_messagesHost = new QWidget(m_scroll);
    m_messagesLayout = new QVBoxLayout(m_messagesHost);
    m_messagesLayout->setContentsMargins(28, 20, 28, 20);
    m_messagesLayout->setSpacing(12);
    m_messagesLayout->addStretch();
    m_scroll->setWidget(m_messagesHost);
    layout->addWidget(m_scroll, 1);
    connect(m_scroll->verticalScrollBar(), &QScrollBar::rangeChanged, this, [this](int, int max) {
        // New messages show up at the bottom - keep the list scrolled to the end.
        if (m_scroll->property("stickToBottom").toBool())
        {
            m_scroll->verticalScrollBar()->setValue(max);
        }
    });
    connect(m_scroll->verticalScrollBar(), &QScrollBar::valueChanged, this, [this](int value) {
        m_scroll->setProperty("stickToBottom", value >= m_scroll->verticalScrollBar()->maximum() - 40);
    });
    m_scroll->setProperty("stickToBottom", true);

    // Composer. Attachments and voice messages are "To be soon…".
    auto *composer = new QWidget(view);
    m_composerBox = composer;
    auto *composerColumn = new QVBoxLayout(composer);
    composerColumn->setContentsMargins(24, 12, 24, 18);
    composerColumn->setSpacing(8);
    auto *row = new QHBoxLayout();
    row->setSpacing(10);
    auto *clip = new IconButton(QStringLiteral("clip"), 52, false, composer);
    clip->setInert(true);
    clip->setToolTip(I18n::t("Вкладень ще немає: їх заплановано після MVP", "No attachments yet: planned after the MVP"));
    m_composer = new PillLineEdit(I18n::t("Напишіть повідомлення…", "Write a message…"), false, composer);
    m_composer->setFont(Theme::sans(15));
    m_composer->setMaxLength(4000);
    auto *mic = new IconButton(QStringLiteral("mic"), 52, false, composer);
    mic->setInert(true);
    mic->setToolTip(I18n::t("Голосових ще немає: їх заплановано після MVP", "No voice messages yet: planned after the MVP"));
    auto *send = new IconButton(QStringLiteral("send"), 52, true, composer);
    send->setToolTip(I18n::t("Надіслати (Enter)", "Send (Enter)"));
    row->addWidget(clip);
    row->addWidget(m_composer, 1);
    row->addWidget(mic);
    row->addWidget(send);
    m_clipButton = clip;
    m_micButton = mic;
    composerColumn->addLayout(row);
    m_soonLine = new QWidget(composer);
    auto *soon = new QHBoxLayout(m_soonLine);
    soon->setContentsMargins(0, 0, 0, 0);
    soon->setSpacing(8);
    soon->addStretch();
    soon->addWidget(label(I18n::t("Вкладення та голосові:", "Attachments and voice:"), Theme::sans(11), Theme::muted, m_soonLine));
    soon->addWidget(new SoonTag(QStringLiteral("To be soon…"), m_soonLine));
    soon->addStretch();
    composerColumn->addWidget(m_soonLine);
    layout->addWidget(composer);
    connect(send, &IconButton::clicked, this, &ChatWindow::sendCurrent);
    connect(m_composer, &QLineEdit::returnPressed, this, &ChatWindow::sendCurrent);
    return view;
}

QWidget *ChatWindow::buildAside()
{
    m_aside = new Panel(28, QColor(255, 255, 255, 153), Qt::white, this);
    m_aside->setFixedWidth(300);
    m_aside->setAccessibleName(I18n::t("Про співрозмовника", "About the peer"));
    auto *outer = new QVBoxLayout(m_aside);
    outer->setContentsMargins(20, 24, 20, 20);
    m_asidePages = new QStackedWidget(m_aside);
    outer->addWidget(m_asidePages);
    m_asideClose = new IconButton(QStringLiteral("close"), 36, false, m_aside);
    m_asideClose->setToolTip(I18n::t("Закрити (Esc)", "Close (Esc)"));
    m_asideClose->hide();
    connect(m_asideClose, &IconButton::clicked, this, [this]() { slideAside(false); });

    // ---- "About the peer" page ----
    auto *info = new QWidget(m_asidePages);
    auto *layout = new QVBoxLayout(info);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(16);
    auto *identity = new QVBoxLayout();
    identity->setSpacing(8);
    m_asideAvatar = new Avatar(76, info);
    identity->addWidget(m_asideAvatar, 0, Qt::AlignHCenter);
    m_asideName = label(QString(), Theme::sans(20, QFont::Medium), Theme::ink, info);
    m_asideName->setAlignment(Qt::AlignCenter);
    m_asideHandle = label(QString(), Theme::mono(12), Theme::muted, info);
    m_asideHandle->setAlignment(Qt::AlignCenter);
    identity->addWidget(m_asideName);
    identity->addWidget(m_asideHandle);
    layout->addLayout(identity);

    // Session card - shows the real state: do we have a Signal session with this peer or not.
    m_sessionCard = new Panel(22, Theme::ink, Qt::transparent, info);
    auto *sessionRow = new QHBoxLayout(m_sessionCard);
    sessionRow->setContentsMargins(16, 12, 16, 12);
    sessionRow->setSpacing(10);
    m_sessionIcon = new IconWidget(QStringLiteral("lock"), 18, Qt::white, 1.6, m_sessionCard);
    sessionRow->addWidget(m_sessionIcon);
    auto *sessionTexts = new QVBoxLayout();
    sessionTexts->setSpacing(2);
    m_sessionTitle = label(QString(), Theme::sans(13, QFont::Medium), Qt::white, m_sessionCard);
    m_sessionNote = label(QString(), Theme::mono(10), QColor(255, 255, 255, 166), m_sessionCard);
    sessionTexts->addWidget(m_sessionTitle);
    sessionTexts->addWidget(m_sessionNote);
    sessionRow->addLayout(sessionTexts, 1);
    layout->addWidget(m_sessionCard);

    // Group members (only for a group): who's in it and whether we have a session with each.
    m_membersCard = new Panel(22, QColor(11, 11, 11, 10), Qt::transparent, info);
    auto *membersLayout = new QVBoxLayout(m_membersCard);
    membersLayout->setContentsMargins(16, 12, 16, 14);
    membersLayout->setSpacing(8);
    auto *membersHeader = new QHBoxLayout();
    membersHeader->addWidget(label(I18n::t("УЧАСНИКИ", "MEMBERS"), Theme::mono(11), Theme::muted, m_membersCard));
    membersHeader->addStretch();
    auto *addMembers = new LinkLabel(I18n::t("+ Додати", "+ Add"), Theme::sans(13, QFont::Medium), Theme::ink,
                                     m_membersCard);
    addMembers->setToolTip(I18n::t("Додати людей до групи", "Add people to the group"));
    connect(addMembers, &LinkLabel::clicked, this, &ChatWindow::showAddMembers);
    membersHeader->addWidget(addMembers);
    m_addMembers = addMembers;
    membersLayout->addLayout(membersHeader);
    m_membersList = label(QString(), Theme::sans(13), Theme::ink, m_membersCard, true);
    m_membersList->setTextFormat(Qt::RichText);
    m_membersList->setTextInteractionFlags(Qt::LinksAccessibleByMouse | Qt::LinksAccessibleByKeyboard);
    // the owner sees "remove" next to every other member: <a href="remove:bob">
    connect(m_membersList, &QLabel::linkActivated, this, [this](const QString &link) {
        if (link.startsWith(QStringLiteral("remove:"))) confirmRemove(link.mid(7));
    });
    membersLayout->addWidget(m_membersList);
    auto *leave = new LinkLabel(I18n::t("Вийти з групи", "Leave the group"), Theme::sans(13), Theme::error, m_membersCard);
    connect(leave, &LinkLabel::clicked, this, &ChatWindow::confirmLeave);
    membersLayout->addWidget(leave, 0, Qt::AlignLeft);
    m_leaveGroup = leave;
    m_membersCard->hide();
    layout->addWidget(m_membersCard);

    // Safety Number is "To be soon…" (digits hidden, like in the mockup).
    auto *safety = new Panel(22, Qt::transparent, Theme::faint, info);
    safety->setDashed(true);
    auto *safetyLayout = new QVBoxLayout(safety);
    safetyLayout->setContentsMargins(16, 14, 16, 14);
    safetyLayout->setSpacing(8);
    auto *safetyTitle = new QHBoxLayout();
    safetyTitle->setSpacing(10);
    safetyTitle->addWidget(new IconWidget(QStringLiteral("key"), 18, Theme::ink, 1.6, safety));
    safetyTitle->addWidget(label(QStringLiteral("Safety Number"), Theme::sans(14), Theme::ink, safety));
    safetyTitle->addStretch();
    safetyLayout->addLayout(safetyTitle);
    QFont hidden = Theme::mono(13);
    hidden.setLetterSpacing(QFont::AbsoluteSpacing, 1.3);
    safetyLayout->addWidget(label(QStringLiteral("••••• ••••• •••••"), hidden, alpha(Theme::faint, 150), safety));
    safetyLayout->addWidget(new SoonTag(QStringLiteral("To be soon…"), safety));
    layout->addWidget(safety);
    m_safetyCard = safety;

    layout->addWidget(soonRow(I18n::t("Спільні медіа та файли", "Shared media and files"), info));
    layout->addWidget(soonRow(I18n::t("Зникаючі повідомлення", "Disappearing messages"), info));
    layout->addWidget(soonRow(I18n::t("Сповіщення", "Notifications"), info));
    layout->addStretch();

    auto *journal = new QPushButton(I18n::t("Технічний журнал", "Technical log"), info);
    journal->setCursor(Qt::PointingHandCursor);
    journal->setFixedHeight(44);
    journal->setFont(Theme::sans(13, QFont::Medium));
    journal->setStyleSheet(QStringLiteral(
        "QPushButton { background: #ffffff; color: #0b0b0b; border: 1px solid #e0e0e3; border-radius: 22px; }"
        "QPushButton:hover { border-color: #0b0b0b; }"));
    journal->setToolTip(I18n::t("Що відбувається під капотом: X3DH, шифрування, відхилені повідомлення",
                                "What happens under the hood: X3DH, encryption, rejected messages"));
    layout->addWidget(journal);
    // in a low window the info page scrolls instead of squeezing its cards
    auto *infoScroll = transparentScroll(m_asidePages);
    infoScroll->setWidget(info);
    m_asidePages->addWidget(infoScroll);

    // ---- "Technical log" page ----
    auto *logPage = new QWidget(m_asidePages);
    auto *logLayout = new QVBoxLayout(logPage);
    logLayout->setContentsMargins(0, 0, 0, 0);
    logLayout->setSpacing(12);
    auto *logHeader = new QHBoxLayout();
    logHeader->setSpacing(10);
    auto *back = new IconButton(QStringLiteral("back"), 36, false, logPage);
    back->setToolTip(I18n::t("Назад", "Back"));
    logHeader->addWidget(back);
    logHeader->addWidget(label(I18n::t("Технічний журнал", "Technical log"), Theme::sans(16, QFont::Medium), Theme::ink, logPage), 1);
    logLayout->addLayout(logHeader);
    logLayout->addWidget(label(I18n::t("Що відбувається під капотом: ключі, X3DH, шифрування і відхилені "
                                       "повідомлення. Сервер бачить лише шифротекст.",
                                       "What happens under the hood: keys, X3DH, encryption and rejected messages. "
                                       "The server only ever sees ciphertext."),
                               Theme::sans(12), Theme::muted, logPage, true));
    m_log = new QPlainTextEdit(logPage);
    m_log->setReadOnly(true);
    m_log->setFont(Theme::mono(10.5));
    m_log->setMaximumBlockCount(3000);
    m_log->setStyleSheet(QStringLiteral(
        "QPlainTextEdit { background: rgba(255,255,255,0.75); border: 1px solid #ffffff; border-radius: 16px;"
        " padding: 8px; color: #0b0b0b; }"));
    logLayout->addWidget(m_log, 1);
    m_asidePages->addWidget(logPage);

    connect(journal, &QPushButton::clicked, this, [this]() {
        m_asidePages->setCurrentIndex(1);
        m_log->verticalScrollBar()->setValue(m_log->verticalScrollBar()->maximum());
    });
    connect(back, &IconButton::clicked, this, [this]() { m_asidePages->setCurrentIndex(0); });
    return m_aside;
}

// ------------------------------------------------------------------ model

ChatWindow::Conversation &ChatWindow::conversation(const QString &key)
{
    auto it = m_conversations.find(key);
    if (it == m_conversations.end())
    {
        Conversation chat;
        chat.key = key;
        chat.title = key;
        chat.lastActivity = QDateTime::currentDateTime();
        if (key.startsWith(QStringLiteral("group:")))
        {
            chat.groupId = key.mid(6);
            if (const std::optional<GroupInfo> group = m_engine->findGroup(chat.groupId))
            {
                chat.title = group->name;
            }
        }
        it = m_conversations.insert(key, chat);
        auto *row = new ChatRow(key, chat.title, !chat.groupId.isEmpty(), m_listHost);
        connect(row, &ChatRow::clicked, this, &ChatWindow::openChat);
        m_rows.insert(key, row);
    }
    return it.value();
}

std::optional<GroupInfo> ChatWindow::currentGroup() const
{
    const auto it = m_conversations.constFind(m_current);
    if (it == m_conversations.constEnd() || it->groupId.isEmpty())
    {
        return std::nullopt;
    }
    return m_engine->findGroup(it->groupId);
}

bool ChatWindow::currentInvolves(const QString &peer) const
{
    if (peer.isEmpty() || m_current.isEmpty())
    {
        return false;
    }
    if (peer == m_current)
    {
        return true;
    }
    const std::optional<GroupInfo> group = currentGroup();
    return group && group->members.contains(peer);
}

void ChatWindow::refreshList()
{
    QList<Conversation *> ordered;
    for (auto &item : m_conversations) ordered.push_back(&item);
    std::sort(ordered.begin(), ordered.end(), [](const Conversation *a, const Conversation *b) {
        return a->lastActivity > b->lastActivity;
    });

    const QString filter = m_search->text().trimmed();
    for (ChatRow *row : std::as_const(m_rows))
    {
        m_listLayout->removeWidget(row);
    }
    int visible = 0;
    for (int i = 0; i < ordered.size(); ++i)
    {
        Conversation *item = ordered.at(i);
        ChatRow *row = m_rows.value(item->key);
        const bool match = (filter.isEmpty() || item->title.contains(filter, Qt::CaseInsensitive))
                           && (!m_groupsOnly || !item->groupId.isEmpty());
        m_listLayout->insertWidget(m_listLayout->count() - 1, row);
        row->setVisible(match);
        visible += match ? 1 : 0;

        QString preview = I18n::t("Новий чат", "New chat");
        QDateTime time;
        for (auto it = item->messages.crbegin(); it != item->messages.crend(); ++it)
        {
            preview = it->notice ? I18n::t("Повідомлення відхилено", "Message rejected") : it->text;
            if (!it->notice && !it->event && !item->groupId.isEmpty())
            {
                // In a group, say who wrote it.
                preview = (it->mine ? I18n::t("Ви", "You") : it->sender) + QStringLiteral(": ") + preview;
            }
            time = it->time;
            break;
        }
        row->setPreview(preview, time);
        row->setUnread(item->unread);
        row->setSelected(item->key == m_current);
    }
    const bool none = m_conversations.isEmpty();
    m_listEmpty->setText(none ? I18n::t("Поки немає чатів.\nНатисніть «+», щоб знайти друга за ім'ям або створити групу.",
                                        "No chats yet.\nPress \"+\" to find a friend by username or create a group.")
                              : I18n::t("Нічого не знайдено.", "Nothing found."));
    m_listEmpty->setVisible(visible == 0);
    m_listHost->parentWidget()->parentWidget()->setVisible(visible > 0);
}

void ChatWindow::openChat(const QString &key)
{
    Conversation &chat = conversation(key);
    chat.unread = 0;
    m_current = key;
    updateHeader();
    renderMessages();
    updateAside();
    updateOffline();
    m_center->setCurrentWidget(m_chatView);
    fadeIn(m_messagesHost, 180);
    if (m_singleColumn)
    {
        showListPage(false);
    }
    updateAsideVisibility();
    refreshList();
    m_composer->setFocus();
}

void ChatWindow::updateHeader()
{
    const Conversation &chat = conversation(m_current);
    const std::optional<GroupInfo> group = currentGroup();
    m_headerAvatar->setName(chat.title);
    m_asideAvatar->setName(chat.title);
    if (group)
    {
        // Groups get a black avatar, like their row in the list.
        m_headerAvatar->setColors(Theme::ink, Qt::white);
        m_asideAvatar->setColors(Theme::ink, Qt::white);
    }
    m_headerName->setText(chat.title);
    // In a group we've left (or were removed from) there's nothing to write.
    const bool canWrite = !group || group->members.contains(m_engine->username());
    m_composer->setEnabled(canWrite);
    m_composer->setPlaceholderText(canWrite ? I18n::t("Напишіть повідомлення…", "Write a message…")
                                            : I18n::t("Ви не в цій групі", "You're not in this group"));
    m_headerNote->setText(group ? I18n::t("група · учасників: %1", "group · %1 members").arg(group->members.size())
                                : I18n::t("наскрізне шифрування", "end-to-end encrypted"));
}

void ChatWindow::renderMessages()
{
    // Rebuild the whole list: there aren't many chats or messages in memory anyway.
    m_bubbles.clear();
    while (m_messagesLayout->count() > 1)
    {
        QLayoutItem *item = m_messagesLayout->takeAt(0);
        delete item->widget();
        delete item;
    }
    const Conversation &chat = m_conversations[m_current];
    QDate lastDay;
    for (const Message &message : chat.messages)
    {
        if (message.time.date() != lastDay)
        {
            lastDay = message.time.date();
            const QString day = lastDay == QDate::currentDate() ? I18n::t("СЬОГОДНІ", "TODAY")
                                                                : lastDay.toString("dd.MM.yyyy");
            m_messagesLayout->insertWidget(m_messagesLayout->count() - 1,
                                           new NoticePill(NoticePill::Kind::Day, day, m_messagesHost), 0,
                                           Qt::AlignHCenter);
        }
        appendToView(message);
    }
    if (chat.messages.isEmpty())
    {
        const QString hint = chat.groupId.isEmpty()
                                 ? I18n::t("Перше повідомлення встановить захищену сесію (X3DH)",
                                           "The first message will set up a secure session (X3DH)")
                                 : I18n::t("Кожен учасник отримає окрему копію, зашифровану його сесією",
                                           "Every member gets a separate copy, encrypted with their session");
        m_messagesLayout->insertWidget(m_messagesLayout->count() - 1,
                                       new NoticePill(NoticePill::Kind::Info, hint, m_messagesHost), 0,
                                       Qt::AlignHCenter);
    }
    if (currentInvolves(m_settingUp))
    {
        onSessionSetup(m_settingUp, true);
    }
    m_scroll->setProperty("stickToBottom", true);
    scrollToBottom();
}

void ChatWindow::appendToView(const Message &message, bool animate)
{
    QWidget *widget = nullptr;
    Qt::Alignment align;
    if (message.notice || message.event)
    {
        widget = new NoticePill(message.notice ? NoticePill::Kind::Warning : NoticePill::Kind::Info, message.text,
                                m_messagesHost);
        align = Qt::AlignHCenter;
    }
    else
    {
        auto *bubble = new MessageBubble(message.mine, message.text, message.time, m_messagesHost);
        if (!message.mine && !message.sender.isEmpty())
        {
            bubble->setSender(message.sender);
        }
        if (message.mine)
        {
            bubble->setState(message.state, message.detail);
            m_bubbles.insert(message.localId, bubble);
            const QString localId = message.localId;
            connect(bubble, &MessageBubble::retryRequested, this, [this, localId]() {
                m_engine->retryMessage(localId);
            });
        }
        widget = bubble;
    }
    // The "setting up a session" pill always stays last.
    int index = m_messagesLayout->count() - 1;
    if (m_sessionPill && m_messagesLayout->indexOf(m_sessionPill) >= 0)
    {
        index = m_messagesLayout->indexOf(m_sessionPill);
    }
    m_messagesLayout->insertWidget(index, widget, 0, align);
    if (animate)
    {
        fadeIn(widget, 240, 14);  // comes up from a little lower
    }
}

void ChatWindow::scrollToBottom()
{
    QTimer::singleShot(0, this, [this]() {
        m_scroll->verticalScrollBar()->setValue(m_scroll->verticalScrollBar()->maximum());
    });
}

void ChatWindow::sendCurrent()
{
    const QString text = m_composer->text().trimmed();
    if (text.isEmpty() || m_current.isEmpty())
    {
        return;
    }
    const QString key = m_current;
    const QString groupId = conversation(key).groupId;
    const QString localId = groupId.isEmpty() ? m_engine->sendMessage(key, text)
                                              : m_engine->sendGroupMessage(groupId, text);
    if (localId.isEmpty())
    {
        return;  // the group is gone (can't happen in the GUI, but don't lose the text)
    }
    m_composer->clear();
    m_localToChat.insert(localId, key);

    Conversation &chat = conversation(key);
    const bool firstToday = chat.messages.isEmpty() || chat.messages.last().time.date() != QDate::currentDate();
    Message message;
    message.localId = localId;
    message.mine = true;
    message.text = text;
    message.time = QDateTime::currentDateTime();
    chat.messages.push_back(message);
    chat.lastActivity = message.time;
    if (firstToday)
    {
        renderMessages();
    }
    else
    {
        appendToView(message, true);
        m_scroll->setProperty("stickToBottom", true);
        scrollToBottom();
    }
    refreshList();
}

void ChatWindow::updateAside()
{
    if (m_current.isEmpty())
    {
        return;
    }
    const Conversation &chat = conversation(m_current);
    m_asideName->setText(chat.title);

    bool session = false;
    const std::optional<GroupInfo> group = currentGroup();
    if (group)
    {
        // A group has no session of its own: one pairwise session per member.
        int ready = 0;
        int others = 0;
        QStringList rows;
        const QString me = m_engine->username();
        const bool member = group->members.contains(me);
        const bool owner = member && group->owner == me;
        const QString grey = QStringLiteral(" <span style='color:#8a8a90'>· %1</span>");
        for (const QString &name : group->members)
        {
            QString row = name.toHtmlEscaped();
            if (name == group->owner)
            {
                row += grey.arg(I18n::t("творець", "owner"));
            }
            if (name == me)
            {
                rows << row + grey.arg(I18n::t("ви", "you"));
                continue;
            }
            ++others;
            const bool has = m_engine->hasSession(name);
            ready += has ? 1 : 0;
            row += grey.arg(has ? I18n::t("сесія є", "session") : I18n::t("сесії ще немає", "no session yet"));
            if (owner)
            {
                row += QStringLiteral(" · <a href='remove:%1' style='color:#b3261e; text-decoration:none'>%2</a>")
                           .arg(name.toHtmlEscaped(), I18n::t("видалити", "remove"));
            }
            rows << row;
        }
        if (!member)
        {
            rows << QStringLiteral("<span style='color:#8a8a90'>%1</span>")
                        .arg(I18n::t("Ви більше не в цій групі.", "You're no longer in this group."));
        }
        m_addMembers->setVisible(member);
        m_leaveGroup->setVisible(member);
        session = others > 0 && ready == others;
        m_asideHandle->setText(I18n::t("група · учасників: %1", "group · %1 members").arg(group->members.size()));
        m_membersList->setText(rows.join(QStringLiteral("<br>")));
        m_sessionTitle->setText(I18n::t("Сесії: %1 з %2", "Sessions: %1 of %2").arg(ready).arg(others));
        m_sessionNote->setText(I18n::t("ПОПАРНО З КОЖНИМ УЧАСНИКОМ", "PAIRWISE WITH EVERY MEMBER"));
    }
    else
    {
        session = m_engine->hasSession(m_current);
        m_asideHandle->setText(QStringLiteral("@") + m_current);
        m_sessionTitle->setText(session ? I18n::t("Сесію встановлено", "Session established")
                                        : I18n::t("Сесії ще немає", "No session yet"));
        m_sessionNote->setText(session ? I18n::t("X3DH · НАСКРІЗНЕ ШИФРУВАННЯ", "X3DH · END-TO-END ENCRYPTED")
                                       : I18n::t("З'ЯВИТЬСЯ З ПЕРШИМ ПОВІДОМЛЕННЯМ", "COMES WITH THE FIRST MESSAGE"));
    }
    m_membersCard->setVisible(group.has_value());
    m_safetyCard->setVisible(!group);
    m_sessionCard->setFill(session ? Theme::ink : QColor(255, 255, 255, 200));
    m_sessionIcon->setColor(session ? QColor(Qt::white) : Theme::ink);
    QPalette titlePalette = m_sessionTitle->palette();
    titlePalette.setColor(QPalette::WindowText, session ? QColor(Qt::white) : Theme::ink);
    m_sessionTitle->setPalette(titlePalette);
    QPalette notePalette = m_sessionNote->palette();
    notePalette.setColor(QPalette::WindowText, session ? QColor(255, 255, 255, 166) : Theme::muted);
    m_sessionNote->setPalette(notePalette);
}

void ChatWindow::updateOffline()
{
    if (m_online)
    {
        m_offlineBar->hide();
        m_countdown.stop();
        return;
    }
    if (m_retryIn > 0)
    {
        m_offlineText->setText(I18n::t("Немає з'єднання. Перепідключаємося через %1 с…",
                                       "No connection. Reconnecting in %1 s…").arg(m_retryIn));
    }
    else if (m_retryIn == 0)
    {
        m_offlineText->setText(I18n::t("Підключаємося до сервера…", "Connecting to the server…"));
    }
    else
    {
        m_offlineText->setText(I18n::t("З'єднання закрито: цей акаунт підключився в іншому місці.",
                                       "Disconnected: this account connected from somewhere else."));
    }
    m_offlineBar->show();
}

void ChatWindow::showNewChat()
{
    ChatEngine *engine = m_engine.get();
    auto *overlay = new NewChatOverlay(
        m_engine->username(),
        [engine](const QString &name, std::function<void(bool, const QString &)> done) {
            engine->findUser(name, std::move(done));
        },
        this);
    connect(overlay, &NewChatOverlay::chatRequested, this, &ChatWindow::openChat);
    connect(overlay, &NewChatOverlay::groupRequested, this, &ChatWindow::showNewGroup);
    overlay->open();
}

void ChatWindow::showAddMembers()
{
    const std::optional<GroupInfo> group = currentGroup();
    if (!group)
    {
        return;
    }
    ChatEngine *engine = m_engine.get();
    auto *overlay = new NewGroupOverlay(
        m_engine->username(),
        [engine](const QString &name, std::function<void(bool, const QString &)> done) {
            engine->findUser(name, std::move(done));
        },
        this, &*group);
    const QString groupId = group->id;
    connect(overlay, &NewGroupOverlay::groupCreated, this, [this, groupId](const QString &, const QStringList &members) {
        m_engine->addGroupMembers(groupId, members);
    });
    overlay->open();
}

void ChatWindow::confirmLeave()
{
    const std::optional<GroupInfo> group = currentGroup();
    if (!group)
    {
        return;
    }
    auto *overlay = new ConfirmOverlay(
        I18n::t("Вийти з групи?", "Leave the group?"),
        I18n::t("Учасники «%1» дізнаються, що ви вийшли, і більше не надсилатимуть вам повідомлення групи. "
                "Повернутися можна, лише якщо вас знову додадуть.",
                "The members of «%1» will learn that you left and won't send you the group's messages any more. "
                "You can only come back if someone adds you again.").arg(group->name),
        I18n::t("Вийти", "Leave"), this);
    const QString groupId = group->id;
    connect(overlay, &ConfirmOverlay::confirmed, this, [this, groupId]() { m_engine->leaveGroup(groupId); });
    overlay->open();
}

void ChatWindow::confirmRemove(const QString &member)
{
    const std::optional<GroupInfo> group = currentGroup();
    if (!group)
    {
        return;
    }
    auto *overlay = new ConfirmOverlay(
        I18n::t("Видалити %1?", "Remove %1?").arg(member),
        I18n::t("%1 отримає сповіщення про видалення, а нові повідомлення групи до %1 більше не надходитимуть: "
                "кожна копія шифрується окремо, тож змінювати ключі не потрібно.",
                "%1 will be told about it, and the group's new messages won't be sent to them any more: "
                "every copy is encrypted separately, so there are no keys to rotate.").arg(member),
        I18n::t("Видалити", "Remove"), this);
    const QString groupId = group->id;
    connect(overlay, &ConfirmOverlay::confirmed, this,
            [this, groupId, member]() { m_engine->removeGroupMember(groupId, member); });
    overlay->open();
}

void ChatWindow::showNewGroup()
{
    ChatEngine *engine = m_engine.get();
    auto *overlay = new NewGroupOverlay(
        m_engine->username(),
        [engine](const QString &name, std::function<void(bool, const QString &)> done) {
            engine->findUser(name, std::move(done));
        },
        this);
    connect(overlay, &NewGroupOverlay::groupCreated, this, [this](const QString &name, const QStringList &members) {
        const GroupInfo group = m_engine->createGroup(name, members);
        openChat(groupKey(group.id));
    });
    overlay->open();
}

void ChatWindow::showAbout()
{
    (new AboutOverlay(this))->open();
}

void ChatWindow::appendLog(const QDateTime &time, const QString &tag, const QString &text)
{
    const bool alarm = tag == QLatin1String("REJECTED") || tag == QLatin1String("LAB");
    const QString color = alarm ? QStringLiteral("#b3261e") : QStringLiteral("#0b0b0b");
    m_log->appendHtml(QStringLiteral("<span style='color:#8a8a90'>%1</span> <b style='color:%2'>[%3]</b> "
                                     "<span style='color:#2a2a2e'>%4</span>")
                          .arg(time.toString("HH:mm:ss"), color, tag.toHtmlEscaped(), text.toHtmlEscaped()));
}

// ------------------------------------------------------------------ engine events

void ChatWindow::onReceived(const QString &from, const QString &text)
{
    Message message;
    message.text = text;
    message.time = QDateTime::currentDateTime();
    message.state = ChatEngine::Outgoing::Delivered;
    addIncoming(from, message);
}

void ChatWindow::onGroupReceived(const QString &groupId, const QString &from, const QString &text)
{
    Message message;
    message.text = text;
    message.time = QDateTime::currentDateTime();
    message.state = ChatEngine::Outgoing::Delivered;
    message.sender = from;
    addIncoming(groupKey(groupId), message);
}

void ChatWindow::onGroupChanged(const QString &groupId)
{
    // A new group someone added us to, or a new name / member list: the engine already checked
    // that the change came from a member (GroupStore), here we only redraw.
    const std::optional<GroupInfo> group = m_engine->findGroup(groupId);
    if (!group)
    {
        return;
    }
    const QString key = groupKey(groupId);
    Conversation &chat = conversation(key);
    chat.title = group->name;
    if (ChatRow *row = m_rows.value(key))
    {
        row->setTitle(group->name);
    }
    if (key == m_current)
    {
        updateHeader();
        updateAside();
    }
    refreshList();
}

void ChatWindow::addGroupEvent(const QString &groupId, const QString &text)
{
    Message message;
    message.event = true;
    message.text = text;
    message.time = QDateTime::currentDateTime();
    message.state = ChatEngine::Outgoing::Delivered;
    addIncoming(groupKey(groupId), message);
}

void ChatWindow::onGroupMembersAdded(const QString &groupId, const QString &by, const QStringList &added)
{
    const QString me = m_engine->username();
    const QString names = added.join(QStringLiteral(", "));
    if (by == me)
    {
        addGroupEvent(groupId, I18n::t("Ви додали: %1", "You added: %1").arg(names));
    }
    else if (added == QStringList {me})
    {
        addGroupEvent(groupId, I18n::t("%1 додає вас до групи", "%1 added you to the group").arg(by));
    }
    else
    {
        addGroupEvent(groupId, I18n::t("%1 додає: %2", "%1 added: %2").arg(by, names));
    }
}

void ChatWindow::onGroupMembersRemoved(const QString &groupId, const QString &by, const QStringList &removed)
{
    const QString me = m_engine->username();
    const QString names = removed.join(QStringLiteral(", "));
    const bool left = removed == QStringList {by};
    if (by == me)
    {
        addGroupEvent(groupId, left ? I18n::t("Ви вийшли з групи", "You left the group")
                                    : I18n::t("Ви видалили: %1", "You removed: %1").arg(names));
    }
    else if (left)
    {
        addGroupEvent(groupId, I18n::t("%1 виходить з групи", "%1 left the group").arg(by));
    }
    else if (removed.contains(me))
    {
        addGroupEvent(groupId, I18n::t("%1 видаляє вас з групи", "%1 removed you from the group").arg(by));
    }
    else
    {
        addGroupEvent(groupId, I18n::t("%1 видаляє: %2", "%1 removed: %2").arg(by, names));
    }
}

void ChatWindow::addIncoming(const QString &key, const Message &message)
{
    Conversation &chat = conversation(key);
    const bool firstToday = chat.messages.isEmpty() || chat.messages.last().time.date() != QDate::currentDate();
    chat.messages.push_back(message);
    chat.lastActivity = message.time;
    if (key == m_current)
    {
        firstToday ? renderMessages() : appendToView(message, true);
        updateAside();
    }
    else
    {
        ++chat.unread;
    }
    refreshList();
}

void ChatWindow::onRejected(const QString &from, const QString &reason)
{
    Conversation &chat = conversation(from);
    Message message;
    message.notice = true;
    message.text = I18n::t("Повідомлення від %1 відхилено: %2", "Message from %1 rejected: %2").arg(from, reason);
    message.time = QDateTime::currentDateTime();
    chat.messages.push_back(message);
    chat.lastActivity = message.time;
    if (from == m_current)
    {
        appendToView(message, true);
    }
    else
    {
        ++chat.unread;
    }
    refreshList();
}

void ChatWindow::onOutgoing(const QString &localId, ChatEngine::Outgoing state, const QString &detail)
{
    const QString key = m_localToChat.value(localId);
    if (key.isEmpty())
    {
        return;
    }
    Conversation &chat = conversation(key);
    for (Message &message : chat.messages)
    {
        if (message.localId == localId)
        {
            if (message.state != ChatEngine::Outgoing::Delivered || state == ChatEngine::Outgoing::Failed)
            {
                message.state = state;
                message.detail = detail;
            }
            break;
        }
    }
    if (MessageBubble *bubble = m_bubbles.value(localId))
    {
        bubble->setState(state, detail);
    }
    if (state == ChatEngine::Outgoing::Delivered)
    {
        m_localToChat.remove(localId);
    }
    if (key == m_current)
    {
        updateAside();
    }
}

void ChatWindow::onSessionSetup(const QString &peer, bool inProgress)
{
    m_settingUp = inProgress ? peer : QString();
    if (m_sessionPill)
    {
        m_messagesLayout->removeWidget(m_sessionPill);
        m_sessionPill->deleteLater();
        m_sessionPill.clear();
    }
    if (inProgress && currentInvolves(peer))
    {
        const QString text = peer == m_current
                                 ? I18n::t("ВСТАНОВЛЮЄМО ЗАХИЩЕНУ СЕСІЮ…", "SETTING UP A SECURE SESSION…")
                                 : I18n::t("ВСТАНОВЛЮЄМО ЗАХИЩЕНУ СЕСІЮ З %1…", "SETTING UP A SECURE SESSION WITH %1…")
                                       .arg(peer.toUpper());
        m_sessionPill = new NoticePill(NoticePill::Kind::Progress, text, m_messagesHost);
        m_messagesLayout->insertWidget(m_messagesLayout->count() - 1, m_sessionPill, 0, Qt::AlignHCenter);
        scrollToBottom();
    }
    if (!inProgress && currentInvolves(peer))
    {
        updateAside();
    }
}

void ChatWindow::onConnection(bool online, int retryInSeconds)
{
    m_online = online;
    m_retryIn = retryInSeconds;
    if (!online && retryInSeconds > 0)
    {
        m_countdown.start();
    }
    updateOffline();
}

// ------------------------------------------------------------------ background

// ------------------------------------------------------------------ adapting to the size

void ChatWindow::resizeEvent(QResizeEvent *event)
{
    QWidget::resizeEvent(event);
    relayout();
}

void ChatWindow::relayout()
{
    const int width = this->width();
    // Tighter frame in a small window.
    const bool small = width < 1000;
    const int outer = small ? 8 : 32;
    const int inner = small ? 8 : 16;
    const int spacing = small ? 8 : 16;
    m_outer->setContentsMargins(outer, outer, outer, outer);
    m_columns->setContentsMargins(inner, inner, inner, inner);
    m_columns->setSpacing(spacing);

    const bool showNav = width >= 1100;
    m_nav->setVisible(showNav);
    const int available = width - 2 * outer - 2 * inner - (showNav ? m_nav->width() + spacing : 0);

    // Narrowest: one column, either the list or the chat (with "back").
    const bool wasSingle = m_singleColumn;
    m_singleColumn = width < 600;
    if (m_singleColumn && !wasSingle)
    {
        m_showListPage = m_current.isEmpty();  // keep the open chat on screen
    }
    if (m_singleColumn)
    {
        m_listAnimation.stop();
        m_listHandle->hide();
        setAsideOverlay(true);
        const bool list = m_showListPage || m_current.isEmpty();
        m_listPanel->setMinimumWidth(0);
        m_listPanel->setMaximumWidth(QWIDGETSIZE_MAX);
        setListCompact(false);
        m_listPanel->setVisible(list);
        m_main->setVisible(!list);
        m_backButton->show();
        updateAsideVisibility();
        return;
    }
    m_backButton->hide();
    m_listPanel->show();
    m_main->show();

    // The list: the user's width, or avatars only - by choice or because the chat would get
    // too narrow (under ~380 px) next to a full list.
    const bool tooNarrow = available - m_listWidth - spacing < 380;
    const int listWidth = (m_listCollapsed || tooNarrow) ? kListCollapsed : m_listWidth;
    if (m_listPanel->maximumWidth() == QWIDGETSIZE_MAX)
    {
        setListWidth(listWidth);  // coming back from one column: no animation
    }
    else if (listWidth != m_listPanel->width() && m_listAnimation.endValue().toInt() != listWidth)
    {
        animateListWidth(listWidth);
    }
    else if (m_listAnimation.state() != QAbstractAnimation::Running)
    {
        setListWidth(listWidth);
    }
    m_listHandle->setVisible(!tooNarrow);
    QTimer::singleShot(0, this, [this]() { placeListHandle(); });  // after the layout has moved things

    // The right column stays docked while the chat keeps ~420 px next to it, else it floats.
    const bool docked = available - listWidth - spacing - kAsideWidth - spacing >= 420;
    setAsideOverlay(!docked);
    updateAsideVisibility();
}

void ChatWindow::setListWidth(int width)
{
    m_listPanel->setFixedWidth(width);
    setListCompact(width < 170);
}

void ChatWindow::animateListWidth(int target)
{
    m_listAnimation.stop();
    m_listAnimation.setStartValue(m_listPanel->width());
    m_listAnimation.setEndValue(target);
    m_listAnimation.start();
}

void ChatWindow::setListCompact(bool compact)
{
    if (compact == m_listCompact)
    {
        return;
    }
    m_listCompact = compact;
    m_listTitle->setVisible(!compact);
    m_search->setVisible(!compact);
    m_filtersBox->setVisible(!compact);
    m_listHeader->setContentsMargins(compact ? 0 : 8, 0, compact ? 0 : 8, 0);
    m_listHeader->setAlignment(compact ? Qt::AlignHCenter : Qt::Alignment());
    m_listPanelLayout->setContentsMargins(compact ? 8 : 16, compact ? 16 : 28, compact ? 8 : 16, 16);
    if (compact)
    {
        m_search->clear();  // a hidden filter would hide chats for no visible reason
    }
    refreshList();
}

void ChatWindow::placeListHandle()
{
    if (m_singleColumn || !m_listPanel->isVisible())
    {
        return;
    }
    const QRect list = m_listPanel->geometry();
    const int gap = m_columns->spacing();
    m_listHandle->setGeometry(list.right() + 1, list.top() + 24, gap, list.height() - 48);
    m_listHandle->raise();
}

void ChatWindow::saveListState()
{
    QSettings settings;
    settings.setValue(QStringLiteral("chatListWidth"), m_listWidth);
    settings.setValue(QStringLiteral("chatListCollapsed"), m_listCollapsed);
}

void ChatWindow::setAsideOverlay(bool overlay)
{
    if (overlay == m_asideOverlay)
    {
        return;
    }
    m_asideOverlay = overlay;
    m_asideAnimation.stop();
    m_asideOpen = false;
    if (overlay)
    {
        // Out of the row: a card floating over the right part of the chat.
        m_columns->removeWidget(m_aside);
        m_aside->hide();
        m_aside->setFill(QColor(255, 255, 255, 246));
        m_asideClose->show();
    }
    else
    {
        m_aside->setFill(QColor(255, 255, 255, 153));
        m_aside->setFixedWidth(kAsideWidth);
        m_asideClose->hide();
        m_columns->addWidget(m_aside);
    }
}

void ChatWindow::updateAsideVisibility()
{
    const bool chatShown = !m_current.isEmpty() && m_main->isVisible();
    if (!m_asideOverlay)
    {
        m_aside->setVisible(chatShown && m_asideWanted);
        return;
    }
    if (!chatShown)
    {
        m_asideOpen = false;
        m_aside->hide();
        return;
    }
    if (m_asideOpen && m_asideAnimation.state() != QAbstractAnimation::Running)
    {
        placeAsideOverlay(false);
    }
}

void ChatWindow::placeAsideOverlay(bool hidden)
{
    const QRect main = m_main->geometry();
    const int width = qMin(kAsideWidth, main.width() - 24);
    m_aside->setFixedWidth(width);
    m_aside->setGeometry(hidden ? main.right() + 1 : main.right() + 1 - width, main.top(), width, main.height());
    m_asideClose->move(width - m_asideClose->width() - 14, 14);
    m_asideClose->raise();
    m_aside->raise();
}

void ChatWindow::slideAside(bool open)
{
    m_asideOpen = open;
    const QRect main = m_main->geometry();
    if (open)
    {
        if (!m_aside->isVisible())
        {
            placeAsideOverlay(true);
            m_aside->show();
        }
        m_aside->raise();
    }
    m_asideAnimation.stop();
    m_asideAnimation.setStartValue(m_aside->x());
    m_asideAnimation.setEndValue(open ? main.right() + 1 - m_aside->width() : main.right() + 1);
    m_asideAnimation.start();
}

void ChatWindow::toggleAside()
{
    if (m_asideOverlay)
    {
        slideAside(!m_asideOpen);
        return;
    }
    m_asideWanted = !m_asideWanted;
    updateAsideVisibility();
    if (m_aside->isVisible())
    {
        fadeIn(m_aside, 200);
    }
}

void ChatWindow::showListPage(bool list)
{
    m_showListPage = list;
    if (!m_singleColumn)
    {
        return;
    }
    if (list)
    {
        m_asideOpen = false;
    }
    relayout();
    fadeIn(list ? static_cast<QWidget *>(m_listPanel) : m_main, 200);
}

void ChatWindow::adaptChatView(int width)
{
    // Header: calls ("To be soon") go first, then the gaps shrink.
    m_callsBox->setVisible(width >= 640);
    m_infoButton->setVisible(true);
    const int pad = width < 520 ? 14 : 24;
    m_headerBox->layout()->setContentsMargins(pad, 14, pad, 14);
    // Composer: attachments and voice are "To be soon" anyway - hide them in a narrow chat.
    const bool roomy = width >= 560;
    m_clipButton->setVisible(roomy);
    m_micButton->setVisible(roomy);
    m_soonLine->setVisible(roomy && height() >= 640);
    m_composerBox->layout()->setContentsMargins(pad, 10, pad, roomy ? 18 : 12);
    const int side = width < 520 ? 14 : 28;
    m_messagesLayout->setContentsMargins(side, 20, side, 20);
}

void ChatWindow::keyPressEvent(QKeyEvent *event)
{
    if (event->key() == Qt::Key_Escape && m_asideOverlay && m_asideOpen)
    {
        slideAside(false);
        return;
    }
    if (event->key() == Qt::Key_Escape && m_singleColumn && !m_showListPage)
    {
        showListPage(true);
        return;
    }
    QWidget::keyPressEvent(event);
}

bool ChatWindow::eventFilter(QObject *watched, QEvent *event)
{
    if (event->type() == QEvent::Resize || event->type() == QEvent::Move)
    {
        if (watched == m_listPanel)
        {
            placeListHandle();
        }
        else if (watched == m_main && m_asideOverlay && m_asideOpen && m_asideAnimation.state() != QAbstractAnimation::Running)
        {
            placeAsideOverlay(false);
        }
        else if (watched == m_chatView && event->type() == QEvent::Resize)
        {
            adaptChatView(m_chatView->width());
        }
    }
    return QWidget::eventFilter(watched, event);
}

void ChatWindow::paintEvent(QPaintEvent *)
{
    QPainter painter(this);
    painter.setRenderHint(QPainter::Antialiasing);
    painter.fillRect(rect(), QColor(0xcd, 0xcd, 0xd0));

    // Two soft light spots (radial gradients in the mockup).
    auto glow = [&](qreal cx, qreal cy, qreal rx, qreal ry, const QColor &color) {
        painter.save();
        painter.translate(cx, cy);
        painter.scale(1.0, ry / rx);
        QRadialGradient gradient(QPointF(0, 0), rx);
        QColor transparent = color;
        transparent.setAlpha(0);
        gradient.setColorAt(0, color);
        gradient.setColorAt(0.7, transparent);
        painter.setPen(Qt::NoPen);
        painter.setBrush(gradient);
        painter.drawEllipse(QPointF(0, 0), rx, rx);
        painter.restore();
    };
    glow(width() * 0.74, height() * 0.06, 520, 380, QColor(0xfa, 0xfa, 0xfa));
    glow(width() * 0.14, height() * 0.98, 480, 420, QColor(0xf2, 0xf2, 0xf3));

    // Two shaded "spheres" behind the glass.
    auto sphere = [&](const QRectF &box, qreal fx, qreal fy, const QColor &edge, qreal stop) {
        QRadialGradient gradient(box.center(), box.width() / 2, QPointF(box.left() + box.width() * fx,
                                                                         box.top() + box.height() * fy));
        gradient.setColorAt(0, Qt::white);
        gradient.setColorAt(stop, edge);
        painter.setPen(Qt::NoPen);
        painter.setBrush(gradient);
        painter.drawEllipse(box);
    };
    sphere(QRectF(width() - 140 - 340, -90, 340, 340), 0.35, 0.30, QColor(0xb9, 0xb9, 0xbe), 0.72);
    sphere(QRectF(width() * 0.48, height() - 300 + 120, 300, 300), 0.40, 0.30, QColor(0xa9, 0xa9, 0xaf), 0.75);
}
