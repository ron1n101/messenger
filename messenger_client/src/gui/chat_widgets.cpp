#include "gui/chat_widgets.h"
#include "app/i18n.h"
#include "gui/theme.h"
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QMouseEvent>
#include <QPainter>
#include <QPainterPath>
#include <QVBoxLayout>

namespace {
    // Rectangle with a different radius per corner (the bubble's "tail" corner is 6px).
    QPainterPath roundedPath(const QRectF &r, qreal tl, qreal tr, qreal br, qreal bl)
    {
        QPainterPath path;
        path.moveTo(r.left() + tl, r.top());
        path.lineTo(r.right() - tr, r.top());
        path.arcTo(QRectF(r.right() - 2 * tr, r.top(), 2 * tr, 2 * tr), 90, -90);
        path.lineTo(r.right(), r.bottom() - br);
        path.arcTo(QRectF(r.right() - 2 * br, r.bottom() - 2 * br, 2 * br, 2 * br), 0, -90);
        path.lineTo(r.left() + bl, r.bottom());
        path.arcTo(QRectF(r.left(), r.bottom() - 2 * bl, 2 * bl, 2 * bl), 270, -90);
        path.lineTo(r.left(), r.top() + tl);
        path.arcTo(QRectF(r.left(), r.top(), 2 * tl, 2 * tl), 180, -90);
        path.closeSubpath();
        return path;
    }

    QString timeText(const QDateTime &time)
    {
        const QDate today = QDate::currentDate();
        if (time.date() == today) return time.toString("HH:mm");
        if (time.date() == today.addDays(-1)) return I18n::t("Вчора", "Yesterday");
        return time.toString("dd.MM");
    }

    QLabel *label(const QString &text, const QFont &font, const QColor &color, QWidget *parent)
    {
        auto *result = new QLabel(text, parent);
        result->setFont(font);
        QPalette palette = result->palette();
        palette.setColor(QPalette::WindowText, color);
        result->setPalette(palette);
        return result;
    }

    // The bubble body is painted by hand: uneven corners and a translucent fill.
    class BubbleBody : public QWidget
    {
    public:
        BubbleBody(bool mine, QWidget *parent) : QWidget(parent), m_mine(mine) {}
        void setFaded(bool faded) { m_faded = faded; update(); }

    protected:
        void paintEvent(QPaintEvent *) override
        {
            QPainter painter(this);
            painter.setRenderHint(QPainter::Antialiasing);
            const QRectF area = QRectF(rect()).adjusted(0.5, 0.5, -0.5, -0.5);
            if (m_mine)
            {
                painter.setPen(Qt::NoPen);
                QColor fill = Theme::ink;
                fill.setAlphaF(m_faded ? 0.55 : 1.0);
                painter.setBrush(fill);
                painter.drawPath(roundedPath(area, 22, 22, 6, 22));
            }
            else
            {
                painter.setPen(QPen(Qt::white, 1));
                painter.setBrush(QColor(255, 255, 255, 230));
                painter.drawPath(roundedPath(area, 22, 22, 22, 6));
            }
        }

    private:
        bool m_mine;
        bool m_faded = false;
    };
}

// ---- ChatRow ----------------------------------------------------------------------------

ChatRow::ChatRow(const QString &key, const QString &title, bool group, QWidget *parent)
    : QWidget(parent), m_key(key), m_title(title), m_group(group)
{
    setFixedHeight(68);
    setCursor(Qt::PointingHandCursor);
    setFocusPolicy(Qt::TabFocus);
    setAccessibleName(title);
    setToolTip(title);
    m_fader = new HoverFader(this);
    m_selectAnimation.setDuration(220);
    m_selectAnimation.setEasingCurve(QEasingCurve::OutCubic);
    connect(&m_selectAnimation, &QVariantAnimation::valueChanged, this, [this](const QVariant &value) {
        m_select = value.toReal();
        update();
    });
}

void ChatRow::setSelected(bool selected)
{
    if (selected == m_selected)
    {
        return;
    }
    m_selected = selected;
    m_selectAnimation.stop();
    m_selectAnimation.setStartValue(m_select);
    m_selectAnimation.setEndValue(selected ? 1.0 : 0.0);
    m_selectAnimation.start();
}

void ChatRow::setTitle(const QString &title)
{
    m_title = title;
    setAccessibleName(title);
    update();
}

void ChatRow::setPreview(const QString &text, const QDateTime &time)
{
    m_preview = text;
    m_time = time;
    update();
}

void ChatRow::paintEvent(QPaintEvent *)
{
    QPainter painter(this);
    painter.setRenderHint(QPainter::Antialiasing);
    const QRectF area = QRectF(rect()).adjusted(0.5, 0.5, -0.5, -0.5);
    // Hover: a faint white card; selected: a white card with a soft shadow (0 6px 20px rgba(0,0,0,.06)).
    // Both fade (HoverFader, m_selectAnimation).
    const qreal hover = m_fader->hover() * (1 - m_select);
    painter.setPen(Qt::NoPen);
    if (m_select > 0)
    {
        for (int i = 0; i < 6; ++i)
        {
            painter.setBrush(QColor(0, 0, 0, static_cast<int>(3 * m_select)));
            painter.drawRoundedRect(area.adjusted(-i, -i + 4, i, i + 4), 22 + i, 22 + i);
        }
    }
    if (m_select > 0 || hover > 0)
    {
        painter.setBrush(QColor(255, 255, 255, static_cast<int>(242 * m_select + 110 * hover)));
        painter.setPen(m_select > 0 ? QPen(QColor(255, 255, 255, static_cast<int>(255 * m_select)), 1) : Qt::NoPen);
        painter.drawRoundedRect(area, 22, 22);
    }
    if (hasFocus())
    {
        painter.setPen(QPen(Theme::muted, 1, Qt::DotLine));
        painter.setBrush(Qt::NoBrush);
        painter.drawRoundedRect(area.adjusted(2, 2, -2, -2), 20, 20);
    }

    // 48px avatar: initials for a person, a black circle with the "users" icon for a group.
    const QRectF avatar(qMin<qreal>(12, (width() - 48) / 2.0), 10, 48, 48);
    painter.setPen(Qt::NoPen);
    if (m_group)
    {
        painter.setBrush(Theme::ink);
        painter.drawEllipse(avatar);
        Theme::drawIcon(painter, QStringLiteral("users"), avatar.adjusted(13, 13, -13, -13), Qt::white, 1.7);
    }
    else
    {
        QColor background, foreground;
        Theme::avatarColors(m_title, &background, &foreground);
        painter.setBrush(background);
        painter.drawEllipse(avatar);
        painter.setPen(foreground);
        painter.setFont(Theme::sans(15, QFont::Medium));
        painter.drawText(avatar, Qt::AlignCenter, Theme::initials(m_title));
    }

    // A narrow list (collapsed to avatars, like in Telegram): the counter sits on the avatar,
    // the text fades out while the list gets narrower.
    const qreal textOpacity = qBound<qreal>(0, (width() - 130) / 80.0, 1);
    if (textOpacity <= 0)
    {
        if (m_unread > 0)
        {
            const QString count = m_unread > 99 ? QStringLiteral("99+") : QString::number(m_unread);
            const QFont badgeFont = Theme::sans(10, QFont::Medium);
            const qreal badgeWidth = qMax<qreal>(20, QFontMetrics(badgeFont).horizontalAdvance(count) + 10);
            const QRectF badge(avatar.right() - badgeWidth + 6, avatar.top() - 3, badgeWidth, 20);
            painter.setPen(QPen(QColor(0xf2, 0xf2, 0xf3), 2));
            painter.setBrush(Theme::ink);
            painter.drawRoundedRect(badge, 10, 10);
            painter.setPen(Qt::white);
            painter.setFont(badgeFont);
            painter.drawText(badge, Qt::AlignCenter, count);
        }
        return;
    }
    painter.setOpacity(textOpacity);

    // Time and counter on the right.
    const QString when = m_time.isValid() ? timeText(m_time) : QString();
    const QFont timeFont = Theme::mono(11);
    const int timeWidth = QFontMetrics(timeFont).horizontalAdvance(when);
    const qreal right = width() - 12;
    painter.setFont(timeFont);
    painter.setPen(Theme::muted);
    painter.drawText(QRectF(right - timeWidth, 12, timeWidth, 18), Qt::AlignRight | Qt::AlignVCenter, when);
    int sideWidth = timeWidth;
    if (m_unread > 0)
    {
        const QString count = m_unread > 99 ? QStringLiteral("99+") : QString::number(m_unread);
        const QFont badgeFont = Theme::sans(11, QFont::Medium);
        const qreal badgeWidth = qMax<qreal>(22, QFontMetrics(badgeFont).horizontalAdvance(count) + 12);
        const QRectF badge(right - badgeWidth, 36, badgeWidth, 22);
        painter.setPen(Qt::NoPen);
        painter.setBrush(Theme::ink);
        painter.drawRoundedRect(badge, 11, 11);
        painter.setPen(Qt::white);
        painter.setFont(badgeFont);
        painter.drawText(badge, Qt::AlignCenter, count);
        sideWidth = qMax(sideWidth, static_cast<int>(badgeWidth));
    }

    // Name and last message (elided with "…").
    const qreal textLeft = 72;
    const qreal textWidth = right - sideWidth - 10 - textLeft;
    const QFont nameFont = Theme::sans(15, QFont::Medium);
    const QFont previewFont = Theme::sans(13);
    painter.setPen(Theme::ink);
    painter.setFont(nameFont);
    painter.drawText(QRectF(textLeft, 12, textWidth, 20), Qt::AlignLeft | Qt::AlignVCenter,
                     QFontMetrics(nameFont).elidedText(m_title, Qt::ElideRight, static_cast<int>(textWidth)));
    painter.setPen(Theme::muted);
    painter.setFont(previewFont);
    painter.drawText(QRectF(textLeft, 35, textWidth, 20), Qt::AlignLeft | Qt::AlignVCenter,
                     QFontMetrics(previewFont).elidedText(m_preview, Qt::ElideRight, static_cast<int>(textWidth)));
}

void ChatRow::mouseReleaseEvent(QMouseEvent *event)
{
    if (event->button() == Qt::LeftButton && rect().contains(event->position().toPoint()))
    {
        emit clicked(m_key);
    }
}

void ChatRow::keyPressEvent(QKeyEvent *event)
{
    if (event->key() == Qt::Key_Return || event->key() == Qt::Key_Enter || event->key() == Qt::Key_Space)
    {
        emit clicked(m_key);
        return;
    }
    QWidget::keyPressEvent(event);
}

// ---- StatusTicks ------------------------------------------------------------------------

StatusTicks::StatusTicks(QWidget *parent) : QWidget(parent)
{
    setFixedSize(16, 10);
    m_animation.setDuration(260);
    m_animation.setEasingCurve(QEasingCurve::OutCubic);
    m_animation.setStartValue(0.0);
    m_animation.setEndValue(1.0);
    connect(&m_animation, &QVariantAnimation::valueChanged, this, [this](const QVariant &value) {
        m_progress = value.toReal();
        update();
    });
}

void StatusTicks::setState(ChatEngine::Outgoing state)
{
    if (state == m_state)
    {
        return;
    }
    m_previous = m_state;
    m_state = state;
    m_progress = 0;
    m_animation.stop();
    m_animation.start();
}

void StatusTicks::paintEvent(QPaintEvent *)
{
    QPainter painter(this);
    painter.setRenderHint(QPainter::Antialiasing);
    if (m_progress < 1)
    {
        painter.setOpacity(1 - m_progress);
        paintState(painter, m_previous);
    }
    painter.setOpacity(m_progress);
    paintState(painter, m_state);
}

void StatusTicks::paintState(QPainter &painter, ChatEngine::Outgoing state)
{
    switch (state)
    {
    case ChatEngine::Outgoing::Pending:
    {
        // Not accepted by the server yet: a tiny clock.
        painter.setRenderHint(QPainter::Antialiasing);
        painter.setPen(QPen(Theme::muted, 1.2));
        painter.drawEllipse(QRectF(3.5, 0.5, 9, 9));
        painter.drawLine(QPointF(8, 2.5), QPointF(8, 5));
        painter.drawLine(QPointF(8, 5), QPointF(10, 6));
        break;
    }
    case ChatEngine::Outgoing::Sent:
        Theme::drawIcon(painter, QStringLiteral("check"), QRectF(0, 0, 12, 10), Theme::muted, 1.6);
        break;
    case ChatEngine::Outgoing::Delivered:
        Theme::drawIcon(painter, QStringLiteral("check2"), QRectF(0, 0, 16, 10), Theme::ink, 1.6);
        break;
    case ChatEngine::Outgoing::Failed:
        break;
    }
}

// ---- MessageBubble ----------------------------------------------------------------------

MessageBubble::MessageBubble(bool mine, const QString &text, const QDateTime &time, QWidget *parent)
    : QWidget(parent), m_mine(mine)
{
    auto *outer = new QHBoxLayout(this);
    outer->setContentsMargins(0, 0, 0, 0);
    auto *column = new QVBoxLayout();
    column->setSpacing(5);
    m_column = column;

    m_body = new BubbleBody(mine, this);
    auto *bodyLayout = new QVBoxLayout(m_body);
    bodyLayout->setContentsMargins(18, 14, 18, 14);
    m_text = label(text, Theme::sans(15), mine ? QColor(Qt::white) : Theme::ink, m_body);
    m_text->setWordWrap(true);
    m_text->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_text->setTextFormat(Qt::PlainText);
    m_text->setMaximumWidth(440 - 36);
    bodyLayout->addWidget(m_text);
    m_body->setMaximumWidth(440);

    auto *meta = new QHBoxLayout();
    meta->setContentsMargins(6, 0, 6, 0);
    meta->setSpacing(6);
    m_time = label(time.toString("HH:mm"), Theme::mono(11), Theme::muted, this);
    meta->addWidget(m_time);

    if (mine)
    {
        auto *ticks = new StatusTicks(this);
        m_status = ticks;
        meta->addWidget(ticks, 0, Qt::AlignVCenter);

        m_failed = new QWidget(this);
        auto *failedRow = new QHBoxLayout(m_failed);
        failedRow->setContentsMargins(0, 0, 0, 0);
        failedRow->setSpacing(8);
        auto *mark = label(QStringLiteral("!"), Theme::sans(10, QFont::DemiBold), Qt::white, m_failed);
        mark->setFixedSize(14, 14);
        mark->setAlignment(Qt::AlignCenter);
        mark->setStyleSheet(QStringLiteral("background: #b3261e; border-radius: 7px;"));
        auto *failedText = label(I18n::t("Не надіслано ·", "Not sent ·"), Theme::sans(12), Theme::error, m_failed);
        auto *retry = new LinkLabel(I18n::t("Повторити", "Retry"), Theme::sans(12), Theme::error, m_failed);
        failedRow->addWidget(mark);
        failedRow->addWidget(failedText);
        failedRow->addWidget(retry);
        m_failed->hide();
        meta->addWidget(m_failed);
        connect(retry, &LinkLabel::clicked, this, &MessageBubble::retryRequested);

        column->addWidget(m_body, 0, Qt::AlignRight);
        column->addLayout(meta);
        meta->insertStretch(0);
        outer->addStretch(1);
        outer->addLayout(column);
    }
    else
    {
        column->addWidget(m_body, 0, Qt::AlignLeft);
        column->addLayout(meta);
        meta->addStretch();
        outer->addLayout(column);
        outer->addStretch(1);
    }
}

void MessageBubble::setSender(const QString &name)
{
    auto *sender = label(name, Theme::sans(12, QFont::Medium), Theme::muted, this);
    sender->setContentsMargins(6, 0, 6, 0);
    m_column->insertWidget(0, sender, 0, m_mine ? Qt::AlignRight : Qt::AlignLeft);
}

void MessageBubble::setState(ChatEngine::Outgoing state, const QString &detail)
{
    if (!m_mine)
    {
        return;
    }
    // Never go back from "delivered" if events arrive out of order.
    if (m_state == ChatEngine::Outgoing::Delivered && state != ChatEngine::Outgoing::Failed)
    {
        return;
    }
    m_state = state;
    const bool failed = state == ChatEngine::Outgoing::Failed;
    static_cast<StatusTicks *>(m_status)->setState(state);
    m_status->setVisible(!failed);
    m_time->setVisible(!failed);
    m_failed->setVisible(failed);
    m_failed->setToolTip(detail);
    static_cast<BubbleBody *>(m_body)->setFaded(failed);
    m_text->setStyleSheet(failed ? QStringLiteral("color: rgba(255,255,255,0.75);") : QString());
    switch (state)
    {
    case ChatEngine::Outgoing::Pending: m_status->setToolTip(I18n::t("Надсилається", "Sending")); break;
    case ChatEngine::Outgoing::Sent: m_status->setToolTip(I18n::t("Надіслано: сервер прийняв шифротекст", "Sent: the server accepted the ciphertext")); break;
    case ChatEngine::Outgoing::Delivered: m_status->setToolTip(I18n::t("Доставлено: отримувач підтвердив", "Delivered: the recipient confirmed it")); break;
    case ChatEngine::Outgoing::Failed: break;
    }
}

void MessageBubble::paintEvent(QPaintEvent *)
{
}

// ---- NoticePill -------------------------------------------------------------------------

NoticePill::NoticePill(Kind kind, const QString &text, QWidget *parent) : QWidget(parent), m_kind(kind), m_text(text)
{
    if (kind == Kind::Progress)
    {
        m_spinner = new Spinner(12, Theme::softLine, Theme::ink, this);
        m_spinner->move(16, (34 - 12) / 2);
    }
    // As wide as the text needs, but it may shrink with the window: then a warning wraps
    // onto more lines (its reason matters), the other kinds are elided.
    setMaximumWidth(sizeHint().width());
    setMinimumWidth(qMin(sizeHint().width(), 160));
    QSizePolicy policy(QSizePolicy::Preferred, kind == Kind::Warning ? QSizePolicy::Preferred : QSizePolicy::Fixed);
    policy.setHeightForWidth(kind == Kind::Warning);
    setSizePolicy(policy);
    if (kind != Kind::Warning)
    {
        setFixedHeight(sizeHint().height());
    }
    setToolTip(text);
}

int NoticePill::heightForWidth(int width) const
{
    if (m_kind != Kind::Warning)
    {
        return sizeHint().height();
    }
    const int textWidth = qMax(40, width - (16 + 14 + 10) - 16);
    const QRect box = QFontMetrics(Theme::sans(12)).boundingRect(QRect(0, 0, textWidth, 10000), Qt::TextWordWrap, m_text);
    return qMax(34, box.height() + 16);
}

QSize NoticePill::sizeHint() const
{
    QFont font = m_kind == Kind::Warning || m_kind == Kind::Info ? Theme::sans(12) : Theme::mono(11);
    if (m_kind == Kind::Day || m_kind == Kind::Progress)
    {
        font.setLetterSpacing(QFont::AbsoluteSpacing, 0.8);
    }
    const int textWidth = QFontMetrics(font).horizontalAdvance(m_text);
    const int extra = m_kind == Kind::Progress ? 22 : (m_kind == Kind::Warning ? 24 : 0);
    const int height = m_kind == Kind::Day ? 30 : 34;
    return QSize(qMin(textWidth + 36 + extra, 600), height);
}

void NoticePill::paintEvent(QPaintEvent *)
{
    QPainter painter(this);
    painter.setRenderHint(QPainter::Antialiasing);
    const QRectF area = QRectF(rect()).adjusted(0.5, 0.5, -0.5, -0.5);
    QFont font = Theme::mono(11);
    qreal textLeft = 16;
    switch (m_kind)
    {
    case Kind::Day:
        painter.setPen(QPen(Theme::softLine, 1));
        painter.setBrush(Qt::NoBrush);
        font.setLetterSpacing(QFont::AbsoluteSpacing, 0.8);
        break;
    case Kind::Progress:
        painter.setPen(QPen(Qt::white, 1));
        painter.setBrush(QColor(255, 255, 255, 178));
        font.setLetterSpacing(QFont::AbsoluteSpacing, 0.8);
        textLeft = 16 + 12 + 10;
        break;
    case Kind::Warning:
        painter.setPen(QPen(Theme::errorBorder, 1));
        painter.setBrush(Theme::errorBg);
        font = Theme::sans(12);
        textLeft = 16 + 14 + 10;
        break;
    case Kind::Info:
        painter.setPen(QPen(Qt::white, 1));
        painter.setBrush(QColor(255, 255, 255, 178));
        font = Theme::sans(12);
        break;
    }
    const qreal radius = qMin<qreal>(area.height() / 2, 17);
    painter.drawRoundedRect(area, radius, radius);
    if (m_kind == Kind::Warning)
    {
        painter.setPen(Qt::NoPen);
        painter.setBrush(Theme::error);
        const QRectF mark(16, qMin(height() / 2.0, 17.0) - 7, 14, 14);
        painter.drawEllipse(mark);
        painter.setPen(Qt::white);
        painter.setFont(Theme::sans(10, QFont::DemiBold));
        painter.drawText(mark, Qt::AlignCenter, QStringLiteral("!"));
    }
    painter.setFont(font);
    painter.setPen(m_kind == Kind::Warning ? Theme::errorText : (m_kind == Kind::Info ? Theme::ink : Theme::muted));
    if (m_kind == Kind::Warning)
    {
        painter.drawText(QRectF(textLeft, 8, width() - textLeft - 16, height() - 16),
                         Qt::AlignVCenter | Qt::AlignLeft | Qt::TextWordWrap, m_text);
        return;
    }
    const QRectF textArea(textLeft, 0, width() - textLeft - 16, height());
    painter.drawText(textArea, Qt::AlignVCenter | Qt::AlignLeft,
                     QFontMetrics(font).elidedText(m_text, Qt::ElideRight, static_cast<int>(textArea.width())));
}
