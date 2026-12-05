#include "gui/widgets.h"
#include "gui/theme.h"
#include <QKeyEvent>
#include <QMouseEvent>
#include <QPainter>
#include <QTextOption>

namespace {
    constexpr int kSegmentHeight = 36;
    constexpr int kSegmentPadding = 4;
    constexpr int kSegmentGap = 2;
}

// ---- SegmentedControl -------------------------------------------------------------------

SegmentedControl::SegmentedControl(const QStringList &labels, const QList<int> &widths, QWidget *parent)
    : QWidget(parent), m_labels(labels), m_widths(widths)
{
    int total = 2 * kSegmentPadding;
    for (int i = 0; i < widths.size(); ++i)
    {
        total += widths.at(i) + (i > 0 ? kSegmentGap : 0);
    }
    setFixedSize(total, kSegmentHeight + 2 * kSegmentPadding);
    setCursor(Qt::PointingHandCursor);
    setFocusPolicy(Qt::TabFocus);
    m_indicator = segment(0);
    m_animation.setDuration(450);
    m_animation.setEasingCurve(QEasingCurve::InOutCubic);
    connect(&m_animation, &QVariantAnimation::valueChanged, this, [this](const QVariant &value) {
        m_indicator = value.toRectF();
        update();
    });
}

QRectF SegmentedControl::segment(int index) const
{
    qreal x = kSegmentPadding;
    for (int i = 0; i < index; ++i)
    {
        x += m_widths.at(i) + kSegmentGap;
    }
    return QRectF(x, kSegmentPadding, m_widths.at(index), kSegmentHeight);
}

void SegmentedControl::setCurrent(int index, bool animate)
{
    if (index == m_current || index < 0 || index >= m_labels.size())
    {
        return;
    }
    m_current = index;
    m_animation.stop();
    if (animate)
    {
        m_animation.setStartValue(m_indicator);
        m_animation.setEndValue(segment(index));
        m_animation.start();
    }
    else
    {
        m_indicator = segment(index);
        update();
    }
    emit changed(index);
}

void SegmentedControl::paintEvent(QPaintEvent *)
{
    QPainter painter(this);
    painter.setRenderHint(QPainter::Antialiasing);
    painter.setPen(QPen(QColor(0xd9, 0xd9, 0xdd), 1));
    painter.setBrush(Qt::NoBrush);
    painter.drawRoundedRect(QRectF(rect()).adjusted(0.5, 0.5, -0.5, -0.5), 24, 24);

    painter.setPen(Qt::NoPen);
    painter.setBrush(Theme::ink);
    painter.drawRoundedRect(m_indicator, kSegmentHeight / 2.0, kSegmentHeight / 2.0);

    painter.setFont(Theme::sans(13, QFont::Medium));
    for (int i = 0; i < m_labels.size(); ++i)
    {
        const QRectF area = segment(i);
        // White text where the slider is underneath.
        const bool covered = area.intersected(m_indicator).width() > area.width() / 2;
        painter.setPen(covered ? QColor(Qt::white) : Theme::ink);
        painter.drawText(area, Qt::AlignCenter, m_labels.at(i));
    }
    if (hasFocus())
    {
        painter.setPen(QPen(Theme::muted, 1, Qt::DotLine));
        painter.setBrush(Qt::NoBrush);
        painter.drawRoundedRect(QRectF(rect()).adjusted(2, 2, -2, -2), 22, 22);
    }
}

void SegmentedControl::mouseReleaseEvent(QMouseEvent *event)
{
    for (int i = 0; i < m_labels.size(); ++i)
    {
        if (segment(i).contains(event->position()))
        {
            setCurrent(i);
            return;
        }
    }
}

void SegmentedControl::keyPressEvent(QKeyEvent *event)
{
    if (event->key() == Qt::Key_Left)
    {
        setCurrent(qMax(0, m_current - 1));
    }
    else if (event->key() == Qt::Key_Right)
    {
        setCurrent(qMin(m_labels.size() - 1, m_current + 1));
    }
    else
    {
        QWidget::keyPressEvent(event);
    }
}

// ---- PillLineEdit -----------------------------------------------------------------------

PillLineEdit::PillLineEdit(const QString &placeholder, bool monospace, QWidget *parent)
    : QLineEdit(parent), m_mono(monospace)
{
    setPlaceholderText(placeholder);
    setFixedHeight(52);
    setFont(monospace ? Theme::mono(13) : Theme::sans(14));
    applyStyle();
}

void PillLineEdit::setError(bool error)
{
    if (m_error != error)
    {
        m_error = error;
        applyStyle();
    }
}

void PillLineEdit::applyStyle()
{
    setStyleSheet(QStringLiteral(
        "QLineEdit { border: 1px solid %1; border-radius: 26px; padding: 0 22px; background: #ffffff;"
        " color: #0b0b0b; selection-background-color: #0b0b0b; selection-color: #ffffff; }"
        "QLineEdit:focus { border: 1.5px solid %2; }"
        "QLineEdit:disabled { color: #55555a; background: #fafafa; }")
                      .arg(m_error ? "#b3261e" : "#e3e3e6", m_error ? "#b3261e" : "#0b0b0b"));
    QPalette palette = this->palette();
    palette.setColor(QPalette::PlaceholderText, Theme::muted);
    setPalette(palette);
}

// ---- PillButton -------------------------------------------------------------------------

PillButton::PillButton(const QString &text, QWidget *parent) : QWidget(parent), m_text(text)
{
    setFixedHeight(52);
    setCursor(Qt::PointingHandCursor);
    setFocusPolicy(Qt::StrongFocus);
    m_fader = new HoverFader(this);
    m_spin.setInterval(16);
    connect(&m_spin, &QTimer::timeout, this, [this]() {
        m_angle = (m_angle + 8) % 360;
        update();
    });
}

QSize PillButton::sizeHint() const
{
    return QSize(QFontMetrics(Theme::sans(14, QFont::Medium)).horizontalAdvance(m_text) + 52, 52);
}

void PillButton::setLoading(bool loading)
{
    m_loading = loading;
    loading ? m_spin.start() : m_spin.stop();
    setCursor(loading ? Qt::BusyCursor : Qt::PointingHandCursor);
    update();
}

void PillButton::setAvailable(bool available)
{
    m_available = available;
    setCursor(available ? Qt::PointingHandCursor : Qt::ForbiddenCursor);
    update();
}

void PillButton::paintEvent(QPaintEvent *)
{
    QPainter painter(this);
    painter.setRenderHint(QPainter::Antialiasing);
    painter.setPen(Qt::NoPen);
    const qreal hover = m_available && !m_loading ? m_fader->hover() : 0;
    const qreal inset = (m_available ? m_fader->press() : 0) * 2;
    painter.setBrush(m_available ? HoverFader::mix(Theme::ink, QColor(0x33, 0x33, 0x37), hover) : QColor(0x9a, 0x9a, 0x9f));
    const QRectF pill = QRectF(rect()).adjusted(inset, inset, -inset, -inset);
    painter.drawRoundedRect(pill, pill.height() / 2.0, pill.height() / 2.0);

    const QFont font = Theme::sans(14, QFont::Medium);
    painter.setFont(font);
    const int textWidth = QFontMetrics(font).horizontalAdvance(m_text);
    const int spinner = m_loading ? 18 + 12 : 0;
    const qreal left = (width() - textWidth - spinner) / 2.0;
    if (m_loading)
    {
        const QRectF circle(left + 1, height() / 2.0 - 8, 16, 16);
        painter.setPen(QPen(QColor(255, 255, 255, 72), 2));
        painter.drawEllipse(circle);
        painter.setPen(QPen(Qt::white, 2, Qt::SolidLine, Qt::FlatCap));
        painter.drawArc(circle, (135 - m_angle) * 16, -90 * 16);
    }
    painter.setPen(Qt::white);
    painter.drawText(QRectF(left + spinner, 0, textWidth + 2, height()), Qt::AlignVCenter | Qt::AlignLeft, m_text);
    if (hasFocus())
    {
        painter.setPen(QPen(QColor(255, 255, 255, 160), 1, Qt::DotLine));
        painter.setBrush(Qt::NoBrush);
        painter.drawRoundedRect(QRectF(rect()).adjusted(3, 3, -3, -3), height() / 2.0 - 3, height() / 2.0 - 3);
    }
}

void PillButton::mouseReleaseEvent(QMouseEvent *event)
{
    if (m_available && !m_loading && event->button() == Qt::LeftButton && rect().contains(event->position().toPoint()))
    {
        emit clicked();
    }
}

void PillButton::keyPressEvent(QKeyEvent *event)
{
    if (m_available && !m_loading
        && (event->key() == Qt::Key_Return || event->key() == Qt::Key_Enter || event->key() == Qt::Key_Space))
    {
        emit clicked();
        return;
    }
    QWidget::keyPressEvent(event);
}

// ---- ErrorBanner ------------------------------------------------------------------------

ErrorBanner::ErrorBanner(QWidget *parent) : QWidget(parent)
{
    QSizePolicy policy(QSizePolicy::Preferred, QSizePolicy::Fixed);
    policy.setHeightForWidth(true);
    setSizePolicy(policy);
    hide();
}

void ErrorBanner::showMessage(const QString &text)
{
    m_text = text;
    setVisible(!text.isEmpty());
    updateGeometry();
    update();
}

QSize ErrorBanner::sizeHint() const
{
    return QSize(400, heightForWidth(400));
}

int ErrorBanner::heightForWidth(int width) const
{
    const QFontMetrics metrics(Theme::sans(13));
    const QRect bounds = metrics.boundingRect(QRect(0, 0, width - 18 - 18 - 28, 1000), Qt::TextWordWrap, m_text);
    return qMax(18, bounds.height()) + 28;
}

void ErrorBanner::paintEvent(QPaintEvent *)
{
    QPainter painter(this);
    painter.setRenderHint(QPainter::Antialiasing);
    painter.setPen(QPen(Theme::errorBorder, 1));
    painter.setBrush(Theme::errorBg);
    painter.drawRoundedRect(QRectF(rect()).adjusted(0.5, 0.5, -0.5, -0.5), 20, 20);

    painter.setPen(Qt::NoPen);
    painter.setBrush(Theme::error);
    painter.drawEllipse(QRectF(18, 15, 18, 18));
    painter.setPen(Qt::white);
    painter.setFont(Theme::sans(12, QFont::DemiBold));
    painter.drawText(QRectF(18, 15, 18, 18), Qt::AlignCenter, QStringLiteral("!"));

    painter.setPen(Theme::errorText);
    painter.setFont(Theme::sans(13));
    painter.drawText(QRectF(46, 14, width() - 46 - 18, height() - 28), Qt::TextWordWrap | Qt::AlignLeft | Qt::AlignVCenter,
                     m_text);
}
