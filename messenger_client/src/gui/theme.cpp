#include "gui/theme.h"
#include "app/i18n.h"
#include <QFontDatabase>
#include <QHash>
#include <QKeyEvent>
#include <QMouseEvent>
#include <QPainter>
#include <QRegularExpression>
#include <QtMath>

namespace {
    QString g_sans = QStringLiteral("Onest");
    QString g_mono = QStringLiteral("JetBrains Mono");

    // ---- SVG path parsing --------------------------------------------------------------

    class PathParser
    {
    public:
        explicit PathParser(const QString &d) : m_d(d) {}

        QPainterPath parse()
        {
            QChar command;
            while (skipSeparators(), m_pos < m_d.size())
            {
                if (m_d.at(m_pos).isLetter())
                {
                    command = m_d.at(m_pos++);
                }
                else if (command.isNull())
                {
                    break; // a number with no command - broken path
                }
                apply(command);
                // Extra coordinate pairs after M mean L (that's how SVG defines it).
                if (command == 'M') command = 'L';
                if (command == 'm') command = 'l';
                if (command == 'Z' || command == 'z') command = QChar();
            }
            return m_path;
        }

    private:
        void skipSeparators()
        {
            while (m_pos < m_d.size() && (m_d.at(m_pos).isSpace() || m_d.at(m_pos) == ','))
            {
                ++m_pos;
            }
        }

        qreal number()
        {
            skipSeparators();
            const int start = m_pos;
            if (m_pos < m_d.size() && (m_d.at(m_pos) == '-' || m_d.at(m_pos) == '+')) ++m_pos;
            bool dot = false;
            while (m_pos < m_d.size())
            {
                const QChar c = m_d.at(m_pos);
                if (c.isDigit()) { ++m_pos; continue; }
                if (c == '.' && !dot) { dot = true; ++m_pos; continue; }
                if ((c == 'e' || c == 'E') && m_pos + 1 < m_d.size())
                {
                    ++m_pos;
                    if (m_d.at(m_pos) == '-' || m_d.at(m_pos) == '+') ++m_pos;
                    continue;
                }
                break;
            }
            return m_d.mid(start, m_pos - start).toDouble();
        }

        // Reads "x y". C++ doesn't define the order function arguments are evaluated in, so
        // QPointF(number(), number()) could read y before x (GCC does!) - read them one by one.
        QPointF pair()
        {
            const qreal x = number();
            const qreal y = number();
            return QPointF(x, y);
        }

        // Arc flags can be glued to the next number ("0 1 0" / "010").
        bool flag()
        {
            skipSeparators();
            return m_pos < m_d.size() && m_d.at(m_pos++) == '1';
        }

        void apply(QChar command)
        {
            const bool rel = command.isLower();
            const QPointF base = rel ? m_current : QPointF();
            switch (command.toUpper().unicode())
            {
            case 'M':
            {
                const qreal x = number(), y = number();
                m_current = base + QPointF(x, y);
                m_start = m_current;
                m_path.moveTo(m_current);
                break;
            }
            case 'L':
            {
                const qreal x = number(), y = number();
                m_current = base + QPointF(x, y);
                m_path.lineTo(m_current);
                break;
            }
            case 'H':
            {
                const qreal x = number();
                m_current.setX(rel ? m_current.x() + x : x);
                m_path.lineTo(m_current);
                break;
            }
            case 'V':
            {
                const qreal y = number();
                m_current.setY(rel ? m_current.y() + y : y);
                m_path.lineTo(m_current);
                break;
            }
            case 'C':
            {
                const QPointF c1 = base + pair();
                const QPointF c2 = base + pair();
                const QPointF end = base + pair();
                m_path.cubicTo(c1, c2, end);
                m_lastControl = c2;
                m_current = end;
                return;
            }
            case 'S':
            {
                const QPointF c1 = m_hasCubic ? 2 * m_current - m_lastControl : m_current;
                const QPointF c2 = base + pair();
                const QPointF end = base + pair();
                m_path.cubicTo(c1, c2, end);
                m_lastControl = c2;
                m_current = end;
                m_hasCubic = true;
                return;
            }
            case 'Q':
            {
                const QPointF c = base + pair();
                const QPointF end = base + pair();
                m_path.quadTo(c, end);
                m_current = end;
                break;
            }
            case 'A':
            {
                const qreal rx = number(), ry = number(), rotation = number();
                const bool large = flag(), sweep = flag();
                const QPointF end = base + pair();
                arcTo(rx, ry, rotation, large, sweep, end);
                m_current = end;
                break;
            }
            case 'Z':
                m_path.closeSubpath();
                m_current = m_start;
                break;
            default:
                m_pos = m_d.size(); // unknown command - stop here
                break;
            }
            m_hasCubic = command.toUpper() == 'C';
        }

        // SVG arc (endpoint form) -> center form -> Bezier curves (SVG 1.1, appendix F.6).
        void arcTo(qreal rx, qreal ry, qreal rotationDeg, bool large, bool sweep, const QPointF &end)
        {
            const QPointF start = m_current;
            if (qFuzzyIsNull(rx) || qFuzzyIsNull(ry) || start == end)
            {
                m_path.lineTo(end);
                return;
            }
            rx = qAbs(rx);
            ry = qAbs(ry);
            const qreal phi = qDegreesToRadians(rotationDeg);
            const qreal cosPhi = qCos(phi), sinPhi = qSin(phi);
            const qreal dx = (start.x() - end.x()) / 2, dy = (start.y() - end.y()) / 2;
            const qreal x1 = cosPhi * dx + sinPhi * dy;
            const qreal y1 = -sinPhi * dx + cosPhi * dy;

            const qreal lambda = (x1 * x1) / (rx * rx) + (y1 * y1) / (ry * ry);
            if (lambda > 1)
            {
                rx *= qSqrt(lambda);
                ry *= qSqrt(lambda);
            }
            const qreal num = rx * rx * ry * ry - rx * rx * y1 * y1 - ry * ry * x1 * x1;
            const qreal den = rx * rx * y1 * y1 + ry * ry * x1 * x1;
            qreal coef = qSqrt(qMax<qreal>(0, num / den));
            if (large == sweep) coef = -coef;
            const qreal cx1 = coef * rx * y1 / ry;
            const qreal cy1 = -coef * ry * x1 / rx;
            const qreal cx = cosPhi * cx1 - sinPhi * cy1 + (start.x() + end.x()) / 2;
            const qreal cy = sinPhi * cx1 + cosPhi * cy1 + (start.y() + end.y()) / 2;

            auto angle = [](qreal ux, qreal uy, qreal vx, qreal vy) {
                const qreal a = qAtan2(ux * vy - uy * vx, ux * vx + uy * vy);
                return a;
            };
            const qreal theta1 = angle(1, 0, (x1 - cx1) / rx, (y1 - cy1) / ry);
            qreal delta = angle((x1 - cx1) / rx, (y1 - cy1) / ry, (-x1 - cx1) / rx, (-y1 - cy1) / ry);
            if (!sweep && delta > 0) delta -= 2 * M_PI;
            if (sweep && delta < 0) delta += 2 * M_PI;

            const int segments = qCeil(qAbs(delta) / (M_PI / 2));
            const qreal step = delta / segments;
            const qreal t = 4.0 / 3.0 * qTan(step / 4);
            qreal a = theta1;
            auto point = [&](qreal ang) {
                const qreal x = rx * qCos(ang), y = ry * qSin(ang);
                return QPointF(cosPhi * x - sinPhi * y + cx, sinPhi * x + cosPhi * y + cy);
            };
            auto derivative = [&](qreal ang) {
                const qreal x = -rx * qSin(ang), y = ry * qCos(ang);
                return QPointF(cosPhi * x - sinPhi * y, sinPhi * x + cosPhi * y);
            };
            for (int i = 0; i < segments; ++i)
            {
                const qreal b = a + step;
                const QPointF p1 = point(a), p2 = point(b);
                m_path.cubicTo(p1 + t * derivative(a), p2 - t * derivative(b), p2);
                a = b;
            }
        }

        QString m_d;
        int m_pos = 0;
        QPainterPath m_path;
        QPointF m_current;
        QPointF m_start;
        QPointF m_lastControl;
        bool m_hasCubic = false;
    };

    QString circle(qreal cx, qreal cy, qreal r)
    {
        return QStringLiteral("M%1 %2a%3 %3 0 1 0 %4 0a%3 %3 0 1 0 %5 0z")
            .arg(cx - r).arg(cy).arg(r).arg(2 * r).arg(-2 * r);
    }

    QString roundRect(qreal x, qreal y, qreal w, qreal h, qreal r)
    {
        return QStringLiteral("M%1 %2H%3a%5 %5 0 0 1 %5 %5V%4a%5 %5 0 0 1 -%5 %5H%6a%5 %5 0 0 1 -%5 -%5V%7a%5 %5 0 0 1 %5 -%5z")
            .arg(x + r).arg(y).arg(x + w - r).arg(y + h - r).arg(r).arg(x + r).arg(y + r);
    }

    struct IconSpec
    {
        QString d;
        qreal viewWidth = 24;
        qreal viewHeight = 24;
        bool filled = false;
    };

    const QHash<QString, IconSpec> &icons()
    {
        static const QHash<QString, IconSpec> table = {
            {"chat", {"M4 5h16v11H9l-5 4z"}},
            {"users", {circle(9, 9, 3.5) + "M2.5 20c.6-3.6 3.2-5.5 6.5-5.5s5.9 1.9 6.5 5.5"
                       "M16 5.5a3.5 3.5 0 0 1 0 7M18 14.8c1.8.6 3 2.3 3.5 5.2"}},
            {"folder", {"M3 6.5h6.5l2 2.5H21v10H3z"}},
            {"sliders", {"M4 7h10M18 7h2M4 17h2M10 17h10" + circle(16, 7, 2) + circle(8, 17, 2)}},
            {"plus", {"M12 5v14M5 12h14"}},
            {"search", {circle(11, 11, 6.5) + "M16 16l4 4"}},
            {"lock", {roundRect(5, 10.5, 14, 9.5, 2.5) + "M8 10.5V8a4 4 0 0 1 8 0v2.5"}},
            {"phone", {"M5 4h4l2 5-2.5 1.5a11 11 0 0 0 5 5L15 13l5 2v4a1 1 0 0 1-1 1A15 15 0 0 1 4 5a1 1 0 0 1 1-1z"}},
            {"video", {roundRect(3, 6.5, 12, 11, 2.5) + "M15 11l6-3.5v9L15 13z"}},
            {"clip", {"M20 11.5l-8 8a5 5 0 0 1-7-7l8.5-8.5a3.3 3.3 0 0 1 4.7 4.7L9.5 17.2a1.7 1.7 0 0 1-2.4-2.4L15 7"}},
            {"mic", {roundRect(9, 3, 6, 12, 3) + "M5.5 11.5a6.5 6.5 0 0 0 13 0M12 18v3"}},
            {"send", {"M12 19V5M6 11l6-6 6 6"}},
            {"check", {"M1 5.5l3 3L10 1.5", 12, 10}},
            {"check2", {"M1 5.5l3 3L10 1.5M7 7.5l1.5 1L15 1.5", 16, 10}},
            {"close", {"M6 6l12 12M18 6L6 18"}},
            {"key", {circle(8, 12, 4) + "M12 12h9M18 12v3M15 12v2"}},
            {"journal", {roundRect(5, 3.5, 14, 17, 2.5) + "M8.5 8h7M8.5 12h7M8.5 16h4"}},
            {"back", {"M15 5l-7 7 7 7"}},
            {"info", {circle(12, 12, 8.5) + "M12 11v5.5M12 7.6v.4"}},
            {"logo", {"M22 110V54a38 38 0 0 1 76 0v56zM42 110h36V54a18 18 0 0 0-36 0z" + circle(60, 86, 7),
                      120, 120, true}},
        };
        return table;
    }
}

void Theme::loadFonts()
{
    const int sansId = QFontDatabase::addApplicationFont(":/fonts/Onest.ttf");
    const int monoId = QFontDatabase::addApplicationFont(":/fonts/JetBrainsMono.ttf");
    if (sansId >= 0 && !QFontDatabase::applicationFontFamilies(sansId).isEmpty())
    {
        g_sans = QFontDatabase::applicationFontFamilies(sansId).first();
    }
    if (monoId >= 0 && !QFontDatabase::applicationFontFamilies(monoId).isEmpty())
    {
        g_mono = QFontDatabase::applicationFontFamilies(monoId).first();
    }
}

QFont Theme::sans(qreal pixelSize, int weight)
{
    QFont font(g_sans);
    font.setPixelSize(qRound(pixelSize));
    font.setWeight(static_cast<QFont::Weight>(weight));
    font.setHintingPreference(QFont::PreferNoHinting);
    return font;
}

QFont Theme::mono(qreal pixelSize, int weight)
{
    QFont font(g_mono);
    font.setStyleHint(QFont::Monospace);
    font.setPixelSize(qMax(1, qRound(pixelSize)));
    font.setWeight(static_cast<QFont::Weight>(weight));
    return font;
}

QPainterPath Theme::svgPath(const QString &d)
{
    return PathParser(d).parse();
}

void Theme::drawIcon(QPainter &painter, const QString &name, const QRectF &rect, const QColor &color, qreal strokeWidth)
{
    const auto it = icons().constFind(name);
    if (it == icons().constEnd())
    {
        return;
    }
    static QHash<QString, QPainterPath> cache;
    auto cached = cache.find(name);
    if (cached == cache.end())
    {
        cached = cache.insert(name, svgPath(it->d));
    }
    const qreal scale = qMin(rect.width() / it->viewWidth, rect.height() / it->viewHeight);

    painter.save();
    painter.setRenderHint(QPainter::Antialiasing);
    painter.translate(rect.center().x() - it->viewWidth * scale / 2, rect.center().y() - it->viewHeight * scale / 2);
    painter.scale(scale, scale);
    if (it->filled)
    {
        QPainterPath path = *cached;
        path.setFillRule(Qt::OddEvenFill);
        painter.setPen(Qt::NoPen);
        painter.setBrush(color);
        painter.drawPath(path);
    }
    else
    {
        QPen pen(color, strokeWidth);
        pen.setCapStyle(Qt::RoundCap);
        pen.setJoinStyle(Qt::RoundJoin);
        painter.setPen(pen);
        painter.setBrush(Qt::NoBrush);
        painter.drawPath(*cached);
    }
    painter.restore();
}

QString Theme::initials(const QString &username)
{
    const QStringList parts = username.split(QRegularExpression("[_.\\-]+"), Qt::SkipEmptyParts);
    if (parts.size() >= 2)
    {
        return (parts.at(0).left(1) + parts.at(1).left(1)).toUpper();
    }
    return username.left(2).toUpper();
}

void Theme::avatarColors(const QString &username, QColor *background, QColor *foreground)
{
    // The three combos from the mockup: black, light gray, gray.
    const uint index = qHash(username) % 3;
    static const QColor backgrounds[] = {ink, QColor(0xd9, 0xd9, 0xdd), faint};
    static const QColor foregrounds[] = {Qt::white, ink, ink};
    *background = backgrounds[index];
    *foreground = foregrounds[index];
}

// ---- Avatar ----------------------------------------------------------------------------

Avatar::Avatar(int size, QWidget *parent) : QWidget(parent)
{
    setFixedSize(size, size);
}

void Avatar::setName(const QString &username, const QString &label)
{
    m_text = label.isEmpty() ? Theme::initials(username) : label;
    Theme::avatarColors(username, &m_background, &m_foreground);
    update();
}

void Avatar::paintEvent(QPaintEvent *)
{
    QPainter painter(this);
    painter.setRenderHint(QPainter::Antialiasing);
    painter.setPen(Qt::NoPen);
    painter.setBrush(m_background);
    painter.drawEllipse(rect());
    painter.setPen(m_foreground);
    painter.setFont(Theme::sans(width() * 0.31, QFont::Medium));
    painter.drawText(rect(), Qt::AlignCenter, m_text);
}

// ---- IconWidget -------------------------------------------------------------------------

IconWidget::IconWidget(const QString &name, int size, const QColor &color, qreal stroke, QWidget *parent)
    : QWidget(parent), m_name(name), m_color(color), m_stroke(stroke)
{
    setFixedSize(size, size);
    setAttribute(Qt::WA_TransparentForMouseEvents);
}

void IconWidget::paintEvent(QPaintEvent *)
{
    QPainter painter(this);
    Theme::drawIcon(painter, m_name, rect(), m_color, m_stroke);
}

// ---- IconButton -------------------------------------------------------------------------

IconButton::IconButton(const QString &icon, int size, bool dark, QWidget *parent)
    : QWidget(parent), m_icon(icon), m_dark(dark)
{
    m_fader = new HoverFader(this);
    setFixedSize(size, size);
    setCursor(Qt::PointingHandCursor);
    setFocusPolicy(Qt::TabFocus);
}

void IconButton::paintEvent(QPaintEvent *)
{
    QPainter painter(this);
    painter.setRenderHint(QPainter::Antialiasing);
    if (m_inert)
    {
        painter.setOpacity(0.45);
    }
    // hover: the light button gets a dark rim, the dark one lightens a bit; press shrinks it a little
    const qreal hover = m_inert ? 0 : m_fader->hover();
    const qreal inset = 0.5 + (m_inert ? 0 : m_fader->press()) * width() * 0.04;
    const QRectF area = QRectF(rect()).adjusted(inset, inset, -inset, -inset);
    painter.setPen(m_dark ? Qt::NoPen
                          : QPen(HoverFader::mix(QColor(0xe0, 0xe0, 0xe3), Theme::ink, hover), 1));
    painter.setBrush(m_dark ? HoverFader::mix(Theme::ink, QColor(0x3a, 0x3a, 0x3e), hover)
                            : HoverFader::mix(QColor(Qt::white), QColor(0xf4, 0xf4, 0xf5), hover));
    painter.drawEllipse(area);
    if (hasFocus())
    {
        painter.setPen(QPen(Theme::muted, 1.5, Qt::DotLine));
        painter.setBrush(Qt::NoBrush);
        painter.drawEllipse(area.adjusted(2, 2, -2, -2));
    }
    const qreal iconSize = width() * 0.4;
    Theme::drawIcon(painter, m_icon,
                    QRectF(width() / 2.0 - iconSize / 2, height() / 2.0 - iconSize / 2, iconSize, iconSize),
                    m_dark ? QColor(Qt::white) : Theme::ink, 1.7);
}

void IconButton::mouseReleaseEvent(QMouseEvent *event)
{
    if (!m_inert && event->button() == Qt::LeftButton && rect().contains(event->position().toPoint()))
    {
        emit clicked();
    }
}

void IconButton::keyPressEvent(QKeyEvent *event)
{
    if (!m_inert && (event->key() == Qt::Key_Return || event->key() == Qt::Key_Enter || event->key() == Qt::Key_Space))
    {
        emit clicked();
        return;
    }
    QWidget::keyPressEvent(event);
}

// ---- HoverFader -------------------------------------------------------------------------

HoverFader::HoverFader(QWidget *widget) : QObject(widget), m_widget(widget)
{
    widget->setAttribute(Qt::WA_Hover);
    widget->installEventFilter(this);
    for (QVariantAnimation *animation : {&m_hoverAnimation, &m_pressAnimation})
    {
        animation->setEasingCurve(QEasingCurve::OutCubic);
    }
    connect(&m_hoverAnimation, &QVariantAnimation::valueChanged, this, [this](const QVariant &value) {
        m_hover = value.toReal();
        m_widget->update();
    });
    connect(&m_pressAnimation, &QVariantAnimation::valueChanged, this, [this](const QVariant &value) {
        m_press = value.toReal();
        m_widget->update();
    });
}

QColor HoverFader::mix(const QColor &from, const QColor &to, qreal t)
{
    t = qBound<qreal>(0, t, 1);
    return QColor::fromRgbF(from.redF() + (to.redF() - from.redF()) * t, from.greenF() + (to.greenF() - from.greenF()) * t,
                            from.blueF() + (to.blueF() - from.blueF()) * t,
                            from.alphaF() + (to.alphaF() - from.alphaF()) * t);
}

void HoverFader::animate(QVariantAnimation &animation, qreal &value, qreal target, int ms)
{
    animation.stop();
    animation.setStartValue(value);
    animation.setEndValue(target);
    animation.setDuration(static_cast<int>(ms * qAbs(target - value)) + 1);
    animation.start();
}

bool HoverFader::eventFilter(QObject *, QEvent *event)
{
    switch (event->type())
    {
    case QEvent::HoverEnter:
        animate(m_hoverAnimation, m_hover, 1, 160);
        break;
    case QEvent::HoverLeave:
        animate(m_hoverAnimation, m_hover, 0, 220);
        animate(m_pressAnimation, m_press, 0, 120);
        break;
    case QEvent::MouseButtonPress:
        animate(m_pressAnimation, m_press, 1, 90);
        break;
    case QEvent::MouseButtonRelease:
        animate(m_pressAnimation, m_press, 0, 160);
        break;
    default:
        break;
    }
    return false;
}

// ---- Spinner ----------------------------------------------------------------------------

Spinner::Spinner(int size, const QColor &track, const QColor &head, QWidget *parent)
    : QWidget(parent), m_track(track), m_head(head)
{
    setFixedSize(size, size);
    m_timer.setInterval(16);
    connect(&m_timer, &QTimer::timeout, this, [this]() {
        m_angle = (m_angle + 8) % 360; // ~0.8 s per turn, like in the mockup
        update();
    });
}

void Spinner::paintEvent(QPaintEvent *)
{
    QPainter painter(this);
    painter.setRenderHint(QPainter::Antialiasing);
    const qreal pen = 2;
    const QRectF area = QRectF(rect()).adjusted(pen / 2, pen / 2, -pen / 2, -pen / 2);
    painter.setPen(QPen(m_track, pen));
    painter.drawEllipse(area);
    painter.setPen(QPen(m_head, pen, Qt::SolidLine, Qt::FlatCap));
    painter.drawArc(area, (90 - m_angle) * 16 + 45 * 16, -90 * 16);
}

void Spinner::showEvent(QShowEvent *)
{
    m_timer.start();
}

void Spinner::hideEvent(QHideEvent *)
{
    m_timer.stop();
}

// ---- SoonTag ----------------------------------------------------------------------------

SoonTag::SoonTag(const QString &text, QWidget *parent) : QWidget(parent), m_text(text)
{
    setFixedSize(sizeHint());
    setToolTip(I18n::t("Цієї функції ще немає: її заплановано після MVP", "Not there yet: planned after the MVP"));
}

QSize SoonTag::sizeHint() const
{
    QFont font = Theme::mono(10);
    font.setLetterSpacing(QFont::AbsoluteSpacing, 0.6);
    return QSize(QFontMetrics(font).horizontalAdvance(m_text) + 26, 26);
}

void SoonTag::paintEvent(QPaintEvent *)
{
    QPainter painter(this);
    painter.setRenderHint(QPainter::Antialiasing);
    painter.setPen(QPen(Theme::faint, 1, Qt::DashLine));
    painter.setBrush(Qt::NoBrush);
    painter.drawRoundedRect(QRectF(rect()).adjusted(0.5, 0.5, -0.5, -0.5), 13, 13);
    QFont font = Theme::mono(10);
    font.setLetterSpacing(QFont::AbsoluteSpacing, 0.6);
    painter.setFont(font);
    painter.setPen(Theme::muted);
    painter.drawText(rect(), Qt::AlignCenter, m_text);
}

// ---- Panel ------------------------------------------------------------------------------

Panel::Panel(int radius, const QColor &fill, const QColor &border, QWidget *parent)
    : QWidget(parent), m_radius(radius), m_fill(fill), m_border(border)
{
}

void Panel::paintEvent(QPaintEvent *)
{
    QPainter painter(this);
    painter.setRenderHint(QPainter::Antialiasing);
    painter.setBrush(m_fill);
    if (m_border.alpha() > 0)
    {
        painter.setPen(QPen(m_border, 1, m_dashed ? Qt::DashLine : Qt::SolidLine));
    }
    else
    {
        painter.setPen(Qt::NoPen);
    }
    painter.drawRoundedRect(QRectF(rect()).adjusted(0.5, 0.5, -0.5, -0.5), m_radius, m_radius);
}

// ---- LinkLabel --------------------------------------------------------------------------

LinkLabel::LinkLabel(const QString &text, const QFont &font, const QColor &color, QWidget *parent)
    : QWidget(parent), m_text(text), m_font(font), m_color(color)
{
    m_font.setUnderline(true);
    setCursor(Qt::PointingHandCursor);
    setFocusPolicy(Qt::TabFocus);
    setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
}

void LinkLabel::setText(const QString &text)
{
    m_text = text;
    updateGeometry();
    update();
}

QSize LinkLabel::sizeHint() const
{
    const QFontMetrics metrics(m_font);
    return QSize(metrics.horizontalAdvance(m_text) + 2, metrics.height());
}

void LinkLabel::paintEvent(QPaintEvent *)
{
    QPainter painter(this);
    painter.setFont(m_font);
    painter.setPen(m_color);
    painter.drawText(rect(), Qt::AlignLeft | Qt::AlignVCenter, m_text);
    if (hasFocus())
    {
        painter.setPen(QPen(Theme::muted, 1, Qt::DotLine));
        painter.drawRect(rect().adjusted(0, 0, -1, -1));
    }
}

void LinkLabel::mouseReleaseEvent(QMouseEvent *event)
{
    if (event->button() == Qt::LeftButton && rect().contains(event->position().toPoint()))
    {
        emit clicked();
    }
}

void LinkLabel::keyPressEvent(QKeyEvent *event)
{
    if (event->key() == Qt::Key_Return || event->key() == Qt::Key_Enter || event->key() == Qt::Key_Space)
    {
        emit clicked();
        return;
    }
    QWidget::keyPressEvent(event);
}
