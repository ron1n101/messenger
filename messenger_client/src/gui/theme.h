#pragma once
#include <QColor>
#include <QFont>
#include <QPainterPath>
#include <QString>
#include <QTimer>
#include <QVariantAnimation>
#include <QWidget>

// Smooth hover / press for painted widgets: watches the widget's mouse events and eases two
// values from 0 to 1 and back (hover ~160 ms, press ~90 ms), repainting the widget on every step.
// The widget mixes its colors with hover() / press() in paintEvent.
class HoverFader : public QObject
{
public:
    explicit HoverFader(QWidget *widget);
    qreal hover() const { return m_hover; }
    qreal press() const { return m_press; }
    // Mix `from` -> `to` by t (0..1).
    static QColor mix(const QColor &from, const QColor &to, qreal t);

protected:
    bool eventFilter(QObject *watched, QEvent *event) override;

private:
    void animate(QVariantAnimation &animation, qreal &value, qreal target, int ms);

    QWidget *m_widget;
    qreal m_hover = 0;
    qreal m_press = 0;
    QVariantAnimation m_hoverAnimation;
    QVariantAnimation m_pressAnimation;
};

// Shared look of the windows (from the "Final design (MVP)" mockup): colors, fonts, icons, small widgets.
namespace Theme
{
    // Colors from the mockup.
    inline const QColor ink {0x0b, 0x0b, 0x0b};        // main text, buttons
    inline const QColor muted {0x55, 0x55, 0x5a};      // secondary text
    inline const QColor faint {0x8a, 0x8a, 0x90};      // dashed "To be soon…" borders
    inline const QColor line {0xe3, 0xe3, 0xe6};       // input borders
    inline const QColor softLine {0xd3, 0xd3, 0xd7};   // "TODAY" pill border
    inline const QColor error {0xb3, 0x26, 0x1e};      // errors
    inline const QColor errorBg {0xfb, 0xee, 0xed};
    inline const QColor errorBorder {0xf0, 0xc9, 0xc6};
    inline const QColor errorText {0x8c, 0x1d, 0x18};

    // Fonts from the resources (Onest for text, JetBrains Mono for mono labels). Call once.
    void loadFonts();
    QFont sans(qreal pixelSize, int weight = QFont::Normal);
    QFont mono(qreal pixelSize, int weight = QFont::Normal);

    // Builds a path from an SVG "d" attribute (M L H V C S Q A Z, absolute and relative).
    QPainterPath svgPath(const QString &d);

    // Draws a mockup icon by name; viewBox 24x24 (the logo is 120x120).
    // Names: chat, users, folder, sliders, plus, search, lock, phone, video, clip, mic, send,
    //        check, check2, close, key, logo, journal.
    void drawIcon(QPainter &painter, const QString &name, const QRectF &rect, const QColor &color,
                  qreal strokeWidth = 1.6);

    // Avatar initials and colors for a name (the same name always gets the same colors).
    QString initials(const QString &username);
    void avatarColors(const QString &username, QColor *background, QColor *foreground);
}

// Round avatar with initials.
class Avatar : public QWidget
{
public:
    Avatar(int size, QWidget *parent = nullptr);
    void setName(const QString &username, const QString &label = QString());
    void setColors(const QColor &background, const QColor &foreground)
    {
        m_background = background;
        m_foreground = foreground;
        update();
    }

protected:
    void paintEvent(QPaintEvent *) override;

private:
    QString m_text;
    QColor m_background;
    QColor m_foreground;
};

// A mockup icon as a widget.
class IconWidget : public QWidget
{
public:
    IconWidget(const QString &name, int size, const QColor &color, qreal stroke = 1.6, QWidget *parent = nullptr);
    void setColor(const QColor &color) { m_color = color; update(); }

protected:
    void paintEvent(QPaintEvent *) override;

private:
    QString m_name;
    QColor m_color;
    qreal m_stroke;
};

// Round icon button (new chat, calls, attachments...).
class IconButton : public QWidget
{
    Q_OBJECT
public:
    IconButton(const QString &icon, int size, bool dark, QWidget *parent = nullptr);
    void setInert(bool inert) { m_inert = inert; setCursor(inert ? Qt::ArrowCursor : Qt::PointingHandCursor); update(); }

signals:
    void clicked();

protected:
    void paintEvent(QPaintEvent *) override;
    void mouseReleaseEvent(QMouseEvent *event) override;
    void keyPressEvent(QKeyEvent *event) override;

private:
    QString m_icon;
    bool m_dark;
    bool m_inert = false;
    HoverFader *m_fader = nullptr;
};

// Spinning loading indicator.
class Spinner : public QWidget
{
public:
    Spinner(int size, const QColor &track, const QColor &head, QWidget *parent = nullptr);

protected:
    void paintEvent(QPaintEvent *) override;
    void showEvent(QShowEvent *) override;
    void hideEvent(QHideEvent *) override;

private:
    QColor m_track;
    QColor m_head;
    int m_angle = 0;
    QTimer m_timer;
};

// Dashed "To be soon…" tag - an honest "this isn't there yet".
class SoonTag : public QWidget
{
public:
    explicit SoonTag(const QString &text = QStringLiteral("To be soon…"), QWidget *parent = nullptr);
    QSize sizeHint() const override;

protected:
    void paintEvent(QPaintEvent *) override;

private:
    QString m_text;
};

// Rounded panel with a translucent fill and a border (the "glass" look).
class Panel : public QWidget
{
public:
    Panel(int radius, const QColor &fill, const QColor &border, QWidget *parent = nullptr);
    void setFill(const QColor &fill) { m_fill = fill; update(); }
    void setDashed(bool dashed) { m_dashed = dashed; update(); }

protected:
    void paintEvent(QPaintEvent *) override;

private:
    int m_radius;
    QColor m_fill;
    QColor m_border;
    bool m_dashed = false;
};

// Underlined text link.
class LinkLabel : public QWidget
{
    Q_OBJECT
public:
    LinkLabel(const QString &text, const QFont &font, const QColor &color, QWidget *parent = nullptr);
    void setText(const QString &text);
    QSize sizeHint() const override;

signals:
    void clicked();

protected:
    void paintEvent(QPaintEvent *) override;
    void mouseReleaseEvent(QMouseEvent *event) override;
    void keyPressEvent(QKeyEvent *event) override;

private:
    QString m_text;
    QFont m_font;
    QColor m_color;
};
