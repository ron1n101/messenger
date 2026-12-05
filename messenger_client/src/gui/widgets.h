#pragma once
#include <QLineEdit>
#include <QTimer>
#include <QVariantAnimation>
#include <QWidget>
class HoverFader;

// Small building blocks used both in the login window and in the chat.

// "Sign in / Sign up" switch with a black slider that glides between the options.
class SegmentedControl : public QWidget
{
    Q_OBJECT
public:
    SegmentedControl(const QStringList &labels, const QList<int> &widths, QWidget *parent = nullptr);
    int current() const { return m_current; }
    void setCurrent(int index, bool animate = true);

signals:
    void changed(int index);

protected:
    void paintEvent(QPaintEvent *) override;
    void mouseReleaseEvent(QMouseEvent *event) override;
    void keyPressEvent(QKeyEvent *event) override;

private:
    QRectF segment(int index) const;

    QStringList m_labels;
    QList<int> m_widths;
    int m_current = 0;
    QRectF m_indicator;
    QVariantAnimation m_animation;
};

// Input field from the mockup: 52px high, 26px radius, #e3e3e6 border (red on error).
class PillLineEdit : public QLineEdit
{
public:
    explicit PillLineEdit(const QString &placeholder, bool monospace = false, QWidget *parent = nullptr);
    void setError(bool error);

private:
    void applyStyle();

    bool m_error = false;
    bool m_mono;
};

// Black pill button; while loading it shows a spinner and a progress text.
class PillButton : public QWidget
{
    Q_OBJECT
public:
    explicit PillButton(const QString &text, QWidget *parent = nullptr);
    void setText(const QString &text) { m_text = text; update(); }
    void setLoading(bool loading);
    void setAvailable(bool available);
    QSize sizeHint() const override;

signals:
    void clicked();

protected:
    void paintEvent(QPaintEvent *) override;
    void mouseReleaseEvent(QMouseEvent *event) override;
    void keyPressEvent(QKeyEvent *event) override;

private:
    QString m_text;
    bool m_loading = false;
    bool m_available = true;
    int m_angle = 0;
    QTimer m_spin;
    HoverFader *m_fader = nullptr;
};

// Red error banner with a "!" badge.
class ErrorBanner : public QWidget
{
public:
    explicit ErrorBanner(QWidget *parent = nullptr);
    void showMessage(const QString &text);

protected:
    void paintEvent(QPaintEvent *) override;
    QSize sizeHint() const override;
    bool hasHeightForWidth() const override { return true; }
    int heightForWidth(int width) const override;

private:
    QString m_text;
};
