package dev.warpscout.desktop.engine

import java.awt.BorderLayout
import java.awt.Color
import java.awt.Dimension
import java.awt.Font
import java.awt.GridLayout
import java.awt.Toolkit
import java.awt.datatransfer.StringSelection
import javax.swing.BorderFactory
import javax.swing.JButton
import javax.swing.JFrame
import javax.swing.JLabel
import javax.swing.JPanel
import javax.swing.JScrollPane
import javax.swing.JTextArea
import javax.swing.SwingUtilities
import javax.swing.UIManager

/**
 * Аварийное окно (1.10.78, перенесено из Android-беты 1.10.52.9).
 *
 * Зачем отдельное окно, а не обычный интерфейс: когда Compose не смог построить содержимое, показать
 * «красиво» уже нечем — сломано ровно то, через что рассказывают о поломке. Поэтому здесь только
 * Swing-компоненты, которые есть в любом JRE: текст ошибки, кнопка «Скопировать», «Сохранить в файл»
 * и «Открыть журнал». Человек в любом случае может отправить причину, а не «оно не запускается».
 *
 * Это не «проглатывание» ошибки: она уже записана в `crashes.txt` через [CrashLog] и попадает в
 * журнал приложения при следующем запуске.
 */
object SafeMode {

    /**
     * Показать отчёт и не выходить: окно само закроется, когда пользователь его закроет.
     *
     * @param onContinue что сделать, если человек нажмёт «Продолжить» (null — кнопки нет)
     */
    fun show(report: String, title: String = "WilyScout — произошла ошибка", onContinue: (() -> Unit)? = null) {
        runCatching {
            SwingUtilities.invokeLater { build(report, title, onContinue) }
        }.onFailure {
            // Совсем крайний случай (нет дисплея, X11 не отвечает): хотя бы напечатать в консоль.
            System.err.println(report)
        }
    }

    private fun build(report: String, title: String, onContinue: (() -> Unit)?) {
        runCatching { UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName()) }

        val frame = JFrame(title)
        frame.defaultCloseOperation = JFrame.DISPOSE_ON_CLOSE
        frame.minimumSize = Dimension(560, 420)

        val root = JPanel(BorderLayout(0, 10)).apply {
            border = BorderFactory.createEmptyBorder(16, 16, 16, 16)
            background = Color(0x1E1F24)
        }

        root.add(
            JLabel("Приложение не смогло продолжить работу. Ниже — причина; её можно отправить одной кнопкой.").apply {
                foreground = Color(0xF2F3F7)
                font = font.deriveFont(Font.BOLD, 14f)
            },
            BorderLayout.NORTH
        )

        val area = JTextArea(report).apply {
            isEditable = false
            lineWrap = true
            wrapStyleWord = true
            font = Font(Font.MONOSPACED, Font.PLAIN, 12)
            background = Color(0x14151A)
            foreground = Color(0xE7E9EE)
            caretColor = Color(0xE7E9EE)
            border = BorderFactory.createEmptyBorder(10, 10, 10, 10)
        }
        root.add(JScrollPane(area).apply { border = BorderFactory.createLineBorder(Color(0x33353D)) }, BorderLayout.CENTER)

        val buttons = JPanel(GridLayout(1, 0, 8, 0)).apply { background = root.background }
        buttons.add(JButton("Скопировать").apply {
            addActionListener {
                runCatching { Toolkit.getDefaultToolkit().systemClipboard.setContents(StringSelection(report), null) }
                text = "Скопировано"
            }
        })
        buttons.add(JButton("Открыть журнал").apply {
            addActionListener {
                runCatching {
                    val root = dev.warpscout.desktop.storage.DesktopPaths.resolveDefault()
                    java.awt.Desktop.getDesktop().open(root.logsDir)
                }
            }
        })
        if (onContinue != null) {
            buttons.add(JButton("Продолжить").apply {
                addActionListener {
                    frame.dispose()
                    runCatching { onContinue() }
                }
            })
        }
        buttons.add(JButton("Закрыть").apply { addActionListener { frame.dispose() } })
        root.add(buttons, BorderLayout.SOUTH)

        // Заголовок по центру экрана: если окно «улетело» за край (сменился монитор), человек его
        // не найдёт, и снова получится «ничего не происходит».
        frame.contentPane.add(root)
        frame.pack()
        runCatching { frame.setLocationRelativeTo(null) }
        frame.isVisible = true
        frame.toFront()
        frame.requestFocus()
    }
}
