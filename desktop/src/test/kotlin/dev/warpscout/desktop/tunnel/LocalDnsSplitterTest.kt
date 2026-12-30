package dev.warpscout.desktop.tunnel

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * Разделение зон в DNS-разделителе (1.10.79).
 *
 * Ошибка здесь стоит дорого: если российский домен уйдёт не туда, Яндекс снова покажет чужой регион,
 * а если «своим» станет зарубежный домен — получим медленный ответ с чужого сервера.
 */
class LocalDnsSplitterTest {

    private val splitter = LocalDnsSplitter(settings = listOf("1.1.1.1"))

    @Test
    fun `russian zones and their subdomains go to the russian server`() {
        assertTrue(splitter.isRussianZone("yandex.ru"))
        assertTrue(splitter.isRussianZone("mail.yandex.ru"))
        assertTrue(splitter.isRussianZone("YANDEX.RU"))
        assertTrue(splitter.isRussianZone("yandex.ru."))
        assertTrue(splitter.isRussianZone("static.vk.com"))
        assertTrue(splitter.isRussianZone("gosuslugi.ru"))
    }

    @Test
    fun `foreign lookalikes are not russian`() {
        assertFalse(splitter.isRussianZone("notyandex.ru"))
        assertFalse(splitter.isRussianZone("yandex.ru.com"))
        assertFalse(splitter.isRussianZone("google.com"))
        assertFalse(splitter.isRussianZone("yandex"))
        assertFalse(splitter.isRussianZone(""))
    }

    @Test
    fun `question name is parsed from a real DNS query`() {
        val query = buildQuery("mail.yandex.ru")
        assertEquals("mail.yandex.ru", splitter.questionName(query))
    }

    @Test
    fun `truncated query does not throw`() {
        val query = buildQuery("example.com").copyOfRange(0, 14)
        // Разбор может вернуть null или обрезанное имя, но падать не должен.
        splitter.questionName(query)
    }

    private fun buildQuery(name: String): ByteArray {
        val out = ArrayList<Byte>()
        // header: id=0x1234, flags=0x0100, qdcount=1
        out += listOf(0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00).map { it.toByte() }
        for (label in name.split('.')) {
            out += label.length.toByte()
            label.forEach { out += it.code.toByte() }
        }
        out += 0.toByte()
        out += listOf(0x00, 0x01, 0x00, 0x01).map { it.toByte() }
        return out.toByteArray()
    }
}
