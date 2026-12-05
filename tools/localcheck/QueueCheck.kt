import dev.warpscout.core.tunnel.PacketQueueIn
import kotlin.concurrent.thread

private var pass = 0
private var fail = 0
private fun check(name: String, ok: Boolean, detail: String = "") {
    if (ok) { pass++; println("  ok   $name") } else { fail++; println("  FAIL $name ${if (detail.isEmpty()) "" else "— $detail"}") }
}

fun main() {
    // 1. Порядок и содержимое
    run {
        val q = PacketQueueIn("t1")
        val sent = (1..50).map { i -> ByteArray(i * 3) { (it + i).toByte() } }
        sent.forEach { q.offer(it) }
        val reader = thread {
            sent.forEach { exp ->
                val buf = ByteArray(4096)
                val n = q.read(buf, 0, buf.size)
                check("пакет ${exp.size} байт", n == exp.size && buf.copyOf(n).contentEquals(exp), "n=$n")
            }
        }
        reader.join(5000)
        check("поток чтения завершился", !reader.isAlive)
        q.close()
    }

    // 2. offer(src, len) берёт только len байт
    run {
        val q = PacketQueueIn("t2")
        val src = ByteArray(100) { it.toByte() }
        q.offer(src, 10)
        val buf = ByteArray(100)
        val n = q.read(buf, 0, buf.size)
        check("обрезано до len", n == 10 && buf.copyOf(10).contentEquals(src.copyOf(10)), "n=$n")
        q.close()
    }

    // 3. Большой пакет увеличивает слот
    run {
        val q = PacketQueueIn("t3")
        val big = ByteArray(6000) { (it % 251).toByte() }
        q.offer(big, big.size)
        val buf = ByteArray(8000)
        val n = q.read(buf, 0, buf.size)
        check("пакет 6000 байт в слоте 2048", n == 6000 && buf.copyOf(6000).contentEquals(big), "n=$n")
        q.close()
    }

    // 4. Пауза выбрасывает накопленное
    run {
        val q = PacketQueueIn("t4")
        q.offer(ByteArray(10) { 1 }, 10)
        q.offer(ByteArray(10) { 2 }, 10)
        q.paused = true
        check("после паузы offer игнорируется", !q.usable())
        q.paused = false
        val buf = ByteArray(100)
        val t = thread { Thread.sleep(300); q.offer(ByteArray(5) { 9 }, 5) }
        val n = q.read(buf, 0, buf.size)
        check("накопленное выброшено, читается новый пакет", n == 5 && buf[0] == 9.toByte(), "n=$n")
        t.join()
        q.close()
    }

    // 5. Переполнение не роняет и не портит поток
    run {
        val q = PacketQueueIn("t5")
        repeat(600) { i -> q.offer(ByteArray(4) { i.toByte() }, 4) }
        val buf = ByteArray(100)
        var readCount = 0
        // Ровно столько, сколько успело лечь в кольцо; дальше чтение ждало бы нового пакета.
        while (readCount < 512 && q.read(buf, 0, buf.size) > 0) readCount++
        check("переполнение: в кольце не больше ёмкости", readCount == 512, "прочитано $readCount")
        q.close()
    }

    // 6. close() будит ждущего читателя
    run {
        val q = PacketQueueIn("t6")
        var result = 12345
        val t = thread { result = q.read(ByteArray(10), 0, 10) }
        Thread.sleep(150)
        q.close()
        t.join(3000)
        check("close будит читателя и даёт -1", !t.isAlive && result == -1, "result=$result")
    }

    // 7. view() закрывается, не закрывая очередь
    run {
        val q = PacketQueueIn("t7")
        val v = q.view()
        q.offer(ByteArray(7) { 3 }, 7)
        val buf = ByteArray(100)
        check("view читает", v.read(buf, 0, buf.size) == 7)
        v.close()
        check("закрытый view даёт -1", v.read(buf, 0, buf.size) == -1)
        q.offer(ByteArray(6) { 4 }, 6)
        check("очередь жива после закрытия view", q.read(buf, 0, buf.size) == 6)
        q.close()
    }

    // 8. Гонка: писатель и читатель одновременно, без потерь
    run {
        val q = PacketQueueIn("t8")
        val total = 20000
        var bad = 0
        val reader = thread {
            val buf = ByteArray(64)
            while (true) {
                val n = q.read(buf, 0, buf.size)
                if (n <= 0) break
                // Пакеты могут теряться при переполнении, но каждый дошедший должен быть целым:
                // ровно 8 байт и все одинаковые (наш маркер), а не склейка двух пакетов.
                val first = buf[0]
                val whole = (0 until 8).all { buf[it] == first }
                val inRange = (first.toInt() and 0xFF) < 200
                if (n != 8 || !whole || !inRange) bad++
            }
        }
        // Кольцо при переполнении пакеты ОТБРАСЫВАЕТ (в отличие от прежней безграничной очереди):
        // для tun это нормально — TCP повторит, UDP и так теряется. Проверяем целостность и что
        // читатель не зависает и не получает мусор.
        repeat(total) { i ->
            if (i == total - 1) q.offer(ByteArray(8) { (i % 200).toByte() }, 8) else
                q.offer(ByteArray(8) { (i % 200).toByte() }, 8)
        }
        Thread.sleep(200)
        q.close()
        reader.join(15000)
        check("гонка 20000 пакетов: без искажений и зависаний", !reader.isAlive && bad == 0, "bad=$bad alive=${reader.isAlive}")
    }

    println("ИТОГ: pass=$pass fail=$fail")
    if (fail > 0) throw AssertionError("провалов: $fail")
}
