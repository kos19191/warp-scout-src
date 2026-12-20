package dev.warpscout.core.lan

/**
 * Компактный чистый Kotlin-кодировщик QR-кодов по ISO/IEC 18004 (режим байтов UTF-8, уровень
 * коррекции ошибок M, версии 1–14, до 362 байт). Не требует ZXing и внешних библиотек.
 */
object QrCode {

    const val MIN_VERSION = 1
    const val MAX_VERSION = 14
    const val MAX_BYTES = 362

    // ISO/IEC 18004 Table 9, Error Correction Level M (форматный код 0b00), индекс = версия (1..14).
    internal val ECC_PER_BLOCK_M = intArrayOf(
        -1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24
    )
    internal val NUM_BLOCKS_M = intArrayOf(
        -1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9
    )

    private const val PENALTY_N1 = 3
    private const val PENALTY_N2 = 3
    private const val PENALTY_N3 = 40
    private const val PENALTY_N4 = 10

    data class Matrix(
        val version: Int,
        val size: Int,
        val mask: Int,
        val modules: BooleanArray,
    ) {
        fun get(x: Int, y: Int): Boolean = modules[y * size + x]

        /**
         * Рендерит матрицу в ASCII PBM (`P1`) с тихой зоной [quietZone] и масштабом [scale].
         * Удобно для независимой проверки сканерами (`zbarimg`) в CI.
         */
        fun toPbm(quietZone: Int = 4, scale: Int = 4): String {
            val total = (size + quietZone * 2) * scale
            val sb = StringBuilder(total * total * 2 + 32)
            sb.append("P1\n").append(total).append(' ').append(total).append('\n')
            for (py in 0 until total) {
                val my = py / scale - quietZone
                for (px in 0 until total) {
                    val mx = px / scale - quietZone
                    val dark = mx in 0 until size && my in 0 until size && get(mx, my)
                    sb.append(if (dark) '1' else '0')
                    if (px + 1 < total) sb.append(' ')
                }
                sb.append('\n')
            }
            return sb.toString()
        }

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is Matrix) return false
            return version == other.version && size == other.size && mask == other.mask && modules.contentEquals(other.modules)
        }

        override fun hashCode(): Int {
            var r = version
            r = 31 * r + size
            r = 31 * r + mask
            r = 31 * r + modules.contentHashCode()
            return r
        }
    }

    /** Кодирует UTF-8 текст в QR-код уровня M. Бросает [IllegalArgumentException], если строка > 362 байт. */
    fun encode(text: String): Matrix = encodeBytes(text.toByteArray(Charsets.UTF_8))

    fun encodeBytes(payload: ByteArray): Matrix {
        val version = chooseVersion(payload.size)
            ?: throw IllegalArgumentException("QR payload too long: ${payload.size} bytes (max $MAX_BYTES)")
        val dataCodewords = buildDataCodewords(payload, version)
        val allCodewords = addEccAndInterleave(dataCodewords, version)

        val size = version * 4 + 17
        val baseModules = BooleanArray(size * size)
        val isFunction = BooleanArray(size * size)
        drawFunctionPatterns(version, size, baseModules, isFunction)
        drawCodewords(size, baseModules, isFunction, allCodewords)

        var bestMask = 0
        var bestPenalty = Int.MAX_VALUE
        var bestModules = BooleanArray(size * size)
        val candidate = BooleanArray(size * size)
        for (mask in 0..7) {
            baseModules.copyInto(candidate)
            applyMask(size, candidate, isFunction, mask)
            drawFormatBits(size, candidate, isFunction, mask)
            val penalty = penaltyScore(size, candidate)
            if (penalty < bestPenalty) {
                bestPenalty = penalty
                bestMask = mask
                candidate.copyInto(bestModules)
            }
        }
        return Matrix(version = version, size = size, mask = bestMask, modules = bestModules)
    }

    internal fun chooseVersion(byteLen: Int): Int? {
        for (ver in MIN_VERSION..MAX_VERSION) {
            val capBits = numDataCodewords(ver) * 8
            val countBits = if (ver <= 9) 8 else 16
            if (4 + countBits + byteLen * 8 <= capBits) return ver
        }
        return null
    }

    internal fun numRawDataModules(ver: Int): Int {
        var result = (16 * ver + 128) * ver + 64
        if (ver >= 2) {
            val numAlign = ver / 7 + 2
            result -= (25 * numAlign - 10) * numAlign - 55
            if (ver >= 7) result -= 36
        }
        return result
    }

    internal fun numDataCodewords(ver: Int): Int =
        numRawDataModules(ver) / 8 - ECC_PER_BLOCK_M[ver] * NUM_BLOCKS_M[ver]

    internal fun alignmentPatternPositions(ver: Int): IntArray {
        if (ver == 1) return IntArray(0)
        val numAlign = ver / 7 + 2
        val step = ((ver * 8 + numAlign * 3 + 5) / (numAlign * 4 - 4)) * 2
        val result = IntArray(numAlign)
        result[0] = 6
        var pos = ver * 4 + 10
        for (i in numAlign - 1 downTo 1) {
            result[i] = pos
            pos -= step
        }
        return result
    }

    private fun buildDataCodewords(payload: ByteArray, ver: Int): ByteArray {
        val capBytes = numDataCodewords(ver)
        val capBits = capBytes * 8
        val bits = BitBuf(capBits)
        // Индикатор режима Byte: 0100.
        bits.append(0b0100, 4)
        // Длина в байтах: 8 бит для версий 1–9, 16 бит для 10–14.
        bits.append(payload.size, if (ver <= 9) 8 else 16)
        for (b in payload) bits.append(b.toInt() and 0xFF, 8)
        // Терминатор (до 4 нулевых бит) и выравнивание до границы байта.
        bits.append(0, minOf(4, capBits - bits.length))
        bits.append(0, (8 - bits.length % 8) % 8)
        // Заполнение чередующимися байтами 0xEC / 0x11.
        var pad = 0xEC
        while (bits.length < capBits) {
            bits.append(pad, 8)
            pad = pad xor (0xEC xor 0x11)
        }
        return bits.toByteArray()
    }

    private fun addEccAndInterleave(data: ByteArray, ver: Int): ByteArray {
        val rawCodewords = numRawDataModules(ver) / 8
        val numBlocks = NUM_BLOCKS_M[ver]
        val blockEccLen = ECC_PER_BLOCK_M[ver]
        val numShortBlocks = numBlocks - rawCodewords % numBlocks
        val shortBlockLen = rawCodewords / numBlocks
        val shortDataLen = shortBlockLen - blockEccLen

        val rsDiv = rsDivisor(blockEccLen)
        val dataBlocks = Array(numBlocks) { ByteArray(0) }
        val eccBlocks = Array(numBlocks) { ByteArray(0) }
        var offset = 0
        for (i in 0 until numBlocks) {
            val dLen = shortDataLen + if (i < numShortBlocks) 0 else 1
            val dat = data.copyOfRange(offset, offset + dLen)
            offset += dLen
            dataBlocks[i] = dat
            eccBlocks[i] = rsRemainder(dat, rsDiv)
        }

        val out = ByteArray(rawCodewords)
        var k = 0
        val maxDataLen = shortDataLen + 1
        for (i in 0 until maxDataLen) {
            for (j in 0 until numBlocks) {
                if (i < dataBlocks[j].size) out[k++] = dataBlocks[j][i]
            }
        }
        for (i in 0 until blockEccLen) {
            for (j in 0 until numBlocks) {
                out[k++] = eccBlocks[j][i]
            }
        }
        return out
    }

    internal fun drawFunctionPatterns(ver: Int, size: Int, modules: BooleanArray, isFunction: BooleanArray) {
        fun setFn(x: Int, y: Int, dark: Boolean) {
            val idx = y * size + x
            modules[idx] = dark
            isFunction[idx] = true
        }
        // Полосы синхронизации (timing patterns).
        for (i in 0 until size) {
            setFn(6, i, i % 2 == 0)
            setFn(i, 6, i % 2 == 0)
        }
        // Три поисковых узора (finder patterns) с белым разделителем 1 модуль.
        fun drawFinder(cx: Int, cy: Int) {
            for (dy in -4..4) {
                for (dx in -4..4) {
                    val xx = cx + dx
                    val yy = cy + dy
                    if (xx in 0 until size && yy in 0 until size) {
                        val dist = maxOf(kotlin.math.abs(dx), kotlin.math.abs(dy))
                        setFn(xx, yy, dist != 2 && dist != 4)
                    }
                }
            }
        }
        drawFinder(3, 3)
        drawFinder(size - 4, 3)
        drawFinder(3, size - 4)

        // Выравнивающие узоры (alignment patterns).
        val align = alignmentPatternPositions(ver)
        val n = align.size
        for (i in 0 until n) {
            for (j in 0 until n) {
                if ((i == 0 && j == 0) || (i == 0 && j == n - 1) || (i == n - 1 && j == 0)) continue
                val cx = align[i]
                val cy = align[j]
                for (dy in -2..2) {
                    for (dx in -2..2) {
                        val dist = maxOf(kotlin.math.abs(dx), kotlin.math.abs(dy))
                        setFn(cx + dx, cy + dy, dist != 1)
                    }
                }
            }
        }
        // Резервируем область форматной информации (перезапишется после выбора маски) и тёмный модуль.
        drawFormatBits(size, modules, isFunction, 0)
        // Информация о версии (для версий >= 7).
        if (ver >= 7) drawVersionBits(ver, size, modules, isFunction)
    }

    internal fun drawFormatBits(size: Int, modules: BooleanArray, isFunction: BooleanArray, mask: Int) {
        fun setFn(x: Int, y: Int, dark: Boolean) {
            val idx = y * size + x
            modules[idx] = dark
            isFunction[idx] = true
        }
        // EC level M = 0b00.
        val data = (0b00 shl 3) or mask
        var rem = data
        for (i in 0 until 10) rem = (rem shl 1) xor ((rem ushr 9) * 0x537)
        val bits = ((data shl 10) or rem) xor 0x5412

        for (i in 0..5) setFn(8, i, getBit(bits, i))
        setFn(8, 7, getBit(bits, 6))
        setFn(8, 8, getBit(bits, 7))
        setFn(7, 8, getBit(bits, 8))
        for (i in 9..14) setFn(14 - i, 8, getBit(bits, i))

        for (i in 0..7) setFn(size - 1 - i, 8, getBit(bits, i))
        for (i in 8..14) setFn(8, size - 15 + i, getBit(bits, i))
        setFn(8, size - 8, true) // Фиксированный тёмный модуль.
    }

    private fun drawVersionBits(ver: Int, size: Int, modules: BooleanArray, isFunction: BooleanArray) {
        var rem = ver
        for (i in 0 until 12) rem = (rem shl 1) xor ((rem ushr 11) * 0x1F25)
        val bits = (ver shl 12) or rem
        for (i in 0 until 18) {
            val dark = getBit(bits, i)
            val a = size - 11 + i % 3
            val b = i / 3
            modules[b * size + a] = dark
            isFunction[b * size + a] = true
            modules[a * size + b] = dark
            isFunction[a * size + b] = true
        }
    }

    private fun drawCodewords(size: Int, modules: BooleanArray, isFunction: BooleanArray, data: ByteArray) {
        var i = 0
        val totalBits = data.size * 8
        var right = size - 1
        while (right >= 1) {
            if (right == 6) right = 5
            for (vert in 0 until size) {
                val upward = ((right + 1) and 2) == 0
                val y = if (upward) size - 1 - vert else vert
                for (j in 0..1) {
                    val x = right - j
                    val idx = y * size + x
                    if (!isFunction[idx] && i < totalBits) {
                        modules[idx] = getBit(data[i ushr 3].toInt() and 0xFF, 7 - (i and 7))
                        i++
                    }
                }
            }
            right -= 2
        }
    }

    internal fun maskBit(mask: Int, x: Int, y: Int): Boolean = when (mask) {
        0 -> (x + y) % 2 == 0
        1 -> y % 2 == 0
        2 -> x % 3 == 0
        3 -> (x + y) % 3 == 0
        4 -> (x / 3 + y / 2) % 2 == 0
        5 -> x * y % 2 + x * y % 3 == 0
        6 -> (x * y % 2 + x * y % 3) % 2 == 0
        7 -> ((x + y) % 2 + x * y % 3) % 2 == 0
        else -> false
    }

    private fun applyMask(size: Int, modules: BooleanArray, isFunction: BooleanArray, mask: Int) {
        for (y in 0 until size) {
            val row = y * size
            for (x in 0 until size) {
                val idx = row + x
                if (!isFunction[idx] && maskBit(mask, x, y)) {
                    modules[idx] = !modules[idx]
                }
            }
        }
    }

    private fun penaltyScore(size: Int, modules: BooleanArray): Int {
        var result = 0
        val runHistory = IntArray(7)

        // N1 + N3 по строкам.
        for (y in 0 until size) {
            var runColor = false
            var runX = 0
            runHistory.fill(0)
            for (x in 0 until size) {
                val c = modules[y * size + x]
                if (c == runColor) {
                    runX++
                    if (runX == 5) result += PENALTY_N1 else if (runX > 5) result++
                } else {
                    finderPenaltyAddHistory(runX, runHistory, size)
                    if (!runColor) result += finderPenaltyCountPatterns(runHistory) * PENALTY_N3
                    runColor = c
                    runX = 1
                }
            }
            result += finderPenaltyTerminateAndCount(runColor, runX, runHistory, size) * PENALTY_N3
        }
        // N1 + N3 по столбцам.
        for (x in 0 until size) {
            var runColor = false
            var runY = 0
            runHistory.fill(0)
            for (y in 0 until size) {
                val c = modules[y * size + x]
                if (c == runColor) {
                    runY++
                    if (runY == 5) result += PENALTY_N1 else if (runY > 5) result++
                } else {
                    finderPenaltyAddHistory(runY, runHistory, size)
                    if (!runColor) result += finderPenaltyCountPatterns(runHistory) * PENALTY_N3
                    runColor = c
                    runY = 1
                }
            }
            result += finderPenaltyTerminateAndCount(runColor, runY, runHistory, size) * PENALTY_N3
        }
        // N2: блоки 2×2 одного цвета.
        for (y in 0 until size - 1) {
            val r0 = y * size
            val r1 = r0 + size
            for (x in 0 until size - 1) {
                val c = modules[r0 + x]
                if (c == modules[r0 + x + 1] && c == modules[r1 + x] && c == modules[r1 + x + 1]) {
                    result += PENALTY_N2
                }
            }
        }
        // N4: баланс тёмных и светлых модулей.
        var dark = 0
        for (m in modules) if (m) dark++
        val total = size * size
        val k = (kotlin.math.abs(dark * 20 - total * 10) + total - 1) / total - 1
        result += maxOf(0, k) * PENALTY_N4
        return result
    }

    private fun finderPenaltyAddHistory(runLen: Int, h: IntArray, size: Int) {
        var len = runLen
        if (h[0] == 0) len += size
        System.arraycopy(h, 0, h, 1, h.size - 1)
        h[0] = len
    }

    private fun finderPenaltyCountPatterns(h: IntArray): Int {
        val n = h[1]
        val core = n > 0 && h[2] == n && h[3] == n * 3 && h[4] == n && h[5] == n
        return (if (core && h[0] >= n * 4 && h[6] >= n) 1 else 0) +
            (if (core && h[6] >= n * 4 && h[0] >= n) 1 else 0)
    }

    private fun finderPenaltyTerminateAndCount(runColor: Boolean, runLen: Int, h: IntArray, size: Int): Int {
        var len = runLen
        if (runColor) {
            finderPenaltyAddHistory(len, h, size)
            len = 0
        }
        len += size
        finderPenaltyAddHistory(len, h, size)
        return finderPenaltyCountPatterns(h)
    }

    private fun rsDivisor(degree: Int): IntArray {
        val result = IntArray(degree)
        result[degree - 1] = 1
        var root = 1
        for (i in 0 until degree) {
            for (j in 0 until degree) {
                result[j] = rsMultiply(result[j], root)
                if (j + 1 < degree) result[j] = result[j] xor result[j + 1]
            }
            root = rsMultiply(root, 0x02)
        }
        return result
    }

    internal fun rsRemainder(data: ByteArray, divisor: IntArray): ByteArray {
        val result = IntArray(divisor.size)
        for (b in data) {
            val factor = (b.toInt() and 0xFF) xor result[0]
            System.arraycopy(result, 1, result, 0, result.size - 1)
            result[result.size - 1] = 0
            for (i in divisor.indices) {
                result[i] = result[i] xor rsMultiply(divisor[i], factor)
            }
        }
        return ByteArray(result.size) { result[it].toByte() }
    }

    internal fun rsMultiply(x: Int, y: Int): Int {
        var z = 0
        for (i in 7 downTo 0) {
            z = (z shl 1) xor ((z ushr 7) * 0x11D)
            z = z xor (((y ushr i) and 1) * x)
        }
        return z
    }

    private fun getBit(x: Int, i: Int): Boolean = ((x ushr i) and 1) != 0

    private class BitBuf(capacityBits: Int) {
        private val bytes = ByteArray((capacityBits + 7) / 8)
        var length: Int = 0
            private set

        fun append(value: Int, bitCount: Int) {
            for (i in bitCount - 1 downTo 0) {
                if (((value ushr i) and 1) != 0) {
                    val idx = length ushr 3
                    bytes[idx] = (bytes[idx].toInt() or (1 shl (7 - (length and 7)))).toByte()
                }
                length++
            }
        }

        fun toByteArray(): ByteArray = bytes
    }
}
