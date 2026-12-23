@file:OptIn(ExperimentalUnsignedTypes::class)

package org.elysiumx2.browser.vault

/** NIST MD6-128: d = 128, r = 72, L = 64. */
object Md6 {
    private val Q = ulongArrayOf(
        0x7311c2812425cfa0uL, 0x6432286434aac8e7uL, 0xb60450e9ef68b7c1uL, 0xe8fb23908d9f06f1uL,
        0xdd2e76cba691e5bfuL, 0x0cd0d63b2c30bc41uL, 0x1f8ccf6823058f8auL, 0x54e5ed5b88e3775duL,
        0x4ad12aae0a6d6031uL, 0x3e7f16bb88222e0duL, 0x8af8671d3fb50c2cuL, 0x995ad1178bd25c31uL,
        0xc878c1dd04c4b633uL, 0x3b72066c7a1552acuL, 0x0d6f3522631effcbuL,
    )
    private val RS = intArrayOf(10, 5, 13, 10, 11, 12, 2, 7, 14, 15, 7, 13, 11, 7, 6, 12)
    private val LS = intArrayOf(11, 24, 9, 16, 15, 9, 27, 15, 6, 2, 29, 8, 15, 5, 31, 9)

    fun hash128(data: ByteArray): ByteArray {
        val state = State()
        state.append(data)
        return state.finish()
    }

    fun hash128Hex(data: ByteArray): String = hash128(data).joinToString("") { "%02x".format(it) }

    private fun compress(block: ULongArray, ell: Int, index: Int, z: Int, pad: Int): ULongArray {
        val a = ULongArray(72 * 16 + 89)
        for (j in 0 until 15) a[j] = Q[j]
        a[23] = (ell.toULong() shl 56) or index.toULong()
        a[24] = (72uL shl 48) or (64uL shl 40) or (z.toULong() shl 36) or (pad.toULong() shl 20) or 128uL
        for (j in 0 until 64) a[25 + j] = block[j]
        var s = 0x0123456789abcdefuL
        var i = 89
        var j = 0
        while (j < 72 * 16) {
            for (step in 0 until 16) {
                var x = s
                x = x xor a[i + step - 89]
                x = x xor a[i + step - 17]
                x = x xor (a[i + step - 18] and a[i + step - 21])
                x = x xor (a[i + step - 31] and a[i + step - 67])
                x = x xor (x shr RS[step])
                a[i + step] = x xor (x shl LS[step])
            }
            s = (s shl 1) xor (s shr 63) xor (s and 0x7311c2812425cfa0uL)
            i += 16
            j += 16
        }
        val out = ULongArray(16)
        val base = (72 - 1) * 16 + 89
        for (k in 0 until 16) out[k] = a[base + k]
        return out
    }

    private class State {
        val bits = IntArray(29)
        val index = IntArray(29)
        val blocks = Array(29) { ULongArray(64) }
        var top = 1
        var hash = ULongArray(16)

        fun append(data: ByteArray) {
            var offset = 0
            while (offset < data.size) {
                val room = 4096 - bits[1]
                val take = minOf(data.size - offset, room / 8)
                val start = bits[1] / 8
                for (i in 0 until take) {
                    val pos = start + i
                    val shift = 56 - (pos and 7) * 8
                    blocks[1][pos shr 3] = blocks[1][pos shr 3] or ((data[offset + i].toULong() and 0xffuL) shl shift)
                }
                offset += take
                bits[1] += take * 8
                if (bits[1] == 4096 && offset < data.size) process(1, false)
            }
        }

        fun process(ell: Int, final: Boolean) {
            if (!final) {
                if (bits[ell] < 4096) return
            } else if (ell == top) {
                if (ell == 65) {
                    if (bits[ell] == 1024 && index[ell] > 0) return
                } else if (ell > 1 && bits[ell] == 1024) {
                    return
                }
            }
            val z = if (final && ell == top) 1 else 0
            val pad = 4096 - bits[ell]
            val compressed = compress(blocks[ell], ell, index[ell], z, pad)
            bits[ell] = 0
            index[ell] += 1
            blocks[ell] = ULongArray(64)
            if (z == 1) {
                hash = compressed
                return
            }
            val next = minOf(ell + 1, 65)
            if (next == 65 && index[next] == 0 && bits[next] == 0) bits[next] = 1024
            val destWord = bits[next] / 64
            for (k in 0 until 16) blocks[next][destWord + k] = compressed[k]
            bits[next] += 1024
            if (next > top) top = next
            process(next, final)
        }

        fun finish(): ByteArray {
            var ell = 1
            if (top != 1) {
                while (ell <= top && bits[ell] == 0) ell++
            }
            process(ell, true)
            val raw = ByteArray(128)
            for (w in 0 until 16) {
                var word = hash[w]
                for (b in 7 downTo 0) {
                    raw[w * 8 + b] = (word and 0xffuL).toByte()
                    word = word shr 8
                }
            }
            return raw.copyOfRange(112, 128)
        }
    }
}
