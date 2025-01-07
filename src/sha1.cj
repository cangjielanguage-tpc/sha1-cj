/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2024-2024. All rights reserved.
 */
package sha1

import std.collection.*

/**
 * SHA-1哈希算法的实现类
 * 
 * 用于计算输入数据的SHA-1哈希值。支持增量更新和多种输出格式。
 * SHA-1生成160位(20字节)的散列值,通常表示为40个十六进制字符。
 */
public class Sha1 {
    private let EXTRA: Array<Int64> = [-2147483648, 8388608, 32768, 128]
    private let SHIFT: Array<Int64> = [24, 16, 8, 0]
    private let HEX_CHARS: Array<Rune> = "0123456789abcdef".toRuneArray()
    private let INPUT_ERROR: String = "input is invalid type"
    private let K1: Int64 = 1518500249
    private let K2: Int64 = 1859775393
    private let K3: Int64 = 1894007588
    private let K4: Int64 = 899497514
    private let HASH_SIZE: Int64 = 20
    private let MAX_32BIT: Int64 = 4294967295
    private let BLOCK_SIZE: Int64 = 64

    private var blocks: ArrayList<Int64>
    private var h0: Int64
    private var h1: Int64
    private var h2: Int64
    private var h3: Int64
    private var h4: Int64
    private var block: Int64
    private var start: Int64
    private var bytes: Int64
    private var hBytes: Int64
    private var finalized: Bool
    private var hashed: Bool
    private var first: Bool
    private var lastByteIndex: Int64

    /**
     * 创建一个新的SHA-1哈希计算实例
     * 
     * 初始化内部状态,准备接收输入数据
     */
    public init() {
        this.blocks = ArrayList<Int64>(128, {i => 0})
        this.h0 = 0x67452301 & 0xFFFFFFFF
        this.h1 = 0xEFCDAB89 & 0xFFFFFFFF
        this.h2 = 0x98BADCFE & 0xFFFFFFFF
        this.h3 = 0x10325476 & 0xFFFFFFFF
        this.h4 = 0xC3D2E1F0 & 0xFFFFFFFF
        this.block = 0
        this.start = 0
        this.bytes = 0
        this.hBytes = 0
        this.finalized = false
        this.hashed = false
        this.first = true
        this.lastByteIndex = 0
    }

    private func safeAdd(a: Int64, b: Int64): Int64 {
        // 使用位运算确保32位操作
        let lsw = (a & 0xFFFF) + (b & 0xFFFF)
        let msw = (a >> 16) + (b >> 16) + (lsw >> 16)
        return ((msw << 16) | (lsw & 0xFFFF)) & 0xFFFFFFFF
    }

    private func safeSubtract(a: Int64, b: Int64): Int64 {
        // 对于减法，我们可以复用 safeAdd，只是将第二个数取反
        return safeAdd(a, -b) & 0xFFFFFFFF
    }

    private func custom_add(value1: Int64, value2: Int64, value3: Int64, value4: Int64, value5: Int64): Int64 {
        let temp1 = safeAdd(value1, value2)
        let temp2 = safeAdd(temp1, value3)
        let temp3 = safeAdd(temp2, value4)
        let result = safeAdd(temp3, value5)
        return result
    }

    private func custom_subtract(value1: Int64, value2: Int64, value3: Int64, value4: Int64, value5: Int64): Int64 {
        let temp1 = safeAdd(value1, value2)
        let temp2 = safeAdd(temp1, value3)
        let temp3 = safeSubtract(temp2, value4)
        let result = safeAdd(temp3, value5)
        return result
    }

    private func unsignedRightShift(value: Int64, shift: Int64): Int64 {
        if (shift == 0) {
            return value
        }
        // 对于正数，普通右移等同于无符号右移
        if (value >= 0) {
            return value >> shift
        }
        // 对于负数，需要特殊处理
        // 先右移，然后加上最高位的补偿
        return (value >> shift) & (0x7FFFFFFF >> (shift - 1))
    }

    /**
     * 更新要计算哈希值的输入数据
     * 
     * 可以多次调用此方法来分批处理大量数据
     * 
     * @param message 要添加到哈希计算的字符串数据
     * @return 返回this实例以支持链式调用
     * @throws IllegalStateException 如果已经调用过finalizeHash()
     */
    public func update(message: String): Sha1 {
        if (this.finalized) {
            throw IllegalStateException("finalize already called")
        }

        let messageBytes = message.toArray()
        let length = messageBytes.size
        var index = 0

        while (index < length) {
            if (this.hashed) {
                this.hashed = false
                blocks[0] = this.block
                for (i in 1..17) {
                    blocks[i] = 0
                }
            }

            var i = this.start
            while (index < length && i < 64) {
                var code = Int64(messageBytes[index]);

                if (code < 0x80) {
                    blocks[i >> 2] |= code << SHIFT[i & 3]
                    i++;
                } else if (code < 0x800) {
                    blocks[i >> 2] |= (0xc0 | (code >> 6)) << SHIFT[i & 3]
                    i++;
                    blocks[i >> 2] |= (0x80 | (code & 0x3f)) << SHIFT[i & 3]
                    i++;
                } else if (code < 0xd800 || code >= 0xe000) {
                    blocks[i >> 2] |= (0xe0 | (code >> 12)) << SHIFT[i & 3]
                    i++;
                    blocks[i >> 2] |= (0x80 | ((code >> 6) & 0x3f)) << SHIFT[i & 3]
                    i++;
                    blocks[i >> 2] |= (0x80 | (code & 0x3f)) << SHIFT[i & 3]
                    i++;
                } else {
                    index++
                    code = (0x10000 + (((code & 0x3ff) << 10) | (Int64(messageBytes[index]) & 0x3ff)))
                    blocks[i >> 2] |= (0xf0 | (code >> 18)) << SHIFT[i & 3]
                    i++;
                    blocks[i >> 2] |= (0x80 | ((code >> 12) & 0x3f)) << SHIFT[i & 3]
                    i++;
                    blocks[i >> 2] |= (0x80 | ((code >> 6) & 0x3f)) << SHIFT[i & 3]
                    i++;
                    blocks[i >> 2] |= (0x80 | (code & 0x3f)) << SHIFT[i & 3]
                    i++;
                }
                index++;
            }

            this.lastByteIndex = i
            this.bytes += i - this.start
            if (i >= 64) {
                this.block = blocks[16]
                this.start = i - 64
                this.hash()
                this.hashed = true
            } else {
                this.start = i
            }
        }

        if (this.bytes > MAX_32BIT) {
            this.hBytes += this.bytes / (MAX_32BIT + 1)
            this.bytes = this.bytes % (MAX_32BIT + 1)
        }

        return this
    }

    /**
     * 完成哈希计算
     * 
     * 处理所有剩余数据并计算最终的哈希值。此方法在所有获取哈希值的方法中会自动调用。
     */
    public func finalizeHash() {
        if (this.finalized) {
            return
        }
        this.finalized = true
        let i = this.lastByteIndex
        blocks[16] = this.block
        blocks[(i >> 2) & 0x3F] |= EXTRA[i & 3]
        this.block = blocks[16]

        if (i >= 56) {
            if (!this.hashed) {
                this.hash()
            }
            blocks[0] = this.block
            for (i in 1..17) {
                blocks[i] = 0
            }
        }

        blocks[14] = Int64(this.hBytes << 3 | this.bytes >> 29)
        blocks[15] = this.bytes << 3
        this.hash()
    }

    private func hash() {
        var a = this.h0
        var b = this.h1
        var c = this.h2
        var d = this.h3
        var e = this.h4
        var f: Int64
        var j: Int64
        var t: Int64

        j = 16
        while (j < 80) {
            t = blocks[j - 3] ^ blocks[j - 8] ^ blocks[j - 14] ^ blocks[j - 16]
            blocks[j] = ((t << 1) | unsignedRightShift(t, 31)) & 0xFFFFFFFF
            j++
        }

        j = 0
        while (j < 20) {
            f = (b & c) | ((!b) & d)
            t = ((a << 5) | unsignedRightShift(a, 27)) & 0xFFFFFFFF
            e = custom_add(t, f, e, K1, blocks[j])
            b = (b << 30) | (unsignedRightShift(b, 2))
            f = (a & b) | ((!a) & c)
            t = ((e << 5) | unsignedRightShift(e, 27)) & 0xFFFFFFFF
            d = custom_add(t, f, d, K1, blocks[j + 1])
            a = (a << 30) | (a >> 2)
            f = (e & a) | ((!e) & b)
            t = ((d << 5) | unsignedRightShift(d, 27)) & 0xFFFFFFFF
            c = custom_add(t, f, c, K1, blocks[j + 2])
            e = (e << 30) | (e >> 2)
            f = (d & e) | ((!d) & a)
            t = ((c << 5) | unsignedRightShift(c, 27)) & 0xFFFFFFFF
            b = custom_add(t, f, b, K1, blocks[j + 3])
            d = (d << 30) | (d >> 2)
            f = (c & d) | ((!c) & e)
            t = ((b << 5) | unsignedRightShift(b, 27)) & 0xFFFFFFFF
            a = custom_add(t, f, a, K1, blocks[j + 4])
            c = (c << 30) | (c >> 2)
            j += 5
        }
        while (j < 40) {
            f = b ^ c ^ d
            t = ((a << 5) | unsignedRightShift(a, 27)) & 0xFFFFFFFF
            e = custom_add(t, f, e, K2, blocks[j])
            b = (b << 30) | (b >> 2)
            f = a ^ b ^ c
            t = ((e << 5) | unsignedRightShift(e, 27)) & 0xFFFFFFFF
            d = custom_add(t, f, d, K2, blocks[j + 1])
            a = (a << 30) | (a >> 2)
            f = e ^ a ^ b
            t = ((d << 5) | unsignedRightShift(d, 27)) & 0xFFFFFFFF
            c = custom_add(t, f, c, K2, blocks[j + 2])
            e = (e << 30) | (e >> 2)
            f = d ^ e ^ a
            t = ((c << 5) | unsignedRightShift(c, 27)) & 0xFFFFFFFF
            b = custom_add(t, f, b, K2, blocks[j + 3])
            d = (d << 30) | (d >> 2)
            f = c ^ d ^ e
            t = ((b << 5) | unsignedRightShift(b, 27)) & 0xFFFFFFFF
            a = custom_add(t, f, a, K2, blocks[j + 4])
            c = (c << 30) | (c >> 2)
            j += 5
        }
        while (j < 60) {
            f = (b & c) | (b & d) | (c & d)
            t = ((a << 5) | unsignedRightShift(a, 27)) & 0xFFFFFFFF
            e = custom_subtract(t, f, e, K3, blocks[j])
            b = (b << 30) | (b >> 2)
            f = (a & b) | (a & c) | (b & c)
            t = ((e << 5) | unsignedRightShift(e, 27)) & 0xFFFFFFFF
            d = custom_subtract(t, f, d, K3, blocks[j + 1])
            a = (a << 30) | (a >> 2)
            f = (e & a) | (e & b) | (a & b)
            t = ((d << 5) | unsignedRightShift(d, 27)) & 0xFFFFFFFF
            c = custom_subtract(t, f, c, K3, blocks[j + 2])
            e = (e << 30) | (e >> 2)
            f = (d & e) | (d & a) | (e & a)
            t = ((c << 5) | unsignedRightShift(c, 27)) & 0xFFFFFFFF
            b = custom_subtract(t, f, b, K3, blocks[j + 3])
            d = (d << 30) | (d >> 2)
            f = (c & d) | (c & e) | (d & e)
            t = ((b << 5) | unsignedRightShift(b, 27)) & 0xFFFFFFFF
            a = custom_subtract(t, f, a, K3, blocks[j + 4])
            c = (c << 30) | (c >> 2)
            j += 5
        }
        while (j < 80) {
            f = b ^ c ^ d
            t = ((a << 5) | unsignedRightShift(a, 27)) & 0xFFFFFFFF
            e = custom_subtract(t, f, e, K4, blocks[j])
            b = (b << 30) | (b >> 2)
            f = a ^ b ^ c
            t = ((e << 5) | unsignedRightShift(e, 27)) & 0xFFFFFFFF
            d = custom_subtract(t, f, d, K4, blocks[j + 1])
            a = (a << 30) | (a >> 2)
            f = e ^ a ^ b
            t = ((d << 5) | unsignedRightShift(d, 27)) & 0xFFFFFFFF
            c = custom_subtract(t, f, c, K4, blocks[j + 2])
            e = (e << 30) | (e >> 2)
            f = d ^ e ^ a
            t = ((c << 5) | unsignedRightShift(c, 27)) & 0xFFFFFFFF
            b = custom_subtract(t, f, b, K4, blocks[j + 3])
            d = (d << 30) | (d >> 2)
            f = c ^ d ^ e
            t = ((b << 5) | unsignedRightShift(b, 27)) & 0xFFFFFFFF
            a = custom_subtract(t, f, a, K4, blocks[j + 4])
            c = (c << 30) | (c >> 2)
            j += 5
        }

        this.h0 = (this.h0 + a) & 0xFFFFFFFF
        this.h1 = (this.h1 + b) & 0xFFFFFFFF
        this.h2 = (this.h2 + c) & 0xFFFFFFFF
        this.h3 = (this.h3 + d) & 0xFFFFFFFF
        this.h4 = (this.h4 + e) & 0xFFFFFFFF
    }

    /**
     * 获取十六进制格式的哈希值
     * 
     * @return 40个字符的十六进制字符串,表示160位的SHA-1哈希值
     */
    public func hex(): String {
        this.finalizeHash()

        var hexString = StringBuilder()
        let values = [h0, h1, h2, h3, h4]

        for (value in values) {
            var i = 28
            while (i >= 0) {
                hexString.append(HEX_CHARS[(value >> i) & 0x0F])
                i -= 4
            }
        }

        return hexString.toString()
    }

    /**
     * 获取ArrayBuffer格式的哈希值
     * 
     * @return 包含20字节哈希值的ArrayBuffer
     */
    public func arrayBuffer(): Array<Byte> {
        this.finalizeHash()
        let buffer = Array<Byte>(HASH_SIZE, {i => 0})
        var offset = 0

        // Convert Int64 to bytes
        for (value in [h0, h1, h2, h3, h4]) {
            buffer[offset] = UInt8((value >> 24) & 0xFF)
            buffer[offset + 1] = UInt8((value >> 16) & 0xFF)
            buffer[offset + 2] = UInt8((value >> 8) & 0xFF)
            buffer[offset + 3] = UInt8(value & 0xFF)
            offset += 4
        }

        return buffer
    }

    /**
     * 获取字节数组格式的哈希值
     * 
     * @return 包含20字节哈希值的字节数组
     */
    public func digest(): Array<Byte> {
        this.finalizeHash()

        return [UInt8((h0 >> 24) & 0xFF), UInt8((h0 >> 16) & 0xFF), UInt8((h0 >> 8) & 0xFF), UInt8(h0 & 0xFF),
            UInt8((h1 >> 24) & 0xFF), UInt8((h1 >> 16) & 0xFF), UInt8((h1 >> 8) & 0xFF), UInt8(h1 & 0xFF),
            UInt8((h2 >> 24) & 0xFF), UInt8((h2 >> 16) & 0xFF), UInt8((h2 >> 8) & 0xFF), UInt8(h2 & 0xFF),
            UInt8((h3 >> 24) & 0xFF), UInt8((h3 >> 16) & 0xFF), UInt8((h3 >> 8) & 0xFF), UInt8(h3 & 0xFF),
            UInt8((h4 >> 24) & 0xFF), UInt8((h4 >> 16) & 0xFF), UInt8((h4 >> 8) & 0xFF), UInt8(h4 & 0xFF)]
    }

    /**
     * 获取字节数组格式的哈希值
     * 
     * 这是digest()方法的别名
     * 
     * @return 包含20字节哈希值的字节数组
     */
    public func array(): Array<Byte> {
        return digest()
    }

    /**
     * 返回十六进制格式的哈希值字符串
     * 
     * 这是hex()方法的别名
     * 
     * @return 40个字符的十六进制字符串
     */
    public func toString(): String {
        return hex()
    }

}