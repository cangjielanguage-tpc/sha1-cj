// EXEC: cjc %import-path %L -l sha1 %f --test
// EXEC: ./main

import std.collection.*
import std.unittest.*
import std.unittest.testmacro.*
import sha1.*

@Test
public class sha1_test {
    @TestCase
    func testHex(): Unit {
        let sha1 = Sha1()
        sha1.update("hello")
        let hex = sha1.hex()
        @Assert(hex, "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d")
    }

    @TestCase
    func testArrayBuffer(): Unit {
        let sha1 = Sha1()
        sha1.update("hello")
        let buffer = sha1.arrayBuffer()
        let target: Array<UInt8> = [0xaa, 0xf4, 0xc6, 0x1d, 0xdc, 0xc5, 0xe8, 0xa2, 0xda, 0xbe, 0xde, 0x0f, 0x3b, 0x48, 0x2c, 0xd9, 0xae, 0xa9, 0x43, 0x4d]
        @Assert(buffer, target)
    }

    @TestCase
    func testDigest() {
        let sha1 = Sha1()
        sha1.update("hello")
        let digest = sha1.digest()
        let target: Array<UInt8> = [0xaa, 0xf4, 0xc6, 0x1d, 0xdc, 0xc5, 0xe8, 0xa2, 0xda, 0xbe, 0xde, 0x0f, 0x3b, 0x48, 0x2c, 0xd9, 0xae, 0xa9, 0x43, 0x4d]
        @Assert(digest, target)
    }

    @TestCase
    func testArray() {
        let sha1 = Sha1()
        sha1.update("hello")
        let arr = sha1.array()
        let target: Array<UInt8> = [0xaa, 0xf4, 0xc6, 0x1d, 0xdc, 0xc5, 0xe8, 0xa2, 0xda, 0xbe, 0xde, 0x0f, 0x3b, 0x48, 0x2c, 0xd9, 0xae, 0xa9, 0x43, 0x4d]
        @Assert(arr, target)
    }

    @TestCase
    func testToString() {
        let sha1 = Sha1()
        sha1.update("hello")
        let str = sha1.toString()
        @Assert(str, "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d")
    }

    @TestCase
    func testAllMethods() {
        let sha1 = Sha1()
        sha1.update("hello")
        @Assert(sha1.hex(), "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d")
        let target: Array<UInt8> = [0xaa, 0xf4, 0xc6, 0x1d, 0xdc, 0xc5, 0xe8, 0xa2, 0xda, 0xbe, 0xde, 0x0f, 0x3b, 0x48, 0x2c, 0xd9, 0xae, 0xa9, 0x43, 0x4d]
        @Assert(sha1.arrayBuffer(), target)
        @Assert(sha1.digest(), target)
        @Assert(sha1.array(), target)
        @Assert(sha1.toString(), "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d")
    }

}
