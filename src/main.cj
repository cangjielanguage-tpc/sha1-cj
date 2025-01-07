/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2024-2024. All rights reserved.
 */
 
package sha1

main():Int64{
    let sha1 = Sha1()
    sha1.update("hello")
    println("hex = ${sha1.hex()}")
    println("arrayBuffer = ${sha1.arrayBuffer()}")
    println("digest = ${sha1.digest()}")
    println("array = ${sha1.array()}")
    println("toString = ${sha1.toString()}")
    return 0
} 