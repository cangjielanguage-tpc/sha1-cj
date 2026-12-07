<div align="center">
<h1>sha1-cj</h1>
</div>


<p align="center">
<img alt="" src="https://img.shields.io/badge/release-v1.0.0-brightgreen" style="display: inline-block;" />
<img alt="" src="https://img.shields.io/badge/build-pass-brightgreen" style="display: inline-block;" />
<img alt="" src="https://img.shields.io/badge/cjc-v1.2.0-brightgreen" style="display: inline-block;" />
<img alt="" src="https://img.shields.io/badge/cjcov-85.7%25-brightgreen" style="display: inline-block;" />
<img alt="" src="https://img.shields.io/badge/project-open-brightgreen" style="display: inline-block;" />
</p>

## <img title="" src="./doc/assets/readme-icon-introduction.png" alt="" style="display: inline-block;" width="50"> 介绍

sha1是一个用于计算SHA-1哈希值的组件。SHA-1是一种密码散列函数，可以生成一个160位(20字节)的散列值，通常以40个十六进制数表示。

**特性**：

- 🚀 支持字符串输入的SHA-1哈希计算

- 💪 支持增量更新，可以分多次输入数据

- 🌍 支持多种输出格式：十六进制字符串、字节数组、ArrayBuffer

## <img title="" src="./doc/assets/readme-icon-framework.png" alt="" style="display: inline-block;" width="50"> 架构

### 源码目录

```shell
.
├── src
│   └── sha1.cj
└── test
    └── LLT
        └── sha1_test.cj
```

### 接口说明

主要核心类和方法说明:

- `Sha1` - SHA-1哈希计算的主类
  - `update(message: String)` - 更新要计算哈希值的消息
  - `hex()` - 返回十六进制格式的哈希值
  - `arrayBuffer()` - 返回ArrayBuffer格式的哈希值
  - `digest()` - 返回字节数组格式的哈希值
  - `array()` - 返回字节数组格式的哈希值(digest的别名)

## <img title="" src="./doc/assets/readme-icon-compile.png" alt="" style="display: inline-block;" width="50"> 使用说明

### 编译

Linux/Windows编译:

```
cjpm build
```

### 功能示例

#### 计算字符串的SHA-1哈希值

```cangjie
import sha1.*

main() {
    let sha = Sha1()

    // 计算单个字符串的哈希值
    sha.update("Hello World!")
    let hash = sha.hex()
    println("SHA-1 hash: " + hash)
    // 输出: SHA-1 hash: 2ef7bde608ce5404e97d5f042f95f89f1c232871

    // 增量更新
    let sha2 = Sha1()
    sha2.update("Hello ")
    sha2.update("World!")
    let hash2 = sha2.hex()
    println("SHA-1 hash: " + hash2)
    // 输出相同的哈希值

    // 获取字节数组格式的哈希值
    let bytes = sha.digest()

    0
}
```

## 开源协议

本项目基于 [MIT LISENCE](https://gitcode.com/Cangjie-TPC/sha1-cj/blob/develop/LICENSE) ，请自由的享受和参与开源。

## <img title="" src="./doc/assets/readme-icon-contribute.png" alt="" style="display: inline-block;" width="50">参与贡献

欢迎给我们提交 PR，欢迎给我们提交 issue，欢迎参与任何形式的贡献。