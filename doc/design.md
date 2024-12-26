# SHA-1 加密库设计文档

## 描述
SHA-1(Secure Hash Algorithm 1)是一种密码散列函数，可以从任意长度的输入数据生成一个160位(20字节)的散列值。本实现提供了标准的SHA-1算法，支持增量更新和多种输出格式。

## SHA-1 类设计 API

### 类描述
Sha1类提供了SHA-1哈希算法的完整实现。它支持通过update方法增量处理输入数据，并提供多种格式获取最终的哈希值，包括十六进制字符串、字节数组等。该实现遵循FIPS PUB 180-1标准。

### 类API
```cangjie
public class Sha1 {
    // 构造函数
    public init(): Sha1

    // 核心方法
    public func update(message: String): Sha1
    public func finalizeHash(): Unit

    // 获取哈希值的方法
    public func hex(): String
    public func arrayBuffer(): Array<Byte>
    public func digest(): Array<Byte>
    public func array(): Array<Byte>
    public func toString(): String
}
```

## 架构图

### 依赖关系
```
+----------------+
|     Sha1      |
+----------------+
| - blocks      |
| - h0...h4     |
| - state vars  |
+----------------+
| + update()    |
| + hex()       |
| + digest()    |
| # hash()      |
+----------------+
        |
        v
+----------------+
|  std.collection|
+----------------+
```

### 架构图设计描述
```cangjie
// SHA-1实现的核心架构包含以下几个部分：

1. 状态管理
   - 使用5个32位整数(h0-h4)保存哈希状态
   - blocks数组用于消息分块处理
   - 维护处理进度的状态变量

2. 数据处理流程
   - update(): 接收输入数据并更新内部状态
   - hash(): 核心哈希计算逻辑
   - finalizeHash(): 完成最终计算

3. 输出格式
   - 支持多种格式输出最终的哈希值
   - 包括hex、array、digest等方法
```

## 展示示例

```cangjie
// 基本使用示例
import sha1.Sha1

func main() {
    let sha = Sha1()
    sha.update("Hello, World!")
    println(sha.hex())  // 输出: 0a0a9f2a6772942557ab5355d76af442f8f65e01
}
```

```cangjie
// 增量更新示例
import sha1.Sha1

func main() {
    let sha = Sha1()
    sha.update("Hello, ")
       .update("World!")
    
    let hash = sha.digest()
    // hash是一个20字节的数组
}
```