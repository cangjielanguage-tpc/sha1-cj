# SHA-1 API

## 构造函数

```
/**
 * 创建一个新的SHA-1哈希计算实例
 * 初始化内部状态，准备接收输入数据
 * 
 * @return 返回一个新的Sha1实例
 */
func init(): Sha1
```

## 更新方法

```
/**
 * 更新要计算哈希值的输入数据
 * 可以多次调用此方法来分批处理大量数据
 * 
 * @param message 要添加到哈希计算的字符串数据
 * @return 返回this实例以支持链式调用
 * @throws IllegalStateException 如果已经调用过finalizeHash()
 */
func update(message: String): Sha1
```

## 获取哈希值方法

```
/**
 * 获取十六进制格式的哈希值
 * 会自动调用finalizeHash()完成哈希计算
 * 
 * @return 40个字符的十六进制字符串，表示160位的SHA-1哈希值
 */
func hex(): String
```

```
/**
 * 获取ArrayBuffer格式的哈希值
 * 会自动调用finalizeHash()完成哈希计算
 * 
 * @return 包含20字节哈希值的ArrayBuffer
 */
func arrayBuffer(): Array<Byte>
```

```
/**
 * 获取字节数组格式的哈希值
 * 会自动调用finalizeHash()完成哈希计算
 * 
 * @return 包含20字节哈希值的字节数组
 */
func digest(): Array<Byte>
```

```
/**
 * 获取字节数组格式的哈希值
 * 这是digest()方法的别名
 * 会自动调用finalizeHash()完成哈希计算
 * 
 * @return 包含20字节哈希值的字节数组
 */
func array(): Array<Byte>
```

```
/**
 * 返回十六进制格式的哈希值字符串
 * 这是hex()方法的别名
 * 会自动调用finalizeHash()完成哈希计算
 * 
 * @return 40个字符的十六进制字符串
 */
func toString(): String
```

## 内部方法

```
/**
 * 完成哈希计算
 * 处理所有剩余数据并计算最终的哈希值
 * 此方法在所有获取哈希值的方法中会自动调用
 * 
 * @throws IllegalStateException 如果重复调用此方法
 */
func finalizeHash(): Unit
```
