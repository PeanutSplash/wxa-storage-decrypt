# 微信小程序 Storage 解密器

> 跨平台离线解密微信小程序 `wx.setStorage` 数据；macOS 额外支持从运行中的微信进程捕获 cryptKey

每个小程序通过 `wx.setStorage` 写入本地的数据，被微信以加密 MMKV 的形式存储在
`<微信 radium>/users/<user_hash>/applet/local/<wxid>/usrmmkvstorage0/` 下。
多数情况下 cryptKey 可由 wxid 直接推导；无法推导时，macOS 可使用进阶方法从运行时进程捕获密钥。

默认会按当前系统扫描以下目录：

| 系统 | 默认 users 目录 |
|---|---|
| macOS | `~/Library/Containers/com.tencent.xinWeChat/Data/Documents/app_data/radium/users` |
| Windows | `%APPDATA%\Tencent\xwechat\radium\users` |
| Linux | `~/.xwechat/radium/users` |

| 能力 | 说明 |
|---|---|
| ⚡ **一条命令** | 执行 `make run`，优先尝试快速解密；macOS 无法解密时提示确认后再启用进阶方法 |
| 🚀 默认不操作微信进程 | 多数情况下 cryptKey 可直接由 wxid 推导，全程仅读取磁盘文件 |
| 🖥️ 跨平台路径 | 自动识别 macOS / Windows / Linux 的微信 4.x radium 数据目录 |
| 🙋 按需提示 | 仅在 macOS 快速方法失败时，才请求确认是否启用「进阶方法」（重签 + 实时抓取密钥）|
| 👥 多账号 | 自动识别同机器多个微信账号，输出按账号分目录 |
| 🔄 历史折叠 | 同一键多次写入时，仅保留最新值 |
| 📦 自动解包 | 自动拆除微信存储时附加的 JSON 包装层，还原原始值 |

---

## 快速开始

macOS / Linux：

```bash
# 1. 首次使用，先安装依赖
make setup

# 2. 执行解密
make run
```

Windows：

```powershell
# 1. 首次使用，先安装依赖
python -m pip install -r requirements.txt

# 2. 执行离线解密
python src\decrypt.py --offline-only
```

`make run` 的执行流程：

1. **快速方法**：扫描本机所有小程序数据，对每个 wxid 推导 cryptKey 并尝试解密。
   此步骤不重启微信、不需要密码，数秒内完成。结果写入 `out/`。
2. macOS 若存在无法解密的小程序，工具将**暂停并提示确认**，
   用户同意后才会启用**进阶方法**（需要管理员密码，会重启一次微信）。
   Windows / Linux 会停在快速方法结果处，不执行进程 attach。

绝大多数情况下，第 1 步即可完成全部解密，无需操作微信进程。

> 若需完全跳过进阶方法提示：使用 `make offline`，仅执行快速方法，无法解密的条目直接跳过。

如果微信数据目录被改过，可以手动指定 radium 根目录或 users 目录：

```bash
make offline STORAGE_ROOT="$HOME/.xwechat/radium"
python3 src/decrypt.py --offline-only --storage-root ~/.xwechat/radium
```

Windows 示例：

```powershell
python src\decrypt.py --offline-only --storage-root "$env:APPDATA\Tencent\xwechat\radium"
```

<details>
<summary>恢复 WeChat 的官方签名</summary>

进阶方法会对 WeChat.app 进行 ad-hoc 重签（覆盖 Apple 的原始签名）。日常使用无影响，
如需彻底恢复可重新安装：

1. 退出 WeChat
2. 从 [weixin.qq.com](https://weixin.qq.com/) 下载最新 macOS 安装包
3. 拖入 Applications 覆盖安装

聊天记录不会丢失（数据存储在 `~/Library/Containers/com.tencent.xinWeChat/Data/`）。

</details>

<details>
<summary>常见问题</summary>

**Q：何时会用到「进阶方法」（重签 + lldb）？**

A：仅当 macOS 快速方法无法解密某个小程序时。快速方法基于一条经验规律从 wxid 直接推导
cryptKey，该规律可能随微信版本变化。命中时（实测覆盖大多数情况）无需操作微信；
未命中时工具会暂停提示，确认后才执行进阶方法。

**Q：Windows / Linux 支持到什么程度？**

A：支持扫描默认数据目录、离线推导 cryptKey、解密 `usrmmkvstorage0` 并输出 JSON。
进阶方法里的重签、Mach-O 偏移定位和 LLDB attach 目前仅适配 macOS。

**Q：为什么进阶方法需要重签 WeChat？**

A：WeChat.app 以 Apple Team 签名的 hardened runtime 运行，LLDB attach 会被拒绝。可行的替代方案：

- 关闭 SIP（`csrutil disable`）—— 影响整个系统的运行时保护，侵入范围更大
- 二进制 patch WeChat 的 hardened runtime flag —— 同样导致签名失效
- DYLD_INSERT_LIBRARIES 注入 —— hardened runtime 同样禁止，需先解除

因此 ad-hoc 重签是「最小系统改动、单 App 范围」的最优方案。

**Q：找不到 WeChatAppEx 进程？**

A：说明未打开任何小程序。WeChat 按需 fork WeChatAppEx 子进程，没有小程序运行时该进程不存在。
在 WeChat 中打开任意一个小程序后，`pgrep -f WeChatAppEx` 应能看到对应进程。

**Q：进阶方法的空闲超时太短或太长？**

A：使用 `make run IDLE_TIMEOUT=120`（首个小程序打开后，120 秒内无新动作则退出）。

**Q：抓到的 key 不像 16 字节随机数？**

A：属于正常情况。微信传给 MMKV 的 cryptKey 是一个短 ASCII 字符串（实测 9 字节），
MMKV 内部执行 `memset(m_key, 0, 16); memcpy(m_key, key, min(len, 16))`，
因此 AES-128 实际使用的 key 是该 ASCII 字符串右侧零填充至 16 字节的结果。

</details>

---

## 详细说明

### 环境要求

- 快速方法：macOS / Windows / Linux，微信 4.x radium 数据目录
- Python 3.10+
- 进阶方法：macOS（Apple Silicon / Intel 均可，脚本默认按 arm64 分析）
- 进阶方法：微信 4.x（`/Applications/WeChat.app`）、sudo 权限
- 进阶方法：Xcode Command Line Tools（`xcode-select --install`，提供 `lldb` / `codesign` / `lipo` / `otool`）

### 工具执行流程

`make run` 调用 `src/decrypt.py`，分两个阶段：

**阶段一：快速方法（默认，不操作微信进程）**

```
扫描 applet/local/ 下所有 wxid → 对每个 wxid 推导 cryptKey
→ 解密 usrmmkvstorage0 → 按结果分三态：成功 / 空 / 失败
```

解出 ≥1 项数据视为「成功」；解出 0 项且密文本身近乎为空视为「空」；
解出 0 项但密文有实际内容，则判定为「失败」（通常意味着当前微信版本的推导规律不同）。
若无「失败」条目，流程到此结束。

**阶段二：进阶方法（仅 macOS，在存在「失败」条目且用户确认后执行）**

重签微信，等价于：

```bash
killall WeChat
sudo codesign --force --deep --sign - \
    --entitlements wechat.entitlements \
    /Applications/WeChat.app
```

`wechat.entitlements` 中声明了 `com.apple.security.cs.debugger` / `get-task-allow`
/ `disable-library-validation` 等权限，使 LLDB 可以通过 `task_for_pid` attach。

随后引导用户重新打开微信并逐一打开无法解密的小程序，同时 attach lldb 实时捕获密钥，
等价于：

```bash
PID=$(pgrep -f "WeChatAppEx --log-level" | head -1)
sudo lldb -p $PID -b \
    -o "command script import src/mmkv_dumper.py" \
    -o "mmkv_setup" \
    -o "c"
```

`mmkv_setup` 的执行步骤：

1. 在已加载的模块中找到 `WeChatAppEx Framework` 主二进制
2. 调用 `find_mmkv_offset.find_offset()` 静态分析该二进制，定位当前版本
   `MMKV::mmkvWithID` 函数入口 vmaddr
3. 加上模块 ASLR slide，设置断点
4. 启动 watchdog 线程
5. 注册断点回调：每次命中时读取 X0（mmapID）和 X2（cryptKey），过滤合法
   wxid 格式后立即：
   - 累积到内存字典
   - 写入 `out/keys.json`
   - 调用离线解密器对该 wxid 解密，写入 `out/<user_hash>/<wxid>.json`
6. watchdog 在首次命中后开始计时，N 秒内无新命中 → `os._exit(0)` 退出 lldb

`mmkvWithID` 在每次小程序启动时被调用一次，因此**打开一个小程序即触发一次命中，该小程序的 Storage 立即被解密**。


<details>
<summary>原理</summary>

### MMKV 文件格式

主文件 `<wxid>`（默认预分配 128KB）：

```
offset 0:  u32  actualSize     # 有效密文长度
offset 4:  byte[actualSize]    # AES-128-CFB 加密的 payload
后续:      0x00 padding
```

CRC 文件 `<wxid>.crc`（预分配 16KB）：

```
offset 0:  u32      m_crcDigest               # payload 的 CRC32
offset 4:  u32      m_version                 # 实测值为 4
offset 8:  u32      m_sequence
offset 12: byte[16] m_vector                  # AES-CFB IV
offset 28: u32      m_actualSize              # 应与主文件 offset 0 一致
offset 32: u32      m_lastConfirmedMMKVFileSize
offset 36: u32      m_lastActualUpdateCRCDigest
```

### 加密细节

```python
aes_key = (crypt_key[:16]).ljust(16, b"\x00")    # 不足 16 字节时右侧零填充
plaintext = AES.new(aes_key, AES.MODE_CFB,
                    iv=iv16, segment_size=128).decrypt(ciphertext)
```

`segment_size=128`（CFB128 / 全块反馈）与 MMKV 内部 `AESCrypt.cpp` 使用的模式一致。

### 明文 payload

```
[u32 hash] (varint key_len)(key bytes)(varint val_len)(value bytes) ...
```

MMKV 采用 append-only 写入：每次 `setObjectForKey:` 直接追加一条新记录。
同一个 key 在文件中可能出现多次，**最后一次出现的为当前值**。

每个 value 经过微信的 JSON 包装：

```json
{"data": "...", "dataType": "String" | "Boolean" | "Number" | "Object"}
```

`Object` 类型时 `data` 本身又是 JSON 字符串，需要二次解析。本工具自动处理。

### cryptKey 为何必须在运行时捕获

cryptKey 由后端服务 `mmbizwxasyncappsvr.WxaSyncIssueDecryptKeyCmd` 在小程序
初始化时下发（每个 user × 小程序一份），不持久化到磁盘。因此**不存在静态推导
的可靠路径**，必须 attach 进程并在 `MMKV::mmkvWithID` 调用时从 X2 寄存器读取。

### `MMKV::mmkvWithID` ARM64 调用约定

```cpp
static MMKV* mmkvWithID(
    const std::string &mmapID,    // X0  → std::string* (wxid)
    MMKVMode mode,                // W1  → uint32_t  (1 = SINGLE_PROCESS)
    std::string *cryptKey,        // X2  → std::string* 或 nullptr
    std::string *rootPath,        // X3
    size_t expectedCapacity       // X4
);
```

libc++ 的 `std::string` 在 Apple 平台使用 legacy ABI：

```
short mode: byte[23] = size (< 0x80)，前 size 字节为数据
long mode:  byte[23] = 0x80 | flag，[0..7]=cap，[8..15]=size，[16..23]=data ptr
```

### 跨版本自动定位

不同微信版本的 framework 二进制偏移会变化，本工具通过静态特征自动定位
`mmkvWithID`：

1. 在 `__cstring` 段中查找 ASCII `"mmkvWithID\0"` 字符串的 vmaddr（MMKV 内部
   `MMKVInfo("mmkvWithID", ...)` 日志 tag，全二进制仅此一处引用）
2. 扫描 `__text` 段中所有 `ADRP+ADD` 指令对，找出引用该 vmaddr 的位置
3. 从引用点向前扫描，找到最近的 `SUB SP, SP, #imm` 作为函数 prologue

</details>

---

## 免责声明

- 本工具仅用于对**自己机器上、自己登录的微信账号下、自己使用的小程序**的本地数据
  进行研究、备份和审计
- 解密结果可能包含 JWT token / openid / 业务数据等用户身份凭证，请妥善保管 `out/` 目录
- 禁止将本工具用于攻击他人、窃取他人凭证或规避商业合规要求
- 对 WeChat.app 进行重签会移除官方签名，理论上违反微信 EULA，请自行评估风险
- 代码以 MIT 协议发布，使用后果由用户自行承担
