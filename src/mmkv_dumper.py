"""LLDB Python 模块：捕获 cryptKey，命中后立即写盘并解密，空闲超时后自动退出。

环境变量（可选）：
    WXA_OUT_DIR       输出目录，默认 <项目>/out
    WXA_IDLE_TIMEOUT  首次命中后多少秒无新命中则自动退出，默认 30
    WXA_AUTO_DECRYPT  设为 "0" 时禁用即时解密，默认启用

加载方式（在 lldb 中）：
    (lldb) command script import /path/to/mmkv_dumper.py
    (lldb) mmkv_setup            # 自动定位偏移、设置断点、启动 watchdog
    (lldb) c                     # 继续运行；在 WeChat 中依次打开各小程序
    # 控制台将逐条打印命中和即时解密结果；空闲超时后自动退出。
"""
import lldb  # type: ignore
import os, sys, json, struct, time, threading, traceback

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)
import find_mmkv_offset
import decrypt_mmkv

# ---------- 配置 ----------
OUT_DIR = os.environ.get("WXA_OUT_DIR",
                         os.path.abspath(os.path.join(_HERE, "..", "out")))
KEYS_FILE = os.path.join(OUT_DIR, "keys.json")
IDLE_TIMEOUT = int(os.environ.get("WXA_IDLE_TIMEOUT", "30"))
AUTO_DECRYPT = os.environ.get("WXA_AUTO_DECRYPT", "1") != "0"
DEBUG = os.environ.get("WXA_DEBUG", "0") != "0"


def dbg(msg):
    if DEBUG:
        print(msg)

# ---------- 状态 ----------
collected = {}            # wxid -> 9 字节 cryptKey（业务数据）
_state_lock = threading.Lock()
_last_hit_ts = None       # None 表示尚未有任何命中
_watchdog_started = False
_debugger_ref = None


# ---------- libc++ std::string 读取 ----------
def read_stdstr(process, addr):
    if not addr:
        return None
    err = lldb.SBError()
    raw = process.ReadMemory(addr, 24, err)
    if err.Fail() or not raw or len(raw) < 24:
        return None
    last = raw[23] if isinstance(raw[23], int) else ord(raw[23])
    if last & 0x80:
        cap, sz, ptr = struct.unpack("<QQQ", raw[:24])
        if not ptr or sz == 0 or sz > 4096:
            return None
        err2 = lldb.SBError()
        data = process.ReadMemory(ptr, sz, err2)
        return data if err2.Success() else None
    sz = last
    if sz == 0 or sz > 22:
        return None
    return raw[:sz]


# ---------- 持久化 ----------
def _flush_keys():
    """将 collected 全量写入 keys.json，格式：{wxid: cryptKey}。"""
    os.makedirs(OUT_DIR, exist_ok=True)
    serial = {wxid: ck.decode("utf-8", errors="replace")
              for wxid, ck in collected.items()}
    tmp = KEYS_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(serial, f, ensure_ascii=False, indent=2, sort_keys=True)
    os.replace(tmp, KEYS_FILE)


def _decrypt_one(wxid, crypt_key):
    """解密 usrmmkvstorage0 业务数据，写入 out/<user>/<wxid>.json。"""
    try:
        user_locals = decrypt_mmkv.find_user_roots(decrypt_mmkv.DEFAULT_STORAGE_ROOT)
    except Exception as e:
        print(f"    ! 无法定位 storage 根目录: {e}")
        return
    n_ok, n_err = 0, 0
    for user_local in user_locals:
        user_hash = user_local.rsplit("/applet/local", 1)[0].rsplit("/", 1)[-1]
        sdir = decrypt_mmkv.storage_dir_for(user_local, wxid)
        if not os.path.exists(os.path.join(sdir, wxid)):
            continue
        try:
            result = decrypt_mmkv.decrypt_one(sdir, wxid, crypt_key)
        except Exception as e:
            n_err += 1
            print(f"    ! {user_hash}/{wxid}: 解密失败 {e}")
            continue
        out_user = os.path.join(OUT_DIR, user_hash)
        os.makedirs(out_user, exist_ok=True)
        out_path = os.path.join(out_user, f"{wxid}.json")
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(result["data"], f, ensure_ascii=False, indent=2, sort_keys=True)
        n_ok += 1
        print(f"  ✓ {wxid[:10]}…  {result['key_count']} 项数据 → out/")
    if n_ok == 0 and n_err == 0:
        dbg(f"    （磁盘上未找到 {wxid} 的 storage 文件）")


def _decrypt_all():
    """watchdog 退出时批量解密 collected 中所有 wxid。此时主进程已恢复运行，不阻塞微信。"""
    with _state_lock:
        snap = dict(collected)
    if not snap:
        return
    print(f"\n→ 正在解密捕获到的 {len(snap)} 个小程序…")
    for wxid in sorted(snap):
        _decrypt_one(wxid, snap[wxid])


# ---------- watchdog ----------
def _watchdog_loop():
    while True:
        time.sleep(2)
        with _state_lock:
            last = _last_hit_ts
            n = len(collected)
        if last is None:
            continue  # 尚未有命中，不计时
        idle = time.time() - last
        if idle >= IDLE_TIMEOUT:
            print(f"\n→ {IDLE_TIMEOUT} 秒内无新小程序打开，自动退出（共捕获 {n} 个密钥）。")
            try:
                _flush_keys()
                dbg(f"[+] 已写出 {KEYS_FILE}")
            except Exception as e:
                print(f"[!] 写入密钥失败: {e}")
            if AUTO_DECRYPT:
                try:
                    _decrypt_all()
                except Exception as e:
                    print(f"[!] 解密失败: {e}")
            # 直接终止 lldb 进程，避免残留
            os._exit(0)


def _start_watchdog():
    global _watchdog_started
    if _watchdog_started:
        return
    _watchdog_started = True
    t = threading.Thread(target=_watchdog_loop, daemon=True)
    t.start()
    dbg(f"[+] watchdog 已启动（idle_timeout={IDLE_TIMEOUT}s）")


# ---------- 断点回调 ----------
def on_hit(frame, bp_loc, _dict):
    try:
        p = frame.GetThread().GetProcess()
        x0 = frame.FindRegister("x0").GetValueAsUnsigned()
        x2 = frame.FindRegister("x2").GetValueAsUnsigned()
        mmap_id = read_stdstr(p, x0)
        crypt_key = read_stdstr(p, x2) if x2 else None
        if not mmap_id or not crypt_key:
            return False
        try:
            wxid = mmap_id.decode("utf-8")
        except UnicodeDecodeError:
            return False
        if not (wxid.startswith("wx") and len(wxid) == 18
                and all(c in "0123456789abcdef" for c in wxid[2:])):
            return False

        # 仅处理 9 字节的业务数据 key；18 字节的适配器 key 忽略
        if not decrypt_mmkv.is_main_key(crypt_key):
            return False

        with _state_lock:
            global _last_hit_ts
            _last_hit_ts = time.time()
            prev = collected.get(wxid)
            if prev == crypt_key:
                return False
            collected[wxid] = crypt_key
            new_count = len(collected)

        try:
            ascii_view = crypt_key.decode("utf-8")
        except UnicodeDecodeError:
            ascii_view = repr(crypt_key)
        print(f"  ✓ 捕获第 {new_count} 个：{wxid[:10]}… 的密钥")
        dbg(f"     cryptKey={ascii_view!r}  ({len(crypt_key)} bytes)")

        # 立即持久化密钥；解密推迟到 watchdog 退出时批量执行，避免阻塞微信进程
        try:
            _flush_keys()
        except Exception as e:
            print(f"    ! 写入 keys.json 失败: {e}")
    except Exception:
        traceback.print_exc()
    return False  # 不暂停，继续运行


# ---------- 命令: mmkv_setup ----------
def cmd_setup(debugger, command, result, _dict):
    global _debugger_ref
    _debugger_ref = debugger
    target = debugger.GetSelectedTarget()
    fw_module = None
    for m in target.modules:
        n = str(m.GetFileSpec().GetFilename())
        if "WeChatAppEx Framework" in n and "Helper" not in n:
            fw_module = m
            break
    if not fw_module:
        result.SetError("未找到 'WeChatAppEx Framework' 模块；请确认已 attach 到 WeChatAppEx 进程")
        return

    fw_path = (str(fw_module.GetFileSpec().GetDirectory()) + "/"
               + str(fw_module.GetFileSpec().GetFilename()))
    dbg(f"[+] framework path: {fw_path}")
    dbg(f"[+] OUT_DIR={OUT_DIR}  AUTO_DECRYPT={AUTO_DECRYPT}  IDLE_TIMEOUT={IDLE_TIMEOUT}s")

    print("→ 正在连接微信并定位密钥写入点…")
    try:
        offset = find_mmkv_offset.find_offset(fw_path)
    except Exception as e:
        result.SetError(f"定位失败: {e}")
        return

    base = fw_module.GetObjectFileHeaderAddress().GetLoadAddress(target)
    addr = base + offset
    dbg(f"[+] module base = 0x{base:x}")
    dbg(f"[+] mmkvWithID  = 0x{addr:x}  (offset 0x{offset:x})")

    bp = target.BreakpointCreateByAddress(addr)
    bp.SetScriptCallbackFunction("mmkv_dumper.on_hit")
    dbg(f"[+] 断点 #{bp.GetID()} 已设置，共 {bp.GetNumLocations()} 个位置")

    _start_watchdog()
    print("✓ 准备就绪。请在微信中依次打开需要解密的小程序，每个打开一次即可。")


# ---------- 命令: mmkv_show ----------
def cmd_show(debugger, command, result, _dict):
    with _state_lock:
        snap = dict(collected)
    if not snap:
        print("[-] 尚未捕获到任何密钥。")
        return
    print(f"[+] 已捕获 {len(snap)} 条：")
    for wxid in sorted(snap):
        ck = snap[wxid]
        try:
            v = ck.decode("utf-8")
        except UnicodeDecodeError:
            v = repr(ck)
        print(f"    {wxid}  {v!r}")


# ---------- 命令: mmkv_save（手动触发，通常无需使用） ----------
def cmd_save(debugger, command, result, _dict):
    out = command.strip() or KEYS_FILE
    _flush_keys()
    print(f"[+] 已将 {len(collected)} 条密钥写入 {KEYS_FILE}")


# ---------- 模块入口 ----------
def __lldb_init_module(debugger, _dict):
    debugger.HandleCommand("command script add -f mmkv_dumper.cmd_setup mmkv_setup")
    debugger.HandleCommand("command script add -f mmkv_dumper.cmd_show  mmkv_show")
    debugger.HandleCommand("command script add -f mmkv_dumper.cmd_save  mmkv_save")
    dbg("[+] mmkv_dumper 已加载。可用命令：mmkv_setup / mmkv_show / mmkv_save")
