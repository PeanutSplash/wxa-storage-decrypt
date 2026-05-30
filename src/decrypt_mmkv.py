"""离线解密微信小程序 MMKV Storage。

输入：
  - keys.json: {wxid: cryptKey}，由 mmkv_dumper.py 在 lldb 中捕获
  - storage 目录: <微信 radium>/users/<user>/applet/local/<wxid>/usrmmkvstorage0/

输出：
  - out/<wxid>.json: 每个小程序的 KV 明文（同一键多次写入时仅保留最新值）

用法：
  python3 decrypt_mmkv.py [--keys keys.json] [--out out/] [--storage-root <dir>]
"""
import os, sys, json, struct, argparse, glob, platform
from pathlib import Path
from typing import Optional, Dict, Any, Tuple, List

from Crypto.Cipher import AES

MACOS_STORAGE_ROOT = os.path.expanduser(
    "~/Library/Containers/com.tencent.xinWeChat/Data/Documents/"
    "app_data/radium/users"
)
WINDOWS_STORAGE_ROOT = os.path.join(
    os.environ.get("APPDATA", os.path.join(os.path.expanduser("~"), "AppData", "Roaming")),
    "Tencent", "xwechat", "radium", "users",
)
LINUX_STORAGE_ROOT = os.path.expanduser("~/.xwechat/radium/users")


def _split_env_paths(value: str) -> List[str]:
    return [p for p in value.split(os.pathsep) if p]


def normalize_storage_root(path: str) -> str:
    """接受 users 目录或 radium 根目录，统一返回 users 目录。"""
    root = os.path.abspath(os.path.expandvars(os.path.expanduser(path)))
    if os.path.basename(root).lower() == "radium":
        return os.path.join(root, "users")
    return root


def storage_root_candidates() -> List[str]:
    """返回当前平台上可能的微信小程序 users 目录，按优先级排序。"""
    raw = []
    env_root = os.environ.get("WXA_STORAGE_ROOT")
    if env_root:
        raw.extend(_split_env_paths(env_root))

    system = platform.system()
    if system == "Darwin":
        raw.append(MACOS_STORAGE_ROOT)
    elif system == "Windows":
        raw.append(WINDOWS_STORAGE_ROOT)
    elif system == "Linux":
        raw.append(LINUX_STORAGE_ROOT)
    else:
        raw.extend([MACOS_STORAGE_ROOT, WINDOWS_STORAGE_ROOT, LINUX_STORAGE_ROOT])

    out = []
    seen = set()
    for item in raw:
        root = normalize_storage_root(item)
        key = os.path.normcase(os.path.normpath(root))
        if key not in seen:
            seen.add(key)
            out.append(root)
    return out


DEFAULT_STORAGE_ROOT = storage_root_candidates()[0]


# ---------- MMKV 文件元数据 ----------
def parse_crc_metadata(crc_bytes: bytes) -> Dict[str, Any]:
    """解析 MMKV .crc 文件头。

    Layout (offset, type, name):
        0   u32   m_crcDigest          payload 的 CRC32
        4   u32   m_version            文件版本（实测值为 4）
        8   u32   m_sequence
        12  u8[16] m_vector            AES-CFB IV
        28  u32   m_actualSize
        32  u32   m_lastConfirmedMMKVFileSize
        36  u32   m_lastActualUpdateCRCDigest
    """
    if len(crc_bytes) < 40:
        raise ValueError("crc 文件长度不足")
    crc_digest, version, sequence = struct.unpack("<III", crc_bytes[:12])
    iv = crc_bytes[12:28]
    actual_size, last_size, last_crc = struct.unpack("<III", crc_bytes[28:40])
    return dict(
        crc_digest=crc_digest, version=version, sequence=sequence,
        iv=iv, actual_size=actual_size,
        last_confirmed_size=last_size, last_actual_update_crc=last_crc,
    )


# ---------- AES & MMKV payload ----------
def aes_cfb128_decrypt(key16: bytes, iv16: bytes, ct: bytes) -> bytes:
    return AES.new(key16, AES.MODE_CFB, iv=iv16, segment_size=128).decrypt(ct)


def derive_aes_key(crypt_key: bytes) -> bytes:
    """MMKV 加密：memset(m_key, 0, 16); memcpy(m_key, key, min(len, 16))。"""
    return crypt_key[:16].ljust(16, b"\x00")


def read_varint(data: bytes, offset: int) -> Tuple[Optional[int], int]:
    """读取 protobuf varint，返回 (value, new_offset)。失败时返回 (None, offset)。"""
    value, shift = 0, 0
    while offset < len(data):
        b = data[offset]
        offset += 1
        value |= (b & 0x7F) << shift
        if not (b & 0x80):
            return value, offset
        shift += 7
        if shift > 64:
            break
    return None, offset


def parse_mmkv_payload(plain: bytes) -> List[Tuple[str, bytes]]:
    """从解密后的 MMKV payload 解析 (key, value_bytes) 序列。

    payload 结构：
        [4 字节 hash] (varint key_len) (key) (varint val_len) (value) ...

    MMKV 为 append-only：同一 key 多次写入会产生多条记录，调用方负责
    取最后一条作为当前值。返回值包含所有记录，顺序即写入顺序。
    """
    out = []
    i = 4  # 跳过开头 4 字节 hash
    n = len(plain)
    while i < n:
        klen, i2 = read_varint(plain, i)
        if klen is None or klen == 0 or klen > 1024 or i2 + klen > n:
            break
        key_bytes = plain[i2:i2 + klen]
        try:
            key = key_bytes.decode("utf-8")
        except UnicodeDecodeError:
            break  # 非合法 UTF-8 key，已到达 trailing 区域
        i3 = i2 + klen
        vlen, i4 = read_varint(plain, i3)
        if vlen is None or i4 + vlen > n:
            break
        value = plain[i4:i4 + vlen]
        out.append((key, value))
        i = i4 + vlen
    return out


# ---------- value 解包装 ----------
def unwrap_value(raw: bytes) -> Any:
    """解包微信存储的 value，格式为 {"data": ..., "dataType": "..."} JSON 包装。

    raw 的首字节为 MMBuffer length-prefix varint（即值长度），其后才是 JSON。
    解包后按 dataType 还原 data 的实际类型。失败时返回 raw 的字符串表示。
    """
    if not raw:
        return None
    # 跳过 MMBuffer 的 length-prefix varint
    json_off = 0
    while json_off < len(raw):
        b = raw[json_off]
        json_off += 1
        if not (b & 0x80):
            break
    blob = raw[json_off:]
    try:
        wrapper = json.loads(blob.decode("utf-8"))
    except Exception:
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return raw.hex()
    if not isinstance(wrapper, dict) or "data" not in wrapper:
        return wrapper
    data = wrapper["data"]
    dtype = wrapper.get("dataType")
    if dtype == "Boolean":
        return data == "true" or data is True
    if dtype == "Number" and isinstance(data, str):
        try:
            if "." in data:
                return float(data)
            return int(data)
        except ValueError:
            return data
    if dtype == "Object" and isinstance(data, str):
        try:
            return json.loads(data)
        except Exception:
            return data
    return data


# ---------- 单条解密 ----------
def decrypt_one(storage_dir: str, wxid: str, crypt_key: bytes) -> Dict[str, Any]:
    main_path = os.path.join(storage_dir, wxid)
    crc_path = main_path + ".crc"
    if not (os.path.exists(main_path) and os.path.exists(crc_path)):
        raise FileNotFoundError(f"{wxid}: storage 文件不存在")

    main_data = open(main_path, "rb").read()
    crc_data = open(crc_path, "rb").read()
    meta = parse_crc_metadata(crc_data)
    actual_size_main = struct.unpack("<I", main_data[:4])[0]
    if actual_size_main != meta["actual_size"]:
        # 不一致时以 .crc 文件为准
        pass

    ciphertext = main_data[4:4 + meta["actual_size"]]
    aes_key = derive_aes_key(crypt_key)
    plain = aes_cfb128_decrypt(aes_key, meta["iv"], ciphertext)
    entries = parse_mmkv_payload(plain)

    # append-only：同一 key 取最后一条
    latest: Dict[str, Any] = {}
    for k, v in entries:
        latest[k] = unwrap_value(v)
    return {
        "wxid": wxid,
        "version": meta["version"],
        "sequence": meta["sequence"],
        "actual_size": meta["actual_size"],
        "entry_count": len(entries),
        "key_count": len(latest),
        "data": latest,
    }


# ---------- 目录发现 ----------
def _is_user_local(path: str) -> bool:
    p = Path(path)
    return p.name.lower() == "local" and p.parent.name.lower() == "applet"


def storage_roots_for(storage_root: Optional[str] = None) -> List[str]:
    if storage_root:
        return [normalize_storage_root(storage_root)]
    return storage_root_candidates()


def find_user_roots(storage_root: Optional[str] = None) -> List[str]:
    """查找所有账号的 applet/local 目录。

    storage_root 可传入微信 radium 目录、users 目录，或某个账号的 applet/local 目录。
    """
    found = []
    seen = set()
    for root in storage_roots_for(storage_root):
        root = os.path.normpath(root)
        candidates = [root] if _is_user_local(root) else glob.glob(
            os.path.join(root, "*", "applet", "local")
        )
        for p in candidates:
            if not os.path.isdir(p):
                continue
            key = os.path.normcase(os.path.abspath(p))
            if key in seen:
                continue
            seen.add(key)
            found.append(os.path.normpath(p))
    return sorted(found)


def user_hash_from_local(user_local: str) -> str:
    p = Path(user_local)
    if _is_user_local(user_local):
        return p.parent.parent.name
    return p.name


def list_wxids(user_local: str) -> List[str]:
    return sorted(
        os.path.basename(p)
        for p in glob.glob(os.path.join(user_local, "wx*"))
        if os.path.isdir(p) and len(os.path.basename(p)) == 18
    )


def storage_dir_for(user_local: str, wxid: str) -> str:
    return os.path.join(user_local, wxid, "usrmmkvstorage0")


def is_main_key(crypt_key: bytes) -> bool:
    """业务数据的 cryptKey 为 9 字节；适配器 key 为 18 字节，需忽略。"""
    return len(crypt_key) == 9


# 解密结果中 key_count 为 0 且密文超过此字节数时，判定为密钥错误（而非空存储）。
# 空 MMKV 的 actualSize 通常仅为个位数字节。
_LOOKS_GARBAGE_MIN_SIZE = 16


def classify_result(result: Dict[str, Any]) -> str:
    """将解密结果分类为 ok / empty / failed。

    - ok:     解出 ≥1 条 key，密钥正确
    - empty:  解出 0 条，且密文本身近乎为空（小程序未写入数据）
    - failed: 解出 0 条，但密文有实际内容（密钥很可能不正确）
    """
    if result["key_count"] > 0:
        return "ok"
    if result.get("actual_size", 0) <= _LOOKS_GARBAGE_MIN_SIZE:
        return "empty"
    return "failed"


def derive_crypt_key(wxid: str) -> bytes:
    """从 wxid 推导 usrmmkvstorage0 的 cryptKey（纯函数）。

    经验规律（5/5 样本验证）：
        cryptKey = "w" + wxid[2::2]
    即去掉 "wx" 前缀后，取剩余字符串中下标为偶数的字符。

    示例：wx7ac31ef6c073a7ed → w7c1fc7ae

    此规律可能随微信版本变化；若解密结果为乱码，回退到 lldb 捕获密钥的流程。
    """
    if not (wxid.startswith("wx") and len(wxid) == 18):
        raise ValueError(f"非法 wxid: {wxid!r}")
    return ("w" + wxid[2::2]).encode("ascii")


# ---------- 主入口 ----------
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keys", default="out/keys.json", help="由 LLDB 捕获的 keys.json")
    ap.add_argument("--out", default="out", help="输出目录")
    ap.add_argument("--storage-root",
                    help="微信 radium 或 users 目录；默认按当前系统自动查找")
    ap.add_argument("--wxid", help="仅解密指定 wxid（调试用）")
    args = ap.parse_args()

    with open(args.keys, "r", encoding="utf-8") as f:
        keys = json.load(f)
    if not keys:
        print("[!] keys.json 为空。请先通过 lldb + mmkv_dumper.py 捕获密钥。", file=sys.stderr)
        sys.exit(1)
    print(f"[+] 共 {len(keys)} 条密钥")

    user_locals = find_user_roots(args.storage_root)
    if not user_locals:
        print("[!] 未找到 applet/local 目录。已尝试：", file=sys.stderr)
        for root in storage_roots_for(args.storage_root):
            print(f"    {root}", file=sys.stderr)
        sys.exit(1)

    os.makedirs(args.out, exist_ok=True)
    summary = []
    for user_local in user_locals:
        user_hash = user_hash_from_local(user_local)
        on_disk = set(list_wxids(user_local))
        wanted = on_disk & set(keys.keys())
        if args.wxid:
            wanted &= {args.wxid}
        print(f"\n[+] user {user_hash}: disk={len(on_disk)} keyed={len(wanted)}")
        user_out = os.path.join(args.out, user_hash)
        os.makedirs(user_out, exist_ok=True)
        for wxid in sorted(wanted):
            entry = keys[wxid]
            if not isinstance(entry, str):
                raise SystemExit(
                    f"keys.json 格式错误：{wxid} 的值应为字符串类型的 cryptKey。"
                    f" 格式：{{wxid: 'cryptKey'}}"
                )
            ck = entry.encode("utf-8")
            try:
                result = decrypt_one(storage_dir_for(user_local, wxid), wxid, ck)
            except Exception as e:
                print(f"  ! {wxid}: {e}")
                summary.append((wxid, "ERR", str(e)))
                continue
            out_path = os.path.join(user_out, f"{wxid}.json")
            with open(out_path, "w", encoding="utf-8") as f:
                json.dump(result["data"], f, ensure_ascii=False, indent=2, sort_keys=True)
            print(f"  ✓ {wxid}  {result['key_count']} keys -> {out_path}")
            summary.append((wxid, "OK", f"{result['key_count']} keys"))

    print(f"\n[+] 共 {sum(1 for _,s,_ in summary if s=='OK')} 个小程序解密成功，"
          f"{sum(1 for _,s,_ in summary if s=='ERR')} 个失败")


if __name__ == "__main__":
    main()
