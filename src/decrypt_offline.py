"""完全离线解密微信小程序 Storage —— 不 attach 微信、不重签、不启动 lldb。

原理：
    cryptKey 由 wxid 纯函数推导："w" + wxid[2::2]
    （去掉 "wx" 前缀后，取下标为偶数的字符）

流程：
    1. 扫描 <微信 radium>/users/*/applet/local/ 下
       所有 wxXXXXXXXXXXXXXXXX 目录
    2. 对每个 wxid 推导 cryptKey
    3. 使用 cryptKey 解密 usrmmkvstorage0/<wxid>
    4. 将结果写入 out/<user_hash>/<wxid>.json

用法：
    python3 decrypt_offline.py [--out OUT_DIR]
"""
import os, sys, json, argparse
from typing import List, Tuple

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
import decrypt_mmkv as dm


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(os.path.dirname(_HERE), "out"),
                    help="输出目录")
    ap.add_argument("--storage-root",
                    help="微信 radium 或 users 目录；默认按当前系统自动查找")
    ap.add_argument("--wxid", help="仅解密指定 wxid")
    args = ap.parse_args()

    user_locals = dm.find_user_roots(args.storage_root)
    if not user_locals:
        print("[!] 未找到 applet/local 目录。已尝试：")
        for root in dm.storage_roots_for(args.storage_root):
            print(f"    {root}")
        sys.exit(1)

    os.makedirs(args.out, exist_ok=True)
    ok, empty, err = 0, 0, 0
    keys_dump = {}

    for user_local in user_locals:
        user_hash = dm.user_hash_from_local(user_local)
        wxids = dm.list_wxids(user_local)
        if args.wxid:
            wxids = [w for w in wxids if w == args.wxid]
        if not wxids:
            continue
        print(f"\n[+] user {user_hash}: {len(wxids)} 个小程序")
        out_user = os.path.join(args.out, user_hash)
        os.makedirs(out_user, exist_ok=True)

        for wxid in wxids:
            sdir = dm.storage_dir_for(user_local, wxid)
            if not os.path.exists(os.path.join(sdir, wxid)):
                continue  # 无 storage 文件，跳过
            ck = dm.derive_crypt_key(wxid)
            keys_dump[wxid] = ck.decode("ascii")
            try:
                result = dm.decrypt_one(sdir, wxid, ck)
            except Exception as e:
                err += 1
                print(f"  ! {wxid}: {e}")
                continue
            out_path = os.path.join(out_user, f"{wxid}.json")
            with open(out_path, "w", encoding="utf-8") as f:
                json.dump(result["data"], f, ensure_ascii=False, indent=2, sort_keys=True)
            n = result["key_count"]
            if n == 0:
                empty += 1
            else:
                ok += 1
            print(f"  {'✓' if n else '·'} {wxid}  {n} keys")

    keys_path = os.path.join(args.out, "keys.json")
    with open(keys_path, "w", encoding="utf-8") as f:
        json.dump(keys_dump, f, ensure_ascii=False, indent=2, sort_keys=True)

    print(f"\n[+] 完成：{ok} 个非空、{empty} 个空、{err} 个失败 -> {args.out}/")


if __name__ == "__main__":
    main()
