#!/usr/bin/env python3
"""微信小程序 Storage 解密入口。

执行流程：

  1. 先执行「快速方法」：全程仅读取磁盘文件，不重启微信，不需要密码，数秒内完成。
  2. macOS 若存在无法解密的小程序，提示用户确认后再执行「进阶方法」
     （需要管理员密码，会重启一次微信）。Windows / Linux 仅执行快速方法。

用法：
    python3 src/decrypt.py                 # 完整流程
    python3 src/decrypt.py --offline-only  # 仅执行快速方法
    python3 src/decrypt.py --yes           # 无法解密时跳过确认，直接执行进阶方法
"""
import os, sys, json, argparse, subprocess, time, platform

_HERE = os.path.dirname(os.path.abspath(__file__))
_PROJECT = os.path.dirname(_HERE)
sys.path.insert(0, _HERE)
import decrypt_mmkv as dm

OUT_DIR = os.path.join(_PROJECT, "out")
ENTITLEMENTS = os.path.join(_PROJECT, "wechat.entitlements")
WECHAT_APP = "/Applications/WeChat.app"
DUMPER = os.path.join(_HERE, "mmkv_dumper.py")


def hr():
    print("─" * 44)


def short(wxid: str) -> str:
    return wxid[:10] + "…"


# ---------- 快速方法：纯离线 ----------
def print_storage_root_hint(storage_root=None):
    print("  已尝试以下目录：")
    for root in dm.storage_roots_for(storage_root):
        print(f"    {root}")


def run_offline(only_wxids=None, storage_root=None):
    """扫描所有账号和小程序，对能解密的条目完成解密并写入磁盘。

    返回 records: [{user, wxid, status, keys}]，status ∈ ok/empty/failed
    """
    user_locals = dm.find_user_roots(storage_root)
    if not user_locals:
        print("✗ 未找到微信小程序的本地数据。")
        print("  （请确认已登录微信并至少打开过一个小程序）")
        print_storage_root_hint(storage_root)
        return []

    os.makedirs(OUT_DIR, exist_ok=True)
    records = []
    keys_dump = {}

    n_accounts = 0
    for user_local in user_locals:
        user_hash = dm.user_hash_from_local(user_local)
        wxids = dm.list_wxids(user_local)
        if only_wxids is not None:
            wxids = [w for w in wxids if w in only_wxids]
        wxids = [w for w in wxids
                 if os.path.exists(os.path.join(dm.storage_dir_for(user_local, w), w))]
        if not wxids:
            continue
        n_accounts += 1
        out_user = os.path.join(OUT_DIR, user_hash)
        os.makedirs(out_user, exist_ok=True)

        for wxid in wxids:
            sdir = dm.storage_dir_for(user_local, wxid)
            ck = dm.derive_crypt_key(wxid)
            keys_dump.setdefault(wxid, ck.decode("ascii"))
            try:
                result = dm.decrypt_one(sdir, wxid, ck)
                status = dm.classify_result(result)
            except Exception:
                status = "failed"
                result = None
            if status == "ok" or status == "empty":
                out_path = os.path.join(out_user, f"{wxid}.json")
                with open(out_path, "w", encoding="utf-8") as f:
                    json.dump(result["data"], f, ensure_ascii=False,
                              indent=2, sort_keys=True)
            records.append(dict(
                user=user_hash, wxid=wxid, status=status,
                keys=(result["key_count"] if result else 0),
            ))

    with open(os.path.join(OUT_DIR, "keys.json"), "w", encoding="utf-8") as f:
        json.dump(keys_dump, f, ensure_ascii=False, indent=2, sort_keys=True)

    return records, n_accounts


def print_summary(records, n_accounts):
    ok = [r for r in records if r["status"] == "ok"]
    empty = [r for r in records if r["status"] == "empty"]
    failed = [r for r in records if r["status"] == "failed"]

    hr()
    if ok:
        print(f"✅ 已解密 {len(ok)} 个小程序 → out/")
    if empty:
        print(f"·  {len(empty)} 个小程序无本地数据（跳过）")
    if failed:
        print(f"⚠️  {len(failed)} 个小程序解密失败：")
        for r in failed:
            print(f"     {short(r['wxid'])}")
    hr()
    return ok, empty, failed


# ---------- 进阶方法：重签 + lldb 捕获密钥 ----------
def explain_and_confirm(failed, assume_yes):
    print()
    print(f"以下 {len(failed)} 个小程序的密钥无法通过快速方法推导，需要使用「进阶方法」。")
    print("进阶方法执行步骤：")
    print()
    print("  · 对微信进行临时重签名 —— 需要输入管理员（开机）密码")
    print("  · 重签前会关闭微信，完成后请重新启动")
    print("  · 启动后依次打开对应小程序，工具将在打开瞬间捕获密钥并解密")
    print()
    print("此操作仅影响微信这一个应用，重新安装微信即可恢复原始签名。")
    print()
    if assume_yes:
        print("（--yes 已指定，跳过确认）")
        return True
    try:
        ans = input("是否继续执行进阶方法？[y/N] ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return False
    return ans in ("y", "yes")


def resign_wechat():
    if not os.path.isdir(WECHAT_APP):
        print(f"✗ 未找到 {WECHAT_APP}")
        return False
    print("\n→ 正在关闭微信并重新签名（可能需要输入管理员密码）…")
    subprocess.run(["killall", "WeChat"],
                   stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    time.sleep(1)
    r = subprocess.run([
        "sudo", "codesign", "--force", "--deep", "--sign", "-",
        "--entitlements", ENTITLEMENTS, WECHAT_APP,
    ])
    if r.returncode != 0:
        print("✗ 重签名失败。")
        return False
    print("✓ 微信已重新签名。")
    return True


def find_appex_pid():
    r = subprocess.run(["pgrep", "-f", "WeChatAppEx --log-level"],
                       capture_output=True, text=True)
    pids = [p for p in r.stdout.split() if p.strip()]
    return pids[0] if pids else None


def run_advanced(failed, idle_timeout, storage_root=None):
    if platform.system() != "Darwin":
        print("\n⚠️  进阶方法目前仅支持 macOS。")
        print("   Windows/Linux 已支持快速离线解密；如仍有失败项，请在 macOS 上使用进阶方法，")
        print("   或手动提供 keys.json 后运行 src/decrypt_mmkv.py。")
        return
    if not resign_wechat():
        return
    print()
    print("请执行以下操作：")
    print("  1. 重新打开微信并登录（首次启动若弹出「系统设置 → 隐私与安全性」提示，请点击允许）")
    print("  2. 打开任意一个小程序，确保微信已正常运行")
    print("  完成后按回车继续。")
    try:
        input()
    except (EOFError, KeyboardInterrupt):
        print("\n已取消。")
        return

    pid = find_appex_pid()
    waited = 0
    while not pid and waited < 60:
        print("  …未检测到运行中的小程序，请在微信中打开一个，稍后重试。")
        time.sleep(5)
        waited += 5
        pid = find_appex_pid()
    if not pid:
        print("✗ 超时未检测到小程序进程，已取消进阶方法。")
        print("  请重新打开微信和小程序后，再次执行 make run。")
        return

    want = sorted({r["wxid"] for r in failed})
    print()
    print("→ 已连接到微信进程。请依次打开以下小程序（每个打开一次即可）：")
    for w in want:
        print(f"     {short(w)}")
    print(f"→ 全部打开后，{idle_timeout} 秒内无新动作时工具将自动退出并完成解密。\n")

    env = dict(os.environ)
    env["WXA_OUT_DIR"] = OUT_DIR
    env["WXA_IDLE_TIMEOUT"] = str(idle_timeout)
    if storage_root:
        env["WXA_STORAGE_ROOT"] = storage_root
    subprocess.run([
        "sudo", "-E", "lldb", "-p", pid, "-b",
        "-o", f"command script import {DUMPER}",
        "-o", "mmkv_setup",
        "-o", "c",
    ], env=env)


# ---------- 主流程 ----------
def main():
    ap = argparse.ArgumentParser(description="微信小程序 Storage 解密")
    ap.add_argument("--offline-only", action="store_true",
                    help="仅执行快速方法，不操作微信进程")
    ap.add_argument("--yes", action="store_true",
                    help="解密失败时跳过确认，直接执行进阶方法")
    ap.add_argument("--idle-timeout", type=int, default=30,
                    help="进阶方法中，多少秒无新动作后自动退出（默认 30）")
    ap.add_argument("--storage-root",
                    help="微信 radium 或 users 目录；默认按当前系统自动查找")
    args = ap.parse_args()

    print("🔍 正在扫描微信小程序本地数据…")
    out = run_offline(storage_root=args.storage_root)
    if not out:
        sys.exit(1)
    records, n_accounts = out
    print(f"   找到 {n_accounts} 个微信账号，共 {len(records)} 个小程序有数据。")
    print("\n🔓 快速解密中（无需重启微信，无需密码）…")
    ok, empty, failed = print_summary(records, n_accounts)

    if not failed:
        print("全部解密完成，结果已写入 out/。")
        return

    if args.offline_only:
        print("（--offline-only：剩余无法解密的条目已跳过）")
        return

    if platform.system() != "Darwin":
        print("\n⚠️  当前系统不支持「进阶方法」（重签 + lldb 仅适用于 macOS）。")
        print("   Windows/Linux 的快速离线路径已支持；剩余失败项需要手动提供 keys.json 后")
        print("   运行 src/decrypt_mmkv.py，或在 macOS 上使用完整流程捕获密钥。")
        return

    if not explain_and_confirm(failed, args.yes):
        print("\n已取消进阶方法。如需继续，请再次执行 make run。")
        return

    run_advanced(failed, args.idle_timeout, args.storage_root)

    # 进阶方法中 mmkv_dumper 已使用真实密钥完成解密并写入磁盘。
    # 此处仅检查输出文件，确认各条目是否已成功解密。
    print("\n🔁 复查未能解密的条目…")
    recheck(failed)


def recheck(failed):
    still = []
    done = 0
    for r in failed:
        out_path = os.path.join(OUT_DIR, r["user"], f"{r['wxid']}.json")
        if os.path.exists(out_path) and os.path.getsize(out_path) > 4:
            done += 1
        else:
            still.append(r)
    hr()
    if done:
        print(f"✅ 进阶方法额外解密了 {done} 个 → out/")
    if still:
        print(f"⚠️  仍有 {len(still)} 个未能解密：")
        for r in still:
            print(f"     {short(r['wxid'])}（可能未在微信中打开，可再次执行 make run）")
    hr()


if __name__ == "__main__":
    main()
