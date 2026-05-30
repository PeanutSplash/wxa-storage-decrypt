"""从 WeChatAppEx Framework 二进制中自动定位 MMKV::mmkvWithID 函数偏移。

策略：
  1. 在 __cstring 段中查找 "mmkvWithID" 字符串的 vmaddr —— 该字符串为 MMKV 内部
     日志 tag，全二进制仅被 mmkvWithID 本身引用一次。
  2. 扫描 __text 段中所有 ARM64 ADRP+ADD 指令对，找出引用该 vmaddr 的位置。
  3. 从引用点向前扫描，找到最近的函数 prologue（`sub sp, sp, #<imm>`）。
  4. 该地址即为 mmkvWithID 函数入口（相对 framework base 的 vmaddr）。

跨微信版本可用，不依赖硬编码偏移。
"""
import os, sys, struct, subprocess, re, tempfile

FRAMEWORK_PATH = (
    "/Applications/WeChat.app/Contents/MacOS/WeChatAppEx.app"
    "/Contents/Frameworks/WeChatAppEx Framework.framework"
    "/Versions/Current/WeChatAppEx Framework"
)
TARGET_STRING = b"mmkvWithID\x00"  # 加 \0 结尾以减少误匹配


def thin_arm64(fat_path):
    """从 fat binary 中提取 arm64 切片到临时文件。"""
    out = tempfile.NamedTemporaryFile(prefix="appex_arm64_", delete=False).name
    subprocess.check_call(["lipo", "-thin", "arm64", fat_path, "-output", out])
    return out


def parse_segments(binary):
    out = subprocess.check_output(["otool", "-l", binary], text=True)
    sections, cur = [], {}
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("Section"):
            if cur:
                sections.append(cur)
            cur = {}
        for k in ("sectname", "segname"):
            if line.startswith(k + " "):
                cur[k] = line.split(None, 1)[1]
        m = re.match(r"^(addr|size|offset)\s+(\S+)", line)
        if m:
            v = m.group(2)
            cur[m.group(1)] = int(v, 16) if v.startswith("0x") else int(v)
    if cur:
        sections.append(cur)
    return sections


def find_section(sections, segname, sectname):
    for s in sections:
        if s.get("segname") == segname and s.get("sectname") == sectname:
            return s
    raise RuntimeError(f"未找到 {segname}/{sectname}")


def find_string_vmaddr(binary, sections, needle):
    """在 __cstring 段中查找字符串，返回其 vmaddr。"""
    cstr = find_section(sections, "__TEXT", "__cstring")
    with open(binary, "rb") as f:
        f.seek(cstr["offset"])
        data = f.read(cstr["size"])
    idx = data.find(needle)
    if idx < 0:
        raise RuntimeError(f"在 __cstring 中未找到 {needle!r}")
    return cstr["addr"] + idx


def find_adrp_add_xrefs(binary, sections, target_vma):
    """扫描 __text，找出所有通过 ADRP+ADD 引用 target_vma 的位置。"""
    text = find_section(sections, "__TEXT", "__text")
    with open(binary, "rb") as f:
        f.seek(text["offset"])
        data = f.read(text["size"])

    target_page = target_vma & ~0xFFF
    target_off = target_vma & 0xFFF
    adrps = {}  # reg -> [(insn_addr, ...)]
    for i in range(0, len(data) - 3, 4):
        insn = struct.unpack_from("<I", data, i)[0]
        if (insn & 0x9F000000) == 0x90000000:
            immlo = (insn >> 29) & 0x3
            immhi = (insn >> 5) & 0x7FFFF
            imm21 = (immhi << 2) | immlo
            if imm21 & (1 << 20):
                imm21 -= 1 << 21
            rd = insn & 0x1F
            addr = text["addr"] + i
            page = (addr & ~0xFFF) + (imm21 << 12)
            if page == target_page:
                adrps.setdefault(rd, []).append(addr)

    matches = []
    for rd, addrs in adrps.items():
        for adrp_addr in addrs:
            local_off = adrp_addr - text["addr"]
            for j in range(4, 64, 4):
                if local_off + j + 4 > len(data):
                    break
                insn = struct.unpack_from("<I", data, local_off + j)[0]
                if (insn & 0xFFC00000) == 0x91000000:  # ADD imm 64-bit
                    rn = (insn >> 5) & 0x1F
                    rd2 = insn & 0x1F
                    imm12 = (insn >> 10) & 0xFFF
                    sh = (insn >> 22) & 1
                    if sh:
                        imm12 <<= 12
                    if rn == rd and rd2 == rd and imm12 == target_off:
                        matches.append(adrp_addr)
                        break
    return matches, text, data


def find_prologue_before(text_data, text_vma, xref_vma, max_back=0x800):
    """从 xref 位置向前扫描，找到最近的 `sub sp, sp, #<imm>` 作为函数入口。"""
    end = xref_vma - text_vma
    start = max(0, end - max_back)
    last_prologue = None
    for i in range(start, end, 4):
        insn = struct.unpack_from("<I", text_data, i)[0]
        # SUB (immediate) 64-bit, Rd=Rn=SP(31):
        #   1 1 0 1 0 0 0 1 0 sh imm12 Rn Rd
        #   mask 0xFFC003FF cmp 0xD10003FF
        if (insn & 0xFFC003FF) == 0xD10003FF:
            last_prologue = text_vma + i
    return last_prologue


def find_offset(framework_path=FRAMEWORK_PATH, verbose=False):
    if not os.path.exists(framework_path):
        raise FileNotFoundError(framework_path)
    arm = thin_arm64(framework_path)
    try:
        sections = parse_segments(arm)
        s_vma = find_string_vmaddr(arm, sections, TARGET_STRING)
        if verbose:
            print(f"[+] 'mmkvWithID' 字符串 vmaddr = 0x{s_vma:x}")
        xrefs, text, text_data = find_adrp_add_xrefs(arm, sections, s_vma)
        if not xrefs:
            raise RuntimeError("未找到 'mmkvWithID' 字符串的引用")
        if verbose:
            print(f"[+] xref 命中 {len(xrefs)} 处: " + ", ".join(f"0x{x:x}" for x in xrefs))
        # 任取一个 xref 向前找 prologue，各 xref 应在同一函数内
        prologue = find_prologue_before(text_data, text["addr"], xrefs[0])
        if not prologue:
            raise RuntimeError("未找到函数 prologue")
        if verbose:
            print(f"[+] mmkvWithID 入口 vmaddr = 0x{prologue:x}")
        return prologue
    finally:
        try:
            os.unlink(arm)
        except OSError:
            pass


if __name__ == "__main__":
    fw = sys.argv[1] if len(sys.argv) > 1 else FRAMEWORK_PATH
    addr = find_offset(fw, verbose=True)
    print(f"\nMMKV_WITH_ID_OFFSET = 0x{addr:x}")
