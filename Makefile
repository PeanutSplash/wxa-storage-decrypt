.PHONY: help setup run offline clean check resign lldb

UNAME_S := $(shell uname -s 2>/dev/null || echo Windows_NT)
WECHAT_APP := /Applications/WeChat.app
ENTITLEMENTS := $(PWD)/wechat.entitlements
SRC := $(PWD)/src
OUT := $(PWD)/out
IDLE_TIMEOUT ?= 30
STORAGE_ARG := $(if $(STORAGE_ROOT),--storage-root "$(STORAGE_ROOT)",)

help:
	@echo "微信小程序 Storage 解密器"
	@echo ""
	@echo "  make setup     安装依赖（首次使用）"
	@echo "  make run       完整解密流程：先执行快速方法，无法解密时提示确认后执行进阶方法"
	@echo "  make clean     清空 out/"
	@echo ""
	@echo "  其他（通常无需手动执行）："
	@echo "  make offline   仅执行快速方法，不操作微信进程"
	@echo "  make check     检查环境（默认数据目录、Python 依赖、macOS 签名状态）"
	@echo ""
	@echo "  变量：IDLE_TIMEOUT=N  进阶方法中多少秒无动作后自动退出，默认 30"
	@echo "        STORAGE_ROOT=/path/to/radium-or-users  覆盖微信数据目录"

setup:
	@python3 -m pip install -r requirements.txt || \
		python3 -m pip install --user -r requirements.txt || \
		python3 -m pip install --break-system-packages -r requirements.txt
ifeq ($(UNAME_S),Darwin)
	@LLDB_PY=$$(lldb -b -o "script import sys; sys.stdout.write(sys.prefix + '/bin/python3' + chr(10))" -o "quit" 2>/dev/null | grep -E "^/" | head -1); \
	if [ -z "$$LLDB_PY" ] || [ ! -x "$$LLDB_PY" ]; then \
		echo "✗ 未找到 lldb 内嵌 python，跳过进阶方法依赖安装"; \
	else \
		echo "→ lldb 使用的 python: $$LLDB_PY"; \
		"$$LLDB_PY" -m pip install --user -r requirements.txt; \
	fi
	@echo ""
	@lldb -b -o "script from Crypto.Cipher import AES; print('  ✓ lldb 可导入 Crypto')" -o "quit" 2>&1 | grep -E "✓|Error"
else
	@echo "→ 非 macOS：已安装离线解密依赖，跳过 lldb 检查"
endif

# 完整流程：快速解密 → 提示确认 → 进阶方法
run:
	@python3 "$(SRC)/decrypt.py" --idle-timeout $(IDLE_TIMEOUT) $(STORAGE_ARG)

# 仅执行快速方法，不操作微信进程
offline:
	@python3 "$(SRC)/decrypt.py" --offline-only $(STORAGE_ARG)

check:
	@echo "==> 当前系统: $(UNAME_S)"
	@echo "==> 默认微信 storage roots:"
	@python3 -c "import sys; sys.path.insert(0, '$(SRC)'); import decrypt_mmkv as dm; [print('    ' + p) for p in dm.storage_root_candidates()]"
	@echo "==> Python 依赖："
	@python3 -c "from Crypto.Cipher import AES; print('    ✓ pycryptodome ok')" 2>&1 || echo "    ✗ python3 -m pip install -r requirements.txt"
ifeq ($(UNAME_S),Darwin)
	@echo "==> WeChat.app: $(WECHAT_APP)"
	@test -d "$(WECHAT_APP)" && echo "    ✓ found" || echo "    ✗ not found"
	@echo "==> 当前签名："
	@codesign -dv "$(WECHAT_APP)" 2>&1 | grep -E "Signature|TeamIdentifier|flags" | sed 's/^/    /'
else
	@echo "==> 进阶方法：仅 macOS 支持，当前系统跳过"
endif

# 进阶方法的底层步骤，单独保留便于手动排查（make run 会自动调用）
resign:
ifeq ($(UNAME_S),Darwin)
	-killall WeChat 2>/dev/null
	@sleep 1
	sudo codesign --force --deep --sign - --entitlements "$(ENTITLEMENTS)" "$(WECHAT_APP)"
else
	@echo "✗ 进阶方法仅支持 macOS"
	@exit 1
endif

lldb:
ifeq ($(UNAME_S),Darwin)
	@PID=$$(pgrep -f "WeChatAppEx --log-level" | head -1); \
	if [ -z "$$PID" ]; then \
		echo "✗ 未找到运行中的小程序。请先打开微信并启动一个小程序。"; \
		exit 1; \
	fi; \
	mkdir -p "$(OUT)"; \
	sudo WXA_OUT_DIR="$(OUT)" WXA_IDLE_TIMEOUT="$(IDLE_TIMEOUT)" lldb -p $$PID -b \
		-o "command script import $(SRC)/mmkv_dumper.py" \
		-o "mmkv_setup" \
		-o "c"
else
	@echo "✗ 进阶方法仅支持 macOS"
	@exit 1
endif

clean:
	rm -rf $(OUT)/*
