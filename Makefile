.PHONY: help setup run offline clean check resign lldb

WECHAT_APP := /Applications/WeChat.app
ENTITLEMENTS := $(PWD)/wechat.entitlements
SRC := $(PWD)/src
OUT := $(PWD)/out
IDLE_TIMEOUT ?= 30

help:
	@echo "微信小程序 Storage 解密器"
	@echo ""
	@echo "  make setup     安装依赖（首次使用）"
	@echo "  make run       完整解密流程：先执行快速方法，无法解密时提示确认后执行进阶方法"
	@echo "  make clean     清空 out/"
	@echo ""
	@echo "  其他（通常无需手动执行）："
	@echo "  make offline   仅执行快速方法，不操作微信进程"
	@echo "  make check     检查环境（微信路径、签名、Python 依赖）"
	@echo ""
	@echo "  变量：IDLE_TIMEOUT=N  进阶方法中多少秒无动作后自动退出，默认 30"

setup:
	@LLDB_PY=$$(lldb -b -o "script import sys; sys.stdout.write(sys.prefix + '/bin/python3' + chr(10))" -o "quit" 2>/dev/null | grep -E "^/" | head -1); \
	if [ -z "$$LLDB_PY" ] || [ ! -x "$$LLDB_PY" ]; then \
		echo "✗ 未找到 lldb 内嵌 python，回退到系统 python3"; \
		pip3 install --break-system-packages -r requirements.txt; \
	else \
		echo "→ lldb 使用的 python: $$LLDB_PY"; \
		"$$LLDB_PY" -m pip install --user -r requirements.txt; \
	fi
	@echo ""
	@lldb -b -o "script from Crypto.Cipher import AES; print('  ✓ lldb 可导入 Crypto')" -o "quit" 2>&1 | grep -E "✓|Error"

# 完整流程：快速解密 → 提示确认 → 进阶方法
run:
	@python3 "$(SRC)/decrypt.py" --idle-timeout $(IDLE_TIMEOUT)

# 仅执行快速方法，不操作微信进程
offline:
	@python3 "$(SRC)/decrypt.py" --offline-only

check:
	@echo "==> WeChat.app: $(WECHAT_APP)"
	@test -d "$(WECHAT_APP)" && echo "    ✓ found" || echo "    ✗ not found"
	@echo "==> 当前签名："
	@codesign -dv "$(WECHAT_APP)" 2>&1 | grep -E "Signature|TeamIdentifier|flags" | sed 's/^/    /'
	@echo "==> Python 依赖："
	@python3 -c "from Crypto.Cipher import AES; print('    ✓ pycryptodome ok')" 2>&1 || echo "    ✗ pip3 install -r requirements.txt"

# 进阶方法的底层步骤，单独保留便于手动排查（make run 会自动调用）
resign:
	-killall WeChat 2>/dev/null
	@sleep 1
	sudo codesign --force --deep --sign - --entitlements "$(ENTITLEMENTS)" "$(WECHAT_APP)"

lldb:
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

clean:
	rm -rf $(OUT)/*
