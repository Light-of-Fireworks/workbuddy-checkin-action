#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
WorkBuddy 5.6.2+ 登录态（AtRestEncryption 字段信封）内置解密模块。

背景
----
客户端 5.6.2 起把 workbuddy-desktop.info 里的 accessToken / refreshToken 等敏感字段
改成了 AES-256-GCM 信封：
    {"$wbEncrypted": 1, "envelope": "<base64>"}
信封内容（base64 解码后）：
    {"suite": 1, "keyId": "<16 hex>", "nonce": "...", "authTag": "...", "ciphertext": "..."}

密钥来源
--------
解密密钥不落盘。WorkBuddy 的 Electron 运行时内置了原生绑定
`electron_browser_workbuddy_storage`，其 `loggerGet()` 会返回包含
`atRestSecretKey` 的构建期密钥载荷。本模块通过 WorkBuddy 自带可执行文件的
`ELECTRON_RUN_AS_NODE=1` 模式调用该绑定取回密钥（仅在子进程内存中使用，不落盘），
再按客户端自身的算法派生密钥并解密：

    AES 密钥 = SHA-256(atRestSecretKey_utf8)          # 32 字节
    keyId    = SHA-256(AES 密钥).hex()[:16]           # 与信封里的 keyId 比对
    AAD      = "WB-AAD\\0" + 0x01
               + lp("WBEV1") + lp("sym-v1")
               + uint32_be(suite) + lp(keyId)
               + 0x02 + 0x00 + 0x00                   # field framing，无 sequence/final

安全边界
--------
- 只读取本机登录态文件与 WorkBuddy 客户端自带的原生绑定，不联网、不修改任何文件；
- 密钥与明文只存在于当前进程与临时子进程内存中，不写入磁盘、不打印到日志；
- 云端 GitHub Actions runner 上没有 WorkBuddy 客户端，无法解密，因此 Secret 里
  必须填本机解出的**明文**长效令牌（由 sync_token_to_github.py 导出）。

依赖
----
仅使用 Python 标准库 + 本机已安装的 WorkBuddy 客户端（Windows / macOS / Linux）。
"""

import base64
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

# 子进程与父进程之间的结果标记：Electron 运行时可能往 stdout 打其他日志，
# 只认带该标记的那一行，避免把启动日志误当成令牌。
_TOKEN_MARKER = "@@WB_ATREST_TOKEN@@"

# 在 WorkBuddy 自带 Electron 运行时中执行的解密脚本（仅使用 Node 内置模块）。
_NODE_SCRIPT = r"""
const crypto = require('crypto');

let input = '';
process.stdin.on('data', d => input += d);
process.stdin.on('end', () => {
  try {
    const field = JSON.parse(input);
    // 1) 取构建期密钥载荷（密钥只在内存中使用，不落盘、不回显）
    const binding = process._linkedBinding('electron_browser_workbuddy_storage');
    const payload = JSON.parse(binding.loggerGet());
    if (!payload || typeof payload.atRestSecretKey !== 'string') {
      throw new Error('loggerGet() did not return atRestSecretKey');
    }

    // 2) 派生密钥与 keyId（与客户端 AtRestCrypto 保持一致）
    const key = crypto.createHash('sha256').update(payload.atRestSecretKey, 'utf8').digest();
    const keyId = crypto.createHash('sha256').update(key).digest('hex').slice(0, 16);

    // 3) 解析信封
    const env = JSON.parse(Buffer.from(field.envelope, 'base64').toString('utf8'));
    if (env.suite !== 1) throw new Error('unsupported envelope suite: ' + env.suite);
    if (env.keyId !== keyId) throw new Error('keyId mismatch');

    // 4) 构造 AAD（sym-v1 / field framing）
    function lp(s) {
      const b = Buffer.from(s, 'utf8');
      const l = Buffer.alloc(4);
      l.writeUInt32BE(b.length);
      return Buffer.concat([l, b]);
    }
    const suiteBuf = Buffer.alloc(4);
    suiteBuf.writeUInt32BE(env.suite);
    const aad = Buffer.concat([
      Buffer.from('WB-AAD\0', 'ascii'),
      Buffer.from([1]),
      lp('WBEV1'),
      lp('sym-v1'),
      suiteBuf,
      lp(env.keyId),
      Buffer.from([2, 0, 0])
    ]);

    // 5) AES-256-GCM 解密
    const decipher = crypto.createDecipheriv(
      'aes-256-gcm', key, Buffer.from(env.nonce, 'base64'), { authTagLength: 16 });
    decipher.setAAD(aad);
    decipher.setAuthTag(Buffer.from(env.authTag, 'base64'));
    const plain = Buffer.concat([
      decipher.update(Buffer.from(env.ciphertext, 'base64')),
      decipher.final()
    ]).toString('utf8');
    process.stdout.write('\n@@WB_ATREST_TOKEN@@' + Buffer.from(plain, 'utf8').toString('base64') + '\n');
  } catch (e) {
    process.stderr.write(String((e && e.message) || e));
    process.exit(1);
  }
});
"""


def is_encrypted_field(value):
    """判断字段是否为 5.6.2+ 加密信封（dict 或 Secret 里粘贴的 JSON 字符串）。"""
    if isinstance(value, dict):
        return value.get("$wbEncrypted") == 1
    if isinstance(value, str):
        s = value.strip()
        return s.startswith("{") and "$wbEncrypted" in s
    return False


def _windows_install_candidates():
    """补充 Windows 上的常见安装位置（注册表卸载项 + Programs 目录扫描）。"""
    found = []
    try:
        import winreg
    except ImportError:
        return found
    subkeys = [
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
    ]
    for root, path in subkeys:
        try:
            with winreg.OpenKey(root, path) as k:
                for i in range(winreg.QueryInfoKey(k)[0]):
                    try:
                        with winreg.OpenKey(k, winreg.EnumKey(k, i)) as sub:
                            name = winreg.QueryValueEx(sub, "DisplayName")[0]
                            if "workbuddy" not in str(name).lower():
                                continue
                            for val in ("InstallLocation", "DisplayIcon"):
                                try:
                                    v = str(winreg.QueryValueEx(sub, val)[0]).strip('"')
                                except OSError:
                                    continue
                                if v.lower().endswith(".exe") and os.path.isfile(v):
                                    found.append(v)
                                elif v and os.path.isdir(v):
                                    found.append(os.path.join(v, "WorkBuddy.exe"))
                    except OSError:
                        continue
        except OSError:
            continue
    for base in (os.environ.get("LOCALAPPDATA", ""), os.environ.get("ProgramFiles", "")):
        pdir = os.path.join(base, "Programs")
        try:
            for entry in os.listdir(pdir):
                if "workbuddy" in entry.lower():
                    found.append(os.path.join(pdir, entry, "WorkBuddy.exe"))
        except OSError:
            pass
    return found


def _latest_versioned_electron(install_dir):
    """返回 Windows 版本化安装目录里的真实 Electron 运行时，找不到则返回 None。

    WorkBuddy 5.14+ 在 Windows 上把安装目录下的 WorkBuddy.exe 换成了启动器
    stub（约 0.7MB，负责验签/激活并拉起 UI），真正的 Electron 运行时位于
    versions/<版本>/WorkBuddy-app.exe。stub 不会进入 ELECTRON_RUN_AS_NODE
    的 Node 模式，只会把 activation-log 打到 stdout 并启动客户端界面。
    """
    versions_dir = os.path.join(install_dir, "versions")
    try:
        names = os.listdir(versions_dir)
    except OSError:
        return None
    best_path, best_key = None, None
    for name in names:
        if name.startswith("."):
            continue
        exe = os.path.join(versions_dir, name, "WorkBuddy-app.exe")
        if not os.path.isfile(exe):
            continue
        key = (tuple(int(x) for x in re.findall(r"\d+", name)), name)
        if best_key is None or key > best_key:
            best_path, best_key = exe, key
    return best_path


def _resolve_electron_candidate(path):
    """候选为 WorkBuddy.exe 启动器 stub 时，自动换成同目录的版本化运行时。"""
    if not path:
        return path
    if os.path.basename(path).lower() == "workbuddy.exe":
        real = _latest_versioned_electron(os.path.dirname(os.path.abspath(path)))
        if real:
            return real
    return path


def _electron_binary():
    """定位 WorkBuddy 自带的 Electron 可执行文件（含 workbuddy_storage 原生绑定）。

    可用环境变量 WORKBUDDY_EXE 手动指定完整路径（优先级最高）；Windows 上即使
    指向 WorkBuddy.exe 启动器，也会自动解析到 versions/<版本>/WorkBuddy-app.exe。
    """
    candidates = [os.environ.get("WORKBUDDY_EXE", "").strip('"')]
    if sys.platform == "darwin":
        candidates += [
            "/Applications/WorkBuddy.app/Contents/MacOS/Electron",
            os.path.expanduser("~/Applications/WorkBuddy.app/Contents/MacOS/Electron"),
        ]
    elif sys.platform.startswith("win"):
        local = os.environ.get("LOCALAPPDATA", "")
        program_files = os.environ.get("ProgramFiles", "")
        program_files_x86 = os.environ.get("ProgramFiles(x86)", "")
        candidates += [
            os.path.join(local, "Programs", "WorkBuddy", "WorkBuddy.exe"),
            os.path.join(local, "WorkBuddy", "WorkBuddy.exe"),
            os.path.join(program_files, "WorkBuddy", "WorkBuddy.exe"),
            os.path.join(program_files_x86, "WorkBuddy", "WorkBuddy.exe"),
            os.path.join(local, "Programs", "workbuddy", "WorkBuddy.exe"),
        ]
        candidates += _windows_install_candidates()
        which = shutil.which("WorkBuddy.exe")
        if which:
            candidates.append(which)
    else:
        for name in ("workbuddy", "WorkBuddy"):
            p = shutil.which(name)
            if p:
                candidates.append(p)
    for c in candidates:
        c = _resolve_electron_candidate(c)
        if c and os.path.isfile(c):
            return c
    raise RuntimeError(
        "未找到 WorkBuddy 客户端可执行文件（需已安装并登录 WorkBuddy 才能本机解密）；"
        "如安装在非默认目录，可设置环境变量 WORKBUDDY_EXE 指向客户端可执行文件"
        "（Windows 5.14+ 为 versions/<版本>/WorkBuddy-app.exe）")


def _decrypt_with_native(envelope_b64):
    """调用 WorkBuddy 自带运行时完成解密，返回明文字符串。"""
    exe = _electron_binary()
    fd, script_path = tempfile.mkstemp(prefix="wb_decrypt_", suffix=".js")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(_NODE_SCRIPT)
        env = dict(os.environ)
        env["ELECTRON_RUN_AS_NODE"] = "1"
        try:
            r = subprocess.run(
                [exe, script_path],
                input=json.dumps({"envelope": envelope_b64}).encode("utf-8"),
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30, env=env)
        except subprocess.TimeoutExpired:
            raise RuntimeError("调用 WorkBuddy 原生解密超时")
        if r.returncode != 0:
            err = r.stderr.decode("utf-8", "replace").strip()
            raise RuntimeError("原生解密失败：%s" % (err[:200] or "未知错误"))
        out = r.stdout.decode("utf-8", "replace")
        for line in out.splitlines():
            line = line.strip()
            if not line.startswith(_TOKEN_MARKER):
                continue
            try:
                plain = base64.b64decode(line[len(_TOKEN_MARKER):].strip()).decode("utf-8")
            except Exception:
                raise RuntimeError("原生解密返回了无法解析的结果")
            if plain:
                return plain
        snippet = " | ".join(x.strip() for x in out.strip().splitlines()[:2])[:200]
        raise RuntimeError(
            "原生解密未返回令牌：所用可执行文件可能只是 WorkBuddy 启动器而非真正的 "
            "Electron 运行时（Windows 5.14+ 请使用 versions/<版本>/WorkBuddy-app.exe）"
            + ("；stdout 片段：%s" % snippet if snippet else ""))
    finally:
        try:
            os.unlink(script_path)
        except OSError:
            pass


def decrypt_access_token_field(field):
    """解密登录态里的加密字段信封，返回明文字符串。

    参数 field 可以是 {"$wbEncrypted":1,"envelope":"..."} 字典，也可以是明文字符串
    （明文字符串原样返回，便于调用方统一处理）。
    失败时抛出 RuntimeError / ValueError，错误信息不含任何密钥或明文。
    """
    if isinstance(field, str):
        return field.strip()
    if not isinstance(field, dict) or field.get("$wbEncrypted") != 1:
        raise ValueError("不是 WorkBuddy 5.6.2+ 加密信封字段")
    envelope = field.get("envelope")
    if not isinstance(envelope, str) or not envelope:
        raise ValueError("加密信封缺少 envelope 字段")
    return _decrypt_with_native(envelope)
