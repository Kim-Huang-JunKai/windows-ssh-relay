import argparse
import json
import logging
import os
import secrets
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Dict, Optional, Tuple
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk


BUFFER_SIZE = 64 * 1024
KEY_NAME = "windows_ssh_ed25519"
KEY_COMMENT = "windows-ssh-temporary"
CONNECTOR_KEY_NAME = "windows_ssh_received_ed25519"
APP_BRAND = "KimHuang开发"
DEFAULT_PUBLIC_HOST = "your-domain.example"
APP_BRAND = "KimHuang\u5f00\u53d1"
APP_BRAND = "KimHuang开发"


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def isoformat(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat()


def recv_json_line(conn: socket.socket) -> dict:
    file_obj = conn.makefile("r", encoding="utf-8", newline="\n")
    line = file_obj.readline()
    if not line:
        raise ConnectionError("connection closed")
    if not line.strip():
        raise ConnectionError("empty request")
    try:
        return json.loads(line)
    except json.JSONDecodeError as exc:
        raise ValueError("invalid json request") from exc


def send_json_line(conn: socket.socket, payload: dict) -> None:
    data = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
    conn.sendall(data)


def bridge_bidirectional(left: socket.socket, right: socket.socket) -> None:
    stop = threading.Event()

    def pipe(source: socket.socket, target: socket.socket) -> None:
        try:
            while not stop.is_set():
                data = source.recv(BUFFER_SIZE)
                if not data:
                    break
                target.sendall(data)
        except OSError:
            pass
        finally:
            stop.set()
            for sock in (source, target):
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    sock.close()
                except OSError:
                    pass

    threads = [
        threading.Thread(target=pipe, args=(left, right), daemon=True),
        threading.Thread(target=pipe, args=(right, left), daemon=True),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()


def run_powershell(command: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [
            "powershell",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            command,
        ],
        text=True,
        capture_output=True,
        check=False,
    )


def require_windows() -> None:
    if os.name != "nt":
        raise RuntimeError("this command is only supported on Windows")


def require_admin() -> None:
    require_windows()
    try:
        import ctypes

        if not ctypes.windll.shell32.IsUserAnAdmin():
            raise RuntimeError("administrator privileges are required for sshd management")
    except Exception as exc:
        if isinstance(exc, RuntimeError):
            raise
        raise RuntimeError("failed to determine administrator privileges") from exc


def _run_or_raise(command: str, action: str) -> None:
    result = run_powershell(command)
    if result.returncode != 0:
        stderr = result.stderr.strip()
        stdout = result.stdout.strip()
        details = stderr or stdout or f"exit code {result.returncode}"
        raise RuntimeError(f"{action} failed: {details}")


def enable_sshd() -> None:
    require_admin()
    script = r"""
$ErrorActionPreference = 'Stop'
$cap = Get-WindowsCapability -Online | Where-Object { $_.Name -like 'OpenSSH.Server*' } | Select-Object -First 1
if (-not $cap) { throw 'OpenSSH.Server capability not found' }
if ($cap.State -ne 'Installed') {
  Add-WindowsCapability -Online -Name $cap.Name | Out-Null
}
Set-Service -Name sshd -StartupType Automatic
Start-Service sshd
$rule = Get-NetFirewallRule -Name 'windows-ssh-sshd' -ErrorAction SilentlyContinue
if (-not $rule) {
  New-NetFirewallRule -Name 'windows-ssh-sshd' -DisplayName 'windows-ssh OpenSSH Server' -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort 22 | Out-Null
} else {
  Enable-NetFirewallRule -Name 'windows-ssh-sshd' | Out-Null
}
"""
    _run_or_raise(script, "enable sshd")


def disable_sshd() -> None:
    require_admin()
    script = r"""
$ErrorActionPreference = 'Stop'
if (Get-Service -Name sshd -ErrorAction SilentlyContinue) {
  if ((Get-Service -Name sshd).Status -ne 'Stopped') {
    Stop-Service sshd -Force
  }
  Set-Service -Name sshd -StartupType Disabled
}
$rule = Get-NetFirewallRule -Name 'windows-ssh-sshd' -ErrorAction SilentlyContinue
if ($rule) {
  Disable-NetFirewallRule -Name 'windows-ssh-sshd' | Out-Null
}
"""
    _run_or_raise(script, "disable sshd")


def release_tcp_port(port: int) -> list[int]:
    require_admin()
    script = rf"""
$ErrorActionPreference = 'Stop'
$pids = Get-NetTCPConnection -LocalPort {port} -ErrorAction SilentlyContinue |
  Select-Object -ExpandProperty OwningProcess -Unique
if (-not $pids) {{
  exit 0
}}
foreach ($pid in $pids) {{
  if ($pid -ne {os.getpid()}) {{
    Stop-Process -Id $pid -Force -ErrorAction Stop
    Write-Output $pid
  }}
}}
"""
    result = run_powershell(script)
    if result.returncode != 0:
        details = (result.stderr or result.stdout).strip() or f"exit code {result.returncode}"
        raise RuntimeError(f"释放端口 {port} 失败: {details}")
    killed = []
    for line in result.stdout.splitlines():
        line = line.strip()
        if line.isdigit():
            killed.append(int(line))
    return killed


def try_release_tcp_port(port: int, on_output=None) -> None:
    try:
        killed = release_tcp_port(port)
        if on_output:
            if killed:
                on_output(f"已释放占用端口 {port} 的进程: {', '.join(str(pid) for pid in killed)}")
            else:
                on_output(f"端口 {port} 没有发现需释放的本机占用")
    except Exception as exc:
        if on_output:
            on_output(f"尝试释放端口 {port} 失败: {exc}")


def print_json(payload: dict) -> None:
    output = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    if sys.stdout is not None:
        sys.stdout.write(output)
        return
    logging.info(output.rstrip())


def app_base_dir() -> str:
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


def app_resource_path(name: str) -> str:
    if getattr(sys, "frozen", False):
        base = getattr(sys, "_MEIPASS", app_base_dir())
        bundled = os.path.join(base, name)
        if os.path.exists(bundled):
            return bundled
    return os.path.join(app_base_dir(), name)


def current_user_home_dir() -> str:
    if os.name == "nt":
        result = run_powershell("[Environment]::GetFolderPath('UserProfile')")
        if result.returncode == 0 and result.stdout.strip():
            return result.stdout.strip()
    return os.path.expanduser("~")


def app_data_dir() -> str:
    if os.name == "nt":
        base = tempfile.gettempdir()
        path = os.path.join(base, "windows-ssh")
    else:
        path = os.path.join(current_user_home_dir(), ".windows-ssh")
    os.makedirs(path, exist_ok=True)
    return path


def app_config_path() -> str:
    return os.path.join(app_data_dir(), "config.json")


def load_app_config() -> dict:
    path = app_config_path()
    if not os.path.exists(path):
        return {}
    with open(path, "r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        return {}
    return data


def save_app_config(payload: dict) -> str:
    path = app_config_path()
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        json.dump(payload, handle, ensure_ascii=False, indent=2)
    return path


def key_dir() -> str:
    path = os.path.join(app_data_dir(), "keys")
    os.makedirs(path, exist_ok=True)
    return path


def private_key_path() -> str:
    return os.path.join(key_dir(), KEY_NAME)


def public_key_path() -> str:
    return private_key_path() + ".pub"


def connector_key_dir() -> str:
    path = os.path.join(app_data_dir(), "connector_keys")
    os.makedirs(path, exist_ok=True)
    return path


def connector_private_key_path() -> str:
    return os.path.join(connector_key_dir(), CONNECTOR_KEY_NAME)


def ssh_config_path() -> str:
    return os.path.join(current_user_home_dir(), ".ssh", "config")


def build_ssh_config_snippet(host_alias: str, host_name: str, user: str, port: int, identity_file: str) -> str:
    return (
        f"Host {host_alias}\n"
        f"    HostName {host_name}\n"
        f"    User {user}\n"
        f"    Port {port}\n"
        f"    IdentityFile {identity_file.replace(os.sep, '/')}\n"
        f"    IdentitiesOnly yes\n"
        f"    ServerAliveInterval 30\n"
        f"    TCPKeepAlive yes\n"
    )


def write_ssh_config_entry(host_alias: str, snippet: str) -> str:
    path = ssh_config_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    begin = f"# >>> windows-ssh {host_alias} >>>"
    end = f"# <<< windows-ssh {host_alias} <<<"
    block = f"{begin}\n{snippet}{end}\n"
    existing = ""
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as handle:
            existing = handle.read()
    if begin in existing and end in existing:
        start = existing.index(begin)
        finish = existing.index(end, start) + len(end)
        if finish < len(existing) and existing[finish:finish + 1] == "\n":
            finish += 1
        updated = existing[:start] + block + existing[finish:]
    else:
        updated = existing.rstrip() + ("\n\n" if existing.strip() else "") + block
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(updated)
    return path


def require_ssh_keygen() -> str:
    ssh_keygen = shutil.which("ssh-keygen")
    if not ssh_keygen:
        raise RuntimeError("未找到 ssh-keygen，请先安装 OpenSSH Client")
    return ssh_keygen


def generate_operator_keypair(overwrite: bool = True) -> Tuple[str, str]:
    ssh_keygen = require_ssh_keygen()
    priv = private_key_path()
    pub = public_key_path()
    if overwrite:
        for path in (priv, pub):
            if os.path.exists(path):
                os.remove(path)
    elif os.path.exists(priv) and os.path.exists(pub):
        return priv, pub
    result = subprocess.run(
        [
            ssh_keygen,
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-C",
            KEY_COMMENT,
            "-f",
            priv,
        ],
        text=True,
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        # Some Windows OpenSSH builds create the private key successfully but fail while
        # writing the .pub file. Recover the public key from the generated private key.
        if not os.path.exists(priv):
            details = (result.stderr or result.stdout).strip() or f"exit code {result.returncode}"
            raise RuntimeError(f"生成密钥失败: {details}")
        derive = subprocess.run(
            [ssh_keygen, "-y", "-f", priv],
            text=True,
            capture_output=True,
            check=False,
        )
        if derive.returncode != 0 or not derive.stdout.strip():
            details = (result.stderr or result.stdout).strip() or f"exit code {result.returncode}"
            derive_details = (derive.stderr or derive.stdout).strip()
            if derive_details:
                details = f"{details}; derive public key failed: {derive_details}"
            raise RuntimeError(f"生成密钥失败: {details}")
        if os.path.exists(pub):
            os.remove(pub)
        with open(pub, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(derive.stdout.strip() + "\n")
    return priv, pub


def delete_operator_keypair() -> None:
    removed = False
    for path in (private_key_path(), public_key_path()):
        if os.path.exists(path):
            os.remove(path)
            removed = True
    if not removed:
        raise RuntimeError("未找到可删除的密钥文件")


def read_public_key() -> str:
    path = public_key_path()
    if not os.path.exists(path):
        raise RuntimeError("未找到公钥，请先在服务端生成密钥")
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read().strip()


def current_windows_identity() -> str:
    require_windows()
    result = subprocess.run(["whoami"], text=True, capture_output=True, check=False)
    if result.returncode != 0:
        details = (result.stderr or result.stdout).strip() or f"exit code {result.returncode}"
        raise RuntimeError(f"无法识别当前 Windows 用户: {details}")
    return result.stdout.strip()


def recommended_ssh_login() -> str:
    identity = current_windows_identity()
    if identity.startswith("MicrosoftAccount\\"):
        return identity
    return _normalize_windows_identity(identity)


def authorized_keys_path() -> str:
    return os.path.join(current_user_home_dir(), ".ssh", "authorized_keys")


def administrators_authorized_keys_path() -> str:
    program_data = os.environ.get("ProgramData", r"C:\ProgramData")
    return os.path.join(program_data, "ssh", "administrators_authorized_keys")


def is_current_user_admin() -> bool:
    require_windows()
    result = run_powershell(
        "[Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent() | "
        "ForEach-Object { $_.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }"
    )
    if result.returncode != 0:
        details = (result.stderr or result.stdout).strip() or f"exit code {result.returncode}"
        raise RuntimeError(f"failed to determine whether current user is administrator: {details}")
    return result.stdout.strip().lower() == "true"


def _normalize_windows_identity(identity: str) -> str:
    identity = identity.strip()
    if "\\" in identity:
        return identity.split("\\", 1)[1]
    return identity


def fix_authorized_keys_permissions(path: str) -> None:
    require_windows()
    path = os.path.abspath(path)
    current_user = _normalize_windows_identity(current_windows_identity())
    if os.path.normcase(path) == os.path.normcase(administrators_authorized_keys_path()):
        script = rf"""
$ErrorActionPreference = 'Stop'
$path = '{path}'
if (-not (Test-Path -LiteralPath $path)) {{ throw 'file not found' }}
icacls $path /inheritance:r | Out-Null
icacls $path /grant:r 'Administrators:F' 'SYSTEM:F' | Out-Null
"""
    else:
        directory = os.path.dirname(path)
        script = rf"""
$ErrorActionPreference = 'Stop'
$path = '{path}'
$dir = '{directory}'
if (-not (Test-Path -LiteralPath $dir)) {{ New-Item -ItemType Directory -Path $dir -Force | Out-Null }}
icacls $dir /inheritance:r | Out-Null
icacls $dir /grant:r '{current_user}:(OI)(CI)F' 'SYSTEM:(OI)(CI)F' 'Administrators:(OI)(CI)F' | Out-Null
if (-not (Test-Path -LiteralPath $path)) {{ throw 'file not found' }}
icacls $path /inheritance:r | Out-Null
icacls $path /grant:r '{current_user}:F' 'SYSTEM:F' 'Administrators:F' | Out-Null
"""
    result = run_powershell(script)
    if result.returncode != 0:
        details = (result.stderr or result.stdout).strip() or f"exit code {result.returncode}"
        raise RuntimeError(f"fix authorized_keys permissions failed: {details}")


def _append_public_key_to_file(path: str, key_text: str) -> str:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    existing_lines = []
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as handle:
            existing_lines = [line.rstrip("\r\n") for line in handle]
    if key_text not in existing_lines:
        with open(path, "a", encoding="utf-8") as handle:
            if existing_lines and existing_lines[-1] != "":
                handle.write("\n")
            handle.write(key_text + "\n")
    return path


def _remove_public_key_from_file(path: str, key_text: str) -> bool:
    if not os.path.exists(path):
        return False
    with open(path, "r", encoding="utf-8") as handle:
        lines = [line.rstrip("\r\n") for line in handle]
    new_lines = [line for line in lines if line.strip() != key_text]
    if len(new_lines) == len(lines):
        return False
    with open(path, "w", encoding="utf-8") as handle:
        if new_lines:
            handle.write("\n".join(new_lines) + "\n")
    return True


def authorization_target_paths() -> list[str]:
    paths = [authorized_keys_path()]
    if is_current_user_admin():
        paths.append(administrators_authorized_keys_path())
    return paths


def authorize_current_user_key(public_key: Optional[str] = None) -> str:
    key_text = (public_key or read_public_key()).strip()
    if not key_text:
        raise RuntimeError("公钥内容为空")
    written_paths = []
    for path in authorization_target_paths():
        written_path = _append_public_key_to_file(path, key_text)
        fix_authorized_keys_permissions(written_path)
        written_paths.append(written_path)
    return "\n".join(written_paths)


def revoke_current_user_key(public_key: Optional[str] = None) -> str:
    key_text = (public_key or read_public_key()).strip()
    removed_paths = [path for path in authorization_target_paths() if _remove_public_key_from_file(path, key_text)]
    if not removed_paths:
        raise RuntimeError("未在任何 authorized_keys 文件中找到该公钥")
    return "\n".join(removed_paths)


def export_connection_bundle(bundle_path: str, host: str, port: int, user: str) -> str:
    if not os.path.exists(private_key_path()):
        raise RuntimeError("未找到私钥，请先在客户端生成密钥")
    with open(private_key_path(), "r", encoding="utf-8") as handle:
        private_key = handle.read()
    bundle = {
        "host": host,
        "port": port,
        "user": user,
        "private_key": private_key,
        "created_at": isoformat(utc_now()),
    }
    with open(bundle_path, "w", encoding="utf-8") as handle:
        json.dump(bundle, handle, ensure_ascii=False, indent=2)
    return bundle_path


def import_connection_bundle(bundle_path: str) -> dict:
    with open(bundle_path, "r", encoding="utf-8") as handle:
        bundle = json.load(handle)
    required = ("host", "port", "user", "private_key")
    missing = [key for key in required if not bundle.get(key)]
    if missing:
        raise RuntimeError(f"连接文件缺少字段: {', '.join(missing)}")
    return bundle


def fix_private_key_permissions(path: str) -> None:
    require_windows()
    current_user = current_windows_identity()
    script = rf"""
$ErrorActionPreference = 'Stop'
$path = '{os.path.abspath(path)}'
$acl = New-Object System.Security.AccessControl.FileSecurity
$acl.SetAccessRuleProtection($true, $false)
$rules = @(
    (New-Object System.Security.AccessControl.FileSystemAccessRule -ArgumentList '{current_user}', 'FullControl', 'Allow'),
    (New-Object System.Security.AccessControl.FileSystemAccessRule -ArgumentList 'NT AUTHORITY\SYSTEM', 'FullControl', 'Allow'),
    (New-Object System.Security.AccessControl.FileSystemAccessRule -ArgumentList 'BUILTIN\Administrators', 'FullControl', 'Allow')
)
foreach ($rule in $rules) {{
    $acl.AddAccessRule($rule) | Out-Null
}}
Set-Acl -LiteralPath $path -AclObject $acl
"""
    result = run_powershell(script)
    if result.returncode != 0:
        details = (result.stderr or result.stdout).strip() or f"exit code {result.returncode}"
        raise RuntimeError(f"fix connector private key permissions failed: {details}")


def install_connector_private_key(private_key_text: str) -> str:
    path = connector_private_key_path()
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(private_key_text.strip() + "\n")
    fix_private_key_permissions(path)
    return path


def launch_ssh_terminal(host: str, port: int, user: str, key_path: str) -> None:
    ssh_path = shutil.which("ssh")
    if not ssh_path:
        raise RuntimeError("未找到 ssh 客户端，请先安装 OpenSSH Client")
    args = [
        ssh_path,
        "-i",
        key_path,
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "PreferredAuthentications=publickey,password",
        "-o",
        "PubkeyAuthentication=yes",
        "-p",
        str(port),
    ]
    if "@" in user:
        args.extend(["-l", user, host])
    else:
        args.append(f"{user}@{host}")
    command_line = subprocess.list2cmdline(args)
    subprocess.Popen(["cmd.exe", "/k", command_line], creationflags=subprocess.CREATE_NEW_CONSOLE)


def executable_command() -> list[str]:
    if getattr(sys, "frozen", False):
        return [sys.executable]
    return [sys.executable, os.path.abspath(__file__)]


class ManagedProcess:
    def __init__(self, name: str, on_output):
        self.name = name
        self.on_output = on_output
        self.process: Optional[subprocess.Popen] = None
        self.thread: Optional[threading.Thread] = None

    def start(self, args: list[str]) -> None:
        if self.is_running():
            raise RuntimeError(f"{self.name} 已经在运行")
        command = executable_command() + args
        self.process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            text=True,
            bufsize=1,
        )
        self.thread = threading.Thread(target=self._read_output, daemon=True)
        self.thread.start()
        self.on_output(f"[{self.name}] 已启动: {' '.join(command)}")

    def stop(self) -> None:
        if not self.process:
            return
        self.on_output(f"[{self.name}] 正在停止")
        self.process.terminate()
        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(timeout=5)
        finally:
            self.process = None

    def is_running(self) -> bool:
        return self.process is not None and self.process.poll() is None

    def _read_output(self) -> None:
        assert self.process is not None
        if self.process.stdout is not None:
            for line in self.process.stdout:
                self.on_output(f"[{self.name}] {line.rstrip()}")
        code = self.process.wait()
        self.on_output(f"[{self.name}] 已退出，返回码 {code}")
        self.process = None


class AppGUI:
    def __init__(self) -> None:
        self.root = tk.Tk()
        self.root.title(f"{APP_BRAND} Windows SSH 临时访问工具")
        self._apply_window_icon()
        self.root.geometry("1180x860")
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self._config_save_job = None
        self._task_lock = threading.Lock()
        self._task_running = False
        self._task_name = ""

        self.server_process = ManagedProcess("server", self._append_log_threadsafe)
        self.agent_process = ManagedProcess("agent", self._append_log_threadsafe)

        self._build_form()

    def _apply_window_icon(self) -> None:
        icon_path = app_resource_path("app.ico")
        if not os.path.exists(icon_path):
            return
        try:
            self.root.iconbitmap(icon_path)
        except Exception:
            pass

    def _build_form(self) -> None:
        notebook = ttk.Notebook(self.root)
        notebook.pack(fill="both", expand=True, padx=10, pady=(10, 6))

        self.server_tab = ttk.Frame(notebook)
        self.agent_tab = ttk.Frame(notebook)
        self.connector_tab = ttk.Frame(notebook)
        self.help_tab = ttk.Frame(notebook)
        self.log_tab = ttk.Frame(notebook)

        notebook.add(self.server_tab, text="服务端")
        notebook.add(self.agent_tab, text="客户端")
        notebook.add(self.connector_tab, text="连接端")
        notebook.add(self.help_tab, text="使用说明")
        notebook.add(self.log_tab, text="日志")

        self.server_host = tk.StringVar(value="0.0.0.0")
        self.server_port = tk.StringVar(value="9000")
        self.server_public_host = tk.StringVar(value=DEFAULT_PUBLIC_HOST)
        self.server_bind_host = tk.StringVar(value="0.0.0.0")
        self.server_bind_port = tk.StringVar(value="22022")
        self.server_ttl_seconds = tk.StringVar(value="43200")

        self.public_server_host = tk.StringVar(value=DEFAULT_PUBLIC_HOST)
        self.device_id = tk.StringVar(value="dev-box-01")
        self.secret = tk.StringVar(value="CHANGE_ME")
        self.target_host = tk.StringVar(value="127.0.0.1")
        self.target_port = tk.StringVar(value="22")
        self.ssh_user = tk.StringVar(value="")
        self.server_resolved_ip = tk.StringVar(value="未解析")
        self.client_resolved_ip = tk.StringVar(value="未解析")
        self.current_windows_user = tk.StringVar(value="未检测")
        self.key_status = tk.StringVar(value="未生成")
        self.key_path_text = tk.StringVar(value=private_key_path())
        self.authorized_keys_text = tk.StringVar(value=authorized_keys_path())
        self.ssh_command_preview = tk.StringVar(value=f'ssh -i "{private_key_path()}" -l "<Windows用户名>" {DEFAULT_PUBLIC_HOST} -p 22022')
        self.server_status = tk.StringVar(value="未启动")
        self.server_steps = tk.StringVar(value="1. 填写域名和端口  2. 启动服务端  3. 等客户端页显示客户端运行中  4. 启用 SSH 入口")
        self.agent_status = tk.StringVar(value="未启动")
        self.agent_steps = tk.StringVar(value="1. 检测当前用户  2. 生成临时密钥  3. 授权公钥  4. 启动客户端  5. 导出连接信息给连接端")
        self.connector_status = tk.StringVar(value="未导入连接信息")
        self.connector_steps = tk.StringVar(value="1. 导入连接信息  2. 检查命令和私钥路径  3. 打开 SSH 终端")
        self.help_status = tk.StringVar(value=f"配置文件：{app_config_path()}")
        self.help_steps = tk.StringVar(value="按服务端、客户端、连接端三个流程执行。配置会自动保存。")
        self.server_agent_indicator = tk.StringVar(value="● 离线")
        self.agent_server_indicator = tk.StringVar(value="● 未连接")
        self.server_listener_indicator = tk.StringVar(value="● 未启用")
        self.connector_bundle_path = tk.StringVar(value="")
        self.connector_alias = tk.StringVar(value="kim-relay")
        self.connector_host = tk.StringVar(value="")
        self.connector_port = tk.StringVar(value="22022")
        self.connector_user = tk.StringVar(value="")
        self.connector_key_path = tk.StringVar(value=connector_private_key_path())
        self.connector_command_preview = tk.StringVar(value=f'ssh -i "{connector_private_key_path()}" -l "<Windows用户名>" {DEFAULT_PUBLIC_HOST} -p 22022')

        self._config_variables = [
            ("server_host", self.server_host),
            ("server_port", self.server_port),
            ("server_public_host", self.server_public_host),
            ("server_bind_host", self.server_bind_host),
            ("server_bind_port", self.server_bind_port),
            ("server_ttl_seconds", self.server_ttl_seconds),
            ("public_server_host", self.public_server_host),
            ("device_id", self.device_id),
            ("secret", self.secret),
            ("target_host", self.target_host),
            ("target_port", self.target_port),
            ("ssh_user", self.ssh_user),
            ("connector_host", self.connector_host),
            ("connector_port", self.connector_port),
            ("connector_user", self.connector_user),
            ("connector_bundle_path", self.connector_bundle_path),
            ("connector_alias", self.connector_alias),
        ]
        self._load_config_into_vars()

        self._build_server_tab()
        self._build_agent_tab()
        self._build_connector_tab()
        self._build_help_tab()
        self._build_log_tab()
        self._wire_preview_updates()
        self._wire_config_autosave()
        self.refresh_server_resolution()
        self.refresh_client_resolution()
        self.refresh_current_user()
        self.refresh_key_status()
        self.refresh_ssh_preview()
        self.refresh_connector_preview()
        self.root.after(1500, self.poll_runtime_status)

    def _build_server_tab(self) -> None:
        self._build_status_block(self.server_tab, self.server_steps, self.server_status, 0)
        self._labeled_entry(self.server_tab, "监听地址", self.server_host, 0)
        self._labeled_entry(self.server_tab, "控制端口", self.server_port, 1, row_offset=2)
        self._labeled_entry(self.server_tab, "对外访问域名", self.server_public_host, 2, row_offset=2)
        self._labeled_entry(self.server_tab, "SSH 入口监听地址", self.server_bind_host, 3, row_offset=2)
        self._labeled_entry(self.server_tab, "SSH 入口端口", self.server_bind_port, 4, row_offset=2)
        self._labeled_entry(self.server_tab, "入口有效期(秒)", self.server_ttl_seconds, 5, row_offset=2)
        self._labeled_entry(self.server_tab, "设备编号", self.device_id, 6, row_offset=2)
        self._labeled_entry(self.server_tab, "设备密钥", self.secret, 7, show="*", row_offset=2)
        ttk.Label(self.server_tab, text="设备编号/设备密钥说明").grid(row=10, column=0, padx=10, pady=8, sticky="w")
        ttk.Label(self.server_tab, text="这是服务端和客户端之间的共享标识，两个页面必须完全一致。").grid(row=10, column=1, padx=10, pady=8, sticky="w")

        ttk.Label(self.server_tab, text="DNS 解析参考(仅参考，不参与连接)").grid(row=11, column=0, padx=10, pady=8, sticky="w")
        ttk.Label(self.server_tab, textvariable=self.server_resolved_ip).grid(row=11, column=1, padx=10, pady=8, sticky="w")
        self._build_indicator_row(self.server_tab, "客户端在线状态", row=12, canvas_attr="server_agent_light", text_var=self.server_agent_indicator)
        self._build_indicator_row(self.server_tab, "SSH 入口状态", row=13, canvas_attr="server_listener_light", text_var=self.server_listener_indicator)

        ttk.Button(self.server_tab, text="解析域名", command=self.refresh_server_resolution).grid(row=15, column=0, padx=10, pady=10, sticky="ew")
        ttk.Button(self.server_tab, text="步骤2：启动服务端", command=self.start_server).grid(row=15, column=1, padx=10, pady=10, sticky="ew")
        ttk.Button(self.server_tab, text="停止服务端", command=self.stop_server).grid(row=16, column=0, padx=10, pady=10, sticky="ew")
        ttk.Button(self.server_tab, text="步骤4：客户端在线后启用 SSH 入口", command=self.open_public_port).grid(row=16, column=1, padx=10, pady=10, sticky="ew")
        ttk.Button(self.server_tab, text="关闭 SSH 入口", command=self.close_public_port).grid(row=17, column=0, padx=10, pady=10, sticky="ew")

        server_note = (
            "说明:\n"
            "1. 步骤2“启动服务端”只启动控制服务，不代表已经能 SSH 访问。\n"
            "2. 必须等客户端页显示“客户端运行中”后，再点步骤4启用 SSH 入口。\n"
            "3. 控制端口给客户端 agent 使用，不要直接拿来 ssh。\n"
            "4. SSH 登录用户名属于客户端 Windows 用户，不属于服务端，所以这里不再填写。\n"
            "5. 对外访问域名只给连接端使用，DNS 解析结果只是参考，可能不是最终公网出口。\n"
            "6. 报错 agent offline or secret invalid 时，先检查客户端是否已启动，设备编号和设备密钥是否一致。\n"
            "7. 所有启动动作都会自动尝试释放相关端口占用。"
        )
        ttk.Label(self.server_tab, text=server_note, justify="left").grid(row=18, column=0, columnspan=2, padx=10, pady=(8, 12), sticky="w")
        self.server_tab.columnconfigure(1, weight=1)

    def _build_agent_tab(self) -> None:
        self._build_status_block(self.agent_tab, self.agent_steps, self.agent_status, 0)
        left = ttk.LabelFrame(self.agent_tab, text="连接配置")
        right = ttk.LabelFrame(self.agent_tab, text="用户与密钥")
        left.grid(row=2, column=0, padx=(10, 5), pady=10, sticky="nsew")
        right.grid(row=2, column=1, padx=(5, 10), pady=10, sticky="nsew")

        self._labeled_entry(left, "服务端地址", self.public_server_host, 0)
        self._labeled_entry(left, "服务端端口", self.server_port, 1)
        self._labeled_entry(left, "设备编号", self.device_id, 2)
        self._labeled_entry(left, "设备密钥", self.secret, 3, show="*")
        self._labeled_entry(left, "本机目标地址", self.target_host, 4)
        self._labeled_entry(left, "本机目标端口", self.target_port, 5)
        ttk.Label(left, text="服务端 DNS 参考").grid(row=6, column=0, padx=10, pady=8, sticky="w")
        ttk.Label(left, textvariable=self.client_resolved_ip).grid(row=6, column=1, padx=10, pady=8, sticky="w")
        self._build_indicator_row(left, "服务端连接状态", row=7, canvas_attr="agent_server_light", text_var=self.agent_server_indicator)
        ttk.Label(left, text="设备编号/设备密钥说明").grid(row=8, column=0, padx=10, pady=8, sticky="w")
        ttk.Label(left, text="必须与服务端页完全一致，否则服务端不会识别这台客户端。", justify="left").grid(row=8, column=1, padx=10, pady=8, sticky="w")

        ttk.Label(right, text="当前 Windows 用户").grid(row=0, column=0, padx=10, pady=8, sticky="w")
        ttk.Label(right, textvariable=self.current_windows_user, justify="left").grid(row=0, column=1, padx=10, pady=8, sticky="w")
        ttk.Label(right, text="authorized_keys 文件").grid(row=1, column=0, padx=10, pady=8, sticky="w")
        ttk.Label(right, textvariable=self.authorized_keys_text, justify="left").grid(row=1, column=1, padx=10, pady=8, sticky="w")
        ttk.Label(right, text="临时密钥状态").grid(row=2, column=0, padx=10, pady=8, sticky="w")
        ttk.Label(right, textvariable=self.key_status).grid(row=2, column=1, padx=10, pady=8, sticky="w")
        ttk.Label(right, text="临时私钥文件").grid(row=3, column=0, padx=10, pady=8, sticky="w")
        ttk.Label(right, textvariable=self.key_path_text, justify="left").grid(row=3, column=1, padx=10, pady=8, sticky="w")

        button_bar = ttk.Frame(self.agent_tab)
        button_bar.grid(row=3, column=0, columnspan=2, padx=10, pady=10, sticky="ew")
        for col in range(3):
            button_bar.columnconfigure(col, weight=1)
        ttk.Button(button_bar, text="检测当前用户", command=self.refresh_current_user).grid(row=0, column=0, padx=5, pady=5, sticky="ew")
        ttk.Button(button_bar, text="解析服务端", command=self.refresh_client_resolution).grid(row=0, column=1, padx=5, pady=5, sticky="ew")
        ttk.Button(button_bar, text="启动客户端(自动开 SSH)", command=self.start_agent).grid(row=0, column=2, padx=5, pady=5, sticky="ew")
        ttk.Button(button_bar, text="生成临时密钥", command=self.generate_keypair).grid(row=1, column=0, padx=5, pady=5, sticky="ew")
        ttk.Button(button_bar, text="删除临时密钥", command=self.delete_keypair).grid(row=1, column=1, padx=5, pady=5, sticky="ew")
        ttk.Button(button_bar, text="停止客户端(自动关 SSH)", command=self.stop_agent).grid(row=1, column=2, padx=5, pady=5, sticky="ew")
        ttk.Button(button_bar, text="授权当前用户公钥", command=self.authorize_current_user).grid(row=2, column=0, padx=5, pady=5, sticky="ew")
        ttk.Button(button_bar, text="撤销当前用户公钥", command=self.revoke_current_user).grid(row=2, column=1, padx=5, pady=5, sticky="ew")
        ttk.Button(button_bar, text="导出连接信息", command=self.export_connection_bundle_ui).grid(row=2, column=2, padx=5, pady=5, sticky="ew")

        account_note = (
            "客户端说明:\n"
            "1. 第一次使用建议先“检测当前用户 -> 生成临时密钥 -> 授权当前用户公钥”。\n"
            "2. 本机目标地址/端口默认是 127.0.0.1:22，通常不需要修改。\n"
            "3. 更换客户端机器或 Windows 登录用户后，需要重新授权当前用户公钥。\n"
            "4. 导出的连接文件使用的是本页填写的服务端地址。\n"
            "5. 配置会自动保存，下次打开会自动恢复。"
        )
        ttk.Label(self.agent_tab, text=account_note, justify="left").grid(row=4, column=0, columnspan=2, padx=10, pady=(0, 12), sticky="w")
        self.agent_tab.columnconfigure(0, weight=1)
        self.agent_tab.columnconfigure(1, weight=1)

    def _build_connector_tab(self) -> None:
        self._build_status_block(self.connector_tab, self.connector_steps, self.connector_status, 0)
        self._labeled_entry(self.connector_tab, "连接信息文件", self.connector_bundle_path, 0, row_offset=2)
        self._labeled_entry(self.connector_tab, "IDE Host 别名", self.connector_alias, 1, row_offset=2)
        self._labeled_entry(self.connector_tab, "服务端地址", self.connector_host, 2, row_offset=2)
        self._labeled_entry(self.connector_tab, "SSH 入口端口", self.connector_port, 3, row_offset=2)
        self._labeled_entry(self.connector_tab, "SSH 登录用户名", self.connector_user, 4, row_offset=2)
        self._labeled_entry(self.connector_tab, "已安装私钥文件", self.connector_key_path, 5, row_offset=2)

        ttk.Button(self.connector_tab, text="选择连接文件", command=self.select_connection_bundle).grid(row=8, column=0, padx=10, pady=10, sticky="ew")
        ttk.Button(self.connector_tab, text="导入连接文件", command=self.import_connection_bundle_ui).grid(row=8, column=1, padx=10, pady=10, sticky="ew")
        ttk.Button(self.connector_tab, text="打开 SSH 终端", command=self.launch_connector_ssh).grid(row=9, column=0, padx=10, pady=10, sticky="ew")
        ttk.Button(self.connector_tab, text="复制 SSH Config", command=self.copy_ssh_config_snippet).grid(row=9, column=1, padx=10, pady=10, sticky="ew")
        ttk.Button(self.connector_tab, text="写入 SSH Config", command=self.write_ssh_config_ui).grid(row=10, column=0, padx=10, pady=10, sticky="ew")

        ttk.Label(self.connector_tab, text="连接命令").grid(row=11, column=0, padx=10, pady=(12, 6), sticky="w")
        preview = ttk.Entry(self.connector_tab, textvariable=self.connector_command_preview, state="readonly")
        preview.grid(row=11, column=1, padx=10, pady=(12, 6), sticky="ew")

        connector_note = (
            "连接端注意事项:\n"
            "1. 连接文件来自客户端页导出的 JSON。\n"
            "2. 导入后会自动安装私钥，不需要手动改名。\n"
            "3. 复制或写入 SSH Config 后，IDE 里可直接使用 Host 别名连接。\n"
            "4. IdentitiesOnly yes 表示只使用当前指定的私钥，不尝试其他密钥。\n"
            "5. ServerAliveInterval 30 表示每 30 秒发送一次保活包，减少空闲断开。\n"
            "6. TCPKeepAlive yes 表示启用系统 TCP 保活，帮助发现断开的连接。"
        )
        ttk.Label(self.connector_tab, text=connector_note, justify="left").grid(row=12, column=0, columnspan=2, padx=10, pady=(8, 12), sticky="w")
        self.connector_tab.columnconfigure(1, weight=1)

    def _build_log_tab(self) -> None:
        self.log_text = scrolledtext.ScrolledText(self.log_tab, wrap="word", state="disabled")
        self.log_text.pack(fill="both", expand=True, padx=10, pady=10)
        ttk.Button(self.log_tab, text="清空日志", command=self.clear_log).pack(anchor="e", padx=10, pady=(0, 10))

    def _build_help_tab(self) -> None:
        self._build_status_block(self.help_tab, self.help_steps, self.help_status, 0)
        help_text = scrolledtext.ScrolledText(self.help_tab, wrap="word")
        help_text.grid(row=2, column=0, columnspan=2, padx=10, pady=10, sticky="nsew")
        help_text.insert(
            "1.0",
            f"""{APP_BRAND} 使用说明

服务端流程
1. 填写“对外访问域名”、控制端口、SSH 入口端口。
2. 点击“启动服务端”。
3. 等待“客户端在线状态”变成绿色在线。
4. 点击“启用 SSH 入口”。
5. 需要结束访问时，点击“关闭 SSH 入口”。

客户端流程
1. 填写服务端地址、设备编号、设备密钥。
2. 确认“本机目标地址/端口”默认是 127.0.0.1 和 22。
3. 点击“检测当前用户”确认当前 Windows 用户。
4. 第一次使用时点击“生成临时密钥”，之后如无泄露可复用现有密钥。
5. 点击“授权当前用户公钥”。
6. 点击“启动客户端”。
7. 点击“导出连接信息”发给连接端。

连接端流程
1. 导入客户端导出的连接信息文件。
2. 程序会自动安装私钥并修复私钥权限。
3. 检查 SSH 命令预览是否正确。
4. 点击“打开 SSH 终端”。

换了客户端环境时该怎么做
1. 一般只需要重新“检测当前用户”和“授权当前用户公钥”。
2. 不需要默认就删除旧密钥或重启服务端。
3. 如果更换了客户端机器或 Windows 登录用户，必须重新授权公钥。
4. 如果怀疑密钥泄露，再执行“撤销公钥 -> 删除密钥 -> 生成新密钥 -> 再授权”。

注意事项
1. 设备编号和设备密钥在服务端与客户端必须完全一致。
2. 服务端“对外访问域名”只是给外部连接使用，不参与本机监听。
3. SSH 登录用户名属于客户端 Windows 用户，不属于服务端。
4. 配置会自动保存到本机配置文件，重启程序后会自动恢复。
5. 真正的 Windows 数字签名需要代码签名证书；当前版本已加入 {APP_BRAND} 品牌标识与文件元数据，但不等于正式代码签名。
""",
        )
        help_text.configure(state="disabled")
        self.help_tab.columnconfigure(0, weight=1)
        self.help_tab.rowconfigure(2, weight=1)

    def _load_config_into_vars(self) -> None:
        config = load_app_config()
        for key, variable in self._config_variables:
            value = config.get(key)
            if value not in (None, ""):
                variable.set(str(value))

    def _config_payload(self) -> dict:
        return {key: variable.get() for key, variable in self._config_variables}

    def _save_config_safely(self) -> None:
        try:
            save_app_config(self._config_payload())
            self.help_status.set(f"配置文件：{app_config_path()}（已保存）")
        except Exception as exc:
            self.append_log(f"[config] 保存配置失败: {exc}")

    def _schedule_config_save(self) -> None:
        if self._config_save_job is not None:
            try:
                self.root.after_cancel(self._config_save_job)
            except Exception:
                pass
        self._config_save_job = self.root.after(400, self._save_config_safely)

    def _wire_config_autosave(self) -> None:
        for _, variable in self._config_variables:
            variable.trace_add("write", lambda *_: self._schedule_config_save())

    def _build_indicator_row(self, parent, label: str, row: int, canvas_attr: str, text_var: tk.StringVar) -> None:
        ttk.Label(parent, text=label).grid(row=row, column=0, padx=10, pady=8, sticky="w")
        holder = ttk.Frame(parent)
        holder.grid(row=row, column=1, padx=10, pady=8, sticky="w")
        canvas = tk.Canvas(holder, width=14, height=14, highlightthickness=0)
        canvas.pack(side="left", padx=(0, 6))
        setattr(self, canvas_attr, canvas)
        tk.Label(holder, textvariable=text_var).pack(side="left")

    def _build_status_block(self, parent, steps_var: tk.StringVar, status_var: tk.StringVar, row: int) -> None:
        ttk.Label(parent, text="执行步骤").grid(row=row, column=0, padx=10, pady=(8, 4), sticky="w")
        ttk.Label(parent, textvariable=steps_var, justify="left").grid(row=row, column=1, padx=10, pady=(8, 4), sticky="w")
        ttk.Label(parent, text="当前状态").grid(row=row + 1, column=0, padx=10, pady=(4, 8), sticky="w")
        ttk.Label(parent, textvariable=status_var).grid(row=row + 1, column=1, padx=10, pady=(4, 8), sticky="w")

    def _labeled_entry(self, parent, label: str, variable: tk.Variable, row: int, show: Optional[str] = None, row_offset: int = 0) -> None:
        ttk.Label(parent, text=label).grid(row=row + row_offset, column=0, padx=10, pady=8, sticky="w")
        entry = ttk.Entry(parent, textvariable=variable, show=show)
        entry.grid(row=row + row_offset, column=1, padx=10, pady=8, sticky="ew")
        parent.columnconfigure(1, weight=1)

    def _wire_preview_updates(self) -> None:
        for variable in (self.server_public_host, self.server_bind_port, self.ssh_user, self.key_path_text):
            variable.trace_add("write", lambda *_: self.refresh_ssh_preview())
        for variable in (self.connector_host, self.connector_port, self.connector_user, self.connector_key_path):
            variable.trace_add("write", lambda *_: self.refresh_connector_preview())

    def _set_light(self, canvas: tk.Canvas, color: str) -> None:
        canvas.delete("all")
        canvas.create_oval(2, 2, 12, 12, fill=color, outline=color)

    def _status_query_host_for_server_tab(self) -> str:
        host = self.server_host.get().strip()
        if host in ("", "0.0.0.0", "::"):
            return "127.0.0.1"
        return host

    def poll_runtime_status(self) -> None:
        try:
            self._poll_server_side_status()
            self._poll_agent_side_status()
        finally:
            if self.root.winfo_exists():
                self.root.after(2500, self.poll_runtime_status)

    def _poll_server_side_status(self) -> None:
        if not self.server_process.is_running():
            self.server_agent_indicator.set("● 离线")
            self.server_listener_indicator.set("● 未启用")
            self._set_light(self.server_agent_light, "#cc3333")
            self._set_light(self.server_listener_light, "#cc9933")
            return
        try:
            status = query_server_status(
                server_host=self._status_query_host_for_server_tab(),
                server_port=int(self.server_port.get().strip()),
                device_id=self.device_id.get().strip(),
                secret=self.secret.get().strip(),
            )
            self.server_agent_indicator.set("● 在线" if status.get("agent_online") else "● 离线")
            self.server_listener_indicator.set("● 已启用" if status.get("listener_active") else "● 未启用")
            self._set_light(self.server_agent_light, "#2e8b57" if status.get("agent_online") else "#cc3333")
            self._set_light(self.server_listener_light, "#2e8b57" if status.get("listener_active") else "#cc9933")
        except Exception:
            self.server_agent_indicator.set("● 未知")
            self.server_listener_indicator.set("● 未知")
            self._set_light(self.server_agent_light, "#cc9933")
            self._set_light(self.server_listener_light, "#cc9933")

    def _poll_agent_side_status(self) -> None:
        host = self.public_server_host.get().strip()
        if not host:
            self.agent_server_indicator.set("● 未配置")
            self._set_light(self.agent_server_light, "#cc9933")
            return
        try:
            status = query_server_status(
                server_host=host,
                server_port=int(self.server_port.get().strip()),
                device_id=self.device_id.get().strip(),
                secret=self.secret.get().strip(),
            )
            if status.get("agent_online"):
                self.agent_server_indicator.set("● 已连接")
                self._set_light(self.agent_server_light, "#2e8b57")
            else:
                self.agent_server_indicator.set("● 服务端可达，客户端未注册")
                self._set_light(self.agent_server_light, "#cc9933")
        except Exception:
            self.agent_server_indicator.set("● 服务端不可达")
            self._set_light(self.agent_server_light, "#cc3333")

    def _resolve_host_text(self, host: str) -> str:
        host = host.strip()
        if not host:
            return "未填写"
        try:
            _, _, addresses = socket.gethostbyname_ex(host)
            if not addresses:
                return "解析失败"
            return ", ".join(addresses)
        except OSError as exc:
            return f"解析失败: {exc}"

    def refresh_server_resolution(self) -> None:
        self.server_resolved_ip.set(self._resolve_host_text(self.server_public_host.get()))
        self.server_status.set("已解析服务端域名")
        self.refresh_ssh_preview()

    def refresh_client_resolution(self) -> None:
        self.client_resolved_ip.set(self._resolve_host_text(self.public_server_host.get()))
        self.agent_status.set("已解析服务端地址")

    def refresh_current_user(self) -> None:
        try:
            identity = current_windows_identity()
            login = recommended_ssh_login()
            self.current_windows_user.set(identity)
            self.ssh_user.set(login)
            self.agent_status.set("已识别当前 Windows 用户")
        except Exception as exc:
            self.current_windows_user.set(f"识别失败: {exc}")
            self.agent_status.set("识别当前用户失败")

    def refresh_key_status(self) -> None:
        if os.path.exists(private_key_path()) and os.path.exists(public_key_path()):
            self.key_status.set("已生成")
        else:
            self.key_status.set("未生成")
        self.key_path_text.set(private_key_path())

    def refresh_ssh_preview(self) -> None:
        host = self.server_public_host.get().strip() or "<服务端域名>"
        port = self.server_bind_port.get().strip() or "<端口>"
        user = self.ssh_user.get().strip() or "<Windows用户名>"
        key_path = private_key_path()
        if "@" in user:
            self.ssh_command_preview.set(f'ssh -i "{key_path}" -l "{user}" {host} -p {port}')
        else:
            self.ssh_command_preview.set(f'ssh -i "{key_path}" {user}@{host} -p {port}')

    def refresh_connector_preview(self) -> None:
        host = self.connector_host.get().strip() or "<服务端域名>"
        port = self.connector_port.get().strip() or "<端口>"
        user = self.connector_user.get().strip() or "<Windows用户名>"
        key_path = self.connector_key_path.get().strip() or connector_private_key_path()
        if "@" in user:
            self.connector_command_preview.set(f'ssh -i "{key_path}" -l "{user}" {host} -p {port}')
        else:
            self.connector_command_preview.set(f'ssh -i "{key_path}" {user}@{host} -p {port}')

    def _append_log_threadsafe(self, message: str) -> None:
        self.root.after(0, self.append_log, message)

    def _set_task_running(self, running: bool, name: str = "") -> None:
        self._task_running = running
        self._task_name = name if running else ""

    def _start_background_task(self, name: str, worker, on_success=None, success_message: Optional[str] = None) -> None:
        with self._task_lock:
            if self._task_running:
                messagebox.showinfo("任务进行中", f"请先等待“{self._task_name}”执行完毕。")
                return
            self._set_task_running(True, name)
        self.append_log(f"[task] 开始执行：{name}")

        def runner() -> None:
            try:
                result = worker()
            except Exception as exc:
                def fail() -> None:
                    self.append_log(f"[task] 执行失败：{name} -> {exc}")
                    self._set_task_running(False)
                    messagebox.showerror(name, str(exc))
                self.root.after(0, fail)
                return

            def done() -> None:
                self.append_log(f"[task] 执行完成：{name}")
                self._set_task_running(False)
                if on_success is not None:
                    on_success(result)
                if success_message:
                    messagebox.showinfo(name, success_message)

            self.root.after(0, done)

        threading.Thread(target=runner, daemon=True).start()

    def append_log(self, message: str) -> None:
        timestamp = datetime.now().strftime("%H:%M:%S")
        self.log_text.configure(state="normal")
        self.log_text.insert("end", f"{timestamp} {message}\n")
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def clear_log(self) -> None:
        self.log_text.configure(state="normal")
        self.log_text.delete("1.0", "end")
        self.log_text.configure(state="disabled")

    def generate_keypair(self) -> None:
        def worker() -> None:
            generate_operator_keypair(overwrite=True)

        def on_success(_result) -> None:
            self.refresh_key_status()
            self.refresh_ssh_preview()
            self.agent_status.set("key generated")
            messagebox.showinfo("Generate Key", f"Key generated:\n{private_key_path()}")

        self._start_background_task("Generate Key", worker, on_success=on_success)

    def delete_keypair(self) -> None:
        def worker() -> None:
            delete_operator_keypair()

        def on_success(_result) -> None:
            self.refresh_key_status()
            self.refresh_ssh_preview()
            self.agent_status.set("key deleted")
            messagebox.showinfo("Delete Key", "Key deleted")

        self._start_background_task("Delete Key", worker, on_success=on_success)

    def authorize_current_user(self) -> None:
        def worker() -> str:
            return authorize_current_user_key()

        def on_success(auth_path: str) -> None:
            self.authorized_keys_text.set(auth_path)
            self.refresh_current_user()
            self.refresh_ssh_preview()
            self.agent_status.set("key authorized")
            messagebox.showinfo("Authorize Key", f"Written to:\n{auth_path}")

        self._start_background_task("Authorize Key", worker, on_success=on_success)

    def revoke_current_user(self) -> None:
        def worker() -> str:
            return revoke_current_user_key()

        def on_success(auth_path: str) -> None:
            self.authorized_keys_text.set(auth_path)
            self.agent_status.set("key revoked")
            messagebox.showinfo("Revoke Key", f"Removed from:\n{auth_path}")

        self._start_background_task("Revoke Key", worker, on_success=on_success)

    def export_connection_bundle_ui(self) -> None:
        try:
            if not self.ssh_user.get().strip():
                self.refresh_current_user()
            default_name = f"{self.device_id.get().strip() or 'windows-ssh'}-connection.json"
            bundle_path = filedialog.asksaveasfilename(
                title="Export Connection",
                initialdir=app_base_dir(),
                initialfile=default_name,
                defaultextension=".json",
                filetypes=[("JSON Files", "*.json")],
            )
            if not bundle_path:
                return

            def worker() -> None:
                export_connection_bundle(
                    bundle_path=bundle_path,
                    host=self.public_server_host.get().strip(),
                    port=int(self.server_bind_port.get().strip()),
                    user=self.ssh_user.get().strip(),
                )

            def on_success(_result) -> None:
                self.agent_status.set("connection exported")
                messagebox.showinfo("Export Connection", f"Exported to:\n{bundle_path}\n\nSend this file to the connector side.")

            self._start_background_task("Export Connection", worker, on_success=on_success)
        except Exception as exc:
            messagebox.showerror("Export Connection", str(exc))

    def select_connection_bundle(self) -> None:
        path = filedialog.askopenfilename(
            title="Choose Connection File",
            initialdir=app_base_dir(),
            filetypes=[("JSON Files", "*.json")],
        )
        if path:
            self.connector_bundle_path.set(path)

    def import_connection_bundle_ui(self) -> None:
        path = self.connector_bundle_path.get().strip()
        if not path:
            messagebox.showerror("Import Connection", "Please choose a connection file first.")
            return

        def worker() -> tuple[dict, str]:
            bundle = import_connection_bundle(path)
            key_path = install_connector_private_key(bundle["private_key"])
            return bundle, key_path

        def on_success(result: tuple[dict, str]) -> None:
            bundle, key_path = result
            self.connector_host.set(str(bundle["host"]))
            self.connector_port.set(str(bundle["port"]))
            self.connector_user.set(str(bundle["user"]))
            self.connector_key_path.set(key_path)
            self.refresh_connector_preview()
            self.connector_status.set("connection imported")
            messagebox.showinfo("Import Connection", f"Connection imported and key installed:\n{key_path}")

        self._start_background_task("Import Connection", worker, on_success=on_success)

    def launch_connector_ssh(self) -> None:
        try:
            launch_ssh_terminal(
                host=self.connector_host.get().strip(),
                port=int(self.connector_port.get().strip()),
                user=self.connector_user.get().strip(),
                key_path=self.connector_key_path.get().strip(),
            )
            self.connector_status.set("ssh terminal started")
        except Exception as exc:
            messagebox.showerror("Open SSH Terminal", str(exc))

    def _connector_ssh_config_snippet(self) -> str:
        alias = self.connector_alias.get().strip() or "kim-relay"
        host = self.connector_host.get().strip()
        user = self.connector_user.get().strip()
        port = int(self.connector_port.get().strip())
        key_path = self.connector_key_path.get().strip() or connector_private_key_path()
        if not host or not user:
            raise RuntimeError("请先导入连接信息，确保服务端地址和 SSH 用户名已填充。")
        return build_ssh_config_snippet(alias, host, user, port, key_path)

    def copy_ssh_config_snippet(self) -> None:
        try:
            snippet = self._connector_ssh_config_snippet()
            self.root.clipboard_clear()
            self.root.clipboard_append(snippet)
            self.connector_status.set("ssh config copied")
            messagebox.showinfo("复制 SSH Config", f"已复制到剪贴板，可粘贴到：\n{ssh_config_path()}")
        except Exception as exc:
            messagebox.showerror("复制 SSH Config", str(exc))

    def write_ssh_config_ui(self) -> None:
        def worker() -> str:
            alias = self.connector_alias.get().strip() or "kim-relay"
            snippet = self._connector_ssh_config_snippet()
            return write_ssh_config_entry(alias, snippet)

        def on_success(path: str) -> None:
            self.connector_status.set("ssh config written")
            messagebox.showinfo(
                "写入 SSH Config",
                f"已写入到：\n{path}\n\n现在可以在 IDE 中直接使用 Host 别名：{self.connector_alias.get().strip() or 'kim-relay'}",
            )

        self._start_background_task("写入 SSH Config", worker, on_success=on_success)

    def _run_short_command(self, args: list[str], title: str) -> None:
        command = executable_command() + args
        self.append_log(f"[run] {' '.join(command)}")
        result = subprocess.run(
            command,
            text=True,
            capture_output=True,
        )
        output = (result.stdout or "") + (result.stderr or "")
        if output.strip():
            self.append_log(output.strip())
        if result.returncode == 0:
            messagebox.showinfo(title, output.strip() or "????")
        else:
            messagebox.showerror(title, output.strip() or f"???????? {result.returncode}")

    def start_server(self) -> None:
        def worker() -> None:
            try_release_tcp_port(int(self.server_port.get().strip()), lambda msg: self.append_log(f"[server] {msg}"))
            try_release_tcp_port(int(self.server_bind_port.get().strip()), lambda msg: self.append_log(f"[server] {msg}"))
            self.server_process.start(
                [
                    "server",
                    "--control-host",
                    self.server_host.get().strip(),
                    "--control-port",
                    self.server_port.get().strip(),
                ]
            )

        def on_success(_result) -> None:
            self.server_status.set("??????")

        self._start_background_task("?????", worker, on_success=on_success)

    def stop_server(self) -> None:
        def worker() -> None:
            self.server_process.stop()

        def on_success(_result) -> None:
            self.server_status.set("??????")
            self.server_listener_indicator.set("? ???")
            self._set_light(self.server_listener_light, "#cc3333")

        self._start_background_task("?????", worker, on_success=on_success)

    def start_agent(self) -> None:
        args = [
            "agent",
            "--server-host",
            self.public_server_host.get().strip(),
            "--server-port",
            self.server_port.get().strip(),
            "--device-id",
            self.device_id.get().strip(),
            "--secret",
            self.secret.get().strip(),
            "--target-host",
            self.target_host.get().strip(),
            "--target-port",
            self.target_port.get().strip(),
            "--ensure-sshd",
            "--disable-sshd-on-exit",
        ]

        def worker() -> None:
            self.agent_process.start(args)

        def on_success(_result) -> None:
            self.agent_status.set("??????")

        self._start_background_task("?????", worker, on_success=on_success)

    def stop_agent(self) -> None:
        def worker() -> None:
            self.agent_process.stop()
            try:
                disable_sshd()
            except Exception as exc:
                self.append_log(f"[agent] ???? sshd ??: {exc}")

        def on_success(_result) -> None:
            self.agent_status.set("??????")

        self._start_background_task("?????", worker, on_success=on_success)

    def open_public_port(self) -> None:
        self.refresh_server_resolution()

        def worker() -> None:
            try_release_tcp_port(int(self.server_bind_port.get().strip()), lambda msg: self.append_log(f"[server] {msg}"))
            open_port(
                server_host=self._status_query_host_for_server_tab(),
                server_port=int(self.server_port.get().strip()),
                device_id=self.device_id.get().strip(),
                secret=self.secret.get().strip(),
                bind_host=self.server_bind_host.get().strip(),
                bind_port=int(self.server_bind_port.get().strip()),
                ttl_seconds=int(self.server_ttl_seconds.get().strip()),
                force_release_local_port=False,
            )

        def on_success(_result) -> None:
            self.server_status.set("SSH ?????")
            self.append_log("[server] SSH ?????")
            self.refresh_ssh_preview()
            self.server_listener_indicator.set("? ???")
            self._set_light(self.server_listener_light, "#2e8b57")

        self._start_background_task("?? SSH ??", worker, on_success=on_success)

    def close_public_port(self) -> None:
        def worker() -> str:
            try:
                close_port(
                    server_host=self._status_query_host_for_server_tab(),
                    server_port=int(self.server_port.get().strip()),
                    device_id=self.device_id.get().strip(),
                    secret=self.secret.get().strip(),
                    bind_port=int(self.server_bind_port.get().strip()),
                )
                return "closed"
            except RuntimeError as exc:
                if "???????" in str(exc):
                    return "server_unreachable"
                raise

        def on_success(result: str) -> None:
            self.server_status.set("SSH ?????")
            self.server_listener_indicator.set("? ???")
            self._set_light(self.server_listener_light, "#cc3333")
            if result == "server_unreachable":
                self.append_log("[server] ????????????????????")
                messagebox.showinfo("?? SSH ??", "????????????? SSH ???????")
            else:
                messagebox.showinfo("?? SSH ??", "SSH ??????")

        self._start_background_task("?? SSH ??", worker, on_success=on_success)

    def enable_local_sshd(self) -> None:
        self._run_short_command(["sshd-on"], "开启本机 sshd")
        self.agent_status.set("本机 sshd 已开启")

    def disable_local_sshd(self) -> None:
        self._run_short_command(["sshd-off"], "关闭本机 sshd")
        self.agent_status.set("本机 sshd 已关闭")

    def _on_close(self) -> None:
        if self._task_running:
            messagebox.showinfo("任务进行中", f"请先等待“{self._task_name}”执行完毕，再关闭程序。")
            return
        confirmed = messagebox.askyesno(
            "确认关闭",
            "确认要关闭程序吗？\n\n如果当前还有服务尚未完全停止，关闭过程可能需要一点时间，请耐心等待，不要强制结束程序。",
        )
        if not confirmed:
            return
        messagebox.showinfo("正在关闭", "正在关闭程序并检测/停止相关服务。\n如果还有服务未完全关闭，可能需要一点时间，请耐心等待。")
        self._save_config_safely()
        self.server_process.stop()
        self.agent_process.stop()
        try:
            disable_sshd()
        except Exception:
            pass
        self.root.destroy()

    def run(self) -> int:
        self.root.mainloop()
        return 0


@dataclass
class AgentSession:
    device_id: str
    secret: str
    conn: socket.socket
    address: Tuple[str, int]
    connected_at: datetime

    def send(self, payload: dict) -> None:
        if self.conn is None:
            raise ConnectionError("agent connection is not available")
        send_json_line(self.conn, payload)


@dataclass
class PendingSession:
    session_id: str
    external_conn: socket.socket
    created_at: datetime
    ready: threading.Event
    agent_conn: Optional[socket.socket] = None


class ForwardListener:
    def __init__(self, server: "RelayServer", device_id: str, bind_host: str, bind_port: int, ttl_seconds: int):
        self.server = server
        self.device_id = device_id
        self.bind_host = bind_host
        self.bind_port = bind_port
        self.ttl_seconds = ttl_seconds
        self.created_at = utc_now()
        self.expires_at = self.created_at + timedelta(seconds=ttl_seconds)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._sock: Optional[socket.socket] = None

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass

    def is_expired(self) -> bool:
        return utc_now() >= self.expires_at

    def is_active(self) -> bool:
        return self._thread.is_alive() and not self._stop.is_set() and not self.is_expired()

    def _serve(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.bind_host, self.bind_port))
        sock.listen()
        sock.settimeout(1.0)
        self._sock = sock
        logging.info("forward listener active on %s:%s for device %s until %s", self.bind_host, self.bind_port, self.device_id, isoformat(self.expires_at))
        try:
            while not self._stop.is_set():
                if self.is_expired():
                    logging.info("forward listener %s:%s expired", self.bind_host, self.bind_port)
                    break
                try:
                    client_conn, client_addr = sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                threading.Thread(
                    target=self.server.handle_external_connection,
                    args=(self.device_id, client_conn, client_addr),
                    daemon=True,
                ).start()
        finally:
            try:
                sock.close()
            except OSError:
                pass
            self.server.remove_listener(self.bind_port)


class RelayServer:
    def __init__(self, control_host: str, control_port: int):
        self.control_host = control_host
        self.control_port = control_port
        self._agents: Dict[str, AgentSession] = {}
        self._listeners: Dict[int, ForwardListener] = {}
        self._pending_sessions: Dict[str, PendingSession] = {}
        self._lock = threading.Lock()

    def run(self) -> None:
        with socketserver.ThreadingTCPServer((self.control_host, self.control_port), self._make_handler()) as server:
            server.daemon_threads = True
            server.allow_reuse_address = True
            logging.info("control server listening on %s:%s", self.control_host, self.control_port)
            server.serve_forever()

    def _remove_agent_if_same(self, device_id: str, agent: Optional[AgentSession]) -> None:
        if not agent:
            return
        with self._lock:
            current = self._agents.get(device_id)
            if current is agent:
                self._agents.pop(device_id, None)

    def _make_handler(self):
        parent = self

        class ControlHandler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                conn = self.request
                peer = self.client_address
                try:
                    hello = recv_json_line(conn)
                    role = hello.get("role")
                    if role == "agent":
                        parent._handle_agent(conn, peer, hello)
                    elif role == "open":
                        parent._handle_open(conn, hello)
                    elif role == "close":
                        parent._handle_close(conn, hello)
                    elif role == "status":
                        parent._handle_status(conn, hello)
                    elif role == "agent_data":
                        parent._handle_agent_data(conn, hello)
                    else:
                        send_json_line(conn, {"ok": False, "error": "unknown role"})
                except ConnectionError:
                    logging.info("control connection closed from %s:%s", peer[0], peer[1])
                except ValueError as exc:
                    logging.warning("non-protocol request on control port from %s:%s: %s", peer[0], peer[1], exc)
                except Exception as exc:
                    logging.exception("control connection error from %s:%s", peer[0], peer[1])
                    try:
                        send_json_line(conn, {"ok": False, "error": str(exc)})
                    except OSError:
                        pass

        return ControlHandler

    def _handle_agent(self, conn: socket.socket, peer: Tuple[str, int], hello: dict) -> None:
        device_id = hello.get("device_id", "").strip()
        secret = hello.get("secret", "")
        if not device_id or not secret:
            send_json_line(conn, {"ok": False, "error": "device_id and secret are required"})
            return
        session = AgentSession(
            device_id=device_id,
            secret=secret,
            conn=conn,
            address=peer,
            connected_at=utc_now(),
        )
        with self._lock:
            old = self._agents.get(device_id)
            self._agents[device_id] = session
        if old and old.conn != conn:
            try:
                old.conn.close()
            except OSError:
                pass
        send_json_line(conn, {"ok": True, "message": "registered"})
        logging.info("agent %s registered from %s:%s", device_id, peer[0], peer[1])
        try:
            while True:
                msg = recv_json_line(conn)
                if msg.get("type") == "ping":
                    send_json_line(conn, {"type": "pong"})
        except Exception:
            pass
        finally:
            with self._lock:
                current = self._agents.get(device_id)
                if current and current.conn == conn:
                    del self._agents[device_id]
            logging.info("agent %s disconnected", device_id)

    def _handle_open(self, conn: socket.socket, hello: dict) -> None:
        device_id = hello.get("device_id", "").strip()
        secret = hello.get("secret", "")
        bind_host = hello.get("bind_host", "0.0.0.0")
        bind_port = int(hello.get("bind_port", 0))
        ttl_seconds = int(hello.get("ttl_seconds", 1800))
        if ttl_seconds <= 0:
            send_json_line(conn, {"ok": False, "error": "ttl_seconds must be positive"})
            return
        if bind_port <= 0:
            send_json_line(conn, {"ok": False, "error": "bind_port must be > 0"})
            return
        agent = self._get_agent(device_id, secret)
        if not agent:
            send_json_line(conn, {"ok": False, "error": "agent offline or secret invalid"})
            return
        listener_to_stop: Optional[ForwardListener] = None
        with self._lock:
            existing = self._listeners.get(bind_port)
            if existing:
                if existing.device_id != device_id:
                    send_json_line(conn, {"ok": False, "error": f"port {bind_port} already in use by another device"})
                    return
                listener_to_stop = existing
                self._listeners.pop(bind_port, None)
            listener = ForwardListener(self, device_id, bind_host, bind_port, ttl_seconds)
            self._listeners[bind_port] = listener
        if listener_to_stop:
            listener_to_stop.stop()
        try:
            listener.start()
            send_json_line(
                conn,
                {
                    "ok": True,
                    "device_id": device_id,
                    "listen_host": bind_host,
                    "listen_port": bind_port,
                    "expires_at": isoformat(listener.expires_at),
                },
            )
        except Exception:
            self.remove_listener(bind_port)
            raise

    def _handle_close(self, conn: socket.socket, hello: dict) -> None:
        device_id = hello.get("device_id", "").strip()
        secret = hello.get("secret", "")
        bind_port = int(hello.get("bind_port", 0))
        agent = self._get_agent(device_id, secret)
        if not agent:
            send_json_line(conn, {"ok": False, "error": "agent offline or secret invalid"})
            return
        with self._lock:
            listener = self._listeners.get(bind_port)
        if not listener or listener.device_id != device_id:
            send_json_line(conn, {"ok": False, "error": "listener not found"})
            return
        listener.stop()
        send_json_line(conn, {"ok": True, "message": "closed", "listen_port": bind_port})

    def _handle_status(self, conn: socket.socket, hello: dict) -> None:
        device_id = hello.get("device_id", "").strip()
        secret = hello.get("secret", "")
        with self._lock:
            agent = self._agents.get(device_id)
            listener_active = any(listener.device_id == device_id and listener.is_active() for listener in self._listeners.values())
        agent_online = False
        if agent and secrets.compare_digest(agent.secret, secret):
            try:
                send_json_line(agent.conn, {"type": "ping"})
                agent_online = True
            except Exception:
                self._remove_agent_if_same(device_id, agent)
        send_json_line(
            conn,
            {
                "ok": True,
                "device_id": device_id,
                "agent_online": agent_online,
                "listener_active": listener_active,
            },
        )

    def _handle_agent_data(self, conn: socket.socket, hello: dict) -> None:
        session_id = hello.get("session_id", "")
        if not session_id:
            send_json_line(conn, {"ok": False, "error": "session_id is required"})
            return
        with self._lock:
            pending = self._pending_sessions.get(session_id)
        if not pending:
            send_json_line(conn, {"ok": False, "error": "unknown session"})
            return
        pending.agent_conn = conn
        pending.ready.set()
        send_json_line(conn, {"ok": True, "message": "attached"})
        bridge_bidirectional(pending.external_conn, conn)
        with self._lock:
            self._pending_sessions.pop(session_id, None)

    def handle_external_connection(self, device_id: str, client_conn: socket.socket, client_addr: Tuple[str, int]) -> None:
        agent = self._get_agent_by_id(device_id)
        if not agent:
            logging.warning("rejecting external client %s:%s because agent %s is offline", client_addr[0], client_addr[1], device_id)
            client_conn.close()
            return
        session_id = uuid.uuid4().hex
        pending = PendingSession(
            session_id=session_id,
            external_conn=client_conn,
            created_at=utc_now(),
            ready=threading.Event(),
        )
        with self._lock:
            self._pending_sessions[session_id] = pending
        logging.info("incoming client %s:%s for device %s session %s", client_addr[0], client_addr[1], device_id, session_id)
        try:
            agent.send({"type": "connect", "session_id": session_id})
            if not pending.ready.wait(timeout=15):
                raise TimeoutError("agent did not attach data connection in time")
        except Exception as exc:
            logging.warning("session %s failed: %s", session_id, exc)
            with self._lock:
                self._pending_sessions.pop(session_id, None)
            try:
                client_conn.close()
            except OSError:
                pass

    def _get_agent(self, device_id: str, secret: str) -> Optional[AgentSession]:
        with self._lock:
            agent = self._agents.get(device_id)
        if agent and secrets.compare_digest(agent.secret, secret):
            try:
                send_json_line(agent.conn, {"type": "ping"})
                return agent
            except Exception:
                self._remove_agent_if_same(device_id, agent)
        return None

    def _get_agent_by_id(self, device_id: str) -> Optional[AgentSession]:
        with self._lock:
            return self._agents.get(device_id)

    def remove_listener(self, bind_port: int) -> None:
        with self._lock:
            self._listeners.pop(bind_port, None)


class AgentClient:
    def __init__(
        self,
        server_host: str,
        server_port: int,
        device_id: str,
        secret: str,
        target_host: str,
        target_port: int,
        ensure_sshd_enabled: bool,
        disable_sshd_on_exit: bool,
    ):
        self.server_host = server_host
        self.server_port = server_port
        self.device_id = device_id
        self.secret = secret
        self.target_host = target_host
        self.target_port = target_port
        self.ensure_sshd_enabled = ensure_sshd_enabled
        self.disable_sshd_on_exit = disable_sshd_on_exit

    def run(self) -> None:
        if self.ensure_sshd_enabled:
            try:
                logging.info("ensuring local sshd is enabled")
                enable_sshd()
            except Exception as exc:
                logging.warning("failed to auto-enable local sshd: %s", exc)
        try:
            while True:
                try:
                    self._run_once()
                except Exception as exc:
                    logging.warning("agent disconnected: %s", exc)
                    time.sleep(3)
        finally:
            if self.disable_sshd_on_exit:
                try:
                    logging.info("disabling local sshd because agent is exiting")
                    disable_sshd()
                except Exception as exc:
                    logging.warning("failed to disable sshd on exit: %s", exc)

    def _run_once(self) -> None:
        with socket.create_connection((self.server_host, self.server_port), timeout=10) as conn:
            send_json_line(conn, {"role": "agent", "device_id": self.device_id, "secret": self.secret})
            response = recv_json_line(conn)
            if not response.get("ok"):
                raise RuntimeError(response.get("error", "registration failed"))
            logging.info("agent registered to %s:%s", self.server_host, self.server_port)
            while True:
                msg = recv_json_line(conn)
                if msg.get("type") == "connect":
                    session_id = msg["session_id"]
                    threading.Thread(target=self._handle_session, args=(session_id,), daemon=True).start()
                elif msg.get("type") == "pong":
                    continue

    def _handle_session(self, session_id: str) -> None:
        try:
            local = socket.create_connection((self.target_host, self.target_port), timeout=10)
        except OSError as exc:
            logging.warning("failed to connect local ssh target %s:%s: %s", self.target_host, self.target_port, exc)
            return
        try:
            relay = socket.create_connection((self.server_host, self.server_port), timeout=10)
            send_json_line(relay, {"role": "agent_data", "session_id": session_id})
            response = recv_json_line(relay)
            if not response.get("ok"):
                raise RuntimeError(response.get("error", "agent_data rejected"))
            bridge_bidirectional(local, relay)
        except Exception as exc:
            logging.warning("session %s error: %s", session_id, exc)
            try:
                local.close()
            except OSError:
                pass


def open_port(
    server_host: str,
    server_port: int,
    device_id: str,
    secret: str,
    bind_host: str,
    bind_port: int,
    ttl_seconds: int,
    force_release_local_port: bool = False,
) -> int:
    if force_release_local_port:
        try:
            release_tcp_port(bind_port)
        except Exception as exc:
            raise RuntimeError(f"自动释放端口失败: {exc}") from exc
    with socket.create_connection((server_host, server_port), timeout=10) as conn:
        send_json_line(
            conn,
            {
                "role": "open",
                "device_id": device_id,
                "secret": secret,
                "bind_host": bind_host,
                "bind_port": bind_port,
                "ttl_seconds": ttl_seconds,
            },
        )
        response = recv_json_line(conn)
    if not response.get("ok"):
        raise RuntimeError(response.get("error", "open failed"))
    print_json(
        {
            "device_id": response["device_id"],
            "listen_host": response["listen_host"],
            "listen_port": response["listen_port"],
            "expires_at": response["expires_at"],
            "ssh_example": f"ssh <windows-user>@{response['listen_host']} -p {response['listen_port']}",
        }
    )
    return 0


def close_port(server_host: str, server_port: int, device_id: str, secret: str, bind_port: int) -> int:
    try:
        with socket.create_connection((server_host, server_port), timeout=10) as conn:
            send_json_line(
                conn,
                {
                    "role": "close",
                    "device_id": device_id,
                    "secret": secret,
                    "bind_port": bind_port,
                },
            )
            response = recv_json_line(conn)
    except ConnectionRefusedError as exc:
        raise RuntimeError("服务端控制端口不可达，无法关闭 SSH 入口") from exc
    if not response.get("ok"):
        raise RuntimeError(response.get("error", "close failed"))
    print_json(response)
    return 0


def query_server_status(server_host: str, server_port: int, device_id: str, secret: str) -> dict:
    with socket.create_connection((server_host, server_port), timeout=5) as conn:
        send_json_line(
            conn,
            {
                "role": "status",
                "device_id": device_id,
                "secret": secret,
            },
        )
        response = recv_json_line(conn)
    if not response.get("ok"):
        raise RuntimeError(response.get("error", "status failed"))
    return response


def command_sshd_on() -> int:
    enable_sshd()
    print_json(
        {
            "ok": True,
            "message": "sshd enabled",
            "local_target": "127.0.0.1:22",
        }
    )
    return 0


def command_sshd_off() -> int:
    disable_sshd()
    print_json(
        {
            "ok": True,
            "message": "sshd disabled",
            "local_target": "127.0.0.1:22",
        }
    )
    return 0


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Temporary reverse SSH relay for Windows hosts behind NAT.")
    parser.add_argument("--log-level", default="INFO", choices=["DEBUG", "INFO", "WARNING", "ERROR"])
    subparsers = parser.add_subparsers(dest="command")

    server_parser = subparsers.add_parser("server", help="Run the public relay server.")
    server_parser.add_argument("--control-host", default="0.0.0.0")
    server_parser.add_argument("--control-port", type=int, default=9000)

    agent_parser = subparsers.add_parser("agent", help="Run the client agent on the internal Windows host.")
    agent_parser.add_argument("--server-host", required=True)
    agent_parser.add_argument("--server-port", type=int, default=9000)
    agent_parser.add_argument("--device-id", required=True)
    agent_parser.add_argument("--secret", required=True)
    agent_parser.add_argument("--target-host", default="127.0.0.1")
    agent_parser.add_argument("--target-port", type=int, default=22)
    agent_parser.add_argument("--ensure-sshd", action="store_true", help="Install/enable local OpenSSH Server before connecting.")
    agent_parser.add_argument("--disable-sshd-on-exit", action="store_true", help="Disable local OpenSSH Server when the agent process exits.")

    open_parser = subparsers.add_parser("open", help="Open a temporary public TCP port for an online device.")
    open_parser.add_argument("--server-host", required=True)
    open_parser.add_argument("--server-port", type=int, default=9000)
    open_parser.add_argument("--device-id", required=True)
    open_parser.add_argument("--secret", required=True)
    open_parser.add_argument("--bind-host", default="0.0.0.0")
    open_parser.add_argument("--bind-port", type=int, required=True)
    open_parser.add_argument("--ttl-seconds", type=int, default=1800)

    close_parser = subparsers.add_parser("close", help="Close a temporary public TCP port.")
    close_parser.add_argument("--server-host", required=True)
    close_parser.add_argument("--server-port", type=int, default=9000)
    close_parser.add_argument("--device-id", required=True)
    close_parser.add_argument("--secret", required=True)
    close_parser.add_argument("--bind-port", type=int, required=True)

    subparsers.add_parser("sshd-on", help="Install and enable local Windows OpenSSH Server.")
    subparsers.add_parser("sshd-off", help="Stop and disable local Windows OpenSSH Server.")
    subparsers.add_parser("gui", help="Launch the simple desktop GUI.")

    return parser.parse_args()


def main() -> int:
    if len(sys.argv) == 1:
        return AppGUI().run()

    args = parse_args()
    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(asctime)s %(levelname)s %(message)s",
    )

    if args.command == "server":
        RelayServer(args.control_host, args.control_port).run()
        return 0
    if args.command == "agent":
        AgentClient(
            server_host=args.server_host,
            server_port=args.server_port,
            device_id=args.device_id,
            secret=args.secret,
            target_host=args.target_host,
            target_port=args.target_port,
            ensure_sshd_enabled=args.ensure_sshd,
            disable_sshd_on_exit=args.disable_sshd_on_exit,
        ).run()
        return 0
    if args.command == "open":
        return open_port(
            args.server_host,
            args.server_port,
            args.device_id,
            args.secret,
            args.bind_host,
            args.bind_port,
            args.ttl_seconds,
        )
    if args.command == "close":
        return close_port(
            args.server_host,
            args.server_port,
            args.device_id,
            args.secret,
            args.bind_port,
        )
    if args.command == "sshd-on":
        return command_sshd_on()
    if args.command == "sshd-off":
        return command_sshd_off()
    if args.command == "gui" or args.command is None:
        return AppGUI().run()
    raise RuntimeError(f"unknown command {args.command}")


if __name__ == "__main__":
    raise SystemExit(main())
