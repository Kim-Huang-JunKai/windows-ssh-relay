# windows-ssh

一个最小可运行的“临时开放内网 Windows SSH”的原型。

它不重写 SSH 协议，只负责把外网连接临时转发到内网 Windows 本机的 `127.0.0.1:22`。

## 组件

- `server`: 部署在有公网入站端口的 Windows 机器上，负责设备注册和临时端口开放。
- `agent`: 部署在内网 Windows 机器上，常驻连接 `server`，把临时会话转发到本机 SSH 服务。
- `open`: 从任意一台可访问 `server` 的机器执行，临时开放一个公网 TCP 端口。
- `close`: 主动关闭已经开放的临时公网 TCP 端口。
- `gui`: 简单桌面界面，双击 exe 或执行 `gui` 即可打开。

## 当前模型

```text
ssh client -> public server:22022 -> server -> agent -> 127.0.0.1:22
```

这是反向中继模型，不依赖客户端有公网 IP，也不要求 80/443。

## 前置条件

### 1. 客户端 Windows 允许管理员权限运行

客户端如果不想自己手工开 `sshd`，可以让本程序自动安装并启用。

管理员 PowerShell:

```powershell
python .\windows_ssh.py sshd-on
```

关闭时：

```powershell
python .\windows_ssh.py sshd-off
```

如果你仍然要手工开启，等价命令是：

```powershell
Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0
Start-Service sshd
Set-Service -Name sshd -StartupType Automatic
New-NetFirewallRule -Name sshd -DisplayName "OpenSSH Server" -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort 22
```

### 2. 公网服务端开放两个高位端口

示例：

- `9000/tcp`: 控制连接和数据回连
- `22022/tcp`: 临时 SSH 入口

如果你要开放多个临时入口，就预留多个端口。

## 运行

### 图形界面

直接双击打包后的 GUI 版：

```text
dist\windows-ssh-gui\windows-ssh-gui.exe
```

程序会自动把当前配置保存到本机配置文件，下次启动会自动恢复。
默认配置文件位置：

```text
%TEMP%\windows-ssh\config.json
```

或者命令行执行：

```powershell
python .\windows_ssh.py gui
```

界面里分四块：

- `Server`: 启动或停止公网服务端
- `Agent`: 启动或停止内网客户端，并可自动开启本机 `sshd`
- `SSH`: 临时开放或关闭公网端口，也可以直接点按钮启停本机 `sshd`
- `Log`: 查看运行日志

### 启动服务端

```powershell
python .\windows_ssh.py server --control-port 9000
```

### 启动客户端 agent

在内网 Windows 上执行：

```powershell
python .\windows_ssh.py agent `
  --server-host your-domain.example `
  --server-port 9000 `
  --device-id dev-box-01 `
  --secret CHANGE_ME `
  --ensure-sshd
```

如果你希望 `agent` 退出时顺带关闭本机 `sshd`，可以再加：

```powershell
  --disable-sshd-on-exit
```

### 开放一个临时 SSH 入口

```powershell
python .\windows_ssh.py open `
  --server-host your-domain.example `
  --server-port 9000 `
  --device-id dev-box-01 `
  --secret CHANGE_ME `
  --bind-port 22022 `
  --ttl-seconds 1800
```

输出类似：

```json
{
  "device_id": "dev-box-01",
  "listen_host": "0.0.0.0",
  "listen_port": 22022,
  "expires_at": "2026-03-09T12:00:00+00:00",
  "ssh_example": "ssh <windows-user>@0.0.0.0 -p 22022"
}
```

实际连接时，把 `0.0.0.0` 换成服务端公网 IP 或域名：

```powershell
ssh YOUR_WINDOWS_USER@your-domain.example -p 22022
```

### 主动关闭入口

```powershell
python .\windows_ssh.py close `
  --server-host your-domain.example `
  --server-port 9000 `
  --device-id dev-box-01 `
  --secret CHANGE_ME `
  --bind-port 22022
```

## 关闭模型

- SSH 客户端断开后，会话自动结束。
- `close` 可以主动关闭临时入口。
- `sshd-off` 可以在客户端本机主动关闭 SSH 服务和对应防火墙规则。
- `ttl-seconds` 到期后，入口自动失效。
- 停止 `agent` 或 `server` 也会终止会话。

## 安全边界

这个版本是 MVP，已经有基础鉴权，但还不够上线到公网长期使用。

建议后续补齐：

- 每台设备独立长期密钥，不只是一段共享 `secret`
- `open` 操作单独鉴权
- 访问审计日志
- 来源 IP 限制
- 一次性 token
- TLS 包装控制信道
- Windows Service 安装脚本

## 打包成 EXE

当前代码是纯标准库 Python，没有第三方依赖。

### 方式 1: 直接用 Python 运行

如果客户机允许预装 Python，这是最快的：

```powershell
python .\windows_ssh.py agent --server-host 1.2.3.4 --device-id dev-box-01 --secret CHANGE_ME
```

### 方式 2: 用 PyInstaller 打包

安装：

```powershell
python -m pip install pyinstaller
```

打包：

```powershell
pyinstaller --onefile --name windows-ssh .\windows_ssh.py
```

如果目标环境对默认临时目录权限比较严格，建议和仓库里的脚本保持一致：

```powershell
pyinstaller --clean --onefile --runtime-tmpdir .\pyi_runtime --name windows-ssh .\windows_ssh.py
```

输出文件：

```text
dist\windows-ssh.exe
```

然后可以这样运行：

```powershell
.\dist\windows-ssh.exe server --control-port 9000
.\dist\windows-ssh.exe agent --server-host 1.2.3.4 --device-id dev-box-01 --secret CHANGE_ME
.\dist\windows-ssh.exe open --server-host 1.2.3.4 --device-id dev-box-01 --secret CHANGE_ME --bind-port 22022
```

### 方式 3: 用 onedir 方式打包

如果某些机器对 `--onefile` 的运行时解包权限比较敏感，改用 `onedir` 更稳：

```powershell
pyinstaller --clean --onedir --name windows-ssh-dir .\windows_ssh.py
```

输出目录：

```text
dist\windows-ssh-dir\
```

执行文件：

```text
dist\windows-ssh-dir\windows-ssh-dir.exe
```

### 方式 4: 打包 GUI 版 EXE

如果你主要想双击使用界面，直接运行：

```powershell
.\build-gui-dir.bat
```

输出目录：

```text
dist\windows-ssh-gui\
```

## 限制

- 现在是单端口单设备临时映射，不含 Web 控制台。
- 没有做 UDP 打洞，先走最稳定的反向中继。
- 一个临时端口同一时刻只服务于在线 agent。
- 没有内建 SFTP/文件上传逻辑，但可以直接用 `scp` 或 `sftp` 走这条 SSH 通道。
