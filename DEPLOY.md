# 部署说明

本文档说明 TrafficProject 在 Windows 环境中的部署和运维方式。项目概览与快速启动请先阅读 [README.md](README.md)。

## 1. 部署架构

建议在内网使用生产服务器和反向代理：

```text
浏览器 HTTPS
    ↓
IIS/Nginx
    ↓
Waitress 127.0.0.1:5000
    ↓
TrafficProject
    ├── 离线分析
    ├── 实时抓包
    ├── SQLite
    ├── 报告生成
    └── AI API
```

## 2. 环境准备

部署主机需要：

- Windows 10/11 或支持的 Windows Server
- Python 3.10 或以上版本
- 管理员权限，仅在配置实时抓包时需要
- Npcap，实时网卡抓包功能需要
- 可用的 5000 端口或自定义端口
- HTTPS证书，仅正式部署建议配置

## 3. 获取项目

建议通过 Git 获取：

```powershell
cd C:\部署目录
git clone <项目仓库地址> TrafficProject
cd TrafficProject
```

不要从开发机直接复制以下敏感或运行时文件：

- `.env`
- `data/traffic.db`
- `data/audit.log`
- `data/offline/*.pcap`
- `data/realtime/*.pcap`
- `data/reports/*.docx`
- `data/reports/ai_*.json`

## 4. 安装项目依赖

```powershell
python -m pip install --upgrade pip
pip install -r requirements.txt
```

如果无法获取网卡列表，请安装 Npcap，并检查 Scapy 是否能识别网卡。

## 5. 配置密钥

### 5.1 创建环境变量文件

```powershell
Copy-Item .env.example .env
```

生成 Flask 密钥：

```powershell
python -c "import secrets; print(secrets.token_hex(32))"
```

编辑 `.env`：

```text
FLASK_SECRET_KEY=使用上一步生成的随机字符串
DEEPSEEK_API_KEY=可选；使用部署者自己的DeepSeek API Key
```

不要在以下位置复制真实密钥：

- README
- 前端 JavaScript
- HTML 页面
- Word 或 PPT
- Git 提交信息
- 应用日志
- 聊天截图

密钥说明：`FLASK_SECRET_KEY`用于 Flask Session 签名且必须配置；`DEEPSEEK_API_KEY`可选且只由后端读取。密钥泄露后：

1. 在密钥平台作废旧密钥。
2. 生成新密钥。
3. 更新服务器 `.env` 或系统环境变量。
4. 重启应用。
5. 检查 Git、日志、截图和文档中是否残留旧密钥。

## 6. 初始化运行目录

应用启动时会尝试创建以下目录：

```text
data/offline/
data/realtime/
data/demo/
data/reports/
```

部署账户需要对项目数据目录具有读写权限。对于正式部署，建议创建独立部署账号，并限制该账号只能访问项目和数据目录。

不要开放以下目录的匿名文件访问：

- `data/offline/`
- `data/realtime/`
- `data/reports/`
- `data/traffic.db`
- `data/audit.log`

## 7. Windows生产服务器部署

当前应用位于 [app.py](app.py)，正式部署不应依赖 Flask 内置开发服务器。

安装生产服务器：

```powershell
pip install waitress
```

启动示例：

```powershell
waitress-serve --host=127.0.0.1 --port=5000 app:app
```

建议在 Windows 服务中运行：

- 使用专用低权限账户。
- 配置工作目录为项目根目录。
- 配置标准输出和错误输出日志。
- 设置自动启动或失败重启。
- 确保数据目录可写。
- 实时抓包可能需要附加权限。

## 8. 配置反向代理和HTTPS

生产环境中，应用只监听本机：

```text
127.0.0.1:5000
```

由 IIS 或 Nginx监听外部端口：

- HTTP重定向到 HTTPS
- 对外端口为 443
- 配置可信证书
- 通过反向代理转发到 `127.0.0.1:5000`
- 限制可访问网段

不要直接把 Flask 端口暴露到公网。

Nginx 配置核心思想：

```nginx
location / {
    proxy_pass http://127.0.0.1:5000;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

## 9. 实时抓包部署

实时抓包依赖：

- Windows Npcap
- Scapy
- 网卡名称或GUID
- 抓包权限

建议：

- 使用管理员或抓包权限账户启动服务。
- 不要让普通用户随意启动实时抓包。
- 限制抓包时长和保存的数据量。
- 运行前确认网络策略允许抓包。
- 部署到虚拟机时需确认宿主机已桥接流量。

## 10. 部署安全要求

正式部署前至少增加：

- 管理员登录和用户权限
- 删除、规则修改、抓包和报告接口认证
- CSRF 防护
- 上传文件类型与大小校验
- AI调用频率限制
- 实时抓包缓冲区上限
- HTTP 安全响应头
- HTTPS安全Cookie
- 审计日志脱敏
- 定期备份和清理运行数据

当前代码的密钥校验已经较好，但项目仍缺少完整登录认证和接口权限控制，正式互联网部署前不能只依赖端口隔离。

## 11. 数据备份和恢复

重点备份：

```text
data/traffic.db
rules.json
whitelist.json
blacklist.json
```

不要把备份中的 PCAP 文件、AI日志和Word报告外发到不受控位置。恢复前应检查：

- 数据库文件版本
- 文件名和存储目录是否一致
- `file_types`与实际目录是否匹配
- 规则和名单文件是否完整

建议每日备份SQLite，并按保留周期清理离线流量、报告和AI缓存。

## 12. 部署环境变量方式

不使用 `.env`时，可以在系统环境变量中配置：

```powershell
[Environment]::SetEnvironmentVariable(
    "FLASK_SECRET_KEY",
    "随机密钥",
    "Machine"
)

[Environment]::SetEnvironmentVariable(
    "DEEPSEEK_API_KEY",
    "可选的API密钥",
    "Machine"
)
```

配置后重启服务器进程或Windows服务，让环境变量重新加载。

## 13. 部署后检查清单

- `FLASK_SECRET_KEY` 已配置且长度不少于32位
- `DEEPSEEK_API_KEY` 未提交到Git或前端
- `.env` 已加入 `.gitignore`
- Flask 已关闭调试模式
- 应用使用生产服务器启动
- 外部访问使用HTTPS
- 管理接口已增加权限控制
- 上传类型和大小已限制
- 实时抓包资源已限制
- 数据目录可读可写但不可匿名下载
- 密钥、日志、数据库和抓包文件已纳入安全策略
- 已测试启动、上传、沙箱、实时抓包、报告和AI降级
- 已配置备份与日志轮转

## 14. 停止和维护

停止Waitress或Windows服务后：

- 保存当前实时快照。
- 停止实时抓包线程。
- 检查上传和解析任务是否完成。
- 备份SQLite数据库。
- 清理过期报告、AI缓存和上传文件。

更新项目时建议先停止服务、备份数据库和规则文件，再替换代码并重启验证。
