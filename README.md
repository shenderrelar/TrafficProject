# TrafficProject

基于 PCAP 流量分析的网络攻击检测与可视化系统。

项目支持离线流量解析、实时网卡抓包、协议统计、威胁规则检测、AI 辅助研判、沙箱演示和 Word 报告导出。

## 核心功能

- 离线分析 PCAP、PCAPNG、CAP 文件。
- 实时选择网卡并抓取流量。
- 统计协议、源/目的 IP、端口和包长度。
- 检测 SYN Flood、ICMP 异常、端口扫描、ARP 欺骗等威胁。
- 使用 DeepSeek API 辅助研判和流量问答。
- 加载沙箱演示数据并生成可视化分析结果。
- 使用 SQLite 保存历史解析结果。
- 导出脱敏后的 Word 安全报告。

## 技术栈

| 层次 | 技术 |
|---|---|
| 后端 | Python、Flask、Blueprint |
| 流量解析 | dpkt、Scapy |
| 数据存储 | SQLite |
| 前端 | HTML、CSS、JavaScript、ECharts |
| 报告 | Matplotlib、python-docx |
| AI | DeepSeek API |
| 配置 | python-dotenv |

## 项目结构

```text
app.py                   Flask 启动入口
config.py                全局配置
core/                    分析、规则、实时抓包、AI 和报告模块
core/routes/             离线、实时和管理路由
frontend/                页面和前端静态资源
rules.json               威胁检测规则
whitelist.json           白名单
blacklist.json           黑名单
data/                    上传文件、抓包快照、报告和 SQLite 数据
requirements.txt         Python依赖
.env.example             环境变量模板
```

运行时敏感数据存放在 `data/`目录，不建议提交到 Git。

## 环境要求

- Windows 10/11
- Python 3.10 或以上版本
- 实时抓包需要 Npcap
- 离线分析不需要实时抓包驱动

## 快速开始

```powershell
cd TrafficProject
pip install -r requirements.txt
Copy-Item .env.example .env
```

生成 Flask 密钥：

```powershell
python -c "import secrets; print(secrets.token_hex(32))"
```

将生成结果写入 `.env`：

```text
FLASK_SECRET_KEY=随机生成的字符串
DEEPSEEK_API_KEY=可选，使用自己的 DeepSeek API Key
```

启动：

```powershell
python app.py
```

访问：

```text
http://localhost:5000
```

详细部署步骤见 [DEPLOY.md](DEPLOY.md)。

## 基本流程

```text
选择或上传流量
  -> 离线解析或实时抓包
  -> 协议统计与威胁检测
  -> AI 辅助研判
  -> ECharts 可视化和表格展示
  -> 导出安全报告
```

离线模式选择 PCAP、PCAPNG 或 CAP 文件；实时模式需要选择网卡并开始抓包；沙箱模式可以直接加载项目内置演示数据。

## 安全提醒

- 不要提交 `.env`、API Key、PCAP、数据库、日志或报告。
- `FLASK_SECRET_KEY` 必须配置；密钥泄露后应立即轮换。
- 未配置 `DEEPSEEK_API_KEY` 时，AI功能降级，核心流量分析仍可运行。
- 正式部署前应增加登录认证、接口权限和上传校验。

## 常见问题

- 未配置密钥：复制 `.env.example`为 `.env`并填写随机密钥。
- 看不到网卡：检查 Npcap 安装和网卡抓包权限。
- AI不可用：检查DeepSeek密钥是否有效。
- 端口被占用：修改 [app.py](app.py)中的监听端口。

正式部署、生产服务器、HTTPS和运维说明见 [DEPLOY.md](DEPLOY.md)。
