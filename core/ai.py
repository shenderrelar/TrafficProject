# -*- coding: utf-8 -*-
"""
core/ai.py —— AI 研判辅助模块
----------------------------
"""
import os, json, hashlib, threading, requests
from concurrent.futures import ThreadPoolExecutor
from dotenv import load_dotenv
load_dotenv()
from config import Config


class AIAnalyzer:
    def __init__(self):
        self.api_key = os.getenv("DEEPSEEK_API_KEY", "")
        self.api_url = "https://api.deepseek.com/v1/chat/completions"
        self.executor = ThreadPoolExecutor(max_workers=2)
        self.cache = {}
        self.lock = threading.Lock()

    def _call_api(self, prompt):
        if not self.api_key: return None
        headers = {"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"}
        
        # 🌟 优化后的 System Prompt：更强调深度解析、规则漏检与攻击链
        system_prompt = """你是一个资深网络安全威胁研判专家，擅长基于 PCAP 深度包检测 (DPI) 数据进行攻击溯源与应急响应。

你接收到的数据包含两部分：
1. 【规则命中】系统通过正则与阈值匹配确认的已知攻击。
2. 【流量样本】系统提取的前 N 条真实流量元数据（包含五元组、HTTP Host/URI、以及前300字节的Payload预览）。

【你的核心任务】
1. **研判已知威胁**：分析命中的规则，推断攻击者意图，串联成 MITRE ATT&CK 攻击链。
2. **深度漏检挖掘**：仔细审查【流量样本】中的 Payload 预览和异常端口通信，寻找正则规则未覆盖的 0-day 特征、隐蔽隧道、弱口令爆破或可疑 Webshell 上传。
3. **输出处置建议**：给出直接可落地的安全响应建议（如封禁特定 IP、修复特定漏洞等）。

【输出格式要求】（必须使用 Markdown）
### 🎯 威胁研判结论
**一句话定级本次流量的整体风险（高危/中危/低危/平稳）**
▸ **已确认攻击**：指出命中的规则、源IP和目标资产。
▸ **攻击链阶段**：结合 MITRE ATT&CK 说明黑客当前进度。

### 🕵️ AI 深度漏检与疑点分析
（如果没有发现漏检，直接输出 `✅ 暂未发现规则之外的明显异常。`）
▸ **[严重程度] 漏检标题**：具体描述哪个 IP 访问了什么异常 URI 或 Payload，为什么判定可疑。

### 🛡️ 应急响应与修复建议
1. 具体的阻断/隔离措施（如防火墙封禁哪个 IP）。
2. 具体的业务加固措施（如修复哪种 Web 漏洞）。
3. 持续监控建议。

注意：语言要极度精炼、专业，直击痛点，总字数不超过 500 字。"""
        
        payload = {
            "model": "deepseek-chat",
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": prompt}
            ],
            "temperature": 0.3
        }

        try:
            resp = requests.post(self.api_url, headers=headers, json=payload, timeout=25)
            resp.raise_for_status()
            return resp.json()["choices"][0]["message"]["content"]
        except requests.exceptions.HTTPError as e:
            # 🔐 脱敏：不打印完整响应，防止 API 错误信息泄露密钥
            status = e.response.status_code if e.response else '?'
            print(f"[AI] HTTP 错误 {status}（已脱敏）")
            return None
        except Exception as e:
            # 🔐 脱敏：不打印完整异常栈，只留类型
            print(f"[AI] 调用失败: {type(e).__name__}（已脱敏）")
            return None          
        
    def analyze_async(self, filename, data):
        # 计算缓存
        cache_key = hashlib.md5((filename + json.dumps(data.get("alerts", []), sort_keys=True)).encode()).hexdigest()
        
        with self.lock:
            if cache_key in self.cache:
                def _write_cached():
                    os.makedirs(Config.DATA_REPORTS, exist_ok=True)
                    out_path = os.path.join(Config.DATA_REPORTS, f"ai_{filename}.json")
                    with open(out_path, 'w', encoding='utf-8') as f:
                        json.dump({"status": "done", "content": self.cache[cache_key]}, f, ensure_ascii=False)
                self.executor.submit(_write_cached)
                return

        alerts = data.get("alerts", [])
        sample = data.get("sample_rows", [])[:25]  # 取前25条流量样本供AI审查
        proto = data.get("proto_json", [])
        total_pkts = data.get("total_pkts", 0)
        
        # 🌟 优化后的 User Prompt：将上下文梳理得更清晰
        prompt = f"""请分析以下 PCAP 流量数据：

## 📊 整体概况
- 总包数：{total_pkts}
- 协议分布：{json.dumps(proto, ensure_ascii=False)}

## 🚨 规则引擎命中的威胁
{json.dumps(alerts, ensure_ascii=False) if alerts else "无（规则未命中任何告警）"}

## 🔍 流量样本明细 (前25条)
字段说明：[源IP, 源端口, 目的IP, 目的端口, 协议, 包长, HTTP Host, URI, Payload预览, DNS域名]
{json.dumps(sample, ensure_ascii=False)}
"""

        def _task():
            result = self._call_api(prompt)
            if not result:
                # 降级兜底逻辑（保持不变）
                proto_str = ", ".join([p["name"] + "(" + str(p["value"]) + ")" for p in proto[:3]]) if proto else ""
                if not alerts:
                    result_lines = [f"### 威胁研判结论\n📊 规则引擎未命中威胁。协议分布: {proto_str}"]
                    if total_pkts == 0:
                        result_lines.append("⚠️ 流量文件为空，请检查是否上传成功。")
                    
                    # 启发式漏检
                    sample_ips = data.get("src_ip_json", [])
                    if sample_ips:
                        top_ip = sample_ips[0]
                        if top_ip["value"] > total_pkts * 0.6:
                            result_lines.append(f"\n### 深度漏检与疑点分析\n⚠️ 源IP {top_ip['name']} 占比达 {top_ip['value']/total_pkts*100:.1f}%，疑似低强度 Flood。")
                    for p in proto:
                        if p["name"] == "ICMP" and p["value"] > total_pkts * 0.4:
                            result_lines.append(f"\n### 深度漏检与疑点分析\n⚠️ ICMP 占比达 {p['value']/total_pkts*100:.1f}%，疑似 ICMP 扫描或 Flood。")
                            break
                            
                    if len(result_lines) == 1: 
                        result_lines.append("\n### 深度漏检与疑点分析\n✅ 暂未发现规则之外的明显异常。")
                    result_lines.append("\n### 应急响应与修复建议\n1. 保持日常监控。")
                    result = "\n".join(result_lines)
                else:
                    result = f"### 威胁研判结论\n⚠️ 检测到 {len(alerts)} 条告警。协议分布: {proto_str}\n\n### 应急响应与修复建议\n1. 封禁高危源IP。\n2. 检查Web服务器补丁。\n3. 加固边界防火墙。"
            
            with self.lock: 
                self.cache[cache_key] = result
            os.makedirs(Config.DATA_REPORTS, exist_ok=True)
            out_path = os.path.join(Config.DATA_REPORTS, f"ai_{filename}.json")
            with open(out_path, 'w', encoding='utf-8') as f:
                json.dump({"status": "done", "content": result}, f, ensure_ascii=False)

        self.executor.submit(_task)

    def chat(self, question, data, history=None):
        """AI 问答接口（保持不变，但优化了 System Prompt）"""
        if not self.api_key: 
            return "⚠️ 未配置 DEEPSEEK_API_KEY，AI 问答不可用。"
        
        alerts = data.get("alerts", [])
        sample = data.get("sample_rows", [])[:15]
        proto = data.get("proto_json", [])
        total = data.get("total_pkts", 0)
        
        messages = [
            {"role": "system", "content": "你是资深网络安全分析师。请基于提供的 PCAP 流量 DPI 解析数据，专业、简洁地回答用户的问题。如果用户询问某个漏洞，请结合 Payload 字段进行说明。"},
            {"role": "system", "content": f"流量概况：总包数 {total}，协议分布 {json.dumps(proto, ensure_ascii=False)}"},
            {"role": "system", "content": f"规则已命中的告警：{json.dumps(alerts, ensure_ascii=False)}"},
            {"role": "system", "content": f"流量样本（前15条，含Payload预览）：{json.dumps(sample, ensure_ascii=False)}"},
        ]
        if history:
            for h in history:
                if h.get('role') in ('user', 'assistant'):
                    messages.append({"role": h['role'], "content": h['content']})
        messages.append({"role": "user", "content": question})
        
        try:
            headers = {"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"}
            payload = {"model": "deepseek-chat", "messages": messages, "temperature": 0.5}
            resp = requests.post(self.api_url, headers=headers, json=payload, timeout=15)
            return resp.json()["choices"][0]["message"]["content"]
        except Exception as e:
            return f"❌ AI 回答失败: {e}"

ai_analyzer = AIAnalyzer()