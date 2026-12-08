# -*- coding: utf-8 -*-
"""
core/analyzer.py —— 离线 PCAP 解析引擎
-------------------------------------
核心职责：把二进制的 .pcap/.pcapng 文件解析成结构化的流量统计 + 威胁告警

主要组件：
    AnalyzerState    —— 全局单例状态容器（线程安全的内存缓存）
    analyze_pcap_background() —— 后台线程执行的解析主流程
    get_summary()     —— 把告警数据转成自然语言摘要
    write_security_log() —— 安全审计日志写入
    sqlite3 持久化   —— 解析结果自动存 SQLite，Flask 重启不丢数据

依赖：dpkt（解包）、rules_engine（规则检测）、intel（威胁情报）
"""
# 标准库
import os
import json
import time
import socket
import sqlite3
import threading
from collections import Counter

# 第三方
import dpkt

# 本地包
from config import Config
from .intel import TI_CACHE, should_suppress
from .rules_engine import rules_engine

# ---------------------- TLS SNI 提取（让 HTTPS 加密流量也能拿到域名） ----------------------
def _extract_tls_sni(tcp_data):
    """
    从 TLS ClientHello 里提取 SNI (Server Name Indication) 域名
    
    TLS ClientHello 结构：
        0-2 字节: \x16\x03 (Handshake + TLS 版本)
        5 字节起: Handshake Type + Length + ClientHello Body
        SNI 扩展在 ClientHello Extensions 里，扩展类型 0x0000
    
    这个函数不需要外部 TLS 库，直接按字节解析，非常轻量。
    即使流量是加密的，SNI 扩展在 ClientHello 里是明文的（用于服务器选择证书）。
    """
    try:
        # 最小 ClientHello 长度 ~ 50 字节
        if len(tcp_data) < 50 or tcp_data[0] != 0x16:
            return None
        # 跳过 TLS Record Header (5 字节) + Handshake Header (4 字节)
        pos = 9
        # 跳过 Version (2) + Random (32)
        pos += 34
        # Session ID
        sid_len = tcp_data[pos]
        pos += 1 + sid_len
        # Cipher Suites
        cs_len = (tcp_data[pos] << 8) | tcp_data[pos + 1]
        pos += 2 + cs_len
        # Compression Methods
        cm_len = tcp_data[pos]
        pos += 1 + cm_len
        # Extensions
        if pos + 2 > len(tcp_data):
            return None
        ext_total = (tcp_data[pos] << 8) | tcp_data[pos + 1]
        pos += 2
        end = pos + ext_total
        while pos + 4 < end:
            ext_type = (tcp_data[pos] << 8) | tcp_data[pos + 1]
            ext_len = (tcp_data[pos + 2] << 8) | tcp_data[pos + 3]
            pos += 4
            if ext_type == 0x0000:  # SNI!
                # SNI 结构: list_len(2) + type(1) + name_len(2) + name
                if pos + 5 < len(tcp_data):
                    name_len = (tcp_data[pos + 3] << 8) | tcp_data[pos + 4]
                    if 0 < name_len < 255 and pos + 5 + name_len <= len(tcp_data):
                        return tcp_data[pos + 5: pos + 5 + name_len].decode('ascii', errors='ignore')
                break
            pos += ext_len
        return None
    except Exception:
        return None

# ---------------------- 从原 app.py 移植 get_summary（核心逻辑不动） ----------------------
def get_summary(data):
    """根据告警生成自然语言的安全态势研判摘要"""
    if not data: return "暂无数据"
    total = data.get("total_pkts") or data.get("total", 0)
    alerts = data.get("alerts", [])
    if not alerts: 
        return f"本次共分析 {total} 个数据包。系统未检测到已知威胁特征，当前网络流量平稳，业务运行正常。"
    criticals = [a for a in alerts if a.get('severity') == 'Critical']
    if criticals: 
        return (
            f"本次共分析 {total} 个数据包，发现 {len(alerts)} 条威胁告警。"
            f"其中包含 {len(criticals)} 条严重(Critical)级威胁"
            f"（如 {criticals[0]['rule']}）。建议安全人员立即介入，"
            f"排查相关资产并进行阻断封禁。"
        )
    return f"本次共分析 {total} 个数据包，发现 {len(alerts)} 条高危(High)级威胁。请关注并排查相关异常通信行为。"

def write_security_log(rule, src_ip):
    """写入安全告警审计日志（移植自原 analyzer.py）"""
    log_file = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "audit.log")
    timestamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
    os.makedirs(os.path.dirname(log_file), exist_ok=True)
    with open(log_file, 'a', encoding='utf-8') as f:
        f.write(f"[{timestamp}] | SYSTEM | 安全告警 | 触发规则: {rule}, 源IP: {src_ip}\n")

class AnalyzerState:
    """
    全局单例状态容器 —— 线程安全的内存缓存
    -----------------------------------
    存储所有已解析文件的结构化数据，Flask 路由通过 state 读取解析结果。
    启动时自动从 SQLite 恢复历史数据（持久化），解析完成后自动回写 SQLite。
    
    字段：
        parsed_cache  —— {filename: 解析结果 dict}
        parse_status  —— {filename: 状态文字}  （"解析中..." / "√ 解析完成" / "解析失败"）
        file_risk     —— {filename: "Danger" | "Normal"}
        file_types    —— {filename: "offline" | "realtime" | "sandbox"}
    """
    def __init__(self):
        self.lock = threading.Lock()
        self.parsed_cache = {}
        self.parse_status = {}
        self.file_risk = {}
        self.file_types = {}
        # 启动时从 SQLite 恢复历史数据
        self._init_db()
        self._restore_from_db()

    def _init_db(self):
        """初始化 SQLite 数据库（不存在则建表）"""
        os.makedirs(os.path.dirname(Config.DB_PATH), exist_ok=True)
        conn = sqlite3.connect(Config.DB_PATH)
        conn.execute('''
            CREATE TABLE IF NOT EXISTS parsed_files (
                filename    TEXT PRIMARY KEY,
                file_type   TEXT,
                risk        TEXT,
                status      TEXT,
                data_json   TEXT,
                created_at  REAL
            )
        ''')
        conn.commit()
        conn.close()

    def _restore_from_db(self):
        """启动时从 SQLite 恢复所有历史解析结果到内存"""
        try:
            conn = sqlite3.connect(Config.DB_PATH)
            for row in conn.execute(
                'SELECT filename, file_type, risk, status, data_json, created_at '
                'FROM parsed_files'
            ):
                fname, ftype, risk, status, data_json, ts = row
                self.parsed_cache[fname] = json.loads(data_json)
                self.parse_status[fname] = status
                self.file_risk[fname] = risk
                self.file_types[fname] = ftype
            conn.close()
            if self.parsed_cache:
                print(f"[Analyzer] SQLite 恢复了 {len(self.parsed_cache)} 条历史解析记录")
        except sqlite3.Error as e:
            print(f"[Analyzer] SQLite 恢复失败（首次启动正常）: {e}")

    def save_to_db(self, filename):
        """把当前文件名的解析结果写入 SQLite（供重启恢复）"""
        try:
            conn = sqlite3.connect(Config.DB_PATH)
            conn.execute(
                'INSERT OR REPLACE INTO parsed_files '
                '(filename, file_type, risk, status, data_json, created_at) '
                'VALUES (?,?,?,?,?,?)',
                (filename, self.file_types.get(filename), self.file_risk.get(filename),
                 self.parse_status.get(filename),
                 json.dumps(self.parsed_cache.get(filename), ensure_ascii=False),
                 time.time())
            )
            conn.commit()
            conn.close()
        except sqlite3.Error as e:
            print(f"[Analyzer] SQLite 写入失败: {e}")

    def delete_from_db(self, filename):
        """从 SQLite 删除指定文件的记录（配合前端删除操作）"""
        try:
            conn = sqlite3.connect(Config.DB_PATH)
            conn.execute('DELETE FROM parsed_files WHERE filename = ?', (filename,))
            conn.commit()
            conn.close()
        except sqlite3.Error:
            pass

# 全局单例（模块加载时自动初始化 + 从 DB 恢复）
state = AnalyzerState()

def analyze_pcap_background(filepath, filename, file_type='offline'):
    rules_engine.reset_states()
    with state.lock: 
        state.parse_status[filename] = "解析中..."
        state.file_risk[filename] = None
        state.file_types[filename] = file_type

    proto_counter = Counter()
    src_ip_counter = Counter()
    dst_ip_counter = Counter()
    port_counter = Counter()
    size_counter = Counter()
    sample_rows, raw_alerts, total_pkts = [], [], 0

    try:
        with open(filepath, 'rb') as f:
            try: pcap = dpkt.pcap.Reader(f)
            except ValueError: f.seek(0); pcap = dpkt.pcapng.Reader(f)

            for ts, buf in pcap:
                total_pkts += 1
                # 🔧 每包开头初始化所有元数据变量（防止上一个包的值串过来！）
                http_host, http_uri, dns_query, proto_name = "", "", "", ""
                http_payload_preview = ""
                try:
                    eth = dpkt.ethernet.Ethernet(buf)
                    # ARP 欺骗检测 + 🛠️ ARP 协议统计（不能 continue 后丢了！）
                    try:
                        import dpkt.arp as dpkt_arp
                        if isinstance(eth.data, dpkt_arp.ARP):
                            arp = eth.data
                            pkt_len = len(buf)
                            proto_name = "ARP"
                            port_counter["ARP"] += 1
                            size_counter[f"{int(pkt_len/200)*200}-{int(pkt_len/200)*200+199}"] += 1
                            # ARP 里的 IP/MAC 也统计一下
                            arp_src_ip, arp_dst_ip = "0.0.0.0", "0.0.0.0"
                            if getattr(arp, 'pro', 0) == 0x0800:
                                try:
                                    arp_sender_ip = socket.inet_ntoa(arp.spa)
                                    arp_target_ip = socket.inet_ntoa(arp.tpa)
                                    arp_sender_mac = ':'.join(f'{b:02x}' for b in arp.sha)
                                    src_ip_counter[arp_sender_ip] += 1
                                    dst_ip_counter[arp_target_ip] += 1
                                    arp_src_ip, arp_dst_ip = arp_sender_ip, arp_target_ip
                                    a_arp = rules_engine.check_arp_spoof(arp_sender_ip, arp_sender_mac)
                                    if a_arp: raw_alerts.append(a_arp)
                                except Exception:
                                    pass
                            # 🔧 ARP 包也进 sample_rows！之前 continue 跳过了导致前端只看到 IP 包
                            if len(sample_rows) < 100:
                                sample_rows.append([
                                    arp_src_ip, "-", arp_dst_ip, "-", proto_name, pkt_len,
                                    "", "", "", ""
                                ])
                            proto_counter["ARP"] += 1
                            continue
                    except (ImportError, AttributeError):
                        pass
                    
                    # 其他非 IP 非 ARP 的包（纯以太网帧、IPv6 等）—— 标记为 OTHER 并统计
                    if not isinstance(eth.data, dpkt.ip.IP):
                        pkt_len = len(buf)
                        port_counter["OTHER"] += 1
                        size_counter[f"{int(pkt_len/200)*200}-{int(pkt_len/200)*200+199}"] += 1
                        # 🔧 OTHER 包也进 sample_rows！
                        if len(sample_rows) < 100:
                            sample_rows.append([
                                "-", "-", "-", "-", "OTHER", pkt_len,
                                "", "", "", ""
                            ])
                        proto_counter["OTHER"] += 1
                        continue
                    ip = eth.data
                    src_ip, dst_ip = socket.inet_ntoa(ip.src), socket.inet_ntoa(ip.dst)
                    pkt_len = len(buf)
                    src_ip_counter[src_ip] += 1; dst_ip_counter[dst_ip] += 1
                    size_counter[f"{int(pkt_len/200)*200}-{int(pkt_len/200)*200+199}"] += 1

                    # 🔧 协议识别升级：优先按端口识别应用层协议（和 Wireshark 显示一致）
                    # Wireshark 显示的是应用层（HTTP/DNS/TLS/QUIC...），不是纯传输层（TCP/UDP）
                    # 参考常见端口表：https://www.iana.org/assignments/service-names-port-numbers/
                    APP_PROTO_MAP = {
                        # TCP 应用层
                        22: 'SSH', 23: 'Telnet', 25: 'SMTP', 80: 'HTTP', 110: 'POP3',
                        143: 'IMAP', 443: 'HTTPS/TLS', 445: 'SMB', 993: 'IMAPS', 995: 'POP3S',
                        1433: 'MSSQL', 1434: 'MSSQL-Monitor', 1521: 'Oracle', 3306: 'MySQL',
                        3389: 'RDP', 5432: 'PostgreSQL', 6379: 'Redis', 8080: 'HTTP', 8443: 'HTTPS/TLS',
                        27017: 'MongoDB', 9200: 'Elasticsearch', 53: 'DNS-TCP',
                        # UDP 应用层
                        123: 'NTP', 161: 'SNMP', 500: 'IKE', 53: 'DNS',
                    }
                    # IP proto 号 → 传输层协议名
                    IP_PROTO_MAP = {
                        1: 'ICMP', 2: 'IGMP', 47: 'GRE', 50: 'ESP', 51: 'AH',
                        88: 'EIGRP', 89: 'OSPF', 103: 'PIM', 132: 'SCTP',
                    }
                    
                    # 默认用 IP proto 号查传输层
                    proto_name = IP_PROTO_MAP.get(getattr(ip, 'p', None), f'IP#{getattr(ip, "p", 0)}')
                    
                    http_host, http_uri, dns_query, sport, dport = "-", "-", "-", 0, 0
                    
                    if isinstance(ip.data, dpkt.tcp.TCP):
                        tcp = ip.data; sport, dport = tcp.sport, tcp.dport
                        port_counter[dport] += 1
                        # 完整提取 TCP 标志位（覆盖所有组合，不只是 SYN/RST）
                        TCP_FLAG_NAMES = {
                            dpkt.tcp.TH_FIN: 'FIN', dpkt.tcp.TH_SYN: 'SYN',
                            dpkt.tcp.TH_RST: 'RST', dpkt.tcp.TH_PUSH: 'PSH',
                            dpkt.tcp.TH_ACK: 'ACK', dpkt.tcp.TH_URG: 'URG'
                        }
                        tcp_flags_list = [name for bit, name in TCP_FLAG_NAMES.items() if tcp.flags & bit]
                        tcp_flags_str = '+'.join(tcp_flags_list)
                        
                                               # 🔧 规则引擎 5 个核心检测
                        a_blacklist = rules_engine.check_blacklist(src_ip, dst_ip)
                        if a_blacklist: raw_alerts.append(a_blacklist)
                        a_syn = rules_engine.check_syn_flood(ts, src_ip, tcp_flags_str)
                        if a_syn: raw_alerts.append(a_syn)
                        a_ps = rules_engine.check_port_scan(src_ip, dport, tcp_flags_str)
                        if a_ps: raw_alerts.append(a_ps)
                        a_ssh = rules_engine.check_ssh_brute(src_ip, dst_ip, dport, sport, tcp_flags_str)
                        if a_ssh: raw_alerts.append(a_ssh)
                        a_tcpab = rules_engine.check_tcp_flag_abnormal(src_ip, tcp_flags_str)
                        if a_tcpab: raw_alerts.append(a_tcpab)
                        
                        # 🔧 协议识别：优先按端口判断应用层
                        target_port = dport
                        if target_port in APP_PROTO_MAP:
                            proto_name = APP_PROTO_MAP[target_port]
                        else:
                            proto_name = 'TCP'
                        
                        # TLS SNI 提取
                        # TLS ClientHello 以 \x16\x03 开头，里面的 SNI 扩展是明文域名
                        if dport == 443 and len(tcp.data) > 5 and tcp.data[:2] == b'\x16\x03':
                            sni = _extract_tls_sni(tcp.data)
                            if sni:
                                http_host = sni
                                http_uri = '(HTTPS SNI)'

                        # 🔧 HTTP 载荷提取 + **payload 预览存进 sample_rows 喂给 AI**
                        # AI 看到 payload 全文前 300 字节就能判断 SQLi/XSS/路径穿越等 Web 漏洞
                        http_payload_preview = ""
                        if len(tcp.data) > 0:
                            try:
                                payload = tcp.data.decode('utf-8', errors='ignore')
                                http_payload_preview = payload[:300]  # 前 300 字节够 AI 扫漏洞了
                                lines = payload.split('\r\n')
                                if len(lines) > 0:
                                    first_line = lines[0]
                                    HTTP_METHODS = ("GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ")
                                    is_http_req = first_line.upper().startswith(HTTP_METHODS)
                                    is_http_resp = first_line.startswith("HTTP/")

                                    if is_http_req or is_http_resp:
                                        for line in lines:
                                            if line.lower().startswith("host:"):
                                                http_host = line.split(":", 1)[1].strip()
                                                break
                                        if is_http_req and len(first_line.split(" ")) >= 2:
                                            http_uri = first_line.split(" ")[1][:50]
                                        # 🔧 HTTP 正则签名检测（规则留秒出 + AI 深层 payload 扫描双保险）
                                        if is_http_req:
                                            sig_hits = rules_engine.match_signatures(payload, src_ip)
                                            if sig_hits: raw_alerts.extend(sig_hits)
                                        # 🔧 HTTP 正则签名检测（规则留秒出 + AI 深层 payload 扫描双保险）
                                        if is_http_req:
                                            sig_hits = rules_engine.match_signatures(payload, src_ip)
                                            if sig_hits: raw_alerts.extend(sig_hits)
                            except UnicodeDecodeError:
                                pass

                    elif isinstance(ip.data, dpkt.udp.UDP):
                        udp = ip.data; sport, dport = udp.sport, udp.dport
                        port_counter[dport] += 1
                        # 🔧 协议识别：UDP 端口查表
                        target_port = dport
                        if target_port in APP_PROTO_MAP:
                            proto_name = APP_PROTO_MAP[target_port]
                        else:
                            proto_name = 'UDP'
                        # DNS 包：源端口 53（DNS 响应）或 目的端口 53（DNS 请求）都要抓
                        if (sport == 53 or dport == 53) and len(udp.data) > 12:
                            try:
                                dns = dpkt.dns.DNS(udp.data)
                                # dns.qd = 请求段（包含查询的域名）
                                if dns.qd:
                                    dns_query = dns.qd[0].name
                                # dns.an = 应答段（响应里也可能带查询域名）
                                elif dns.an:
                                    try: dns_query = dns.an[0].rrname
                                    except (AttributeError, IndexError): pass
                            except (dpkt.dns.DNSError, IndexError):
                                pass

                    elif isinstance(ip.data, dpkt.icmp.ICMP):
                        proto_name = "ICMP"; port_counter["ICMP"] += 1
                        # 🔧 只留 Ping of Death 大包检测（ICMP Flood 挪给 AI）
                        icmp_size_thresh = rules_engine.rules.get("icmp_size_threshold", 1480)
                        if pkt_len > icmp_size_thresh and src_ip not in rules_engine.whitelist:
                            if not should_suppress("ICMP 异常（Ping of Death）", src_ip):
                                raw_alerts.append({
                                    "rule": "ICMP 异常（Ping of Death 大包）",
                                    "src_ip": src_ip,
                                    "severity": "Critical",
                                    "stage": "Impact"
                                })

                    proto_counter[proto_name] += 1
                    # 🔧 sample_rows 加 http_payload_preview 字段，让 AI 能看 Web 漏洞
                    if len(sample_rows) < 100:
                        sample_rows.append([
                            src_ip, sport, dst_ip, dport, proto_name, pkt_len,
                            http_host, http_uri,
                            http_payload_preview if 'http_payload_preview' in dir() else "",  # 🆕 payload 预览
                            dns_query
                        ])
                except (dpkt.dpkt.UnpackError, socket.error):
                    # 单个包格式损坏或 socket 解析失败，跳过继续下一个包
                    continue
    except (FileNotFoundError, PermissionError) as e:
        with state.lock: state.parse_status[filename] = f"文件访问失败: {e}"
        return
    except (dpkt.dpkt.NeedData, ValueError) as e:
        with state.lock: state.parse_status[filename] = f"文件格式错误: {e}"
        return
        
        # 🔧 告警去重：同一规则 + 同一 src_ip 只保留一条（防止规则引擎多次触发）
    seen = set()
    deduped = []
    for a in raw_alerts:
        key = (a.get("rule", ""), a.get("src_ip", ""))
        if key not in seen:
            seen.add(key)
            deduped.append(a)
    raw_alerts = deduped # 🔧 告警去重：同一规则 + 同一 src_ip 只保留一条（防止规则引擎多次触发）
      

    # 🔧 修复威胁情报：收集所有告警IP，逐个同步 enrich（比异步更可控，等 enrichment 完成再存 cache）
    unique_ips = set(a["src_ip"] for a in raw_alerts)
    for ip in unique_ips:
        # 直接同步调用 mock_vt_query，确保 TI_CACHE 在存 cache 之前就有数据
        from .intel import mock_vt_query
        if ip not in TI_CACHE:
            TI_CACHE[ip] = mock_vt_query(ip)

    for alert in raw_alerts:
        ip = alert["src_ip"]
        intel_info = TI_CACHE.get(ip, {"tag": "未知"})
        alert["intel"] = intel_info["tag"]
        write_security_log(alert["rule"], alert["src_ip"])
        if alert.get("severity") == "Critical" and intel_info.get("malicious"):
            alert["intel"] = "⚠️ " + alert["intel"]

    summary = get_summary({"total_pkts": total_pkts, "alerts": raw_alerts})

    with state.lock:
        state.parsed_cache[filename] = {
            "total_pkts": total_pkts, "alerts": raw_alerts, "sample_rows": sample_rows,
            "proto_json": [{"name": k, "value": v} for k, v in proto_counter.most_common(8)],
            "src_ip_json": [{"name": k, "value": v} for k, v in src_ip_counter.most_common(10)],
            "dst_ip_json": [{"name": k, "value": v} for k, v in dst_ip_counter.most_common(10)],
            "port_json": [{"name": str(k), "value": v} for k, v in port_counter.most_common(10)],
            "size_json": [{"name": k, "value": v} for k, v in sorted(size_counter.items())][:10],
            "summary": summary
        }
        state.parse_status[filename] = f"√ 解析完成(共{total_pkts}包)"
        state.file_risk[filename] = "Danger" if len(raw_alerts) > 0 else "Normal"
    # 写 SQLite 持久化（Flask 重启不丢数据）
    state.save_to_db(filename)
    
    # 🔧 自动触发 AI 研判（关键！规则没命中的 PCAP 也让 AI 做漏检兜底）
    # 异步执行不阻塞解析线程，用户打开页面时 AI 结果可能已经好了
    try:
        from core.ai import ai_analyzer
        with state.lock:
            data_for_ai = dict(state.parsed_cache.get(filename, {}))
        ai_analyzer.analyze_async(filename, data_for_ai)
        alert_count = len(raw_alerts)
        if alert_count == 0:
            print(f"[Analyzer] {filename} 规则未命中，已触发 AI 漏检兜底...")
        else:
            print(f"[Analyzer] {filename} 命中 {alert_count} 条规则，已触发 AI 研判...")
    except Exception as e:
        print(f"[Analyzer] 自动触发 AI 失败（不影响解析）: {e}")