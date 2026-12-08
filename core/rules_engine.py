# -*- coding: utf-8 -*-
"""
core/rules_engine.py —— Snort 风格轻量规则引擎
----------------------------------------------
职责：对解析器提供统一的威胁检测接口，规则分两类：

1. 签名类（match_signatures）
   - 正则匹配 payload 里的攻击特征
   - 规则外置到 rules.json 的 signatures 数组，支持热更新
   - 例如：SQLi (UNION SELECT)、XSS (<script>)、命令注入 (;cat)

2. 阈值类（check_syn_flood / check_ssh_brute / check_icmp_abnormal / check_blacklist）
   - 维护状态（滑动窗口 / 计数器）来判断异常
   - 例如：SYN Flood（每秒 >500 SYN 包）、SSH 暴破（尝试次数 + RST 比例）

3. 名单类（check_blacklist）
   - 直接查 blacklist.json

所有检测接口统一返回 Alert dict：{rule, src_ip, severity, stage}
stage 字段自动映射到 MITRE ATT&CK 7 阶段，供前端攻击链 Timeline 使用。
"""
# 标准库
import os
import re
import json
from collections import deque, Counter

# 本地包
from .intel import should_suppress, enrich_ip_async

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class RulesEngine:
    def __init__(self):
        self._load_rules()
        self._load_lists()
        self.compiled_signatures = [
            (re.compile(sig["pattern"], re.IGNORECASE), sig)
            for sig in self.rules.get("signatures", [])
        ]
        self.syn_window = deque()
        self.ssh_attempts = Counter()
        self.ssh_resets = Counter()
        # 端口扫描：每个源 IP 尝试过的端口集合
        self.scan_ports = {}  # {src_ip: set([port1, port2, ...])}
        # ICMP Flood：每个源 IP 的 ICMP 包时间戳
        self.icmp_window = {}  # {src_ip: deque([ts1, ts2, ...])}
        # ARP 欺骗：IP → MAC 地址映射
        self.arp_ip_macs = {}  # {ip: set(mac1, mac2, ...)}

    def _load_rules(self):
        try:
            with open(os.path.join(BASE_DIR, 'rules.json'), 'r', encoding='utf-8') as f:
                self.rules = json.load(f)
        except:
            self.rules = {"syn_flood_pps": 500, "ssh_brute_threshold": 15, "signatures": []}
        # 🔧 热加载时同步重编译 signatures 正则（之前漏了！）
        import re
        self.compiled_signatures = [
            (re.compile(sig["pattern"], re.IGNORECASE), sig)
            for sig in self.rules.get("signatures", [])
        ]

    def _load_lists(self):
        try:
            with open(os.path.join(BASE_DIR, 'whitelist.json'), 'r', encoding='utf-8') as f:
                self.whitelist = set(json.load(f))
        except: self.whitelist = set()
        try:
            with open(os.path.join(BASE_DIR, 'blacklist.json'), 'r', encoding='utf-8') as f:
                self.blacklist = set(json.load(f))
        except: self.blacklist = set()

    def match_signatures(self, payload, src_ip):
        alerts = []
        if src_ip in self.whitelist: return alerts
        for pattern, sig in self.compiled_signatures:
            if pattern.search(payload):
                if should_suppress(sig["name"], src_ip): continue
                alerts.append({"rule": sig["name"], "src_ip": src_ip, "severity": sig["severity"], "stage": "Execution"})
        return alerts

    def check_syn_flood(self, current_ts, src_ip, tcp_flags):
        if tcp_flags != "SYN": return None
        self.syn_window.append(current_ts)
        while self.syn_window and current_ts - self.syn_window[0] > 1.0:
            self.syn_window.popleft()
        if len(self.syn_window) > self.rules.get("syn_flood_pps", 500) and not should_suppress("TCP SYN Flood", src_ip):
            return {"rule": "TCP SYN Flood", "src_ip": src_ip, "severity": "Critical", "stage": "Impact"}
        return None

    def check_ssh_brute(self, src_ip, dst_ip, dport, sport, tcp_flags):
        """SSH/RDP 暴力破解检测：多次尝试登录 + 被拒绝比例 > 80%"""
        alert = None
        if dport in [22, 3389] and "SYN" in tcp_flags:
            self.ssh_attempts[src_ip] += 1
        if sport in [22, 3389] and "RST" in tcp_flags:
            self.ssh_resets[dst_ip] += 1
        threshold = self.rules.get("ssh_brute_threshold", 15)
        reset_ratio = self.ssh_resets.get(src_ip, 0) / max(self.ssh_attempts.get(src_ip, 1), 1)
        if self.ssh_attempts[src_ip] > threshold and reset_ratio > 0.8:
            if not should_suppress("SSH/RDP 暴力破解", src_ip):
                alert = {"rule": "SSH/RDP 暴力破解", "src_ip": src_ip, "severity": "High", "stage": "Credential Access"}
        return alert

    def check_port_scan(self, src_ip, dport, tcp_flags):
        """
        🔧 端口扫描检测（新增）
        ---------------------------------
        原理：同一源 IP 在短时间内尝试访问同一目标的多个不同端口 = 扫描行为
        
        特征：
        1. 同一源 IP + 同一目的主机 → 目标端口集合不断扩大
        2. SYN 包探测后收到大量 RST 拒绝（端口关闭）= 典型扫描
        
        阈值：rules.json 里 port_scan_threshold，默认 3 个不同端口即触发
        """
        if not src_ip or not dport:
            return None
        # 只在 SYN（主动探测）或 RST（端口关闭）包里统计
        if tcp_flags not in ['SYN', 'RST']:
            return None
        
        # 记录这个源 IP 尝试过的所有端口
        if src_ip not in self.scan_ports:
            self.scan_ports[src_ip] = set()
        self.scan_ports[src_ip].add(dport)
        
        threshold = self.rules.get("port_scan_threshold", 3)
        total_ports = len(self.scan_ports[src_ip])
        
        if total_ports >= threshold and not should_suppress("高危端口扫描", src_ip):
            return {
                "rule": "高危端口扫描",
                "src_ip": src_ip,
                "severity": "Critical",
                "stage": "Reconnaissance"
            }
        return None

    def check_icmp_abnormal(self, src_ip, pkt_len, ts=None):
        """
        🔧 ICMP 异常检测（补全版）
        ---------------------------------
        两类检测：
        1. **大包检测**：单个 ICMP 包 > 阈值（Ping of Death 特征，rules.json 的 icmp_size_threshold）
        2. **ICMP Flood 频率检测**：同一源 IP 1 秒内发超过阈值数量的 ICMP 包
        """
        # —— ① 大包检测（原有逻辑）——
        if pkt_len > self.rules.get("icmp_size_threshold", 1480) and src_ip not in self.whitelist:
            if not should_suppress("ICMP 异常（Ping of Death）", src_ip):
                return {"rule": "ICMP 异常（Ping of Death 大包）", "src_ip": src_ip, "severity": "Critical", "stage": "Impact"}
        
        # —— ② ICMP Flood 频率检测（新增！）——
        flood_threshold = self.rules.get("icmp_flood_pps", 100)  # 1 秒内 >100 个 ICMP 包即触发
        now = ts if ts else 0
        
        if src_ip not in self.icmp_window:
            self.icmp_window[src_ip] = deque()
        self.icmp_window[src_ip].append(now)
        # 滑窗：只保留最近 1 秒内的包时间戳
        while self.icmp_window[src_ip] and self.icmp_window[src_ip][0] < now - 1.0:
            self.icmp_window[src_ip].popleft()
        
        if len(self.icmp_window[src_ip]) > flood_threshold and src_ip not in self.whitelist:
            if not should_suppress("ICMP Flood", src_ip):
                return {"rule": "ICMP Flood 攻击", "src_ip": src_ip, "severity": "High", "stage": "Impact"}
        
        return None

    def check_tcp_flag_abnormal(self, src_ip, tcp_flags):
        """
        TCP 标志位异常检测 —— 可配置！rules.json 的 tcp_abnormal_flags 数组控制开关
        """
        enabled = self.rules.get("tcp_abnormal_flags", ["NULL", "XMAS", "FIN_SCAN", "SYN_FIN", "SYN_RST"])
        if not enabled: return None
        flags_upper = tcp_flags.upper() if tcp_flags else ''
        if "NULL" in enabled and not flags_upper:
            if not should_suppress("TCP NULL 扫描", src_ip):
                return {"rule": "TCP NULL 扫描（无标志位）", "src_ip": src_ip, "severity": "Medium", "stage": "Reconnaissance"}
        if "XMAS" in enabled and all(f in flags_upper for f in ['FIN', 'URG', 'PSH']):
            if not should_suppress("TCP XMAS 扫描", src_ip):
                return {"rule": "TCP XMAS 扫描（FIN+URG+PSH）", "src_ip": src_ip, "severity": "Medium", "stage": "Reconnaissance"}
        if "SYN_FIN" in enabled and 'SYN' in flags_upper and 'FIN' in flags_upper:
            if not should_suppress("TCP 畸形包 SYN+FIN", src_ip):
                return {"rule": "TCP 畸形包（SYN+FIN 并存）", "src_ip": src_ip, "severity": "High", "stage": "Reconnaissance"}
        if "SYN_RST" in enabled and 'SYN' in flags_upper and 'RST' in flags_upper:
            if not should_suppress("TCP 畸形包 SYN+RST", src_ip):
                return {"rule": "TCP 畸形包（SYN+RST 并存）", "src_ip": src_ip, "severity": "High", "stage": "Reconnaissance"}
        if "FIN_SCAN" in enabled and 'FIN' in flags_upper and 'ACK' not in flags_upper:
            if not should_suppress("TCP FIN 扫描", src_ip):
                return {"rule": "TCP FIN 扫描（无 ACK 前置）", "src_ip": src_ip, "severity": "Medium", "stage": "Reconnaissance"}
        return None

    def check_arp_spoof(self, arp_ip, arp_mac):
        """
        ARP 欺骗检测 —— 可配置！rules.json 的 arp_spoof_mac_threshold 控制阈值
        """
        threshold = self.rules.get("arp_spoof_mac_threshold", 2)
        if not arp_ip or not arp_mac: return None
        if arp_ip not in self.arp_ip_macs:
            self.arp_ip_macs[arp_ip] = set()
        self.arp_ip_macs[arp_ip].add(arp_mac)
        if len(self.arp_ip_macs[arp_ip]) >= threshold:
            if not should_suppress("ARP 地址欺骗", arp_ip):
                return {
                    "rule": "ARP 地址欺骗检测",
                    "src_ip": arp_ip,
                    "severity": "Critical",
                    "stage": "Credential Access",
                    "intel": f"IP {arp_ip} 对应了 {len(self.arp_ip_macs[arp_ip])} 个不同 MAC"
                }
        return None

    def check_tcp_flag_abnormal(self, src_ip, tcp_flags):
        """
        TCP 标志位异常检测 —— 可配置！rules.json 的 tcp_abnormal_flags 数组控制开关
        """
        enabled = self.rules.get("tcp_abnormal_flags", ["NULL", "XMAS", "FIN_SCAN", "SYN_FIN", "SYN_RST"])
        if not enabled: return None
        flags_upper = tcp_flags.upper() if tcp_flags else ''
        if "NULL" in enabled and not flags_upper:
            if not should_suppress("TCP NULL 扫描", src_ip):
                return {"rule": "TCP NULL 扫描（无标志位）", "src_ip": src_ip, "severity": "Medium", "stage": "Reconnaissance"}
        if "XMAS" in enabled and all(f in flags_upper for f in ['FIN', 'URG', 'PSH']):
            if not should_suppress("TCP XMAS 扫描", src_ip):
                return {"rule": "TCP XMAS 扫描（FIN+URG+PSH）", "src_ip": src_ip, "severity": "Medium", "stage": "Reconnaissance"}
        if "SYN_FIN" in enabled and 'SYN' in flags_upper and 'FIN' in flags_upper:
            if not should_suppress("TCP 畸形包 SYN+FIN", src_ip):
                return {"rule": "TCP 畸形包（SYN+FIN 并存）", "src_ip": src_ip, "severity": "High", "stage": "Reconnaissance"}
        if "SYN_RST" in enabled and 'SYN' in flags_upper and 'RST' in flags_upper:
            if not should_suppress("TCP 畸形包 SYN+RST", src_ip):
                return {"rule": "TCP 畸形包（SYN+RST 并存）", "src_ip": src_ip, "severity": "High", "stage": "Reconnaissance"}
        if "FIN_SCAN" in enabled and 'FIN' in flags_upper and 'ACK' not in flags_upper:
            if not should_suppress("TCP FIN 扫描", src_ip):
                return {"rule": "TCP FIN 扫描（无 ACK 前置）", "src_ip": src_ip, "severity": "Medium", "stage": "Reconnaissance"}
        return None

    def check_arp_spoof(self, arp_ip, arp_mac):
        """
        ARP 欺骗检测 —— 可配置！rules.json 的 arp_spoof_mac_threshold 控制阈值
        """
        threshold = self.rules.get("arp_spoof_mac_threshold", 2)
        if not arp_ip or not arp_mac: return None
        if arp_ip not in self.arp_ip_macs:
            self.arp_ip_macs[arp_ip] = set()
        self.arp_ip_macs[arp_ip].add(arp_mac)
        if len(self.arp_ip_macs[arp_ip]) >= threshold:
            if not should_suppress("ARP 地址欺骗", arp_ip):
                return {
                    "rule": "ARP 地址欺骗检测",
                    "src_ip": arp_ip,
                    "severity": "Critical",
                    "stage": "Credential Access",
                    "intel": f"IP {arp_ip} 对应了 {len(self.arp_ip_macs[arp_ip])} 个不同 MAC"
                }
        return None

    def check_blacklist(self, src_ip, dst_ip):
        trigger_ip = src_ip if src_ip in self.blacklist else (dst_ip if dst_ip in self.blacklist else None)
        if trigger_ip and not should_suppress("黑名单IP通信", trigger_ip):
            enrich_ip_async(trigger_ip)
            return {"rule": "黑名单IP通信", "src_ip": trigger_ip, "severity": "Critical", "stage": "Command and Control"}
        return None

    def reset_states(self):
        self.syn_window.clear()
        self.ssh_attempts.clear()
        self.ssh_resets.clear()
        self.scan_ports.clear()
        self.icmp_window.clear()
        self.arp_ip_macs.clear()
        self.arp_ip_macs.clear()

rules_engine = RulesEngine()