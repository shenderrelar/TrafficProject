from scapy.all import sniff, IP, TCP, UDP, Raw, DNS
import threading, time, json, os
from collections import Counter, deque

# 🔧 IP 协议号对照表（把 proto 数字翻译成可读协议名）
# https://www.iana.org/assignments/protocol-numbers/
PROTO_MAP = {
    1: 'ICMP', 2: 'IGMP', 4: 'IP-in-IP', 6: 'TCP', 9: 'IGRP',
    17: 'UDP', 41: 'IPv6', 43: 'IPv6-Route', 44: 'IPv6-Frag',
    47: 'GRE', 50: 'ESP', 51: 'AH', 58: 'ICMPv6', 59: 'No-Next',
    60: 'Dst-Opt', 88: 'EIGRP', 89: 'OSPF', 94: 'IPIP',
    103: 'PIM', 132: 'SCTP', 137: 'MPLS-in-IP',
}

# ---------------------- TLS SNI 字节解析（轻量无依赖，和 analyzer.py 逻辑一致） ----------------------
def _extract_tls_sni_scapy(raw_bytes):
    """从 TLS ClientHello 的 SNI 扩展里提取明文域名，让 HTTPS 加密流量也能显示 Host"""
    try:
        if len(raw_bytes) < 50 or raw_bytes[0] != 0x16:
            return None
        pos = 9  # TLS Record Header(5) + Handshake Header(4)
        pos += 34  # Version(2) + Random(32)
        sid_len = raw_bytes[pos]; pos += 1 + sid_len
        cs_len = (raw_bytes[pos] << 8) | raw_bytes[pos + 1]; pos += 2 + cs_len
        cm_len = raw_bytes[pos]; pos += 1 + cm_len
        if pos + 2 > len(raw_bytes): return None
        ext_total = (raw_bytes[pos] << 8) | raw_bytes[pos + 1]; pos += 2
        end = pos + ext_total
        while pos + 4 < end:
            ext_type = (raw_bytes[pos] << 8) | raw_bytes[pos + 1]
            ext_len = (raw_bytes[pos + 2] << 8) | raw_bytes[pos + 3]
            pos += 4
            if ext_type == 0x0000:  # SNI Extension
                if pos + 5 < len(raw_bytes):
                    name_len = (raw_bytes[pos + 3] << 8) | raw_bytes[pos + 4]
                    if 0 < name_len < 255 and pos + 5 + name_len <= len(raw_bytes):
                        return raw_bytes[pos + 5: pos + 5 + name_len].decode('ascii', errors='ignore')
                break
            pos += ext_len
        return None
    except Exception:
        return None

class RealtimeAnalyzer:
    def __init__(self):
        self.stop_flag = False
        self.state = {
            "total": 0, "pps": 0, "bps": 0, "active_flows": 0,
            "alerts": [], "proto": [], "src_ips": [], "dst_ips": [], "ports": [], "sizes": [], "http_logs": []
        }
        self.lock = threading.Lock()
        
        self.proto = Counter()
        self.src_ips = Counter()
        self.dst_ips = Counter()
        self.ports = Counter()
        self.sizes = Counter()
        
        self.last_time = time.time()
        self.last_total = 0
        self.total_bytes = 0
        
        self.syn_window = deque()
        self.active_flows = {}
        
        # 🔧 抓包缓冲区 —— 每个进来的包都 append，点"保存快照"时 wrpcap 写磁盘
        self.packet_buffer = []
        self.buffer_lock = threading.Lock()
        self.current_iface = None 

    def get_rules(self):
        try:
            base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            with open(os.path.join(base_dir, 'rules.json'), 'r', encoding='utf-8') as f:
                return json.load(f)
        except: return {"syn_flood_pps": 500}

    def packet_callback(self, pkt):
        if self.stop_flag: return
        # 🔧 先把包存进 buffer（wrpcap 要用）
        with self.buffer_lock:
            self.packet_buffer.append(pkt)
        if IP not in pkt: return

        now = time.time()
        with self.lock:
            self.state["total"] += 1
            pkt_len = len(pkt)
            self.total_bytes += pkt_len
            
            self.src_ips[pkt[IP].src] += 1
            self.dst_ips[pkt[IP].dst] += 1
            
            if now - self.last_time >= 1.0:
                self.state["pps"] = self.state["total"] - self.last_total
                self.state["bps"] = round((self.total_bytes * 8) / (now - self.last_time) / 1024 / 1024, 2)
                self.last_time = now
                self.last_total = self.state["total"]
                self.total_bytes = 0

            # 🔧 协议识别：用 IP proto 号查表统一计数（不只是 TCP/UDP/ICMP，支持 GRE/ESP/OSPF/SCTP 等）
            ip_proto_num = pkt[IP].proto
            proto_name = PROTO_MAP.get(ip_proto_num, f'IP#{ip_proto_num}')
            self.proto[proto_name] += 1  # 🔧 统一计数，之前 TCP/UDP/ICMP/Other 各自硬编码的逻辑删掉

            if TCP in pkt:
                self.ports[pkt[TCP].dport] += 1
                
                # —— SYN Flood 检测（SYN 包滑动窗口，之前被误删了！现在恢复）——
                flow_key = (pkt[IP].src, pkt[IP].dst, pkt[TCP].dport)
                if pkt[TCP].flags == 'S':
                    self.active_flows[flow_key] = now
                    rules = self.get_rules()
                    self.syn_window.append(now)
                    while self.syn_window and now - self.syn_window[0] > 1.0:
                        self.syn_window.popleft()
                    if len(self.syn_window) > rules.get("syn_flood_pps", 500):
                        self._add_alert("实时 SYN Flood", pkt[IP].src, "Impact", "Critical")
                elif pkt[TCP].flags in ['FA', 'R', 'RA']:
                    self.active_flows.pop(flow_key, None)

                # —— 🔧 HTTP/DNS/SNI 日志提取 ——
                if Raw in pkt:
                    payload_bytes = bytes(pkt[Raw].load)
                    # ① TLS SNI（HTTPS 443 加密流量也能拿到域名）
                    if pkt[TCP].dport == 443 or pkt[TCP].sport == 443:
                        sni = _extract_tls_sni_scapy(payload_bytes)
                        if sni:
                            self._add_http_log(pkt[IP].src, sni, '(HTTPS/SNI)')
                    # ② 明文 HTTP（80/8080/8000 等端口）
                    http_ports = [80, 8080, 8000, 8888, 3000, 5000]
                    is_http_related = pkt[TCP].dport in http_ports or pkt[TCP].sport in http_ports
                    if is_http_related and payload_bytes[:1] not in [b'\x16', b'\x17']:
                        try:
                            text = payload_bytes.decode('utf-8', errors='ignore')
                            if any(m in text for m in ['GET ', 'POST ', 'PUT ', 'HTTP/']):
                                host = ''; uri = ''
                                for line in text.split('\r\n'):
                                    line_lower = line.lower()
                                    if line_lower.startswith('host:'):
                                        host = line.split(':', 1)[1].strip().split(':')[0].split('/')[0]
                                    if line.startswith(('GET ', 'POST ', 'PUT ')):
                                        parts = line.split(' ')
                                        if len(parts) >= 2: uri = parts[1]
                                if host or uri:
                                    self._add_http_log(pkt[IP].src, host or '(无Host)', uri or '/')
                        except:
                            pass

            elif UDP in pkt:
                self.ports[pkt[UDP].dport] += 1
                # ③ DNS 双向提取（dport=53 请求 + sport=53 响应都查）
                is_dns_port = pkt[UDP].dport == 53 or pkt[UDP].sport == 53
                if is_dns_port and Raw in pkt:
                    try:
                        dns_data = bytes(pkt[Raw].load)
                        if len(dns_data) > 12:
                            # DNS 标准解析：qd 段查询名在偏移 12 之后，格式是 0x03www0x06baidu0x03com0x00
                            qd_offset = 12
                            labels = []
                            while qd_offset < len(dns_data) and dns_data[qd_offset] != 0:
                                label_len = dns_data[qd_offset]
                                if label_len & 0xC0: break  # 压缩指针，跳过
                                qd_offset += 1
                                labels.append(dns_data[qd_offset: qd_offset + label_len].decode('ascii', errors='ignore'))
                                qd_offset += label_len
                            if labels:
                                self._add_http_log(pkt[IP].src, '.'.join(labels), '(DNS)')
                    except:
                        pass

            # 包长统计
            self.sizes[f"{int(pkt_len/200)*200}-{int(pkt_len/200)*200+199}"] += 1
            
            if len(self.active_flows) > 0 and self.state["total"] % 1000 == 0:
                self.active_flows = {k: v for k, v in self.active_flows.items() if now - v < 60}
            self.state["active_flows"] = len(self.active_flows)

            self.state["proto"] = [{"name": k, "value": v} for k, v in self.proto.most_common(8)]
            self.state["src_ips"] = [{"name": k, "value": v} for k, v in self.src_ips.most_common(8)]
            self.state["dst_ips"] = [{"name": k, "value": v} for k, v in self.dst_ips.most_common(8)]
            self.state["ports"] = [{"name": str(k), "value": v} for k, v in self.ports.most_common(8)]
            self.state["sizes"] = [{"name": k, "value": v} for k, v in sorted(self.sizes.items())][:8]

    def _add_alert(self, rule, src_ip, stage, severity):
        if not any(a['src_ip'] == src_ip for a in self.state["alerts"]):
            self.state["alerts"].append({"rule": rule, "src_ip": src_ip, "stage": stage, "severity": severity, "intel": "实时网卡捕获"})
        if len(self.state["alerts"]) > 20: self.state["alerts"].pop(0)

    def _add_http_log(self, src_ip, host, uri='/'):
        """添加一条 HTTP 访问日志（带 Host 和 URI）"""
        # SSL/TLS 加密流量标记
        mark = ''
        log = f"[{time.strftime('%H:%M:%S')}] {src_ip} → {host}{uri} {mark}"
        if log not in self.state["http_logs"]:
            self.state["http_logs"].append(log)
        if len(self.state["http_logs"]) > 15:
            self.state["http_logs"].pop(0)

    def start(self, resume=False, iface=None):
        self.stop_flag = False
        self.current_iface = iface
        if not resume:
            with self.lock:
                self.state.update({"total": 0, "pps": 0, "bps": 0, "active_flows": 0, "alerts": [], "http_logs": []})
                self.proto.clear(); self.src_ips.clear(); self.dst_ips.clear()
                self.ports.clear(); self.sizes.clear()
                self.syn_window.clear(); self.active_flows.clear()
        
        def _sniff():
            try:
                sniff_kwargs = {"prn": self.packet_callback, "store": False, "stop_filter": lambda x: self.stop_flag}
                if iface:
                    sniff_kwargs["iface"] = iface
                    print(f"[Realtime] 🎯 开始监听网卡: {iface}")
                else:
                    print("[Realtime] ⚠️ 未指定网卡，使用 Scapy 默认网卡")
                # 🔧 不用 timeout，改用 stop_filter + stop_flag，这样点停止后 sniff 能立刻退出
                sniff(**sniff_kwargs)
                print("[Realtime] 🛑 sniff 线程退出")
            except Exception as e:
                print(f"[!] 实时抓包失败: {e}")
                import traceback
                traceback.print_exc()
        
        threading.Thread(target=_sniff, daemon=True).start()

    def stop(self):
        self.stop_flag = True

    def get_packet_buffer(self):
        """🔧 返回当前累积的所有原始包（给 save_realtime 写 wrpcap 用）"""
        with self.buffer_lock:
            return list(self.packet_buffer)

rt_engine = RealtimeAnalyzer()

# 🔧 之前 iface 参数没传！现在正确加上
def start_realtime_capture(resume=False, iface=None): rt_engine.start(resume=resume, iface=iface)
def stop_realtime_capture(): rt_engine.stop()