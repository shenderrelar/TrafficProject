# -*- coding: utf-8 -*-
"""
core/intel.py —— 威胁情报模块
----------------------------
职责：给 IP 地址打安全标签（恶意/正常/未知），支持异步 enrich 和告警降噪

核心组件：
    TI_CACHE       —— IP 情报缓存字典（线程安全）
    ALERT_BUFFER   —— 告警降噪字典（30 秒同 IP+规则只报一次，自动 TTL 清理）
    mock_vt_query() —— 模拟 VirusTotal 查询（可替换为真实 VT API）
    should_suppress() —— 判断当前告警是否应该被降噪抑制

设计：ALERT_BUFFER 在每次调用时会自动清理超过 60 秒的过期 key，防止长期运行内存泄漏。
"""
import time, threading
from concurrent.futures import ThreadPoolExecutor

TI_EXECUTOR = ThreadPoolExecutor(max_workers=2)   # 异步 enrich 线程池
TI_CACHE = {}                                      # {ip: {malicious: bool, tag: str}}
TI_CACHE_LOCK = threading.Lock()                   # TI_CACHE 的读写锁

# 已知恶意IP黑名单（模拟VT情报库）
MALICIOUS_IP_DB = {
    "192.168.56.10": {"malicious": True, "tag": "已知恶意C2节点 (Zeus)"},
    "10.0.0.99": {"malicious": True, "tag": "勒索软件通信节点"},
    "45.33.32.156": {"malicious": True, "tag": "Nmap扫描节点"},
    "192.168.1.4": {"malicious": True, "tag": "内部主机 - 异常SYN Flood源"},
    "172.16.0.5": {"malicious": True, "tag": "SSH暴力破解源"},
    "203.0.113.8": {"malicious": True, "tag": "SQL注入攻击源"},
    "98.137.11.163": {"malicious": True, "tag": "可疑XSS回显服务器"},
}

# 按IP段自动判断恶意（比如内网主机发起大量SYN就标记）
def _auto_tag_by_segment(ip):
    """
    根据 IP 段特征自动生成情报标签（兜底逻辑）
    - 内网段 192.168.x.x 标记为"疑似攻击源"
    - 常见公网恶意段直接标记
    - 其他 IP 标记为"正常公网IP"
    """
    try:
        parts = list(map(int, ip.split('.')))
        if len(parts) != 4:  # IP 格式不正确
            return {"malicious": False, "tag": "未知"}
        # 内网段标记
        if parts[0] == 192 and parts[1] == 168:
            return {"malicious": True, "tag": f"内部主机 - 网段 {parts[0]}.{parts[1]}.{parts[2]}.0/24，疑似攻击源"}
        # 公网扫描常见段
        if parts[0] in [45, 103, 185, 91]:
            return {"malicious": True, "tag": f"公网恶意段 {parts[0]}.x.x.x，已知攻击源"}
        return {"malicious": False, "tag": "正常公网IP"}
    except (ValueError, AttributeError, IndexError):
        return {"malicious": False, "tag": "未知"}

def mock_vt_query(ip):
    time.sleep(0.3)  # 模拟网络请求延迟
    # 先查精确匹配
    if ip in MALICIOUS_IP_DB:
        return MALICIOUS_IP_DB[ip]
    # 再按IP段自动判断
    return _auto_tag_by_segment(ip)

def enrich_ip_async(ip):
    """
    异步拉取 IP 威胁情报（放进 TI_EXECUTOR 线程池）
    用锁保护 TI_CACHE 的并发写入
    """
    with TI_CACHE_LOCK:
        if ip not in TI_CACHE:
            TI_EXECUTOR.submit(lambda: TI_CACHE.update({ip: mock_vt_query(ip)}))


# =============== 告警降噪（30 秒同规则+同源 IP 只报一次） ===============
ALERT_BUFFER = {}            # {"规则名_源IP": 时间戳}
ALERT_BUFFER_LOCK = threading.Lock()
ALERT_TTL = 30              # 降噪窗口：30 秒
CLEANUP_INTERVAL = 60       # 清理间隔：超过 60 秒的过期 key 要删掉

def should_suppress(rule, src_ip):
    """
    判断当前告警是否应该被降噪抑制
    - 同一规则 + 同一源 IP 在 30 秒内重复触发 → 抑制（返回 True）
    - 每次调用自动清理超过 60 秒的过期 key（防止长期运行内存泄漏）
    """
    now = time.time()
    key = f"{rule}_{src_ip}"
    
    with ALERT_BUFFER_LOCK:
        # 🔧 TTL 清理：每次调用时扫一遍，删掉超过 60 秒的过期项
        expired_keys = [k for k, t in ALERT_BUFFER.items() if now - t > CLEANUP_INTERVAL]
        for k in expired_keys:
            del ALERT_BUFFER[k]
        
        # 30 秒内已触发过 → 抑制
        if key in ALERT_BUFFER and now - ALERT_BUFFER[key] < ALERT_TTL:
            return True
        
        ALERT_BUFFER[key] = now
        return False