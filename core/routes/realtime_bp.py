from flask import Blueprint, request, jsonify, Response
import json, time, os, datetime
from config import Config
from core import realtime, analyzer
from core.analyzer import get_summary  # 复用 get_summary 生成智能摘要

realtime_bp = Blueprint('realtime', __name__)

@realtime_bp.route("/api/realtime/ifaces")
def list_ifaces():
    """列出本机网卡 —— 用 Windows 原生 API 拿友好名（以太网/WLAN）"""
    import traceback, re
    try:
        from scapy.all import get_if_list, get_if_addr
        raw_list = get_if_list()
        
        # 🔧 用 scapy.arch.windows 拿 Windows 原生友好名
        # get_windows_if_list() 返回 [{"name": "以太网", "guid": "{xxx}", ...}, ...]
        # get_if_list() 返回 ["\\Device\\NPF_{xxx}", ...]
        win_names = {}  # guid → 友好名 的映射
        try:
            from scapy.arch.windows import get_windows_if_list
            for w in get_windows_if_list():
                guid = w.get('guid', '').upper()  # "{884717F-...}"
                friendly = w.get('name', '')  # "以太网" / "WLAN"
                if guid and friendly:
                    win_names[guid] = friendly
            print(f"[Ifaces] Windows 原生友好名映射: {win_names}")
        except Exception as e:
            print(f"[Ifaces] get_windows_if_list 失败（不影响）: {e}")
        
        ifaces = []
        for raw_name in raw_list:
            try:
                ip = get_if_addr(raw_name)
            except:
                ip = ""
            
            # 跳过 127.0.0.1 回环
            if ip == '127.0.0.1':
                continue
            
            # 从 \Device\NPF_{GUID} 里提取 GUID
            guid_match = re.search(r'\{[0-9A-F-]+\}', raw_name.upper())
            guid = guid_match.group(0) if guid_match else ''
            
            # 优先用 Windows 友好名（"以太网"），拿不到就用原始名
            friendly = win_names.get(guid, raw_name)
            
            # display 格式："友好名 [IP]" —— 干净漂亮
            display = f"{friendly}  [{ip}]" if ip else friendly
            ifaces.append({"name": raw_name, "ip": ip, "display": display})
        
        # 全被过滤了就至少放第一个
        if not ifaces and raw_list:
            first = raw_list[0]
            try:
                ip = get_if_addr(first)
            except:
                ip = ""
            ifaces = [{"name": first, "ip": ip, "display": f"{first}  [{ip}]"}]
        
        print(f"[Ifaces] ✅ 返回 {len(ifaces)} 个网卡")
        for i in ifaces:
            print(f"  → {i['display']}")
        
        return jsonify({"ifaces": ifaces, "default": ifaces[0]['name'] if ifaces else None})
    except ImportError as e:
        print(f"[Ifaces] scapy 未安装: {e}")
        traceback.print_exc()
        return jsonify({"ifaces": [], "error": "scapy 未安装"})
    except Exception as e:
        print(f"[Ifaces] 错误: {e}")
        traceback.print_exc()
        return jsonify({"ifaces": [], "error": str(e)})

@realtime_bp.route("/api/realtime/start")
def start_realtime(): 
    # 🔧 接受 ?iface=xxx 参数
    iface = request.args.get('iface', None)
    resume = request.args.get('resume', 'false').lower() == 'true'
    realtime.start_realtime_capture(resume=resume, iface=iface)
    return jsonify({"status": "started", "iface": iface})

@realtime_bp.route("/api/realtime/stop")
def stop_realtime(): 
    realtime.stop_realtime_capture()
    return jsonify({"status": "stopped"})

@realtime_bp.route("/api/realtime/save", methods=["POST"])
def save_realtime():
    data = request.json
    filename = f"RealTime_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.pcap"
    sample_rows = [[a["src_ip"], "-", "-", "-", "-", "-", "-", a["rule"], a["intel"]] for a in data.get("alerts", [])]
    total_pkts = data.get("total") or 0
    
    # 1️⃣ 用 get_summary 生成智能研判摘要
    alerts_for_summary = data.get("alerts", [])
    summary = get_summary({"total_pkts": total_pkts, "alerts": alerts_for_summary})
    
    # 2️⃣ 写内存缓存
    with analyzer.state.lock:
        analyzer.state.parsed_cache[filename] = {
            "total_pkts": total_pkts, "proto_json": data.get("proto", []), "src_ip_json": data.get("src_ips", []),
            "dst_ip_json": data.get("dst_ips", []), "port_json": data.get("ports", []), "size_json": data.get("sizes", []),
            "alerts": alerts_for_summary, "sample_rows": sample_rows, "summary": summary
        }
        analyzer.state.parse_status[filename] = f"√ 实时快照(共{total_pkts}包)"
        analyzer.state.file_risk[filename] = "Danger" if len(data.get("alerts", [])) > 0 else "Normal"
        analyzer.state.file_types[filename] = 'realtime'
    
    # 3️⃣ 写 SQLite 持久化（重启不丢）
    try:
        analyzer.state.save_to_db(filename)
        print(f"[Realtime] ✅ SQLite 已保存 {filename}")
    except Exception as e:
        print(f"[Realtime] SQLite 保存失败: {e}")
    
    # 4️⃣ 写 pcap 到磁盘（重要！不然 data/realtime/ 目录永远空的）
    try:
        pcap_path = os.path.join(Config.DATA_REALTIME, filename)
        packets = realtime.rt_engine.get_packet_buffer()
        if packets:
            from scapy.all import wrpcap
            wrpcap(pcap_path, packets)
            print(f"[Realtime] ✅ 已保存 {len(packets)} 个包到 {pcap_path}")
        else:
            print(f"[Realtime] ⚠️ packet_buffer 为空，跳过 wrpcap 写盘")
    except Exception as e:
        print(f"[Realtime] wrpcap 写盘失败: {e}")
    
    # 5️⃣ 🔧 触发 AI 异步研判（之前完全没触发！所以一直"正在分析中"）
    try:
        from core.ai import ai_analyzer
        with analyzer.state.lock:
            data_for_ai = dict(analyzer.state.parsed_cache.get(filename, {}))
        ai_analyzer.analyze_async(filename, data_for_ai)
        print(f"[Realtime] ✅ 已触发 AI 研判")
    except Exception as e:
        print(f"[Realtime] AI 触发失败（不影响保存）: {e}")
    
    return jsonify({"success": True, "filename": filename, "total_pkts": total_pkts})

@realtime_bp.route("/api/realtime/stream")
def realtime_stream():
    def generate():
        while True:
            with realtime.rt_engine.lock: yield f"data: {json.dumps(realtime.rt_engine.state)}\n\n"
            time.sleep(2)
    return Response(generate(), mimetype='text/event-stream')