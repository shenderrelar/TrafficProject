from flask import Blueprint, request, jsonify, send_file, after_this_request
import os, json
from config import Config
from core import analyzer
from core.ai import ai_analyzer
from core.report_gen import display_name, generate_report
from core.analyzer import get_summary  # 导入兜底函数

config_bp = Blueprint('config', __name__)

@config_bp.route("/api/history/<view_type>")
def api_history(view_type):
    with analyzer.state.lock:
        files = [
            {
                "name": k,
                "original_name": k.split('_', 1)[1] if '_' in k and len(k.split('_', 1)[0]) == 6 else k,
                "display_name": f"xxx_{k.split('_', 1)[1]}" if '_' in k and len(k.split('_', 1)[0]) == 6 else k,
                "status": v,
                "risk": analyzer.state.file_risk.get(k, "Unknown")
            }
            for k, v in analyzer.state.parse_status.items() if analyzer.state.file_types.get(k) == view_type
        ]
        # 🔧 关键调试：打印返回给前端的完整 JSON（解决前端卡轮询）
        print(f"[History→前端] view_type={view_type} 返回 files={json.dumps(files, ensure_ascii=False)}")
        return jsonify({"files": sorted(files, key=lambda x: x["name"], reverse=True)})

@config_bp.route("/api/data/<filename>")
def api_data(filename):
    with analyzer.state.lock: data = analyzer.state.parsed_cache.get(filename)
    if not data: return jsonify({"error": "不存在"})
    # 🔧 兜底：如果数据里没有 summary（旧数据兼容），现场生成一个
    if "summary" not in data:
        data["summary"] = get_summary(data)
    return jsonify(data)

@config_bp.route("/delete/<filename>", methods=["DELETE"])
def delete_file(filename):
    """
    删除历史文件 —— 三重清理
    1. 内存字典（parsed_cache / parse_status / file_risk / file_types）
    2. 磁盘文件（data/offline/ 或 data/realtime/ 里的 pcap）
    3. SQLite 持久化记录（防止重启后死而复生）
    """
    with analyzer.state.lock:
        analyzer.state.parse_status.pop(filename, None)
        analyzer.state.parsed_cache.pop(filename, None)
        analyzer.state.file_risk.pop(filename, None)
        analyzer.state.file_types.pop(filename, None)
    # 2. 删磁盘文件
    for folder in [Config.DATA_OFFLINE, Config.DATA_REALTIME]:
        fp = os.path.join(folder, filename)
        if os.path.exists(fp):
            try: os.remove(fp)
            except OSError: pass
    # 3. 🔧 删 SQLite 记录（之前漏了！重启后不会再恢复）
    analyzer.state.delete_from_db(filename)
    return jsonify({"success": True})

@config_bp.route("/api/report/<filename>")
def download_report(filename):
    with analyzer.state.lock: data = analyzer.state.parsed_cache.get(filename)
    if not data: return "数据丢失", 404
    
    out_path = os.path.join(Config.DATA_REPORTS, f"report_{filename}.docx")
    if generate_report(filename, data, out_path):
        @after_this_request
        def remove_file(response):
            try: os.remove(out_path)
            except: pass
            return response

        safe_name = display_name(filename)
        for ext in ('.pcapng', '.pcap', '.cap'):
            if safe_name.lower().endswith(ext):
                safe_name = safe_name[:-len(ext)]
                break
        return send_file(out_path, as_attachment=True,
                         download_name=f"安全报告_{safe_name}.docx")
    return "生成失败", 500

@config_bp.route("/api/ai/analyze/<filename>", methods=["POST"])
def trigger_ai(filename):
    with analyzer.state.lock: data = analyzer.state.parsed_cache.get(filename)
    if not data: return jsonify({"error": "无数据"}), 404
    ai_analyzer.analyze_async(filename, data)
    return jsonify({"status": "processing"})

@config_bp.route("/api/ai/result/<filename>")
def get_ai_result(filename):
    path = os.path.join(Config.DATA_REPORTS, f"ai_{filename}.json")
    if os.path.exists(path):
        try:
            with open(path, 'r', encoding='utf-8') as f: return jsonify(json.load(f))
        except: pass
    return jsonify({"status": "pending"})

# 🔧 AI 问答接口 —— 用户可以问任何关于这份流量的问题
@config_bp.route("/api/ai/chat/<filename>", methods=["POST"])
def ai_chat(filename):
    req = request.get_json(force=True)
    question = req.get("question", "")
    history = req.get("history", [])
    with analyzer.state.lock: data = analyzer.state.parsed_cache.get(filename)
    if not data: return jsonify({"error": "无数据"}), 404
    answer = ai_analyzer.chat(question, data, history)
    return jsonify({"answer": answer})

@config_bp.route("/api/rules", methods=["GET"])
def get_rules_api():
    from core.rules_engine import rules_engine
    return jsonify(rules_engine.rules)

@config_bp.route("/api/list/<list_type>", methods=["GET"])
def get_list_api(list_type):
    try:
        with open(f'{list_type}.json', 'r', encoding='utf-8') as f: return jsonify(json.load(f))
    except: return jsonify([])

@config_bp.route("/api/rules/update", methods=["POST"])
def update_rules_api():
    data = request.json
    try:
        with open('rules.json', 'w', encoding='utf-8') as f: json.dump(data['rules'], f, indent=4)
        with open('whitelist.json', 'w', encoding='utf-8') as f: json.dump(data['whitelist'], f, indent=4)
        with open('blacklist.json', 'w', encoding='utf-8') as f: json.dump(data['blacklist'], f, indent=4)
        # 热更新规则引擎
        from core.rules_engine import rules_engine
        rules_engine._load_rules()
        rules_engine._load_lists()
        return jsonify({"success": True})
    except Exception as e: return jsonify({"success": False, "error": str(e)})