from flask import Blueprint, request, jsonify
from werkzeug.utils import secure_filename
import os, datetime, threading, json, random, string
from config import Config
from core import analyzer

offline_bp = Blueprint('offline', __name__)

ALLOWED_EXTENSIONS = {'pcap', 'pcapng', 'cap'}

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def random_alias(length=6):
    """生成随机别名（6位字母+数字），替换时间戳作为文件名前缀"""
    return ''.join(random.choices(string.ascii_lowercase + string.digits, k=length))

@offline_bp.route("/api/offline/upload", methods=["POST"])
def upload_file():
    file = request.files.get("file")
    if not file or not allowed_file(file.filename): 
        return jsonify({"success": False, "error": "格式错误，仅支持 pcap/pcapng/cap 文件"}), 400
    
    # 🔧 改命名：随机6位_原名.pcap
    original_name = secure_filename(file.filename)
    alias = random_alias(6)
    filename = f"{alias}_{original_name}"
    filepath = os.path.join(Config.DATA_OFFLINE, filename)
    file.save(filepath)
    
    threading.Thread(target=analyzer.analyze_pcap_background, args=(filepath, filename, 'offline'), daemon=True).start()
    
    # 🔧 返回 filename + original_name，让前端显示友好文案
    return jsonify({"success": True, "filename": filename, "original_name": original_name})

@offline_bp.route("/api/demo/list")
def demo_list():
    files = []
    if os.path.exists(Config.DATA_DEMO):
        for f in os.listdir(Config.DATA_DEMO):
            if f.endswith('.json'): files.append(f)
    return jsonify({"files": sorted(files)})

@offline_bp.route("/api/demo/load/<filename>")
def demo_load(filename):
    filepath = os.path.join(Config.DATA_DEMO, filename)
    if os.path.exists(filepath):
        with open(filepath, 'r', encoding='utf-8') as f: data = json.load(f)
        
        # 确保 data 里有 summary 字段
        from core.analyzer import get_summary
        if "summary" not in data:
            data["summary"] = get_summary(data)
        
        with analyzer.state.lock:
            analyzer.state.parsed_cache[filename] = data
            analyzer.state.parse_status[filename] = "√ 沙箱演示"
            analyzer.state.file_risk[filename] = "Danger" if len(data.get("alerts", [])) > 0 else "Normal"
            analyzer.state.file_types[filename] = 'demo'  # 沙箱文件单独标记，不污染离线历史
        
        # 🔧 关键！沙盒数据也要触发 AI 研判（异步执行）
        try:
            from core.ai import ai_analyzer
            ai_analyzer.analyze_async(filename, data)
            print(f"[Demo] {filename} 已触发 AI 研判...")
        except Exception as e:
            print(f"[Demo] AI 触发失败: {e}")
        
        return jsonify(data)
    return jsonify({"error": "不存在"}), 404