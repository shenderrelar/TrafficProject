# -*- coding: utf-8 -*-
"""
app.py —— Flask 应用主入口
------------------------
整个项目的启动文件，职责极简：
    1. 创建 Flask 实例 + 加载 config.Config 配置
    2. 确保运行时数据目录都存在
    3. 注册 3 个 Blueprint 蓝图（offline / realtime / config）
    4. 首页路由（render index.html）
    5. 启动 Flask 开发服务器

启动方式：python app.py
访问地址：http://localhost:5000

目录结构详见 config.py，业务路由详见 core/routes/*.py
"""
from flask import Flask, render_template
import os, glob
from config import Config
from core.routes.offline_bp import offline_bp
from core.routes.realtime_bp import realtime_bp
from core.routes.config_bp import config_bp

# —— Flask 实例创建 ——
app = Flask(
    __name__,
    template_folder='frontend/templates',   # HTML 模板目录
    static_folder='frontend/static'          # JS/CSS/图片静态资源目录
)
app.config.from_object(Config)

# —— 确保所有运行时目录存在 ——
for folder in [Config.DATA_OFFLINE, Config.DATA_REALTIME, Config.DATA_DEMO, Config.DATA_REPORTS]:
    os.makedirs(folder, exist_ok=True)

# —— 清掉上次运行残留的 Word 临时文件（~$ 开头） ——
for temp_file in glob.glob(os.path.join(Config.DATA_REPORTS, "~$*")):
    try:
        os.remove(temp_file)
    except (OSError, PermissionError):
        # 文件被其他进程占用，跳过即可
        pass

# —— 注册 3 个蓝图 ——
# offline_bp  : 离线 PCAP 上传 / 沙箱演示
# realtime_bp : 实时网卡抓包 / SSE 推送
# config_bp   : 历史记录 / AI 研判 / 报告下载 / 规则管理
app.register_blueprint(offline_bp)
app.register_blueprint(realtime_bp)
app.register_blueprint(config_bp)

@app.route("/")
def index():
    """首页路由 —— 渲染单页 SPA 入口"""
    return render_template("index.html")

if __name__ == "__main__":
    # 🔐 启动时密钥安全提示（脱敏显示，防止泄露）
    print("\n" + "=" * 50)
    print("🚀 TrafficProject 启动中...")
    print(f"🔐 FLASK_SECRET_KEY : {Config.mask_secret(Config.SECRET_KEY)}")
    print(f"🔐 DEEPSEEK_API_KEY : {Config.mask_secret(os.getenv('DEEPSEEK_API_KEY'))}")
    print("=" * 50 + "\n")
    
    # threaded=True 支持并发请求（Flask 内置多线程）
    # debug=False 生产环境关闭调试模式
    app.run(host="0.0.0.0", port=5000, threaded=True, debug=False)