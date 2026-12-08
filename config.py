# -*- coding: utf-8 -*-
"""
config.py —— 全局配置模块
------------------------
统一管理项目运行时的路径常量、安全参数等配置项。
整个项目的 Flask 配置、数据目录、数据库路径、文件上传限制都从这里读取。
新增配置项只需改 Config 类，不用在业务代码里硬编码路径。
"""
import os


from dotenv import load_dotenv

load_dotenv()
BASE_DIR = os.path.dirname(os.path.abspath(__file__))  # 项目根目录


class Config:
    """
    全局配置类（不可变常量集合）
    所有路径都用 os.path.join 拼接 + BASE_DIR 绝对路径，避免跨平台路径分隔符问题
    """
        # 🔐 Flask Session 签名密钥（生产环境必须从 .env 读取）
    # 生成密钥：python -c "import secrets; print(secrets.token_hex(32))"
    SECRET_KEY = os.getenv("FLASK_SECRET_KEY")
    if not SECRET_KEY:
        raise RuntimeError(
            "❌ 未配置 FLASK_SECRET_KEY！\n"
            "   请复制 .env.example 为 .env 并填入密钥\n"
            "   生成密钥：python -c \"import secrets; print(secrets.token_hex(32))\""
        )
    if len(SECRET_KEY) < 32:
        raise RuntimeError("❌ FLASK_SECRET_KEY 长度不能小于 32 位")
    

    # —— 数据目录 ——
    DATA_OFFLINE  = os.path.join(BASE_DIR, "data", "offline")   # 用户上传的 pcap 文件
    DATA_REALTIME = os.path.join(BASE_DIR, "data", "realtime")  # 实时监控保存的快照
    DATA_DEMO     = os.path.join(BASE_DIR, "data", "demo")      # 预置的沙箱演示数据
    DATA_REPORTS  = os.path.join(BASE_DIR, "data", "reports")   # AI 分析结果 + Word 报告
    LOG_FILE      = os.path.join(BASE_DIR, "data", "audit.log") # 审计日志

    # —— SQLite 持久化 ——
    DB_PATH = os.path.join(BASE_DIR, "data", "traffic.db")      # 解析结果持久化数据库

    # —— 上传限制 ——
    MAX_CONTENT_LENGTH  = 200 * 1024 * 1024                       # 单文件最大 200MB
    ALLOWED_EXTENSIONS  = {'pcap', 'pcapng', 'cap'}  
    
    
    @staticmethod
    def mask_secret(value, keep=4):
        """🔐 密钥脱敏显示，方便启动时核对"""
        if not value:
            return "❌ 未配置"
        if len(value) <= keep * 2:
            return value[:2] + "***"
        return value[:keep] + "*" * (len(value) - keep * 2) + value[-keep:]# 允许的文件扩展名