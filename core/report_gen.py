# -*- coding: utf-8 -*-
"""
core/report_gen.py —— Word 报告生成模块
--------------------------------------
职责：把 analyzer 输出的结构化数据 + matplotlib 图表 → 一份可下载的 .docx 报告

报告结构：
    标题 → 样本文件名（脱敏显示）→ 安全态势总结 → 协议分布饼图 → 攻击告警明细表

文件名脱敏说明：display_name() 把后端存储名（带随机前缀）改成 xxx_原名，
避免在 Word 文档里泄露文件名随机前缀（安全考虑）。
"""
import re
import os
import json
import time
import tempfile
from docx import Document
from docx.shared import Inches, Pt, RGBColor
from docx.oxml.ns import qn
from docx.oxml import OxmlElement
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt


def display_name(backend_name):
    """🔐 文件名脱敏：和 config_bp.py / main.js 保持一致的脱敏规则"""
    if not backend_name:
        return backend_name
    idx = backend_name.find('_')
    if 0 < idx <= 8:
        prefix = backend_name[:idx]
        if re.match(r'^[a-z0-9]{4,8}$', prefix):
            return 'xxx' + backend_name[idx:]
    return backend_name



def set_chinese_font(run, font_name='新宋体', size=11, bold=False, color=None):
    """设置 Word 段落 run 的中英文字体 —— 默认新宋体"""
    run.font.name = 'Times New Roman'
    run.font.size = Pt(size)
    run.font.bold = bold
    if color:
        run.font.color.rgb = color
    run._element.rPr.rFonts.set(qn('w:eastAsia'), font_name)


def generate_report(filename, data, out_path):
    """
    generate_report(filename, data, out_path)
    生成 Word 报告
    - filename: 后端存储名（带随机前缀），会自动脱敏后写入文档
    - data: analyzer.parsed_cache 里的结构化数据
    - out_path: 生成的 docx 文件临时路径
    
    报告结构（增强版）：
        封面标题 → 样本信息（文件名+时间戳+总包数）
        → 一、安全态势总结
        → 二、流量协议分布（饼图）
        → 三、攻击链阶段分布（饼图）
        → 四、攻击告警明细表
        → 五、源 IP Top5 统计
        → 六、AI 研判摘要（如果 ai_{filename}.json 存在）
    """
    try:
        doc = Document()
        doc.styles['Normal'].font.name = 'Times New Roman'
        doc.styles['Normal']._element.rPr.rFonts.set(qn('w:eastAsia'), '新宋体')

        # —— 封面标题 ——
        title = doc.add_heading(level=0)
        set_chinese_font(title.add_run('网络流量安全分析报告'), '黑体', 24, bold=True)
        
        # —— 样本信息 ——
        p_info = doc.add_paragraph()
        set_chinese_font(p_info.add_run(f'样本文件：{display_name(filename)}'), '新宋体', 11)
        p_info2 = doc.add_paragraph()
        set_chinese_font(p_info2.add_run(f'生成时间：{time.strftime("%Y-%m-%d %H:%M:%S")}'), '新宋体', 11)
        p_info3 = doc.add_paragraph()
        set_chinese_font(p_info3.add_run(f'数据包总数：{data.get("total_pkts", "N/A")}'), '新宋体', 11)

        # —— 一、安全态势总结 ——
        doc.add_heading('一、安全态势总结', level=1)
        p_sum = doc.add_paragraph()
        set_chinese_font(p_sum.add_run(data.get("summary", "分析完成")), '新宋体', 12)

        # —— 二、流量协议分布 ——
        doc.add_heading('二、流量协议分布', level=1)
        plt.rcParams['font.sans-serif'] = ['SimHei', 'Microsoft YaHei']
        plt.rcParams['axes.unicode_minus'] = False
         # 🔧 清理 proto_json：过滤掉零值、乱码标签
        raw_proto = data.get("proto_json", [])
        labels = []
        sizes = []
        for item in raw_proto:
            name = str(item.get('name', ''))
            val = item.get('value', 0)
            # 跳过零值、长度异常、包含非协议字符的标签
            if val > 0 and len(name) <= 15 and re.match(r'^[A-Za-z0-9\-/]+$', name):
                labels.append(name)
                sizes.append(val)
        if labels:
            plt.figure(figsize=(5, 3))
            plt.pie(sizes, labels=labels, autopct='%1.1f%%')
            img_path = os.path.join(tempfile.gettempdir(), "pie_proto.png")
            plt.savefig(img_path)
            doc.add_picture(img_path, width=Inches(4.0))
            plt.close()
        # 附加协议列表
        if labels:
            p_proto = doc.add_paragraph()
            proto_text = '、'.join([f"{l}({s})" for l, s in zip(labels, sizes)])
            set_chinese_font(p_proto.add_run(proto_text), '新宋体', 10)

        alerts = data.get("alerts", [])


        # —— 三、攻击告警明细 ——
        hdr_level = 2 if alerts else 1  # 如果有阶段分布就用三级标题
        doc.add_heading('三、攻击告警明细', level=hdr_level)
        if alerts:
            table = doc.add_table(rows=1, cols=5)
            table.style = 'Table Grid'
            hdr = table.rows[0].cells
            for cell in hdr:
                shading = OxmlElement('w:shd')
                shading.set(qn('w:fill'), 'e7e6e6')
                cell._tc.get_or_add_tcPr().append(shading)
            for i, h in enumerate(['攻击规则', '源IP', '攻击阶段', '威胁等级', '威胁情报']):
                set_chinese_font(hdr[i].paragraphs[0].add_run(h), '黑体', 12, bold=True)
            for a in alerts:
                row = table.add_row().cells
                sev_color = RGBColor(255, 0, 0) if a.get('severity') == 'Critical' else RGBColor(255, 140, 0)
                texts = [
                    (str(a.get('rule')), None),
                    (str(a.get('src_ip')), None),
                    (str(a.get('stage')), None),
                    (str(a.get('severity')), sev_color),
                    (str(a.get('intel', '-')), None),
                ]
                for i, (text, color) in enumerate(texts):
                    set_chinese_font(row[i].paragraphs[0].add_run(text), '新宋体', 11, color=color)
        else:
            p_no_alert = doc.add_paragraph()
            set_chinese_font(p_no_alert.add_run('✅ 未检测到攻击特征，网络流量正常。'), '新宋体', 12)

        # —— 四、源 IP Top5 统计（新增）——
        src_ips = data.get("src_ip_json", [])
        if src_ips:
            doc.add_heading('四、源 IP Top5 统计', level=2 if alerts else 2)
            ip_table = doc.add_table(rows=1, cols=3)
            ip_table.style = 'Table Grid'
            ip_hdr = ip_table.rows[0].cells
            for i, h in enumerate(['排名', '源 IP', '数据包数']):
                set_chinese_font(ip_hdr[i].paragraphs[0].add_run(h), '黑体', 11, bold=True)
            for idx, item in enumerate(src_ips[:5], 1):
                r = ip_table.add_row().cells
                set_chinese_font(r[0].paragraphs[0].add_run(str(idx)), '新宋体', 10)
                set_chinese_font(r[1].paragraphs[0].add_run(str(item.get('name', '-'))), '新宋体', 10)
                set_chinese_font(r[2].paragraphs[0].add_run(str(item.get('value', 0))), '新宋体', 10)

        # —— AI 研判摘要 ——
        ai_path = os.path.join(os.path.dirname(out_path), f"ai_{filename}.json")
        if not os.path.exists(ai_path):
            from config import Config
            ai_path = os.path.join(Config.DATA_REPORTS, f"ai_{filename}.json")
        if os.path.exists(ai_path):
            try:
                with open(ai_path, 'r', encoding='utf-8') as f:
                    ai_data = json.load(f)
                ai_content = ai_data.get('content', '')
                if ai_content and ai_content != 'pending':
                    doc.add_heading('五、AI 智能研判摘要', level=2)
                    for raw_line in ai_content.split('\n'):
                        line = raw_line.strip()
                        if not line:
                            continue
                        # 标题行
                        h_match = re.match(r'^(#{1,3})\s+(.+)', line)
                        if h_match:
                            lvl = len(h_match.group(1))
                            p = doc.add_paragraph()
                            sizes = {1: 14, 2: 12, 3: 11}
                            set_chinese_font(p.add_run(h_match.group(2)), '黑体', sizes.get(lvl, 11), bold=True)
                            continue
                        # 列表项
                        if re.match(r'^[-*]\s+', line):
                            p = doc.add_paragraph(style='List Bullet')
                            set_chinese_font(p.add_run(line.lstrip('-* ')), '新宋体', 10)
                            continue
                        if re.match(r'^\d+\.\s+', line):
                            p = doc.add_paragraph(style='List Number')
                            set_chinese_font(p.add_run(re.sub(r'^\d+\.\s+', '', line)), '新宋体', 10)
                            continue
                        # 普通段落
                        p = doc.add_paragraph()
                        set_chinese_font(p.add_run(line), '新宋体', 10)
            except Exception:
                pass

        doc.save(out_path)
        return True
    except Exception as e:
        print("报告生成失败:", e)
        import traceback
        traceback.print_exc()
        return False