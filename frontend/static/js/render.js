/**
 * render.js —— 数据渲染模块
 * ----------------------------------------------------------------
 * 负责把后端返回的 JSON 数据渲染到页面上：图表更新、告警表格、流量元数据表格、攻击链卡片。
 * 不负责 API 调用（main.js 调完传给这里）。
 */

let currentFilename = "";
let rawSampleData = [];
let aiPollTimer = null;

// MITRE ATT&CK 阶段映射
const STAGE_ZH = {
    'Reconnaissance': '🕵️ 侦察阶段', 'Initial Access': '🚪 初始访问',
    'Execution': '⚡ 执行阶段', 'Credential Access': '🔑 凭据窃取',
    'Lateral Movement': '🔗 横向移动', 'Command and Control': '📡 命令控制',
    'Impact': '💥 破坏影响', 'Unknown': '❓ 未知'
};
function stageZh(en) { return STAGE_ZH[en] || en; }

// 🔧 严重等级样式映射
function sevStyle(sev) {
    const m = {
        'Critical': { color:'#f56c6c', bg:'#fef0f0', label:'🔴 严重' },
        'High':     { color:'#e6a23c', bg:'#fdf6ec', label:'🟠 高危' },
        'Medium':   { color:'#409eff', bg:'#ecf5ff', label:'🟡 中危' },
        'Low':      { color:'#67c23a', bg:'#f0f9eb', label:'🟢 低危' }
    };
    return m[sev] || { color:'#909399', bg:'#f4f4f5', label: sev };
}

// 🔧 把 AI 返回的 markdown 脏文本转成漂亮 HTML（完整版）
function prettifyAI(text) {
    if (!text || text === 'pending') return '<span style="color:#999;">AI 暂无结果</span>';
    
    let lines = text.split('\n').map(l => l.replace(/\r$/, ''));
    let html = '';
    let i = 0;
    
    while (i < lines.length) {
        let line = lines[i];
        let trimmed = line.trim();
        
        // 跳过空行
        if (!trimmed) { i++; continue; }
        
        // ① 标题
        if (/^#{1,6}\s+/.test(trimmed)) {
            let level = trimmed.match(/^#+/)[0].length;
            let titleText = trimmed.replace(/^#{1,6}\s+/, '');
            let colors = ['#1890ff', '#333', '#555', '#666', '#777', '#888'];
            html += `<div style="margin:14px 0 6px;padding-left:10px;border-left:3px solid ${colors[Math.min(level-1,5)]};font-weight:600;color:${colors[Math.min(level-1,5)]};font-size:${14 - level}px;">${titleText}</div>`;
            i++; continue;
        }
        
        // ② Markdown 表格（检测到 |--|--| 分隔行）
        if (i + 1 < lines.length && /^\s*\|?\s*:?-{2,}:?\s*\|/.test(lines[i+1])) {
            let headerRow = trimmed;
            let seps = lines[i+1]; // skip this
            let tableRows = [];
            i += 2;
            while (i < lines.length && lines[i].trim().startsWith('|')) {
                tableRows.push(lines[i].trim());
                i++;
            }
            // 解析表头
            let headers = headerRow.split('|').filter(c => c.trim()).map(c => c.trim());
            let bodyHtml = tableRows.map(row => {
                let cells = row.split('|').filter(c => c.trim()).map(c => c.trim());
                return '<tr>' + cells.map(c => `<td style="padding:5px 10px;border:1px solid #e8e8e8;font-size:12px;">${inlineFormat(c)}</td>`).join('') + '</tr>';
            }).join('');
            html += `<div style="overflow-x:auto;margin:8px 0;"><table style="border-collapse:collapse;width:100%;font-size:12px;"><thead><tr>${headers.map(h => `<th style="background:#f5f7fa;padding:6px 10px;border:1px solid #d9d9d9;text-align:left;font-weight:600;">${inlineFormat(h)}</th>`).join('')}</tr></thead><tbody>${bodyHtml}</tbody></table></div>`;
            continue;
        }
        
        // ③ 有序列表
        if (/^\d+\.\s+/.test(trimmed)) {
            let items = [];
            while (i < lines.length && /^\d+\.\s+/.test(lines[i].trim())) {
                items.push(lines[i].trim().replace(/^\d+\.\s+/, ''));
                i++;
            }
            html += '<ol style="margin:6px 0 6px 20px;padding-left:0;">' + items.map(it => `<li style="margin:2px 0;line-height:1.7;font-size:13px;">${inlineFormat(it)}</li>`).join('') + '</ol>';
            continue;
        }
        
        // ④ 无序列表
        if (/^[-*]\s+/.test(trimmed)) {
            let items = [];
            while (i < lines.length && /^[-*]\s+/.test(lines[i].trim())) {
                items.push(lines[i].trim().replace(/^[-*]\s+/, ''));
                i++;
            }
            html += '<ul style="margin:6px 0 6px 20px;padding-left:0;list-style:none;">' + items.map(it => `<li style="margin:2px 0;line-height:1.7;font-size:13px;">▸ ${inlineFormat(it)}</li>`).join('') + '</ul>';
            continue;
        }
        
        // ⑤ 引用块
        if (/^>/.test(trimmed)) {
            let qLines = [];
            while (i < lines.length && /^>/.test(lines[i].trim())) {
                qLines.push(lines[i].trim().replace(/^>\s?/, ''));
                i++;
            }
            html += `<div style="margin:6px 0;padding:8px 12px;background:#f9f0ff;border-left:3px solid #722ed1;border-radius:4px;color:#555;font-size:12px;line-height:1.7;">${qLines.map(l => inlineFormat(l)).join('<br>')}</div>`;
            continue;
        }
        
        // ⑥ 普通段落
        html += `<p style="margin:4px 0;line-height:1.8;font-size:13px;color:#444;">${inlineFormat(trimmed)}</p>`;
        i++;
    }
    
    return '<div style="line-height:1.8;">' + html + '</div>';
}

// 行内格式处理：**加粗** `代码` 特殊标记
function inlineFormat(text) {
    let t = text;
    // 🔴 严重等级标注
    t = t.replace(/⚠️漏检-?(\d+)?/gi, '<span style="background:#fff1b8;color:#d48806;padding:1px 6px;border-radius:3px;font-size:11px;font-weight:600;">⚠️漏检</span>');
    t = t.replace(/⚠️漏检/gi, '<span style="background:#fff1b8;color:#d48806;padding:1px 6px;border-radius:3px;font-size:11px;font-weight:600;">⚠️漏检</span>');
    // ✅ 标记
    t = t.replace(/✅/g, '<span style="color:#52c41a;font-size:15px;">✅</span>');
    // 🔴 标记
    t = t.replace(/🔴/g, '<span style="font-size:15px;">🔴</span>');
    // 🟠 🟡 🟢
    t = t.replace(/🟠/g, '<span style="font-size:15px;">🟠</span>');
    t = t.replace(/🟡/g, '<span style="font-size:15px;">🟡</span>');
    t = t.replace(/🟢/g, '<span style="font-size:15px;">🟢</span>');
    // **加粗红色**
    t = t.replace(/\*\*(.+?)\*\*/g, '<strong style="color:#c0392b;">$1</strong>');
    // `代码`
    t = t.replace(/`([^`]+)`/g, '<code style="background:#f5f5f5;padding:1px 5px;border-radius:3px;font-family:monospace;font-size:12px;color:#d6336c;">$1</code>');
    // 分段用 | 或 —— 分隔的标记
    t = t.replace(/\|--+\|\s*/g, ''); // 表格分隔线残留
    return t;
}

// 🔧 ① 规则命中研判——自动生成攻击链卡片 + AI 分析自动嵌进来
function renderRuleJudgement(alerts, aiContent) {
    const box = document.getElementById('ruleJudgementBox');
    if (!alerts || alerts.length === 0) {
        let html = '<div style="padding:20px;text-align:center;color:#52c41a;">✅ 规则引擎未命中任何威胁，网络平稳</div>';
        if (aiContent) html += '<div style="margin-top:12px;padding:12px;background:#fff;border-radius:6px;">' + prettifyAI(aiContent) + '</div>';
        box.innerHTML = html;
        return;
    }
    
    const order = { 'Critical':0, 'High':1, 'Medium':2, 'Low':3 };
    const sorted = [...alerts].sort((a,b) => (order[a.severity]||9) - (order[b.severity]||9));
    
    let cardsHtml = '<div style="display:flex;flex-direction:column;gap:12px;">';
    sorted.forEach(a => {
        const s = sevStyle(a.severity);
        cardsHtml += `
        <div style="border:1px solid ${s.color}40; border-left:4px solid ${s.color}; background:${s.bg}; border-radius:6px; padding:12px 16px;">
            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:6px;">
                <span style="font-size:14px; font-weight:600; color:${s.color};">⚠️ ${a.rule}</span>
                <span style="background:${s.color}; color:#fff; padding:2px 10px; border-radius:10px; font-size:11px;">${s.label}</span>
            </div>
            <div style="font-size:12px; color:#666; display:flex; gap:16px; flex-wrap:wrap;">
                <span>📡 源IP: <code style="background:#fff;padding:1px 5px;border-radius:3px;">${a.src_ip}</code></span>
                <span>${stageZh(a.stage)}</span>
                ${a.intel ? `<span style="color:${a.intel.includes('⚠️')?'#f56c6c':'#909399'};">🔍 ${a.intel}</span>` : ''}
            </div>
            ${aiContent ? `<div style="margin-top:10px;padding:10px;background:#fff;border-radius:4px;font-size:12px;color:#555;border-top:1px dashed #ccc;">${prettifyAI(aiContent)}</div>` : ''}
        </div>`;
    });
    cardsHtml += '</div>';
    
    const stages = {};
    alerts.forEach(a => { stages[a.stage] = (stages[a.stage]||0) + 1; });
    const stageBar = Object.entries(stages).map(([s,n]) => 
        `<span style="background:#fff;border:1px solid #91d5ff;padding:2px 8px;border-radius:10px;font-size:11px;margin:2px;">${stageZh(s)} × ${n}</span>`
    ).join('');
    
    box.innerHTML = `
        <div style="margin-bottom:12px; padding:8px 12px; background:#fff; border-radius:6px;">
            <span style="font-weight:600;color:#c0392b;">共 ${alerts.length} 条威胁命中规则</span>
            <div style="margin-top:6px;">${stageBar}</div>
        </div>
        ${cardsHtml}
    `;
}

// ② AI 自动轮询（analyzer.py 解析完已经异步触发 AI 了，前端直接查结果就行）
function triggerAI() {
    if(!currentFilename) return;
    const box = document.getElementById('ai-detect-box');
    const ruleBox = document.getElementById('ruleJudgementBox');
    box.innerHTML = '<div style="color:#fa8c16;">🤖 AI 正在分析中（规则研判 + 漏检扫描）...</div>';
    
    if(aiPollTimer) clearInterval(aiPollTimer);
    let pollCount = 0;
    aiPollTimer = setInterval(() => {
        pollCount++;
        if(pollCount > 30) { 
            clearInterval(aiPollTimer); 
            box.innerHTML = '<div style="color:#999;">⏱️ AI 超时，可能未配置 API Key</div>'; 
            return; 
        }
        fetch('/api/ai/result/' + currentFilename)
            .then(r => r.json())
            .then(r => {
                if(r.status === 'done') {
                    clearInterval(aiPollTimer);
                    // 🔧 AI 结果分成：规则研判（嵌到 ruleJudgementBox 每张卡片里）+ 漏检检测（放 ai-detect-box）
                    const full = r.content || '';
                    // 简单分割：AI prompt 让它返回两层，用 "## 第一层" / "## 第二层" 分开
                    const firstLayerMatch = full.match(/##\s*第[一二]层[\s\S]*?(?=##\s*第[二三四]层|$)/);
                    const secondLayerMatch = full.match(/##\s*第[二]层[\s\S]*?$/);
                    if (firstLayerMatch && secondLayerMatch) {
                        renderRuleJudgement(window._currentAlerts, firstLayerMatch[0]);
                        box.innerHTML = prettifyAI(secondLayerMatch[0]);
                    } else {
                        // AI 没按预期分两层，全部放漏检区
                        box.innerHTML = prettifyAI(full);
                    }
                }
            }).catch(() => {});
    }, 2000);
}

// ③ AI 问答窗口
let chatHistory = [];
function askAI() {
    const input = document.getElementById('ai-chat-input');
    const q = input.value.trim();
    if(!q || !currentFilename) return;
    input.value = '';
    chatHistory.push({ role:'user', content: q });
    renderChat();
    
    const hist = document.getElementById('ai-chat-history');
    hist.innerHTML += '<div style="color:#999;font-size:12px;padding:4px 8px;">🤖 AI 思考中...</div>';
    hist.scrollTop = hist.scrollHeight;
    
    fetch('/api/ai/chat/' + currentFilename, {
        method:'POST', headers:{'Content-Type':'application/json'},
        body: JSON.stringify({ question: q, history: chatHistory.slice(-6) })
    }).then(r => r.json()).then(resp => {
        if(resp.answer) {
            chatHistory.push({ role:'assistant', content: resp.answer });
        } else {
            chatHistory.push({ role:'assistant', content: 'AI 暂时无法回答，请稍后再试' });
        }
        renderChat();
    }).catch(() => {
        chatHistory.push({ role:'assistant', content: '❌ 网络错误' });
        renderChat();
    });
}

function renderChat() {
    const hist = document.getElementById('ai-chat-history');
    if(chatHistory.length === 0) {
        hist.innerHTML = '<div style="color:#bbb;text-align:center;padding:20px;">还没开始对话，试试问：「这份流量里有 Web 漏洞吗？」</div>';
        return;
    }
    hist.innerHTML = chatHistory.map(m => {
        if(m.role === 'user')
            return `<div style="margin-bottom:8px;text-align:right;"><span style="background:#722ed1;color:#fff;padding:6px 12px;border-radius:10px 10px 2px 10px;display:inline-block;max-width:85%;text-align:left;font-size:13px;">${m.content}</span></div>`;
        else
            return `<div style="margin-bottom:8px;"><span style="background:#f9f0ff;color:#333;padding:6px 12px;border-radius:10px 10px 10px 2px;display:inline-block;max-width:85%;font-size:13px;">${prettifyAI(m.content)}</span></div>`;
    }).join('');
    hist.scrollTop = hist.scrollHeight;
}

// ④ 主渲染逻辑
function renderData(data) {
    // 🔧 换文件时：先停旧的 AI 轮询 + 清空所有 AI 相关 DOM
    if(aiPollTimer) clearInterval(aiPollTimer);
    const oldDetectBox = document.getElementById('ai-detect-box');
    if(oldDetectBox) oldDetectBox.innerHTML = '<div style="color:#999;">AI 正在加载...</div>';
    
    const banner = document.getElementById('alertBanner');
    if (data.alerts && data.alerts.length > 0) {
        banner.className = "alert-banner alert-danger";
        banner.innerHTML = `<span>⚠️</span> 检测到异常！共 ${data.alerts.length} 条告警。`;
    } else {
        banner.className = "alert-banner alert-normal";
        banner.innerHTML = "<span>✅</span> 当前流量平稳，未检测到攻击特征。";
    }

    // 🔧 保存 alerts 给 triggerAI 回调用
    window._currentAlerts = data.alerts;
    // 自动生成规则命中研判卡片（先渲染静态，AI 回来后再嵌分析）
    renderRuleJudgement(data.alerts, null);
    chatHistory = [];
    renderChat();
    
    // 🔧 自动触发 AI！不用按钮
    setTimeout(triggerAI, 500);
    
    // 绘制图表
    renderCharts(data, false);

    const alertTbody = document.querySelector('#alertDetailTable tbody'); 
    alertTbody.innerHTML = "";
    
    // 安全排序：创建副本
    const severityOrder = { 'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3 };
    const sortedAlerts = [...(data.alerts || [])].sort((a, b) => (severityOrder[a.severity] || 9) - (severityOrder[b.severity] || 9));
    
    sortedAlerts.forEach(a => {
        let color = a.severity === 'Critical' ? '#f56c6c' : (a.severity === 'High' ? '#e6a23c' : '#909399');
        let bg = a.severity === 'Critical' ? '#fef0f0' : (a.severity === 'High' ? '#fdf6ec' : '#f4f4f5');
        let sevZh = { 'Critical': '🔴 严重', 'High': '🟠 高危', 'Medium': '🟡 中危', 'Low': '🟢 低危' }[a.severity] || a.severity;
        alertTbody.innerHTML += `<tr>
            <td style="color:${color}; font-weight:600;">${a.rule}</td>
            <td style="font-family:monospace;">${a.src_ip}</td>
            <td><span style="color:#1890ff;">${stageZh(a.stage)}</span></td>
            <td><span style="color:${color}; background:${bg}; padding: 2px 8px; border-radius: 4px; border: 1px solid ${color}40; font-size:12px;">${sevZh}</span></td>
            <td style="color:${a.intel && a.intel.includes('⚠️') ? '#f56c6c' : '#606266'};">${a.intel || '—'}</td>
        </tr>`;
    });

    rawSampleData = data.sample_rows || [];
    renderSampleTable(rawSampleData);
    showView('result');
}

function renderSampleTable(rows) {
    const tbody = document.querySelector('#sampleTable tbody'); 
    tbody.innerHTML = "";
    if (!rows || rows.length === 0) {
        tbody.innerHTML = `<tr><td colspan="6" style="text-align:center; padding:30px; color:#909399;">暂无流量元数据</td></tr>`;
        return;
    }
    rows.forEach(row => {
        let httpHost = row[6] && row[6] !== "-" ? `HTTP: ${row[6]}` : "-";
        let dnsQuery = row[9] && row[9] !== "-" ? `DNS: ${row[9]}` : "-";
        let displayHost = httpHost !== "-" ? httpHost : dnsQuery;
        
        tbody.innerHTML += `<tr>
            <td style="color:#1890ff; cursor:pointer; font-weight:bold;" onclick="highlightIP('${row[0]}')">${row[0]}</td>
            <td style="color:#67c23a; font-weight:bold;">${row[2]}</td>
            <td>${row[3]}</td>
            <td>${row[4]}</td>
            <td style="max-width:150px; overflow:hidden; text-overflow:ellipsis;" title="${displayHost}">${displayHost}</td>
            <td>${row[7]}</td>
        </tr>`;
    });
    
    const allNoHost = rows.every(r => (r[6] === "-" || !r[6]) && (r[9] === "-" || !r[9]));
    if (allNoHost) {
        const tipRow = document.createElement('tr');
        tipRow.innerHTML = `<td colspan="6" style="background:#fdf6ec; color:#e6a23c; text-align:center; padding:12px; font-size:13px;">⚠️ 本文件主要为加密流量 (TLS/QUIC)，不含明文 HTTP Host / DNS 域名字段</td>`;
        tbody.insertBefore(tipRow, tbody.firstChild);
    }
}

function filterTable() {
    const kw = document.getElementById('searchInput').value.trim().toLowerCase();
    if (!kw) { renderSampleTable(rawSampleData); return; }
    renderSampleTable(rawSampleData.filter(row => row.join(' ').toLowerCase().includes(kw)));
}

function highlightIP(ip) { 
    document.getElementById('searchInput').value = ip; 
    filterTable(); 
}

function fetchHistory(type) {
    API.getHistory(type).then(data => {
        let tableId = type === 'offline' ? '#offlineTable' : '#realtimeTable';
        const tbody = document.querySelector(tableId + ' tbody'); 
        if(!tbody) return;
        
        tbody.innerHTML = "";
        let hasParsing = false;
        
        data.files.forEach(f => {
            if(f.status.includes("解析中") || f.status.includes("快照")) hasParsing = true;
            let riskLabel = f.risk === 'Danger' ? '<span style="color:#f56c6c; font-weight:bold;">异常</span>' : (f.risk === 'Normal' ? '<span style="color:#67c23a; font-weight:bold;">正常</span>' : '未知');
            
            // 脱敏名：后端返回了 display_name（xxx_原名.pcap），优先用它
            const mask = f.display_name || f.original_name || f.name;
            tbody.innerHTML += `<tr>
            <td style="font-family:monospace;">📄 ${mask}</td>
            <td>${f.status}</td>
            <td>${riskLabel}</td>
                <td>
                    <button class="btn btn-default" style="padding: 4px 12px; font-size: 12px;" onclick="viewResult('${f.name}', '${type}', '${mask}')">查看</button>
                    <button class="btn btn-danger" style="padding: 4px 12px; font-size: 12px; margin-left: 5px;" onclick="deleteHistory('${f.name}', '${mask}')">删除</button>
                </td>
            </tr>`;
        });
    });
}