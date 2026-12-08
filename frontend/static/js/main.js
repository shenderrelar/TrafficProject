/**
 * main.js —— 页面主控制器（路由 + 事件绑定 + 上传流程）
 * ----------------------------------------------------------------
 * 整个前端的"大脑"：负责 Tab 切换、文件上传、历史列表轮询等交互。
 * 纯页面逻辑，不碰图表渲染（charts.js）也不碰数据渲染（render.js）。
 *
 * 依赖：api.js（API 调用）, charts.js（initCharts / resize）
 * 被依赖：无（index.html 最后加载）
 *
 * 全局状态：
 *   pollTimer   —— 历史列表轮询的 setInterval 句柄
 */
let previousView = sessionStorage.getItem('previousView') || 'home';
let pollTimer = null;

/**
 * 🔐 文件名脱敏：后端存储名 → 前端显示名
 * 规则：第一个下划线 _  xxx
 *   "o3jvbl_33.pcap"  →  "xxx_33.pcap"
 *   "4te0g8_22.pcap"  →  "xxx_22.pcap"
 *   "demo_attack.json" → "xxx_attack.json"  （同样适用）
 *   "33.pcap"          →  "33.pcap"          （没下划线就原样返回）
 */
function displayName(backendName) {
    if (!backendName) return backendName;
    const idx = backendName.indexOf('_');
    if (idx > 0 && idx <= 8) {
        // 确认前缀部分确实是随机串（6位字母数字），才替换
        const prefix = backendName.substring(0, idx);
        if (/^[a-z0-9]{4,8}$/.test(prefix)) {
            return 'xxx' + backendName.substring(idx);  // "xxx" + "_33.pcap"
        }
    }
    return backendName;
}

window.onload = () => { initCharts(); showView('home'); };
window.onresize = () => { for(let k in charts) if(charts[k]) charts[k].resize(); };

// ================= 页面路由 =================
function showView(viewName) {
    if (viewName !== 'result') {
        let currentActive = document.querySelector('.view.active');
        if (currentActive) {
            let currentId = currentActive.id.replace('view-', '');
            if (currentId !== 'result') {
                previousView = currentId;
                sessionStorage.setItem('previousView', previousView);
            }
        }
    }

    document.querySelectorAll('.view').forEach(el => el.classList.remove('active'));
    document.getElementById('view-' + viewName).classList.add('active');
    
    let indicator = document.getElementById('modeIndicator');
    if(viewName === 'home') { indicator.innerHTML = "<span>📁</span> 导航模式"; indicator.className = "status-badge offline"; }
    else if(viewName === 'offline') { indicator.innerHTML = "<span>📁</span> 离线解析"; indicator.className = "status-badge offline"; fetchHistory('offline'); }
    else if(viewName === 'realtime') { indicator.innerHTML = "<span>📡</span> 实时监控"; indicator.className = "status-badge realtime"; fetchHistory('realtime'); loadIfaces(); }
    else if(viewName === 'demo') { indicator.innerHTML = "<span>🧪</span> 沙箱演示"; indicator.className = "status-badge sandbox"; loadDemoList(); }
    else if(viewName === 'result') { indicator.innerHTML = "<span>📊</span> 研判大屏"; indicator.className = "status-badge offline"; }
    
    // 延迟重绘图表，解决隐藏状态下的挤压问题
    setTimeout(() => { for(let k in charts) if(charts[k]) charts[k].resize(); }, 150);
}

function goBack() { showView(previousView); }

// ================= 上传与演示 =================
function uploadFile() {
    const file = document.getElementById('fileInput').files[0]; 
    if(!file) return;
    const formData = new FormData(); formData.append('file', file);
    const uploadStatus = document.getElementById('uploadStatus');
    
    uploadStatus.style.color = 'var(--warning)';
    uploadStatus.innerText = `📤 上传文件中: ${file.name}...`;
    
    API.upload(formData).then(data => { 
        if(data.success) {
            const targetFile = data.filename;  // 后端随机存储名（仅内部用，不显示）
            const userFileName = data.original_name || file.name || '文件';  // 用户原始文件名
            
            uploadStatus.style.color = 'var(--warning)';
            uploadStatus.innerText = `🔍 正在解析 ${userFileName} ...`;
            
            if(pollTimer) clearInterval(pollTimer);
            pollTimer = setInterval(() => {
                API.getHistory('offline').then(hist => {
                    fetchHistory('offline');  // 刷新列表
                    // 🔧 检测目标文件是否已解析完成
                    const target = (hist.files || []).find(f => f.name === targetFile);
                    if(target) {
                        if(!target.status.includes('解析中')) {
                            clearInterval(pollTimer); pollTimer = null;
                            uploadStatus.style.color = 'var(--success)';
                            uploadStatus.innerText = `✅ ${userFileName} 解析完成！点击历史记录的「查看」按钮即可浏览。`;
                            // 3秒后自动清除提示
                            setTimeout(() => { if(uploadStatus.innerText.includes('解析完成')) uploadStatus.innerText = ''; }, 4000);
                        }
                    }
                });
            }, 2000);
        } else {
            uploadStatus.style.color = 'var(--danger)';
            uploadStatus.innerText = '❌ ' + (data.error || '上传失败');
        }
    }).catch(err => {
        uploadStatus.style.color = 'var(--danger)';
        uploadStatus.innerText = '❌ 上传失败: ' + err.message;
    });
}

function loadDemoList() {
    API.getDemoList().then(data => {
        let files = data.files || []; 
        const tbody = document.getElementById('demoList'); 
        if(!tbody) return;
        
        tbody.innerHTML = "";
        if (files.length === 0) {
            tbody.innerHTML = "<tr><td colspan='3' style='text-align:center; color:#909399;'>暂无演示样本</td></tr>"; 
            return;
        }
        
        files.forEach(filename => {
            let color = "#f56c6c"; let desc = "高危攻击流量";
            if(filename.includes("normal")) { color = "#67c23a"; desc = "正常业务流量"; }
            if(filename.includes("web")) { color = "#e6a23c"; desc = "Web漏洞利用专项"; }
            
            tbody.innerHTML += `<tr>
                <td style="color: ${color}; font-weight: bold;">${filename}</td>
                <td>${desc}</td>
                <td><button class="btn btn-primary" onclick="runDemo('${filename}')">▶️ 运行研判</button></td>
            </tr>`;
        });
    });
}

function runDemo(filename) {
    previousView = 'demo'; 
    sessionStorage.setItem('previousView', previousView); 
    currentFilename = filename;
    document.getElementById('resultTitle').innerText = "研判报告: " + displayName(filename);
    
    API.loadDemo(filename).then(data => {
        if(data.error) { alert("加载失败: " + data.error); return; }
        renderData(data);
    });
}

function viewResult(filename, sourceView, displayNameParam) {
    if (sourceView) {
        previousView = sourceView; 
        sessionStorage.setItem('previousView', previousView); 
    }
    currentFilename = filename;
    // 🔒 脱敏：优先用 render.js 传过来的 displayNameParam，没传就自己调 displayName()
    const safeTitle = displayNameParam || displayName(filename);
    document.getElementById('resultTitle').innerText = "研判报告: " + safeTitle;
    API.getData(filename).then(data => renderData(data));
}

function deleteHistory(backendName, displayName) {
    // 🔧 弹窗里用脱敏名（xxx_原名），不让用户看到后端随机前缀
    const showName = displayName || displayName(backendName);
    if(!confirm(`确定要删除 ${showName} 吗？此操作不可撤销`)) return;
    fetch('/delete/' + backendName, { method: 'DELETE' }).then(res => res.json()).then(data => {
        if(data.success) {
            let activeView = document.querySelector('.view.active').id.replace('view-', '');
            if(activeView === 'offline' || activeView === 'realtime') fetchHistory(activeView);
        }
    });
}

function downloadReport() { 
    if(currentFilename) window.location.href = '/api/report/' + currentFilename; 
}

// ================= 页面 UI 切换与弹窗 =================
function switchTab(tab) {
    document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
    document.querySelectorAll('.tab-content').forEach(t => t.classList.remove('active'));
    if(tab === 'visual') { 
        document.querySelectorAll('.tab')[0].classList.add('active'); 
        document.getElementById('tab-visual').classList.add('active'); 
    } else { 
        document.querySelectorAll('.tab')[1].classList.add('active'); 
        document.getElementById('tab-dpi').classList.add('active'); 
    }
    setTimeout(()=>{ for(let k in charts) if(charts[k]) charts[k].resize(); }, 50); 
}

function showRules() {
    Promise.all([
        fetch('/api/rules').then(r => r.json()), 
        fetch('/api/list/whitelist').then(r => r.json()), 
        fetch('/api/list/blacklist').then(r => r.json())
    ]).then(([rules, wl, bl]) => {
        // 🔧 核心规则只留 SYN Flood + Ping of Death
        document.getElementById('ruleSyn').value = rules.syn_flood_pps;
        document.getElementById('ruleIcmp').value = rules.icmp_size_threshold;
        // 黑白名单
        document.getElementById('ruleWhite').value = wl.join(", ");
        document.getElementById('ruleBlack').value = bl.join(", ");
        document.getElementById('rulesModal').style.display = 'block';
    });
}

function saveRules() {
    // 🔧 核心规则只留 SYN Flood + Ping of Death（其他 AI 自主检测）
    const payload = { 
        rules: { 
            syn_flood_pps: parseInt(document.getElementById('ruleSyn').value), 
            icmp_size_threshold: parseInt(document.getElementById('ruleIcmp').value)
        }, 
        whitelist: document.getElementById('ruleWhite').value.split(',').map(s=>s.trim()).filter(s=>s), 
        blacklist: document.getElementById('ruleBlack').value.split(',').map(s=>s.trim()).filter(s=>s) 
    };
    
    fetch('/api/rules/update', { 
        method: 'POST', 
        headers: {'Content-Type': 'application/json'}, 
        body: JSON.stringify(payload) 
    }).then(res=>res.json()).then(data => { 
        if(data.success) { alert("配置已保存并热更新！"); closeRules(); } 
    });
}

function closeRules() { 
    document.getElementById('rulesModal').style.display = 'none'; 
}