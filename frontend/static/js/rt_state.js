/**
 * rt_state.js —— 实时监控 SSE 流处理模块
 * ----------------------------------------------------------------
 * 负责建立 EventSource SSE 连接、处理后端每秒推送的实时态势数据。
 * 更新仪表盘、实时图表、告警列表、HTTP 日志框。
 *
 * 依赖：charts.js（实时图表 setOption）
 * 被依赖：main.js（开始/停止监控按钮调用）
 *
 * 全局状态：
 *   rtEventSource  —— EventSource 连接对象（关闭时调 close()）
 *   realtimeData   —— 最近一次收到的完整实时态势数据
 *   rtHasData      —— 标记：启动后是否收到过任何包（决定空状态文案）
 */
let rtEventSource = null;
let realtimeData = { alerts: [], total: 0, proto: [], src_ips: [], dst_ips: [], ports: [], sizes: [], http_logs: [] };
let rtHasData = false;
let selectedIface = null;  // 🔧 记住用户选的网卡

/** 🔧 加载网卡列表到下拉框（进入实时监控页面时调用） */
function loadIfaces() {
    const sel = document.getElementById('ifaceSelect');
    if (!sel) return;
    sel.innerHTML = '<option value="">加载中...</option>';
    API.getIfaces().then(res => {
        if (res.ifaces && res.ifaces.length > 0) {
            sel.innerHTML = res.ifaces.map(i => 
                `<option value="${i.name}">${i.display}</option>`
            ).join('');
            // 默认选第一个（通常是主网卡）
            if (res.default) {
                sel.value = res.default;
                selectedIface = res.default;
            }
            // 🔧 用户改下拉框时同步
            sel.onchange = () => { selectedIface = sel.value; };
        } else {
            sel.innerHTML = '<option value="">未检测到网卡</option>';
        }
    }).catch(err => {
        sel.innerHTML = '<option value="">加载失败: ' + err.message + '</option>';
    });
}

function connectRtStream() {
    if(rtEventSource) rtEventSource.close();
    rtEventSource = new EventSource('/api/realtime/stream');
    
    rtEventSource.onmessage = (e) => {
        const data = JSON.parse(e.data); 
        realtimeData = data;
        
        // 🔧 检测是否收到了包
        if(data.total > 0) rtHasData = true;
        
        // 更新仪表盘
        let currentMax = Math.max(1000, Math.ceil(data.total / 1000) * 1000);
        if(charts.rtGauge) charts.rtGauge.setOption({ series: [{ max: currentMax, data: [{ value: data.total }] }] });
        document.getElementById('rt-pps').innerText = `${data.pps || 0} PPS`;
        document.getElementById('rt-bps').innerText = `${data.bps || 0} Mbps`;
        document.getElementById('rt-flows').innerText = data.active_flows || 0;

        // 更新图表（有数据才更新，否则保持空白不覆盖）
        if(data.proto && data.proto.length > 0 && charts.rtProto) charts.rtProto.setOption({ series: [{ data: data.proto }] });
        if(data.src_ips && data.src_ips.length > 0 && charts.rtTopIp) charts.rtTopIp.setOption({ xAxis: { data: data.src_ips.map(x => x.name) }, series: [{ data: data.src_ips.map(x => x.value) }] });
        
        // 🔧 告警列表：没数据也显示状态提示
        const tbody = document.querySelector('#rt-table tbody');
        if (!rtHasData) {
            tbody.innerHTML = '<tr><td colspan="4" style="text-align:center; color:var(--text-sub);">🔄 正在嗅探网卡流量，等待数据包...</td></tr>';
        } else if (data.alerts && data.alerts.length > 0) {
            let hasAlert = false;
            data.alerts.reverse().forEach(a => {
                let timeStr = new Date().toLocaleTimeString('zh-CN', { hour12: false });
                let color = a.severity === 'Critical' ? '#f56c6c' : '#e6a23c';
                let row = `<tr><td style="color:#909399;">${timeStr}</td><td style="color:#1890ff;">${a.src_ip}</td><td style="color:${color}; font-weight:bold;">${a.rule}</td><td><span style="color:${color};">${a.severity}</span></td></tr>`;
                if(!tbody.innerHTML.includes(a.src_ip + a.rule)) {
                    if(!hasAlert) { tbody.innerHTML = row; hasAlert = true; } 
                    else tbody.innerHTML = row + tbody.innerHTML;
                }
            });
            if(tbody.children.length > 50) tbody.removeChild(tbody.lastChild);
        } else {
            tbody.innerHTML = `<tr><td colspan="4" style="text-align:center; color:#67c23a;">✅ 监听中，已捕获 ${data.total} 个包，暂无威胁告警</td></tr>`;
        }
        
        // 🔧 HTTP日志：有数据就显示，没数据显示当前监听状态
        const logBox = document.getElementById('rt-http-log');
        if (data.http_logs && data.http_logs.length > 0) {
            logBox.innerHTML = data.http_logs.slice().reverse().map(log => `<div style="color: #1890ff; margin-bottom: 4px;">${log}</div>`).join('');
        } else if (rtHasData) {
            logBox.innerHTML = '<div style="color: var(--text-sub);">🌐 监听中，暂无 HTTP 请求（可能流量主要是非 HTTP 协议）</div>';
        } else {
            logBox.innerHTML = '<div style="color: var(--text-sub);">⏳ 等待 HTTP 流量...</div>';
        }
    };
}

function startRealtime() {
    // 🔧 取下拉框当前选中的网卡
    const sel = document.getElementById('ifaceSelect');
    const iface = sel ? sel.value : null;
    if (!iface) {
        alert('请先选择一个网卡！');
        return;
    }
    selectedIface = iface;
    
    document.getElementById('btnStartRt').style.display = 'none';
    document.getElementById('btnPauseRt').style.display = 'block';
    document.getElementById('btnStopRt').style.display = 'block';
    document.getElementById('btnResumeRt').style.display = 'none';
    document.getElementById('btnRestartRt').style.display = 'none';
    
    document.querySelector('#rt-table tbody').innerHTML = "<tr><td colspan='4' style='text-align:center; color:var(--text-sub);'>监听中，等待数据...</td></tr>";
    if(charts.rtGauge) charts.rtGauge.setOption({ series: [{ max: 1000, data: [{ value: 0 }] }] });
    if(charts.rtProto) charts.rtProto.setOption({ series: [{ data: [] }] });
    if(charts.rtTopIp) charts.rtTopIp.setOption({ xAxis: { data: [] }, series: [{ data: [] }] });
    
    // 🔧 把选中的网卡传给后端
    API.startRt(selectedIface).then(res => {
        console.log('[Realtime] 后端返回:', res);
        connectRtStream();
    });
}

function pauseRealtime() {
    API.stopRt(); 
    if(rtEventSource) { rtEventSource.close(); rtEventSource = null; }
    document.getElementById('btnPauseRt').style.display = 'none';
    document.getElementById('btnStopRt').style.display = 'block';
    document.getElementById('btnResumeRt').style.display = 'block';
    document.getElementById('btnRestartRt').style.display = 'block';
}

function resumeRealtime() {
    document.getElementById('btnPauseRt').style.display = 'block';
    document.getElementById('btnStopRt').style.display = 'block';
    document.getElementById('btnResumeRt').style.display = 'none';
    document.getElementById('btnRestartRt').style.display = 'none';
    // 🔧 resume 也带上上次选的网卡
    API.startRt(selectedIface).then(() => connectRtStream());
}

function restartRealtime() {
    if (confirm("重新开始将清空数据，是否先保存？")) {
        API.saveRt(realtimeData).then(res => { if(res.success) { 
            // 🔧 用脱敏名显示，后端存储名不泄露
            let dn = res.filename.replace(/^[a-z0-9]{4,8}_/, 'xxx_');
            alert(`已保存: ${dn}`); fetchHistory('realtime'); startRealtime(); 
        }});
    } else { startRealtime(); }
}

function stopRealtime() {
    API.stopRt(); 
    if(rtEventSource) { rtEventSource.close(); rtEventSource = null; }
    document.getElementById('btnStopRt').style.display = 'none';
    document.getElementById('btnPauseRt').style.display = 'none';
    document.getElementById('btnResumeRt').style.display = 'none';
    document.getElementById('btnRestartRt').style.display = 'none';
    document.getElementById('btnStartRt').style.display = 'block'; 
    
    if (!realtimeData || realtimeData.total === 0) { alert("未捕获到数据包，无法保存。"); return; }
    
    if(confirm(`共捕获 ${realtimeData.total} 个包。是否保存？`)) {
        API.saveRt(realtimeData).then(res => { if(res.success) { 
            let dn = res.filename.replace(/^[a-z0-9]{4,8}_/, 'xxx_');
            alert(`已保存: ${dn}`); fetchHistory('realtime'); 
        }});
    }
}