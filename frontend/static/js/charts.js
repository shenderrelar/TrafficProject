/**
 * charts.js —— ECharts 图表初始化 & 更新模块
 * ----------------------------------------------------------------
 * 所有可视化图表的 setOption 更新逻辑都在这里。
 * charts 对象是全局单例，存所有 ECharts 实例引用，供其他模块 resize/更新。
 *
 * 依赖：ECharts 5.x（通过 index.html 的 <script src="...echarts.min.js"> CDN 引入）
 * 被依赖：main.js（initCharts）, render.js（更新图表）, rt_state.js（实时图表更新）
 *
 * 图表类型：饼图(协议分布)、柱状图(TOP IP/端口)、仪表盘(实时总数)、散点图(攻击链 Timeline)
 */
let charts = {};

const lightTheme = {
    textStyle: { color: '#303133', fontWeight: 'bold' }, // 加深字体
    axisLine: { lineStyle: { color: '#dcdfe6', width: 2 } },
    splitLine: { lineStyle: { color: '#ebeef5' } }
};

function initCharts() {
    // 离线大屏图表
    ['proto', 'size', 'src', 'dst', 'port', 'timeline'].forEach(key => {
        let el = document.getElementById(key + '-chart');
        if(el) charts[key] = echarts.init(el, null, { renderer: 'canvas' });
    });
    
    // 🌟 实时监控仪表盘 (优化版)
    let rtGauge = document.getElementById('rt-gauge');
    if(rtGauge) {
        charts.rtGauge = echarts.init(rtGauge);
        charts.rtGauge.setOption({
            title: { 
                text: '实时总包数', 
                left: 'center', top: '5%',
                textStyle: { color: '#303133', fontSize: 14, fontWeight: 'bold' } 
            },
            series: [{ 
                type: 'gauge', 
                radius: '80%', 
                center: ['50%', '60%'], 
                min: 0,
                max: 1000, 
                splitNumber: 5, // 只显示 5 个刻度，防止拥挤
                axisLine: { 
                    lineStyle: { width: 10, color: [[0.3, '#67c23a'], [0.7, '#e6a23c'], [1, '#f56c6c']] } 
                },
                axisTick: { show: false }, // 隐藏小刻度
                splitLine: { show: true, length: 10, lineStyle: { width: 2, color: '#ccc' } }, // 只保留大刻度线
                axisLabel: { show: true, distance: 15, color: '#606266', fontSize: 10 },
                detail: { formatter: '{value}', color: '#1890ff', fontSize: 24, fontWeight: 'bold', offsetCenter: [0, '60%'] }, 
                data: [{ value: 0, name: '包' }] 
            }]
        });
    }

    // 实时饼图
    let rtProto = document.getElementById('rt-proto');
    if(rtProto) {
        charts.rtProto = echarts.init(rtProto);
        charts.rtProto.setOption({
            title: { text: '实时协议占比', left: 'center', textStyle: { color: '#303133', fontSize: 16, fontWeight: 'bold' } },
            tooltip: { trigger: 'item' },
            legend: { bottom: 0, textStyle: { color: '#303133', fontWeight: 'bold' } },
            series: [{ type: 'pie', radius: ['40%', '65%'], data: [], itemStyle: { borderRadius: 6, borderColor: '#fff', borderWidth: 2 } }]
        });
    }

    // 实时柱状图
    let rtTopIp = document.getElementById('rt-topip');
    if(rtTopIp) {
        charts.rtTopIp = echarts.init(rtTopIp);
        charts.rtTopIp.setOption({
            title: { text: '实时活跃 TOP IP', left: 'center', textStyle: { color: '#303133', fontSize: 16, fontWeight: 'bold' } },
            tooltip: { trigger: 'axis' },
            xAxis: { type: 'category', data: [], ...lightTheme, axisLabel: { rotate: 30, color: '#303133', fontWeight: 'bold' } },
            yAxis: { type: 'value', ...lightTheme, axisLabel: { color: '#303133', fontWeight: 'bold' } },
            series: [{ type: 'bar', data: [], itemStyle: { color: '#1890ff', borderRadius: [4, 4, 0, 0] } }]
        });
    }
}

function renderCharts(data, isRealtime = false) {
    const protoData = data.proto_json || []; const sizeData = data.size_json || [];
    const srcData = data.src_ip_json || []; const dstData = data.dst_ip_json || []; const portData = data.port_json || [];
    const baseOpt = { textStyle: { color: '#303133' }, title: { textStyle: { color: '#303133', fontSize: 15, fontWeight: 'bold' } } };

    if(charts.proto) charts.proto.setOption({ ...baseOpt, title: { ...baseOpt.title, text: '协议分布', left: 'center' }, tooltip: { trigger: 'item' }, legend: { bottom: 0, textStyle: { color: '#303133', fontWeight: 'bold', fontSize: 13 } }, series: [{ type: 'pie', radius: ['40%', '65%'], data: protoData, itemStyle: { borderRadius: 6, borderColor: '#fff', borderWidth: 2 }, label: { color: '#303133', fontWeight: 'bold' } }] }, true);
    if(charts.size) charts.size.setOption({ ...baseOpt, title: { ...baseOpt.title, text: '包长分布 (Bytes)', left: 'center' }, tooltip: { trigger: 'axis' }, xAxis: { type: 'category', data: sizeData.map(x => x.name), ...lightTheme, axisLabel: {color: '#303133', fontWeight: 'bold'} }, yAxis: { type: 'value', ...lightTheme, axisLabel: {color: '#303133', fontWeight: 'bold'} }, series: [{ type: 'bar', data: sizeData.map(x => x.value), itemStyle: { color: '#e6a23c', borderRadius: [4, 4, 0, 0] } }] }, true);
    if(charts.src) charts.src.setOption({ ...baseOpt, title: { ...baseOpt.title, text: 'TOP 源IP', left: 'center' }, tooltip: { trigger: 'axis' }, xAxis: { type: 'category', data: srcData.map(x => x.name), ...lightTheme, axisLabel: { rotate: 30, color: '#303133', fontWeight: 'bold' } }, yAxis: { type: 'value', ...lightTheme, axisLabel: {color: '#303133', fontWeight: 'bold'} }, series: [{ type: 'bar', data: srcData.map(x => x.value), itemStyle: { color: '#1890ff', borderRadius: [4, 4, 0, 0] } }] }, true);
    if(charts.dst) charts.dst.setOption({ ...baseOpt, title: { ...baseOpt.title, text: 'TOP 目的IP', left: 'center' }, tooltip: { trigger: 'axis' }, xAxis: { type: 'category', data: dstData.map(x => x.name), ...lightTheme, axisLabel: { rotate: 30, color: '#303133', fontWeight: 'bold' } }, yAxis: { type: 'value', ...lightTheme, axisLabel: {color: '#303133', fontWeight: 'bold'} }, series: [{ type: 'bar', data: dstData.map(x => x.value), itemStyle: { color: '#67c23a', borderRadius: [4, 4, 0, 0] } }] }, true);
    if(charts.port) charts.port.setOption({ ...baseOpt, title: { ...baseOpt.title, text: 'TOP 目的端口', left: 'center' }, tooltip: { trigger: 'axis' }, xAxis: { type: 'category', data: portData.map(x => x.name), ...lightTheme, axisLabel: { rotate: 30, color: '#303133', fontWeight: 'bold' } }, yAxis: { type: 'value', ...lightTheme, axisLabel: {color: '#303133', fontWeight: 'bold'} }, series: [{ type: 'bar', data: portData.map(x => x.value), itemStyle: { color: '#f56c6c', borderRadius: [4, 4, 0, 0] } }] }, true);

    // Timeline 攻击链 (MITRE ATT&CK 7阶段 → 中文 + 英文注释)
    // 顺序严格按攻击链逻辑：侦察 → 初始访问 → 执行 → 凭据窃取 → 横向移动 → 命令控制 → 破坏
    const stageZh = [
        '🕵️ 侦察阶段 (Reconnaissance)',
        '🔑 凭据窃取 (Credential Access)',  
        '🔗 横向移动 (Lateral Movement)',
        '🚪 初始访问 (Initial Access)',
        '⚡ 执行阶段 (Execution)',
        '💥 破坏影响 (Impact)',
        '📡 命令控制 (Command and Control)'
    ];
    const stageEnIdx = {
        'Reconnaissance': 0,
        'Credential Access': 1,
        'Lateral Movement': 2,
        'Initial Access': 3,
        'Execution': 4,
        'Impact': 5,
        'Command and Control': 6
    };
    let baseTime = new Date().getTime();
    const scatterData = (data.alerts || []).map((a, index) => {
        let idx = stageEnIdx[a.stage]; if (idx === undefined) idx = 5;
        let timeVal = isRealtime ? new Date().getTime() : (baseTime + index * 15000);
        return { value: [timeVal, idx], name: a.rule, ip: a.src_ip, intel: a.intel, severity: a.severity, stageZh: stageZh[idx] };
    });
    if(charts.timeline) charts.timeline.setOption({
        tooltip: { formatter: (p) => `<b style="font-size:14px;">${p.data.name}</b><br>🗺️ 攻击阶段: <span style="color:#1890ff;">${p.data.stageZh}</span><br>🔍 源IP: ${p.data.ip}<br>🔒 情报: ${p.data.intel}` },
        grid: { left: '20%', right: '10%', bottom: '10%', top: '10%' },
        xAxis: { type: 'time', show: false, min: baseTime - 20000, max: baseTime + 100000 },
        yAxis: { type: 'category', data: stageZh, ...lightTheme, axisLabel: { fontWeight: 'bold', color: '#303133', fontSize: 12 } },
        series: [{ type: 'scatter', symbolSize: 18, itemStyle: { color: (p) => p.data.severity === 'Critical' ? '#f56c6c' : '#e6a23c', shadowBlur: 10, shadowColor: 'rgba(0,0,0,0.1)' }, data: scatterData }]
    }, true);
}