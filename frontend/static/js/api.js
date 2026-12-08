/**
 * api.js —— 后端 API 统一封装层
 * ----------------------------------------------------------------
 * 所有 fetch 请求都在这里封装，调用方只用 API.xxx(params) 一行即可。
 * 这样做的好处：接口路径改了只改这一个文件，不会到处找字符串。
 *
 * 依赖：无（原生 fetch API，不需要任何库）
 * 被依赖：main.js, render.js, rt_state.js
 *
 * 后端接口列表详见 core/routes/*.py
 */
const API = {
    upload: (formData) => fetch('/api/offline/upload', { method: 'POST', body: formData }).then(r => r.json()),
    getHistory: (type) => fetch('/api/history/' + type).then(r => r.json()),
    getData: (filename) => fetch('/api/data/' + filename).then(r => r.json()),
    // 🔧 实时监控：加网卡选择
    getIfaces: () => fetch('/api/realtime/ifaces').then(r => r.json()),
    startRt: (iface) => fetch('/api/realtime/start' + (iface ? '?iface=' + encodeURIComponent(iface) : '')).then(r => r.json()),
    stopRt: () => fetch('/api/realtime/stop').then(r => r.json()),
    saveRt: (data) => fetch('/api/realtime/save', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(data) }).then(r => r.json()),
    getDemoList: () => fetch('/api/demo/list').then(r => r.json()),
    loadDemo: (filename) => fetch('/api/demo/load/' + filename).then(r => r.json())
};