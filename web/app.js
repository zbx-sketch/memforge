'use strict';
// MemForge 前端：多标签 + 虚拟滚动表格 + 全局搜索
const $ = (s) => document.querySelector(s);
let ROW_H = 30;

const S = {
  tabs: [], tab: null, plugin: '', rows: [], total: 0, page: 0, size: 500,
  loading: false, filter: '', cols: [], sort: 'id', desc: false, q: '',
  widths: {}, order: [], focus: false, checked: new Set(), lastKey: '',
};
try { S.widths = JSON.parse(localStorage.getItem('mf.widths') || '{}') || {}; } catch (e) { S.widths = {}; }
try { S.order = JSON.parse(localStorage.getItem('mf.tabOrder') || '[]') || []; } catch (e) { S.order = []; }

async function api(path, opt) {
  const r = await fetch(path, opt);
  if (!r.ok) throw new Error((await r.text()).slice(0, 300));
  return r.json();
}

const esc = (s) => String(s == null ? '' : s)
  .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
  .replace(/"/g, '&quot;');
const clip = (s, n) => { s = String(s == null ? '' : s); return s.length > n ? s.slice(0, n) + '…' : s; };
const num = (v) => (v == null ? '' : (typeof v === 'object' ? JSON.stringify(v) : String(v)));

// 高亮：纯 indexOf 实现，不用正则（避免转义与特殊字符坑）
function hl(text, kw) {
  if (!kw) return text;
  const k = esc(kw);
  if (!k) return text;
  const lt = text.toLowerCase(), lk = k.toLowerCase();
  let out = '', i = 0;
  for (;;) {
    const p = lt.indexOf(lk, i);
    if (p < 0) { out += text.slice(i); break; }
    out += text.slice(i, p) + '<mark>' + text.slice(p, p + k.length) + '</mark>';
    i = p + k.length;
  }
  return out;
}

async function boot() {
  try {
    const meta = await api('/api/meta');
    $('#chip-image').textContent = meta.image || meta.db || '未加载';
    $('#chip-image').title = meta.image || '';
    if (meta.backend === 'vol2') {
  $('#chip-os').textContent = (meta.profile || 'VOL2').toUpperCase() + ' · VOL2';
  $('#chip-os').title = '这个镜像是老内核，Volatility 3 拿不到符号表，已切换到 Volatility 2 引擎';
} else {
  $('#chip-os').textContent = (meta.os || '?').toUpperCase() + (meta.fts ? ' · FTS' : ' · LIKE');
  $('#chip-os').title = '';
}
S.backend = meta.backend || 'vol3';
    $('#chip-rows').textContent = (meta.rows_total || 0).toLocaleString() + ' 行';
    $('#stat').textContent = meta.vol ? 'vol: ' + meta.vol : '';
  } catch (e) {
    $('#status-left').innerHTML = '<span class="err">初始化失败：' + esc(e.message) + '</span>';
  }
  await loadTabs();
  poll();
  setInterval(poll, 1800);
}

async function loadTabs() {
  let tabs = [];
  try { tabs = await api('/api/tabs'); } catch (e) { tabs = []; }
  const dr = await api('/api/rows?tab=deepsearch&size=1').catch(() => null);
  if (dr && dr.total > 0) {
    tabs.push({ id: 'deepsearch', title: '深挖结果', desc: '原始镜像字节扫描命中', rows: dr.total, plugins: [] });
  }
  S.tabs = applyTabOrder(tabs);
  if (!S.tab && S.tabs.length) S.tab = S.tabs[0].id;
  renderTabs();
  if (S.tab) selectTab(S.tab, true);
}

function renderTabs() {
  const box = $('#tabs');
  box.innerHTML = '';
  for (const t of S.tabs) {
    const b = document.createElement('button');
    b.className = 'tab' + (t.id === S.tab ? ' on' : '');
    b.dataset.id = t.id;
    const running = (t.plugins || []).filter((p) => p.status === 'running').length;
    b.innerHTML = esc(t.title) + ' <span class="n">' + (t.rows || 0).toLocaleString() + '</span>' +
      (running ? ' <span class="n" style="color:var(--warn)">' + running + '↻</span>' : '');
    b.title = (t.desc || '') + '\n（双击：聚焦模式，只看这张表）';
    b.draggable = true;
    b.onclick = () => selectTab(t.id);
    b.ondblclick = () => toggleFocus();
    b.ondragstart = (e) => { e.dataTransfer.setData('text/plain', t.id); b.classList.add('dragging'); };
    b.ondragend = () => b.classList.remove('dragging');
    b.ondragover = (e) => { e.preventDefault(); b.classList.add('drop'); };
    b.ondragleave = () => b.classList.remove('drop');
    b.ondrop = (e) => {
      e.preventDefault();
      b.classList.remove('drop');
      const from = e.dataTransfer.getData('text/plain');
      reorderTab(from, t.id);
    };
    box.appendChild(b);
  }
}

// ---------------- 哈希爆破 / LSA 解码 ----------------
let CRACK_TARGETS = [];

// 从一行 raw 里抽出可爆破的 {user, hash}。两种后端格式都认：
//   Vol3 windows.hashdump → {User, RID, LMHash, NTHash}
//   Vol2 hashdump         → {Hash: "Administrator:500:aad3b...:31d6cfe0...:::"}
function crackEntries(o) {
  const out = [];
  if (!o) return out;
  const nt = o.NTHash || o.nthash;
  if (nt) {
    out.push({ user: o.User || o.Name || o.Username || '', rid: o.RID, hash: String(nt).toLowerCase() });
    return out;
  }
  const raw = o.Hash || o.hash;
  if (typeof raw === 'string' && raw.indexOf(':') >= 0) {
    const p = raw.split(':');
    if (p.length >= 4 && p[3]) {
      out.push({ user: p[0], rid: p[1], hash: p[3].toLowerCase() });
    }
  }
  return out;
}

function crackPool() {
  if (!/hashdump/i.test(S.plugin || '')) return [];
  return S.rows.reduce((acc, r) => acc.concat(crackEntries(r.raw)), []);
}

function openCrack(targets, title) {
  CRACK_TARGETS = targets || [];
  $('#crack-title').textContent = title || ('爆破 NTLM 哈希（' + CRACK_TARGETS.length + ' 个）');
  $('#crack-targets').innerHTML = CRACK_TARGETS.map((t) =>
    '<div class="t"><span class="u">' + esc(t.user || '(无名)') + '</span>' +
    '<span class="h">' + esc(t.hash || '') + '</span></div>').join('');
  $('#crack-result').innerHTML = '';
  $('#crack-status').textContent = '';
  $('#crack-check-out').textContent = '';
  $('#crack-check-pwd').value = '';
  $('#crack-dlg').showModal();
}

function crackMode() {
  const el = document.querySelector('input[name="crack-mode"]:checked');
  return el ? el.value : 'builtin';
}

function syncCrackMode() {
  const m = crackMode();
  $('#crack-text').hidden = m !== 'text';
  $('#crack-path').hidden = m !== 'file';
}

function crackEngine() {
  const el = document.querySelector('input[name="crack-engine"]:checked');
  return el ? el.value : 'auto';
}

async function runCrack() {
  if (!CRACK_TARGETS.length) return;
  const btn = $('#crack-run');
  const st = $('#crack-status');
  btn.disabled = true;
  st.textContent = '爆破中…';
  try {
    const res = await fetch('/api/crack', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        targets: CRACK_TARGETS,
        mode: crackMode(),
        engine: crackEngine(),
        text: $('#crack-text').value,
        path: $('#crack-path').value.trim(),
      }),
    });
    const j = await res.json();
    if (!res.ok) throw new Error(j.detail || ('HTTP ' + res.status));
    renderCrackResult(j);
    const eng = j.engine === 'hashcat' ? 'hashcat' : '纯 Python';
    const spd = j.speed ? (' · ' + j.speed.toLocaleString() + ' hash/s') : '';
    st.textContent = eng + ' · 试了 ' + (j.tried || 0).toLocaleString() + ' 条' + spd +
      ' · ' + j.elapsed + 's · 命中 ' + (j.cracked || 0) + ' 个' +
      (j.dict_note ? (' · ' + j.dict_note) : '');
  } catch (e) {
    st.textContent = '';
    alert('爆破失败：' + e.message);
  } finally {
    btn.disabled = false;
  }
}

function renderCrackResult(j) {
  const hits = (j.results || []).filter((r) => r.cracked || r.password != null);
  const miss = (j.results || []).filter((r) => !r.cracked && r.hash);
  let html = '';
  if (hits.length) {
    html += hits.map((r) =>
      '<div class="crack-hit"><span class="u">' + esc(r.user || '(无名)') + '</span>' +
      '<span class="p">' + esc(r.password === '' ? '(空密码)' : r.password) + '</span></div>').join('');
  }
  if (miss.length) {
    html += '<div class="crack-miss">没破出来 ' + miss.length + ' 个：' +
      miss.map((r) => esc(r.user || r.hash.slice(0, 8))).join('、') +
      '<br>字典里没有对应明文。<b>NTLM 是不可逆的</b>，只能靠字典或猜；' +
      '可以换更大的字典（rockyou 1400 万条），或用上面的「验证」直接试已知密码。</div>';
  }
  if (!hits.length && !miss.length) {
    html = '<div class="crack-miss">没有可爆破的哈希（全为空或格式不对）。</div>';
  }
  $('#crack-result').innerHTML = html;
}

async function runCheck() {
  const pwd = $('#crack-check-pwd').value;
  const out = $('#crack-check-out');
  if (!CRACK_TARGETS.length) return;
  out.textContent = '…';
  try {
    const res = await fetch('/api/crack/check', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: pwd, hashes: CRACK_TARGETS.map((t) => t.hash) }),
    });
    const j = await res.json();
    if (!res.ok) throw new Error(j.detail || ('HTTP ' + res.status));
    out.innerHTML = j.match
      ? '<span style="color:#7fe3a0">✓ 匹配（NTLM ' + esc(j.ntlm) + '）</span>'
      : '<span style="color:var(--warn)">✗ 不匹配</span> <span style="opacity:.6">NTLM ' + esc(j.ntlm) + '</span>';
  } catch (e) {
    out.textContent = '失败：' + e.message;
  }
}

async function decodeLsa(hexstr, label) {
  try {
    const res = await fetch('/api/lsa/decode', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ hex: hexstr }),
    });
    const j = await res.json();
    if (!res.ok) throw new Error(j.detail || ('HTTP ' + res.status));
    $('#detail-title').textContent = 'LSA 机密解码 — ' + (label || '');
    $('#detail-body').innerHTML = '<div class="crack-body">' +
      '<div class="crack-targets"><div class="t"><span class="u">' + esc(label || '') + '</span>' +
      '<span class="h">' + esc(j.encoding || '') + ' · 总 ' + j.length + ' 字节' +
      (j.declared ? ' · 明文 ' + j.declared : '') + '</span></div></div>' +
      (j.text
        ? '<div class="crack-hit"><span class="u">明文</span><span class="p">' + esc(j.text) + '</span></div>'
        : '<div class="crack-miss">' +
          esc(j.note || '解不出可读文本，可能是二进制机密（句柄、证书、密钥）。') +
          (j.encoding === 'empty' ? '' : '<br>载荷字节：<code>' + esc((j.body_hex || '').slice(0, 200)) + '</code>') +
          '</div>') +
      '</div>';
    $('#detail-copy').onclick = () => navigator.clipboard.writeText(j.text || j.body_hex || '');
    $('#detail').showModal();
  } catch (e) {
    alert('解码失败：' + e.message);
  }
}

// ---------------- lsass 凭据提取 ----------------
let LSASS_POLL = null;

async function openLsass() {
  $('#lsass-title').textContent = 'lsass 凭据提取';
  $('#lsass-result').innerHTML = '';
  $('#lsass-status').textContent = '';
  $('#lsass-img').textContent = '…';
  $('#lsass-pid').textContent = '…';
  $('#lsass-deps').textContent = '…';
  $('#lsass-dlg').showModal();
  try {
    const d = await api('/api/lsass/info');
    $('#lsass-img').textContent = d.image || '（db 模式，没有镜像路径）';
    $('#lsass-pid').textContent = d.lsass_pid ? ('PID ' + d.lsass_pid) : '没在 pslist 里找到';
    const deps = [];
    deps.push(d.memprocfs ? 'MemProcFS ✓' : 'MemProcFS ✗');
    deps.push(d.pypykatz ? 'pypykatz ✓' : 'pypykatz ✗');
    $('#lsass-deps').textContent = deps.join('  ·  ');
    if (!d.memprocfs || !d.pypykatz) {
      $('#lsass-status').textContent = '缺少依赖，无法提取';
      $('#lsass-run').disabled = true;
    } else if (!d.image) {
      $('#lsass-status').textContent = 'db 模式没有镜像路径，无法挂载';
      $('#lsass-run').disabled = false;
    } else {
      $('#lsass-run').disabled = false;
    }
  } catch (e) {
    $('#lsass-deps').textContent = '探测失败：' + e.message;
  }
}

async function runLsass() {
  const btn = $('#lsass-run');
  const st = $('#lsass-status');
  btn.disabled = true;
  $('#lsass-result').innerHTML = '';
  st.textContent = '启动中…';
  try {
    const r = await fetch('/api/lsass/extract', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    const j = await r.json();
    if (!r.ok) throw new Error(j.detail || ('HTTP ' + r.status));
    pollLsass();
  } catch (e) {
    st.textContent = '启动失败：' + e.message;
    btn.disabled = false;
  }
}

function pollLsass() {
  if (LSASS_POLL) clearInterval(LSASS_POLL);
  LSASS_POLL = setInterval(async () => {
    try {
      const d = await api('/api/lsass/status');
      $('#lsass-status').textContent = (d.stage || '') + '  ' + (d.pct || 0) + '%  ·  ' + (d.elapsed || 0) + 's';
      if (!d.running) {
        clearInterval(LSASS_POLL);
        LSASS_POLL = null;
        $('#lsass-run').disabled = false;
        if (d.error) {
          $('#lsass-status').textContent = '失败：' + d.error;
          return;
        }
        renderLsass(d.result || {});
      }
    } catch (e) {
      clearInterval(LSASS_POLL);
      LSASS_POLL = null;
      $('#lsass-run').disabled = false;
      $('#lsass-status').textContent = '轮询失败：' + e.message;
    }
  }, 800);
}

function renderLsass(res) {
  const creds = res.creds || [];
  const plains = creds.filter((c) => c.plain);
  let html = '<div class="crack-row" style="margin-top:6px">' +
    '<span class="crack-lbl">结果</span><span class="crack-mono">' +
    esc(creds.length + ' 个账号 · ' + plains.length + ' 个明文 · dump ' + (res.dump_mb || 0) + ' MB / ' +
        (res.segments || 0) + ' 段 / ' + (res.modules || 0) + ' 模块') + '</span></div>';
  if (!creds.length) {
    html += '<div class="crack-miss">没有解出任何凭据。可能这个系统的 wdigest 没缓存明文（Win8.1+ 默认关闭），' +
      '也可能需要调 pid 或该进程内存不完整。</div>';
    $('#lsass-result').innerHTML = html;
    return;
  }
  html += '<div class="lsass-wrap"><table class="lsass-table"><thead><tr>' +
    '<th>账号</th><th>明文</th><th>NT 哈希</th><th>来源</th></tr></thead><tbody>';
  for (const c of creds) {
    const cls = c.plain ? ' class="has-plain"' : '';
    html += '<tr' + cls + '>' +
      '<td class="who">' + esc(c.who) + '</td>' +
      '<td class="pw">' + esc(c.plain || '—') + '</td>' +
      '<td class="hash">' + esc(c.nt || '—') + '</td>' +
      '<td class="hash">' + esc((c.sources || []).join(',')) + '</td>' +
      '</tr>';
  }
  html += '</tbody></table></div>';
  if (res.dump) {
    html += '<div class="crack-miss" style="margin-top:6px">minidump 已保存在 <code>' + esc(res.dump) +
      '</code>，可以直接丢给 mimikatz：<code>sekurlsa::minidump "该文件"</code></div>';
  }
  $('#lsass-result').innerHTML = html;
  $('#lsass-status').textContent = '完成 · ' + (res.plain_count || 0) + ' 个明文';
}

function showSymbolError(err) {
  const el = $('#banner');
  if (!err) { el.hidden = true; return; }
  const first = (err.split('\n').filter((l) => l.trim()).slice(-2)[0] || '').slice(0, 200);
  el.innerHTML =
    '<span class="x" onclick="document.getElementById(\'banner\').hidden=true">✕</span>' +
    '<b>⚠ 符号表不可用 —— Volatility 3 解析不了这个镜像</b><br>' +
    '微软符号服务器上找不到这个内核版本的 PDB，Vol3 每个插件都会重复扫描并失败，所以已停止后续插件。<br>' +
    '老内核（Windows XP / Server 2003 x86 等）请改用 <b>Volatility 2</b>：' +
    '<code>volatility_2.6_win64_standalone.exe -f &lt;镜像&gt; imageinfo</code> ' +
    '拿 profile 后 <code>--profile=Win2003SP1x86 pslist</code>。<br>' +
    '<span style="opacity:.75">Vol3 原始信息：' + esc(first) + '</span>';
  el.hidden = false;
}

function curTab() { return S.tabs.find((t) => t.id === S.tab); }

function reorderTab(fromId, toId) {
  if (!fromId || fromId === toId) return;
  const ids = S.tabs.map((t) => t.id);
  const from = ids.indexOf(fromId);
  const to = ids.indexOf(toId);
  if (from < 0 || to < 0) return;
  const [moved] = S.tabs.splice(from, 1);
  S.tabs.splice(to, 0, moved);
  S.order = S.tabs.map((t) => t.id);
  try { localStorage.setItem('mf.tabOrder', JSON.stringify(S.order)); } catch (e) { }
  renderTabs();
}

function toggleFocus() {
  S.focus = !S.focus;
  document.body.classList.toggle('focus', S.focus);
  ROW_H = S.focus ? 24 : 30;
  setTimeout(() => renderRows(), 60);
}

// 按保存的顺序排 tab
function applyTabOrder(tabs) {
  if (!S.order || !S.order.length) return tabs;
  const pos = new Map(S.order.map((id, i) => [id, i]));
  return tabs.slice().sort((a, b) => {
    const pa = pos.has(a.id) ? pos.get(a.id) : 999;
    const pb = pos.has(b.id) ? pos.get(b.id) : 999;
    return pa - pb;
  });
}

function selectTab(id, force) {
  if (S.tab === id && !force) return;
  S.tab = id;
  const isFs = id === 'fsview';
  $('#grid-wrap').hidden = isFs;
  $('#fsview').hidden = !isFs;
  if (isFs) { renderTabs(); renderFs(); return; }
  const t = curTab();
  const sel = $('#plugin');
  sel.innerHTML = '<option value="">（全部插件 · ' + (t ? t.rows : 0) + ' 行）</option>';
  if (t && t.plugins && t.plugins.length) {
    for (const p of t.plugins) {
      const o = document.createElement('option');
      o.value = p.plugin;
      o.textContent = p.label + ' · ' + p.plugin + ' (' + p.rows + ')';
      sel.appendChild(o);
    }
  }
  // 默认选中该标签下第一个有数据的插件：列不会因跨插件并集而出现大片空列
  const withRows = (t && t.plugins ? t.plugins : []).filter((p) => p.rows > 0);
  S.plugin = withRows.length ? withRows[0].plugin : '';
  sel.value = S.plugin;
  S.rows = [];
  S.total = 0;
  $('#grid-rows').innerHTML = '';
  $('#grid-spacer').style.height = '0px';
  renderTabs();
  reload(true);
}

async function reload(reset) {
  if (S.virtualMode) return;      // 扫 hive 残留 / 取网络 这类临时视图，别被轮询覆盖
  if (S.loading) { S.pendingReload = { reset }; return; }
  S.loading = true;
  if (reset) {
    S.rows = []; S.page = 0; $('#grid-body').scrollTop = 0;
    const key = [S.tab || '', S.plugin || '', S.filter || '', S.q || ''].join('|');
    if (key !== S.lastKey) { S.checked.clear(); S.lastKey = key; }
  }
  const qs = new URLSearchParams({ size: S.size, page: S.page, sort: S.sort, desc: S.desc ? 'true' : 'false' });
  if (S.tab) qs.set('tab', S.tab);
  if (S.plugin) qs.set('plugin', S.plugin);
  if (S.filter) qs.set('q', S.filter);
  try {
    const d = await api('/api/rows?' + qs.toString());
    S.total = d.total;
    S.rows = reset ? d.rows : S.rows.concat(d.rows);
    S.cols = buildCols(S.rows);
    renderHead();
    renderRows();
    $('#empty').hidden = S.total > 0;
    $('#stat').textContent = S.total.toLocaleString() + ' 行' + (S.filter ? '（已过滤）' : '') +
      ' · 已载入 ' + S.rows.length.toLocaleString() +
      (S.tab === 'files' ? '　｜　行尾 ⬇ = dump 该文件' : '');
  } catch (e) {
    $('#status-left').innerHTML = '<span class="err">' + esc(e.message) + '</span>';
  } finally {
    S.loading = false;
    if (S.pendingReload) {
      const p = S.pendingReload;
      S.pendingReload = null;
      reload(p.reset);
    }
  }
}

function buildCols(rows) {
  const score = new Map();
  for (const r of rows.slice(0, 400)) {
    const o = r.raw || {};
    for (const k of Object.keys(o)) {
      if (k.indexOf('__') === 0 || k === '_depth') continue;
      score.set(k, (score.get(k) || 0) + 1);
    }
  }
  const pref = ['PID', 'ImageFileName', 'Name', 'Process', 'CreateTime', 'LocalAddr', 'ForeignAddr',
    'State', 'Offset(V)', 'Offset(P)', 'Offset', 'Variable', 'Value',
    'Item', 'Decoded', 'Data'];
  // 结果集很小时（lsadump 只有 2 行、cachedump 只有 1 行这类），原来的
  // minHit = max(3, n*0.12) 会把所有列都滤掉 → 表头空、表格也空。
  // 少于 25 行时降到 1，保证至少能出列。
  const nSample = Math.min(rows.length, 400);
  const minHit = nSample < 25 ? 1 : Math.max(3, Math.floor(nSample * 0.12));
  const keys = [...score.keys()].filter((k) => score.get(k) >= minHit || pref.includes(k));
  keys.sort((a, b) => {
    const ia = pref.indexOf(a), ib = pref.indexOf(b);
    if (ia >= 0 || ib >= 0) return (ia < 0 ? 999 : ia) - (ib < 0 ? 999 : ib);
    return score.get(b) - score.get(a);
  });
  return keys.slice(0, 16);
}

function defWidth(c) {
  if (c === 'PID' || c === 'PPID') return 78;
  if (/Time|Created|updated/i.test(c)) return 186;
  if (/Offset|Address|Addr/i.test(c)) return 150;
  if (c === 'Name' || c === 'ImageFileName') return 220;   // 树形缩进后要留出空间
  if (c === 'Variable') return 240;
  if (c === 'Value' || c === 'Args' || c === 'CmdLine' || c === 'Path') return 420;
  return 168;
}
function colWidth(c) {
  const w = S.widths[c];
  return (typeof w === 'number' && w >= 48) ? w : defWidth(c);
}

// 拖拽列宽；双击分隔线按内容自适应
function startResize(ev, c) {
  ev.preventDefault();
  ev.stopPropagation();
  const startX = ev.clientX;
  const startW = colWidth(c);
  const move = (e) => {
    S.widths[c] = Math.max(48, Math.min(1400, startW + (e.clientX - startX)));
    renderHead();
    renderRows();
  };
  const up = () => {
    document.removeEventListener('mousemove', move);
    document.removeEventListener('mouseup', up);
    try { localStorage.setItem('mf.widths', JSON.stringify(S.widths)); } catch (err) { }
  };
  document.addEventListener('mousemove', move);
  document.addEventListener('mouseup', up);
}

function autoFit(c) {
  let maxLen = String(c).length;
  for (const r of S.rows.slice(0, 300)) {
    const v = num((r.raw || {})[c]);
    if (v.length > maxLen) maxLen = v.length;
  }
  S.widths[c] = Math.max(56, Math.min(900, Math.round(maxLen * 7.2) + 26));
  try { localStorage.setItem('mf.widths', JSON.stringify(S.widths)); } catch (e) { }
  renderHead();
  renderRows();
}

function renderHead() {
  const head = $('#grid-head');
  head.innerHTML = '';
  if (hasDumpables()) {
    const h = document.createElement('div');
    h.className = 'cell chk head';
    h.innerHTML = '<span title="用右侧「全选」按钮批量勾选">☐</span>';
    head.appendChild(h);
  }
  for (const c of S.cols) {
    const d = document.createElement('div');
    d.className = 'cell sortable';
    d.style.width = colWidth(c) + 'px';
    d.style.flex = '0 0 ' + colWidth(c) + 'px';
    const firstFor = S.cols.find((x) => colKey(x) === colKey(c)) === c;
    d.textContent = c + ((S.sort === colKey(c) && firstFor) ? (S.desc ? ' ↓' : ' ↑') : '');
    d.onclick = (e) => {
      if (e.target && e.target.classList && e.target.classList.contains('rz')) return;
      const k = colKey(c);
      S.desc = (S.sort === k) ? !S.desc : false;
      S.sort = k;
      reload(true);
    };
    const rz = document.createElement('span');
    rz.className = 'rz';
    rz.title = '拖动调整列宽 · 双击自适应';
    rz.addEventListener('mousedown', (e) => startResize(e, c));
    rz.addEventListener('dblclick', (e) => { e.stopPropagation(); autoFit(c); });
    d.appendChild(rz);
    head.appendChild(d);
  }
}

function colKey(c) {
  if (c === 'PID') return 'pid';
  if (c === 'ImageFileName' || c === 'Name') return 'name';
  if (/Time|Created/i.test(c)) return 't';
  return 'id';
}

function renderRows() {
  const body = $('#grid-body');
  const spacer = $('#grid-spacer');
  const layer = $('#grid-rows');
  spacer.style.height = (S.total * ROW_H) + 'px';
  const start = Math.max(0, Math.floor(body.scrollTop / ROW_H) - 6);
  const visible = Math.ceil(body.clientHeight / ROW_H) + 12;
  const end = Math.min(S.rows.length, start + visible);
  layer.style.transform = 'translateY(' + (start * ROW_H) + 'px)';
  const kw = S.filter || '';
  const out = [];
  for (let i = start; i < end; i++) {
    const r = S.rows[i];
    const o = r.raw || {};
    let cells = '';
    for (const c of S.cols) {
      let v = num(o[c]);
      const isTree = ((c === 'ImageFileName' || c === 'Name') && o._depth > 0);
      const cls = 'cell' + (c === 'PID' ? ' num' : '') + (isTree ? ' tree' : '') +
        (/Offset|Addr/i.test(c) ? ' dim' : '');
      let inner = esc(clip(v, 220));
      if (isTree) {
        inner = '&nbsp;&nbsp;&nbsp;'.repeat(Math.max(0, o._depth - 1)) +
                (o._depth > 1 ? '├─ ' : '') + inner;
      }
      if (kw) inner = hl(inner, kw);
      cells += '<div class="' + cls + '" style="width:' + colWidth(c) + 'px;flex:0 0 ' + colWidth(c) + 'px">' + inner + '</div>';
    }
    const dt = dumpTarget(r);
    const chk = hasDumpables()
      ? '<div class="cell chk">' + (dt
          ? '<input type="checkbox" class="row-check" data-id="' + r.id + '"' +
            (S.checked.has(r.id) ? ' checked' : '') + '>'
          : '') + '</div>'
      : '';
    out.push('<div class="row" data-id="' + r.id + '">' + chk + cells +
      (dt ? '<button class="row-dump" data-q="' + esc(dt.q) + '" data-label="' + esc(dt.label || '') +
            '" title="dump 这个对象的内容">⬇</button>' : '') + '</div>');
  }
  layer.innerHTML = out.join('');
  updateDumpBar();
  updateCrackBar();
  const nodes = layer.querySelectorAll('.row');
  for (const el of nodes) {
    el.onclick = () => showDetail(Number(el.dataset.id));
    const ck = el.querySelector('.row-check');
    if (ck) {
      ck.onclick = (ev) => ev.stopPropagation();
      ck.onchange = () => {
        const id = Number(ck.dataset.id);
        if (ck.checked) S.checked.add(id); else S.checked.delete(id);
        updateDumpBar();
      };
    }
    const db = el.querySelector('.row-dump');
    if (db) {
      db.onclick = (ev) => {
        ev.stopPropagation();
        doDump({ q: db.dataset.q, label: db.dataset.label }, db);
      };
    }
  }
  if (end >= S.rows.length && S.rows.length < S.total && !S.loading) {
    S.page += 1;
    reload(false);
  }
}

$('#grid-body').addEventListener('scroll', () => { if (S.rows.length) renderRows(); }, { passive: true });
window.addEventListener('resize', () => { if (S.rows.length) renderRows(); });

// ---------------- 单对象 dump ----------------
function dumpTarget(r) {
  const raw = r.raw || {};
  const plugin = r.plugin || '';
  if (S.backend === 'vol2') {
    // Vol2 的 dumpfiles 用 -Q 物理地址，filescan 的 Offset(P) 正好就是
    if (plugin === 'filescan') {
      const off = raw['Offset(P)'];
      if (off == null) return null;
      const n = Number(off);
      return { q: 'physaddr=0x' + (Number.isFinite(n) ? n.toString(16) : String(off)),
               label: raw.Name || '' };
    }
    return null;
  }
  if (plugin === 'windows.filescan') {
    const off = raw.Offset;
    if (off == null) return null;
    const n = Number(off);
    return { q: 'physaddr=0x' + (Number.isFinite(n) ? n.toString(16) : String(off)), label: raw.Name || '' };
  }
  if (plugin === 'windows.malfind') {
    const pid = raw.PID;
    const va = raw['Start VPN'];
    if (pid == null || va == null) return null;
    const n = Number(va);
    return {
      q: 'pid=' + pid + '&virtaddr=0x' + (Number.isFinite(n) ? n.toString(16) : String(va)),
      label: (raw.Process || '') + ' (pid ' + pid + ')',
    };
  }
  return null;
}

async function doDump(t, btn) {
  const old = btn ? btn.textContent : '';
  if (btn) { btn.disabled = true; btn.textContent = '…'; }
  try {
    const res = await fetch('/api/dumpfile?' + t.q + '&label=' + encodeURIComponent(t.label || ''), { method: 'POST' });
    const j = await res.json();
    if (!res.ok) throw new Error(j.detail || ('HTTP ' + res.status));
    showDumpResult(j);
  } catch (e) {
    alert('dump 失败：' + e.message);
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = old || '⬇'; }
  }
}

function dumpableRows() {
  return S.rows.filter((r) => dumpTarget(r));
}

function hasDumpables() {
  return dumpableRows().length > 0;
}

function updateCrackBar() {
  const btn = $('#btn-crack-all');
  if (!btn) return;
  const pool = crackPool();
  btn.hidden = pool.length === 0;
  if (pool.length) btn.textContent = '爆破全部 (' + pool.length + ')';
}

function updateDumpBar() {
  const btn = $('#btn-dump-page');
  const allBtn = $('#btn-check-all');
  if (!btn || !allBtn) return;
  const pool = dumpableRows();
  const show = pool.length > 0;
  allBtn.hidden = !show;
  btn.hidden = !show;
  const n = S.checked.size;
  btn.disabled = n === 0;
  btn.textContent = n ? '开始 dump (' + n + ')' : '开始 dump';
  const allChecked = pool.length > 0 && pool.every((r) => S.checked.has(r.id));
  allBtn.textContent = allChecked ? '取消全选' : '全选';
}

async function fetchAllRows() {
  const qs = new URLSearchParams({ size: 2000, page: 0, sort: S.sort, desc: S.desc ? 'true' : 'false' });
  if (S.tab) qs.set('tab', S.tab);
  if (S.plugin) qs.set('plugin', S.plugin);
  if (S.filter) qs.set('q', S.filter);
  const first = await api('/api/rows?' + qs.toString());
  let rows = first.rows;
  let page = 1;
  while (rows.length < first.total && page < 30) {
    qs.set('page', String(page));
    const d = await api('/api/rows?' + qs.toString());
    if (!d.rows.length) break;
    rows = rows.concat(d.rows);
    page += 1;
  }
  return { rows, total: first.total };
}

async function toggleAllChecked() {
  const allBtn = $('#btn-check-all');
  const pool = dumpableRows();
  const allChecked = pool.length > 0 && pool.every((r) => S.checked.has(r.id));
  if (allChecked && S.rows.length >= S.total) {
    for (const r of pool) S.checked.delete(r.id);
    renderRows();
    updateDumpBar();
    return;
  }
  // 还没加载完就先全部拉进来，否则「全选」只勾得到第一页
  if (S.rows.length < S.total) {
    const old = allBtn.textContent;
    allBtn.disabled = true;
    allBtn.textContent = '加载中…';
    try {
      const d = await fetchAllRows();
      S.rows = d.rows;
      S.total = d.total;
      S.cols = buildCols(S.rows);
      renderHead();
      renderRows();
    } catch (e) {
      alert('加载全部行失败：' + e.message);
      allBtn.textContent = old;
      allBtn.disabled = false;
      return;
    } finally {
      allBtn.disabled = false;
    }
  }
  for (const r of dumpableRows()) S.checked.add(r.id);
  renderRows();
  updateDumpBar();
  updateCrackBar();
}

async function doBatchDump() {
  const seen = new Set();
  const addrs = [];
  for (const r of S.rows) {
    if (!S.checked.has(r.id)) continue;
    const t = dumpTarget(r);
    if (!t) continue;
    const m = /physaddr=(0x[0-9a-f]+)/i.exec(t.q);
    if (!m || seen.has(m[1])) continue;
    seen.add(m[1]);
    addrs.push(m[1]);
  }
  if (!addrs.length) { alert('还没有勾选任何可 dump 的对象'); return; }
  const btn = $('#btn-dump-page');
  const old = btn.textContent;
  btn.disabled = true;
  const BATCH = 200;
  const files = [];
  try {
    for (let i = 0; i < addrs.length; i += BATCH) {
      const chunk = addrs.slice(i, i + BATCH);
      btn.textContent = 'dump 中… ' + (i + chunk.length) + '/' + addrs.length;
      const res = await fetch('/api/dumpfile?physaddrs=' + encodeURIComponent(chunk.join(',')) +
                              '&label=' + encodeURIComponent('批量 ' + addrs.length + ' 个对象'),
                              { method: 'POST' });
      const j = await res.json();
      if (!res.ok) throw new Error(j.detail || ('HTTP ' + res.status));
      files.push(...(j.files || []));
    }
    showDumpResult({
      ok: files.length > 0,
      count: files.length,
      files,
      target: '批量 ' + addrs.length + ' 个对象',
      log: '共提交 ' + addrs.length + ' 个物理地址，分 ' + Math.ceil(addrs.length / BATCH) + ' 批',
    });
  } catch (e) {
    alert('批量 dump 失败：' + e.message);
  } finally {
    btn.disabled = false;
    btn.textContent = old;
  }
}

function showDumpResult(j) {
  $('#detail-title').textContent = (j.ok ? 'dump 出 ' + j.count + ' 个文件' : '没有 dump 出内容') +
    (j.target ? ' — ' + j.target : '');
  const items = (j.files || []).map((f) =>
    '<div class="dump-item"><span class="k">' + (f.kind === 'image' ? '映像段' : '数据段') + '</span>' +
    '<a href="/api/dump/download?rel=' + encodeURIComponent(f.rel) + '">' + esc(f.label || f.name) + '</a>' +
    '<span class="s">' + fmtSize(f.size) + '</span></div>');
  const hint = j.ok ? '' :
    '<p class="hint">这个对象的页面已经不在内存里（被换出或已释放），Volatility 取不到内容。<br>' +
    '换一个进程正在用的文件（DLL / exe / 文本）再试，成功率更高。' +
    (S.backend === 'vol2'
      ? '<br>Vol2 后端实测：30 个文件对象里 12 个能 dump 出来（约 40%）。'
      : '') + '</p>';
  $('#detail-body').innerHTML = hint +
    (items.length ? '<div class="dump-list">' + items.join('') + '</div>' : '') +
    '<pre class="dump-log">' + esc((j.log || '').trim().slice(-700) || '(Volatility 无输出)') + '</pre>';
  $('#detail-copy').onclick = () => navigator.clipboard.writeText(JSON.stringify(j, null, 2));
  $('#detail').showModal();
}

async function showDetail(id) {
  try {
    const o = await api('/api/row/' + id);
    $('#detail-title').textContent = '记录 #' + id;
    $('#detail-body').textContent = JSON.stringify(o, null, 2);
    const r = S.rows.find((x) => x.id === id);
    const plugin = (r && r.plugin) || '';
    let extra = '';
    if (/hashdump/i.test(plugin) && crackEntries(o).length) {
      extra = '<button class="ghost" id="detail-crack">爆破这个哈希</button>';
    } else if (/lsadump/i.test(plugin) && (o.Hex || o.Secret)) {
      extra = '<button class="ghost" id="detail-decode">解码这个机密</button>';
    }
    if (extra) {
      const head = document.querySelector('#detail .detail-head > div');
      const old = document.getElementById('detail-extra');
      if (old) old.remove();
      const wrap = document.createElement('span');
      wrap.id = 'detail-extra';
      wrap.innerHTML = extra;
      head.insertBefore(wrap, head.firstChild);
      const _ce = crackEntries(o);
  if (_ce.length) {
        $('#detail-crack').onclick = () => {
          $('#detail').close();
          openCrack(_ce);
        };
      } else {
        $('#detail-decode').onclick = () => {
          $('#detail').close();
          decodeLsa(o.Hex || o.Secret, o.Key || '');
        };
      }
    } else {
      const old = document.getElementById('detail-extra');
      if (old) old.remove();
    }
    $('#detail').showModal();
    $('#detail-copy').onclick = () => navigator.clipboard.writeText(JSON.stringify(o, null, 2));
  } catch (e) { alert('读取失败：' + e.message); }
}
$('#detail-close').onclick = () => $('#detail').close();
$('#btn-dump-page').onclick = doBatchDump;
$('#btn-check-all').onclick = toggleAllChecked;
function openCodec(prefill) {
  const dlg = $('#codec-dlg');
  if (prefill != null) $('#codec-in').value = prefill;
  $('#codec-out').value = '';
  $('#codec-status').textContent = '';
  if (!dlg.open) dlg.showModal();
}

function codecMode() {
  const el = document.querySelector('input[name="codec-mode"]:checked');
  return el ? el.value : 'decode';
}

async function runCodec() {
  const st = $('#codec-status');
  const text = $('#codec-in').value;
  if (!text) { st.textContent = '没有输入'; return; }
  st.textContent = '转换中…';
  try {
    const res = await fetch('/api/codec', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text, algo: $('#codec-algo').value, mode: codecMode() }),
    });
    const j = await res.json();
    if (!j.ok) throw new Error(j.error || '转换失败');
    $('#codec-out').value = j.text != null ? j.text : '';
    st.textContent = j.bytes != null ? (j.bytes + ' 字节') : '';
    $('#codec-note').textContent = j.bytes != null ? ('原始 ' + j.bytes + ' 字节') : '';
  } catch (e) {
    st.textContent = '';
    $('#codec-out').value = '';
    alert('转换失败：' + e.message);
  }
}

$('#crack-close').onclick = () => $('#crack-dlg').close();
function enterVirtual(pluginName) {
  S.virtualMode = true;
  S.plugin = pluginName;
}

function leaveVirtual() {
  S.virtualMode = false;
}

async function runHiveScanRaw() {
  const st = $('#status-left');
  st.innerHTML = '<span class="dim">正在扫 regf 签名…</span>';
  try {
    const d = await api('/api/hivescan_raw');
    leaveVirtual();
    selectTab('registry', true);
    await new Promise((r) => setTimeout(r, 500));
    enterVirtual('hivescan_raw');
    S.tab = 'registry';
    S.rows = (d.rows || []).map((r, i) => ({ id: -(i + 1), tab: 'registry', plugin: 'hivescan_raw', raw: r }));
    S.total = S.rows.length;
    S.cols = buildCols(S.rows);
    renderHead();
    renderRows();
    $('#empty').hidden = S.rows.length > 0;
    $('#stat').textContent = 'regf 扫描：' + d.total + ' 个命中 / ' + d.valid + ' 个有效 hive · ' +
      d.elapsed + 's · ' + d.image_mb + ' MB';
    const sel = $('#plugin');
    if (sel) sel.value = '';
  } catch (e) {
    st.innerHTML = '<span class="err">扫描失败：' + esc(e.message) + '</span>';
  }
}

async function runNetstat() {
  const st = $('#status-left');
  st.innerHTML = '<span class="dim">正在取网络连接…</span>';
  try {
    const d = await api('/api/netstat');
    leaveVirtual();
    selectTab('network', true);
    await new Promise((r) => setTimeout(r, 500));
    enterVirtual('netstat');
    S.tab = 'network';
    S.rows = (d.rows || []).map((r, i) => ({ id: -(i + 1), tab: 'network', plugin: 'netstat', raw: r }));
    S.total = S.rows.length;
    S.cols = buildCols(S.rows);
    renderHead();
    renderRows();
    $('#empty').hidden = S.rows.length > 0;
    $('#stat').textContent = d.total
      ? ('网络连接 ' + d.total + ' 行 · 来源 ' + d.source)
      : (d.note || '没有拿到连接');
    const sel = $('#plugin');
    if (sel) sel.value = '';
  } catch (e) {
    st.innerHTML = '<span class="err">取网络失败：' + esc(e.message) + '</span>';
  }
}

$('#btn-hivescan-raw').onclick = runHiveScanRaw;
$('#btn-netstat').onclick = runNetstat;
$('#btn-codec').onclick = () => {
  // 表格里选中/当前行有内容就带过来，省得复制粘贴
  const cur = S.rows[0];
  let pre = '';
  if (cur && cur.raw) {
    const o = cur.raw;
    pre = String(o.Data || o.Hash || o.Value || o.Data1 || '');
  }
  openCodec(pre && pre.length <= 4096 ? pre : null);
};
$('#codec-close').onclick = () => $('#codec-dlg').close();
$('#codec-run').onclick = runCodec;
$('#codec-copy').onclick = async () => {
  const v = $('#codec-out').value;
  if (!v) return;
  try { await navigator.clipboard.writeText(v); $('#codec-status').textContent = '已复制'; }
  catch { $('#codec-status').textContent = '复制失败，手动选吧'; }
};
for (const el of document.querySelectorAll('input[name="codec-mode"]')) {
  el.addEventListener('change', () => { if ($('#codec-in').value) runCodec(); });
}
$('#codec-algo').addEventListener('change', () => { if ($('#codec-in').value) runCodec(); });
$('#lsass-close').onclick = () => { if (LSASS_POLL) { clearInterval(LSASS_POLL); LSASS_POLL = null; } $('#lsass-dlg').close(); };
$('#btn-lsass').onclick = openLsass;
$('#lsass-run').onclick = runLsass;
$('#btn-crack-all').onclick = () => {
  const pool = crackPool();
  if (pool.length) openCrack(pool, '爆破全部 ' + pool.length + ' 个哈希');
};
$('#crack-run').onclick = runCrack;
$('#crack-check-run').onclick = runCheck;
$('#crack-check-pwd').addEventListener('keydown', (e) => { if (e.key === 'Enter') runCheck(); });
for (const el of document.querySelectorAll('input[name="crack-mode"]')) {
  el.addEventListener('change', syncCrackMode);
}

$('#q').addEventListener('keydown', async (ev) => {
  if (ev.key !== 'Enter') return;
  const q = $('#q').value.trim();
  if (!q) return;
  S.q = q;
  $('#status-left').textContent = '搜索中：' + q;
  try {
    const d = await api('/api/search?q=' + encodeURIComponent(q) + '&limit=500');
    renderHits(q, d);
    $('#status-left').innerHTML = '命中 <span class="ok">' + d.count + '</span> 条 · 引擎 ' + d.engine;
  } catch (e) {
    $('#status-left').innerHTML = '<span class="err">' + esc(e.message) + '</span>';
  }
});

function renderHits(q, d) {
  const body = $('#drawer-body');
  $('#drawer-title').textContent = '搜索「' + q + '」· ' + d.count + ' 条';
  $('#drawer').hidden = false;
  if (!d.count) {
    body.innerHTML = '<p style="color:var(--dim)">结构化结果里没有命中。点右上角「深挖镜像」直接扫描原始字节（包含未解析内存）。</p>';
    return;
  }
  const byTab = new Map();
  for (const r of d.rows) {
    if (!byTab.has(r.tab)) byTab.set(r.tab, []);
    byTab.get(r.tab).push(r);
  }
  const out = [];
  for (const [tab, rows] of byTab) {
    out.push('<div class="group-title">' + esc(tab) + ' · ' + rows.length + '</div>');
    for (const r of rows) {
      const o = r.raw || {};
      const text = Object.keys(o).filter((k) => k.indexOf('__') !== 0)
        .map((k) => k + '=' + num(o[k])).join('  ');
      out.push('<div class="hit" data-id="' + r.id + '" data-tab="' + esc(r.tab) + '">' +
        '<div class="where">' + esc(r.plugin) + (r.pid ? ' · pid ' + r.pid : '') + '</div>' +
        '<div class="txt">' + hl(esc(clip(text, 420)), q) + '</div>' +
        '<div class="which">' + esc(r.name || '') + ' ' + esc(r.t || '') + '</div></div>');
    }
  }
  body.innerHTML = out.join('');
  const hits = body.querySelectorAll('.hit');
  for (const el of hits) el.onclick = () => showDetail(Number(el.dataset.id));
}
$('#drawer-close').onclick = () => { $('#drawer').hidden = true; };

$('#btn-deep').onclick = async () => {
  const q = ($('#q').value || S.filter || '').trim();
  if (!q) { alert('先在上方搜索框输入关键字'); return; }
  if (!confirm('直接扫描整个镜像文件（关键字：' + q + '），2GB 约 10-30 秒。开始？')) return;
  try {
    await api('/api/deepsearch?q=' + encodeURIComponent(q) + '&max_hits=800', { method: 'POST' });
    $('#status-left').textContent = '深挖扫描已启动：' + q;
  } catch (e) { alert('启动失败：' + e.message); }
};

async function poll() {
  let d;
  try { d = await api('/api/jobs'); } catch (e) { return; }
  if (d.symbol_error !== undefined) showSymbolError(d.symbol_error);
  const meta = await api('/api/meta').catch(() => null);
  if (meta) $('#chip-rows').textContent = (meta.rows_total || 0).toLocaleString() + ' 行';

  const running = (d.running || []).filter((x) => x !== 'deepsearch');
  const errs = d.errors || [];
  const parts = [];
  if (running.length) parts.push('<span class="ok">解析中</span> ' + running.map(esc).join(', '));
  else if (d.done_count) parts.push('<span class="ok">解析完成</span> ' + d.done_count + '/' + d.total_plugins);
  else parts.push('空闲');
  if (errs.length) parts.push('<span class="err">失败 ' + errs.length + '</span>');
  if (d.pending && d.pending.length && !d.symbol_error) parts.push('待跑 ' + d.pending.length);
  const deep = (d.jobs || []).find((j) => j.plugin === 'deepsearch');
  if (deep && deep.status === 'running') parts.push('<span style="color:var(--warn)">深挖 ' + Math.round(deep.pct) + '%</span>');
  if (deep && deep.status === 'done' && deep.rows) parts.push('<span class="ok">深挖命中 ' + deep.rows + '</span>');
  $('#status-left').innerHTML = parts.join(' · ');
  $('#status-right').textContent = '行总数 ' + (d.rows_total || 0).toLocaleString();

  const changed = await api('/api/tabs').catch(() => null);
  if (changed) {
    const prev = {};
    for (const t of S.tabs) prev[t.id] = t.rows;
    const dr = await api('/api/rows?tab=deepsearch&size=1').catch(() => null);
    if (dr && dr.total > 0 && !changed.find((t) => t.id === 'deepsearch')) {
      changed.push({ id: 'deepsearch', title: '深挖结果', desc: '原始镜像字节扫描命中', rows: dr.total, plugins: [] });
    }
    const hasNew = changed.some((t) => (prev[t.id] || 0) !== (t.rows || 0));
    S.tabs = applyTabOrder(changed);
    renderTabs();
    if (hasNew && $('#grid-body').scrollTop < 40) {
      const t = curTab();
      const now = t ? ((changed.find((x) => x.id === t.id) || {}).rows || 0) : 0;
      if (now !== (S.total || 0) && !S.loading) reload(true);
    }
  }
}

$('#plugin').onchange = (e) => { leaveVirtual(); S.plugin = e.target.value; reload(true); };

let ft = null;
$('#filter').oninput = (e) => {
  clearTimeout(ft);
  const v = e.target.value.trim();
  ft = setTimeout(() => { S.filter = v; reload(true); }, 420);
};

$('#btn-export').onclick = () => {
  if (!S.plugin) { alert('先在「插件」里选一个具体插件再导出'); return; }
  location.href = '/api/export?plugin=' + encodeURIComponent(S.plugin);
};

$('#btn-reparse').onclick = async () => {
  if (!S.plugin) { alert('先选插件'); return; }
  try {
    await api('/api/plugin/' + encodeURIComponent(S.plugin) + '/run', { method: 'POST' });
    $('#status-left').textContent = '已提交重跑：' + S.plugin;
  } catch (e) { alert('失败：' + e.message); }
};


// ---------------- MemProcFS 文件浏览 ----------------
const FS = { mounted: false, drive: null, path: '', loading: false, available: null };

function fsHint(html) { $('#fs-list').innerHTML = '<div class="fs-hint">' + html + '</div>'; }

async function renderFs() {
  let st;
  try { st = await api('/api/mount/status'); } catch (e) { fsHint('读取挂载状态失败：' + esc(e.message)); return; }
  FS.available = !!st.available;
  FS.mounted = !!st.mounted;
  FS.drive = st.drive || null;
  $('#fs-mount').disabled = !FS.available || FS.mounted;
  $('#fs-stop').disabled = !FS.mounted;
  $('#fs-crumb').textContent = FS.mounted ? (FS.drive + '\\' + (FS.path ? FS.path : '')) : '（未挂载）';
  if (!FS.available) {
    fsHint('没找到 <code>MemProcFS.exe</code>。<br>设环境变量 <code>MEMFORGE_MEMPROCFS</code> 指向它，或放到 D:\\tools\\MemProcFS\\ 下。');
    return;
  }
  if (!FS.mounted) {
    fsHint('把镜像挂成盘符后就能像资源管理器一样翻文件（<code>M:\\pid\\&lt;PID&gt;\\win-cmdline.txt</code>、<code>M:\\sys\\proc\\proc.txt</code> 等）。<br><br>点左上角「挂载 MemProcFS」，2GB 镜像通常 20-60 秒。');
    return;
  }
  await fsList(FS.path);
}

async function fsList(path) {
  if (FS.loading) return;
  FS.loading = true;
  fsHint('加载中…');
  try {
    const d = await api('/api/mount/list?path=' + encodeURIComponent(path || ''));
    if (!d.ok) { fsHint(esc(d.error || '列目录失败')); return; }
    FS.path = d.path || '';
    $('#fs-crumb').textContent = d.drive + '\\' + FS.path;
    const rows = [];
    if (FS.path) {
      const up = FS.path.split('\\').slice(0, -1).join('\\');
      rows.push('<div class="fs-item" data-dir="1" data-path="' + esc(up) + '"><span class="ico">↑</span><span class="nm">..</span><span class="sz"></span></div>');
    }
    for (const e of d.entries) {
      rows.push('<div class="fs-item" data-dir="' + (e.dir ? 1 : 0) + '" data-path="' + esc(FS.path ? FS.path + '\\' + e.name : e.name) + '">' +
        '<span class="ico">' + (e.dir ? '▸' : '·') + '</span>' +
        '<span class="nm">' + esc(e.name) + '</span>' +
        '<span class="sz">' + (e.dir ? '' : fmtSize(e.size)) + '</span></div>');
    }
    $('#fs-list').innerHTML = rows.join('') || '<div class="fs-hint">（空目录）</div>';
    for (const el of $('#fs-list').querySelectorAll('.fs-item')) {
      el.onclick = () => {
        const p = el.dataset.path;
        if (el.dataset.dir === '1') fsList(p);
        else fsOpen(p);
      };
    }
  } catch (e) {
    fsHint('列目录失败：' + esc(e.message));
  } finally {
    FS.loading = false;
  }
}

function fmtSize(n) {
  if (!n) return '0';
  if (n < 1024) return n + ' B';
  if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
  return (n / 1048576).toFixed(1) + ' MB';
}

async function fsOpen(path) {
  try {
    const r = await fetch('/api/mount/read?path=' + encodeURIComponent(path) + '&max_bytes=262144');
    const ct = r.headers.get('content-type') || '';
    if (!r.ok) { alert('读取失败：' + (await r.text()).slice(0, 200)); return; }
    if (ct.indexOf('json') >= 0) {
      const d = await r.json();
      $('#detail-title').textContent = d.name + '（' + fmtSize(d.size) + (d.truncated ? '，已截断' : '') + '）';
      $('#detail-body').textContent = d.text;
      $('#detail').showModal();
      $('#detail-copy').onclick = () => navigator.clipboard.writeText(d.text);
    } else {
      const b = await r.blob();
      const a = document.createElement('a');
      a.href = URL.createObjectURL(b);
      a.download = path.split('\\').pop();
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 8000);
    }
  } catch (e) { alert('读取失败：' + e.message); }
}

$('#fs-mount').onclick = async () => {
  $('#fs-mount').disabled = true;
  fsHint('正在挂载，2GB 镜像通常 20-60 秒，请稍候…');
  try {
    const r = await api('/api/mount', { method: 'POST' });
    if (!r.ok) { fsHint('挂载失败：' + esc(r.error || '') + '<br><br>' + esc(r.log_tail || '')); return; }
    FS.mounted = true; FS.drive = r.drive; FS.path = '';
    await renderFs();
  } catch (e) { fsHint('挂载失败：' + esc(e.message)); }
  finally { $('#fs-mount').disabled = false; }
};

$('#fs-stop').onclick = async () => {
  try { await api('/api/mount/stop', { method: 'POST' }); } catch (e) { }
  FS.mounted = false; FS.path = '';
  await renderFs();
};

$('#fs-go').onclick = () => fsList($('#fs-path').value.trim());
$('#fs-path').addEventListener('keydown', (e) => { if (e.key === 'Enter') fsList($('#fs-path').value.trim()); });

boot();