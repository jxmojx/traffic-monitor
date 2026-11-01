/* 进程流量监控 — 前端逻辑（无第三方依赖，图表手写 SVG） */
(function () {
  'use strict';

  // 配置从 <body data-*> 读取：模板里不再有内联 <script>，
  // 这样响应头可以下严格的 CSP script-src 'self'（禁内联脚本）。
  var BODY = document.body || {};
  var DATA = BODY.dataset || {};
  var CFG = { pollSeconds: DATA.pollSeconds, version: DATA.version };
  var POLL = Math.max(1, Number(CFG.pollSeconds) || 3);
  var HISTORY_POINTS = 60;

  var state = {
    tab: 'realtime',
    date: null,
    dates: [],
    realtime: { in: [], out: [], labels: [] },
    rules: [],
    timer: null,
    healthTimer: null,
    drill: null,
    lastRealtime: null
  };

  /* ------------------------------------------------------------------ 基础 */
  function $(id) { return document.getElementById(id); }

  function esc(text) {
    return String(text == null ? '' : text)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function fmtBytes(value) {
    var n = Number(value) || 0;
    var units = ['B', 'KB', 'MB', 'GB', 'TB'];
    var i = 0;
    while (Math.abs(n) >= 1024 && i < units.length - 1) { n /= 1024; i++; }
    var digits = i === 0 ? 0 : (n >= 100 ? 0 : (n >= 10 ? 1 : 2));
    return n.toFixed(digits) + ' ' + units[i];
  }

  function fmtRate(value) { return fmtBytes(value) + '/s'; }

  function fmtCount(value) {
    var n = Number(value) || 0;
    return n >= 10000 ? (n / 10000).toFixed(1) + ' 万' : String(n);
  }

  var toastTimer = null;
  function toast(message, isError) {
    var node = $('toast');
    node.textContent = message;
    node.className = 'toast show' + (isError ? ' error' : '');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { node.className = 'toast'; }, 3200);
  }

  function setStatus(kind, text) {
    var pill = $('statusPill');
    pill.className = 'pill ' + kind;
    pill.innerHTML = '<span class="dot"></span>' + esc(text);
  }

  function showBanner(message) {
    var banner = $('banner');
    if (!message) { banner.className = 'banner'; banner.textContent = ''; return; }
    banner.textContent = message;
    banner.className = 'banner show';
  }

  function api(path, options) {
    options = options || {};
    var init = { method: options.method || 'GET', headers: {} };
    if (options.body) {
      init.headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(options.body);
    }
    return fetch(path, init).then(function (resp) {
      return resp.json().catch(function () { return { ok: false, error: '响应不是合法 JSON' }; })
        .then(function (payload) {
          if (!payload.ok) {
            var err = new Error(payload.error || ('HTTP ' + resp.status));
            err.status = resp.status;
            throw err;
          }
          return payload.data;
        });
    });
  }

  function onApiError(err) {
    if (err && err.status === 503) {
      setStatus('bad', '采集服务未连接');
      showBanner('未检测到采集服务（collector/main.py）。请先以管理员身份启动采集端，本页面会自动重连。');
    } else if (err && err.status === 502) {
      showBanner('采集服务异常：' + err.message);
    } else {
      toast(err && err.message ? err.message : '请求失败', true);
    }
  }

  /* ------------------------------------------------------------------ 图表 */
  function svgEl(tag, attrs) {
    var node = document.createElementNS('http://www.w3.org/2000/svg', tag);
    Object.keys(attrs || {}).forEach(function (key) { node.setAttribute(key, attrs[key]); });
    return node;
  }

  function niceMax(value) {
    if (!value || value <= 0) { return 1024; }
    var exp = Math.pow(10, Math.floor(Math.log10(value)));
    var scaled = value / exp;
    var step = scaled <= 1 ? 1 : (scaled <= 2 ? 2 : (scaled <= 5 ? 5 : 10));
    return step * exp;
  }

  /**
   * 折线图：series = [{name, color, values:[Number]}], labels = [String]
   * opts.rate=false 时 Y 轴按"字节总量"标注（历史/逐小时是区间累计量，不是速率）
   */
  function lineChart(host, series, labels, opts) {
    var rate = !(opts && opts.rate === false);
    host.innerHTML = '';
    var width = Math.max(host.clientWidth || 640, 320);
    var height = 220;
    var pad = { top: 12, right: 14, bottom: 24, left: 62 };
    var innerW = width - pad.left - pad.right;
    var innerH = height - pad.top - pad.bottom;
    var maxValue = 0;
    series.forEach(function (item) {
      item.values.forEach(function (v) { if (v > maxValue) { maxValue = v; } });
    });
    var top = niceMax(maxValue);
    var count = (series[0] && series[0].values.length) || 0;
    var svg = svgEl('svg', { viewBox: '0 0 ' + width + ' ' + height, height: height });

    for (var t = 0; t <= 4; t++) {
      var y = pad.top + innerH - (innerH * t / 4);
      svg.appendChild(svgEl('line', {
        x1: pad.left, x2: width - pad.right, y1: y, y2: y,
        class: t === 0 ? 'axis' : 'grid-line'
      }));
      var label = svgEl('text', { x: pad.left - 8, y: y + 3, 'text-anchor': 'end' });
      label.textContent = fmtBytes(top * t / 4) + (rate ? '/s' : '');
      svg.appendChild(label);
    }

    function xAt(index) {
      if (count <= 1) { return pad.left; }
      return pad.left + innerW * index / (count - 1);
    }

    var tickStep = Math.max(1, Math.floor(count / 6));
    for (var i = 0; i < count; i += tickStep) {
      var text = svgEl('text', { x: xAt(i), y: height - 6, 'text-anchor': 'middle' });
      text.textContent = labels[i] || '';
      svg.appendChild(text);
    }

    series.forEach(function (item) {
      if (!item.values.length) { return; }
      var points = item.values.map(function (v, index) {
        var y = pad.top + innerH - (item.values[index] / top) * innerH;
        return xAt(index).toFixed(1) + ',' + Math.max(pad.top, y).toFixed(1);
      }).join(' ');
      svg.appendChild(svgEl('polyline', {
        points: points, fill: 'none', stroke: item.color,
        'stroke-width': 2, 'stroke-linejoin': 'round', 'stroke-linecap': 'round'
      }));
      var lastX = xAt(item.values.length - 1);
      var lastY = pad.top + innerH - (item.values[item.values.length - 1] / top) * innerH;
      svg.appendChild(svgEl('circle', {
        cx: lastX, cy: Math.max(pad.top, lastY), r: 3, fill: item.color
      }));
    });

    host.appendChild(svg);
    var legend = document.createElement('div');
    legend.className = 'legend';
    legend.innerHTML = series.map(function (item) {
      return '<span><i style="background:' + item.color + '"></i>' + esc(item.name) + '</span>';
    }).join('');
    host.appendChild(legend);
  }

  /** 横向条形图 */
  function barList(host, rows, unitFormatter) {
    if (!rows.length) { host.innerHTML = '<div class="empty">暂无数据</div>'; return; }
    var max = rows.reduce(function (acc, row) { return Math.max(acc, row.value); }, 1);
    host.innerHTML = rows.map(function (row) {
      var pct = Math.max(2, Math.round(row.value / max * 100));
      return '<div style="display:flex;align-items:center;gap:10px;padding:5px 0">' +
        '<div style="width:34%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="' +
        esc(row.label) + '">' + esc(row.label) + '</div>' +
        '<div class="bar" style="flex:1"><i style="width:' + pct + '%;background:' +
        (row.color || 'var(--accent)') + '"></i></div>' +
        '<div class="num nowrap" style="width:96px;text-align:right">' +
        (unitFormatter || fmtBytes)(row.value) + '</div></div>';
    }).join('');
  }

  /** 环形图 */
  function donut(host, rows, formatter) {
    if (!rows.length) { host.innerHTML = '<div class="empty">暂无数据</div>'; return; }
    var total = rows.reduce(function (acc, row) { return acc + row.value; }, 0) || 1;
    var radius = 62, stroke = 20, cx = 92, cy = 92;
    var circumference = 2 * Math.PI * radius;
    var offset = 0;
    var svg = svgEl('svg', { viewBox: '0 0 184 184', width: 184, height: 184 });
    rows.forEach(function (row) {
      var portion = row.value / total;
      var arc = svgEl('circle', {
        cx: cx, cy: cy, r: radius, fill: 'none', stroke: row.color, 'stroke-width': stroke,
        'stroke-dasharray': (portion * circumference).toFixed(2) + ' ' + circumference.toFixed(2),
        'stroke-dashoffset': (-offset * circumference).toFixed(2),
        transform: 'rotate(-90 ' + cx + ' ' + cy + ')'
      });
      svg.appendChild(arc);
      offset += portion;
    });
    var totalText = svgEl('text', {
      x: cx, y: cy - 2, 'text-anchor': 'middle',
      style: 'font-size:15px;font-weight:700;fill:#1b2430'
    });
    totalText.textContent = (formatter || fmtBytes)(total);
    svg.appendChild(totalText);
    var sub = svgEl('text', { x: cx, y: cy + 16, 'text-anchor': 'middle' });
    sub.textContent = '合计';
    svg.appendChild(sub);

    var wrap = document.createElement('div');
    wrap.style.cssText = 'display:flex;align-items:center;gap:16px;flex-wrap:wrap';
    wrap.appendChild(svg);
    var legend = document.createElement('div');
    legend.style.cssText = 'display:flex;flex-direction:column;gap:8px;font-size:12px;min-width:130px';
    legend.innerHTML = rows.map(function (row) {
      var pct = (row.value / total * 100).toFixed(1);
      return '<div><i style="display:inline-block;width:9px;height:9px;border-radius:2px;' +
        'margin-right:6px;background:' + row.color + '"></i>' + esc(row.label) +
        ' <span class="muted">' + pct + '%</span></div>';
    }).join('');
    wrap.appendChild(legend);
    host.innerHTML = '';
    host.appendChild(wrap);
  }

  var PALETTE = ['#1f6feb', '#d97706', '#1a7f37', '#8250df', '#d1242f',
    '#0a7ea4', '#bf3989', '#6e7781', '#9a6700', '#316dca'];
  function colorAt(index) { return PALETTE[index % PALETTE.length]; }

  /* ------------------------------------------------------------------ 实时 */
  function renderRealtime(data) {
    state.lastRealtime = data;
    var items = data.items || [];
    var now = new Date();
    var label = ('0' + now.getHours()).slice(-2) + ':' +
      ('0' + now.getMinutes()).slice(-2) + ':' + ('0' + now.getSeconds()).slice(-2);

    state.realtime.labels.push(label);
    state.realtime.in.push(data.total_in_rate || 0);
    state.realtime.out.push(data.total_out_rate || 0);
    ['in', 'out', 'labels'].forEach(function (key) {
      while (state.realtime[key].length > HISTORY_POINTS) { state.realtime[key].shift(); }
    });

    $('rtIn').textContent = fmtRate(data.total_in_rate || 0);
    $('rtOut').textContent = fmtRate(data.total_out_rate || 0);
    $('rtCount').textContent = items.length;
    $('rtAttr').textContent = data.attribution_rate == null
      ? '—' : Number(data.attribution_rate).toFixed(1) + '%';
    $('rtSample').textContent = '采样周期 ' + (data.sample_seconds || POLL) + ' 秒';
    $('rtClock').textContent = data.ts || '';

    setStatus('ok', '采集正常');

    lineChart($('rtChart'), [
      { name: '下行', color: '#1f6feb', values: state.realtime.in },
      { name: '上行', color: '#d97706', values: state.realtime.out }
    ], state.realtime.labels);

    var rows = items.slice(0, 40);
    if (!rows.length) {
      $('rtTable').innerHTML = '<tr><td colspan="6" class="empty">' +
        '当前采样周期内没有流量。若长时间为空，请确认采集端以管理员权限启动，' +
        '并检查 config.json 中的 bpf_filter。</td></tr>';
      return;
    }
    var maxRate = rows.reduce(function (acc, row) {
      return Math.max(acc, row.total_rate || 0);
    }, 1);
    $('rtTable').innerHTML = rows.map(function (row) {
      var pct = Math.max(2, Math.round((row.total_rate || 0) / maxRate * 100));
      return '<tr>' +
        '<td><div style="display:flex;align-items:center;gap:8px">' +
        '<span title="' + esc(row.name) + '">' + esc(row.name) + '</span>' +
        '<span class="tag ' + String(row.proto || '').toLowerCase() + '">' +
        esc(row.proto || '') + '</span>' +
        '<span class="muted mono">PID ' + esc(row.pid) + '</span></div>' +
        '<div class="bar" style="margin-top:5px"><i style="width:' + pct + '%"></i></div></td>' +
        '<td class="num" style="color:var(--down)">' + fmtRate(row.in_rate) + '</td>' +
        '<td class="num" style="color:var(--up)">' + fmtRate(row.out_rate) + '</td>' +
        '<td class="num"><b>' + fmtRate(row.total_rate) + '</b></td>' +
        '<td class="num muted">' + fmtBytes(row.in_bytes) + '</td>' +
        '<td class="num muted">' + fmtBytes(row.out_bytes) + '</td>' +
        '</tr>';
    }).join('');
  }

  function loadRealtime() {
    return api('/api/realtime').then(function (data) {
      showBanner('');
      renderRealtime(data);
    }).catch(onApiError);
  }

  /* ------------------------------------------------------------------ 历史 */
  function loadDates() {
    return api('/api/dates').then(function (dates) {
      state.dates = dates || [];
      var select = $('hdate');
      if (!select) { return; }
      if (!state.dates.length) {
        select.innerHTML = '<option value="">（无历史数据）</option>';
        return;
      }
      select.innerHTML = state.dates.map(function (day) {
        return '<option value="' + esc(day) + '">' + esc(day) + '</option>';
      }).join('');
      if (!state.date || state.dates.indexOf(state.date) < 0) { state.date = state.dates[0]; }
      select.value = state.date;
    }).catch(onApiError);
  }

  function renderHistory(data) {
    var items = data.items || [];
    var hours = data.hours || [];
    var protocols = data.protocols || [];
    var totalIn = data.total_in || 0;
    var totalOut = data.total_out || 0;

    $('hTotal').textContent = fmtBytes(totalIn + totalOut);
    $('hDown').textContent = fmtBytes(totalIn);
    $('hUp').textContent = fmtBytes(totalOut);
    $('hProc').textContent = items.length;
    $('hDateLabel').textContent = data.date || state.date || '';

    var labels = hours.map(function (row) { return row.hour + ':00'; });
    lineChart($('hChart'), [
      { name: '下行', color: '#1f6feb', values: hours.map(function (r) { return r.in_bytes || 0; }) },
      { name: '上行', color: '#d97706', values: hours.map(function (r) { return r.out_bytes || 0; }) }
    ], labels, { rate: false });

    donut($('hProto'), protocols.map(function (row, index) {
      return {
        label: row.proto || '未知',
        value: (row.in_bytes || 0) + (row.out_bytes || 0),
        color: colorAt(index)
      };
    }), fmtBytes);

    barList($('hTop'), items.slice(0, 10).map(function (row, index) {
      return {
        label: row.proc_name,
        value: (row.in_bytes || 0) + (row.out_bytes || 0),
        color: colorAt(index)
      };
    }), fmtBytes);

    if (!items.length) {
      $('hTable').innerHTML = '<tr><td colspan="7" class="empty">' +
        '这一天没有采集到数据。</td></tr>';
      return;
    }
    var maxValue = items[0] ? (items[0].in_bytes + items[0].out_bytes) : 1;
    $('hTable').innerHTML = items.map(function (row) {
      var total = (row.in_bytes || 0) + (row.out_bytes || 0);
      var pct = Math.max(2, Math.round(total / maxValue * 100));
      return '<tr class="clickable" data-proc="' + esc(row.proc_name) + '">' +
        '<td>' + esc(row.proc_name) +
        '<div class="bar" style="margin-top:5px"><i style="width:' + pct + '%"></i></div></td>' +
        '<td class="num" style="color:var(--down)">' + fmtBytes(row.in_bytes) + '</td>' +
        '<td class="num" style="color:var(--up)">' + fmtBytes(row.out_bytes) + '</td>' +
        '<td class="num"><b>' + fmtBytes(total) + '</b></td>' +
        '<td class="num muted">' + fmtCount(row.in_pkts) + '</td>' +
        '<td class="num muted">' + fmtCount(row.out_pkts) + '</td>' +
        '<td class="muted mono" style="max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" ' +
        'title="' + esc(row.exe || '') + '">' + esc(row.exe || '—') + '</td>' +
        '</tr>';
    }).join('');

    Array.prototype.forEach.call($('hTable').querySelectorAll('tr[data-proc]'), function (tr) {
      tr.addEventListener('click', function () { drillDown(tr.getAttribute('data-proc')); });
    });
  }

  function loadHistory() {
    if (!state.date) {
      return loadDates().then(function () {
        if (!state.date) { $('hTable').innerHTML = '<tr><td colspan="7" class="empty">暂无历史数据</td></tr>'; return null; }
        return loadHistory();
      });
    }
    $('hTable').innerHTML = '<tr><td colspan="7" class="empty">加载中…</td></tr>';
    return api('/api/history?date=' + encodeURIComponent(state.date)).then(renderHistory)
      .catch(onApiError);
  }

  function drillDown(procName) {
    var card = $('drillCard');
    card.classList.remove('hidden');
    $('drillTitle').textContent = procName + ' · ' + state.date + ' 逐小时趋势';
    $('drillChart').innerHTML = '<div class="empty">加载中…</div>';
    card.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    api('/api/proc?date=' + encodeURIComponent(state.date) +
      '&proc_name=' + encodeURIComponent(procName)).then(function (data) {
      var hours = data.hours || [];
      lineChart($('drillChart'), [
        { name: '下行', color: '#1f6feb', values: hours.map(function (r) { return r.in_bytes || 0; }) },
        { name: '上行', color: '#d97706', values: hours.map(function (r) { return r.out_bytes || 0; }) }
      ], hours.map(function (r) { return r.hour + ':00'; }), { rate: false });
      var protocols = data.protocols || {};
      var rows = Object.keys(protocols).map(function (key, index) {
        var value = protocols[key];
        return {
          label: key,
          value: (value.in_bytes || 0) + (value.out_bytes || 0),
          color: colorAt(index)
        };
      });
      barList($('drillProto'), rows, fmtBytes);
    }).catch(onApiError);
  }

  /* ------------------------------------------------------------------ 规则 */
  function renderRules(rules) {
    state.rules = rules || [];
    if (!state.rules.length) {
      $('rulesTable').innerHTML = '<tr><td colspan="7" class="empty">还没有配置规则。' +
        '为某个进程设置配额后，超出时可按配置告警或直接断网。</td></tr>';
      return;
    }
    $('rulesTable').innerHTML = state.rules.map(function (row) {
      var pct = Math.min(100, Math.max(0, row.percent || 0));
      var over = (row.percent || 0) >= 100;
      var barColor = row.blocked ? 'var(--danger)' : (over ? 'var(--warn)' : 'var(--accent)');
      return '<tr>' +
        '<td><b>' + esc(row.proc_name) + '</b>' +
        (row.exe ? '<div class="muted mono" style="max-width:280px;overflow:hidden;' +
          'text-overflow:ellipsis;white-space:nowrap" title="' + esc(row.exe) + '">' +
          esc(row.exe) + '</div>' : '') + '</td>' +
        '<td class="num">' + (row.quota_mb || 0) + ' MB</td>' +
        '<td class="num">' + (row.used_mb || 0) + ' MB</td>' +
        '<td style="min-width:130px"><div class="bar"><i style="width:' + pct +
        '%;background:' + barColor + '"></i></div>' +
        '<div class="muted" style="font-size:11px;margin-top:3px">' +
        (row.percent || 0).toFixed(1) + '%</div></td>' +
        '<td><span class="tag ' + (row.action === 'block' ? 'block' : 'alert') + '">' +
        (row.action === 'block' ? '断网' : '仅告警') + '</span></td>' +
        '<td>' + (row.blocked
          ? '<span class="tag block">已阻断</span>'
          : (over ? '<span class="tag alert">已超额</span>'
            : '<span class="tag ok">正常</span>')) + '</td>' +
        '<td class="nowrap">' +
        (row.blocked ? '<button class="btn tiny" data-act="unblock" data-proc="' +
          esc(row.proc_name) + '">解除断网</button> ' : '') +
        '<button class="btn tiny danger" data-act="delete" data-proc="' +
        esc(row.proc_name) + '">删除</button></td>' +
        '</tr>';
    }).join('');

    Array.prototype.forEach.call($('rulesTable').querySelectorAll('button[data-act]'), function (btn) {
      btn.addEventListener('click', function () {
        var proc = btn.getAttribute('data-proc');
        if (btn.getAttribute('data-act') === 'unblock') {
          btn.disabled = true;
          api('/api/unblock', { method: 'POST', body: { proc_name: proc } })
            .then(function () { toast('已解除 ' + proc + ' 的网络阻断'); reloadRules(); })
            .catch(function (err) { btn.disabled = false; onApiError(err); });
        } else {
          if (!confirm('确定删除 ' + proc + ' 的配额规则？')) { return; }
          api('/api/rules/delete', { method: 'POST', body: { proc_name: proc } })
            .then(function () { toast('规则已删除'); reloadRules(); })
            .catch(onApiError);
        }
      });
    });
  }

  function renderAlerts(alerts) {
    if (!alerts || !alerts.length) {
      $('alertList').innerHTML = '<div class="empty">暂无告警记录</div>';
      return;
    }
    $('alertList').innerHTML = alerts.slice().reverse().map(function (row) {
      var cls = row.level === 'blocked' ? 'blocked' : (row.level === 'info' ? 'info' : '');
      return '<div class="alert-item ' + cls + '"><time>' + esc(row.ts) + '</time>' +
        esc(row.message) + '</div>';
    }).join('');
  }

  function reloadRules() {
    return Promise.all([api('/api/rules'), api('/api/alerts')]).then(function (res) {
      renderRules(res[0]);
      renderAlerts(res[1]);
    }).catch(onApiError);
  }

  function loadProcessOptions() {
    return api('/api/processes').then(function (list) {
      $('procOptions').innerHTML = (list || []).map(function (item) {
        return '<option value="' + esc(item.name) + '">' + esc(item.exe || '') + '</option>';
      }).join('');
    }).catch(function () { /* 联想列表失败不影响主流程 */ });
  }

  /* ------------------------------------------------------------------ 系统 */
  function renderHealth(data) {
    var capture = data.capture || {};
    var stats = capture.stats || capture;
    var storage = data.storage || {};
    var rules = data.rules || {};
    var ipc = data.ipc || {};
    var uptime = data.uptime_seconds || 0;
    var hours = Math.floor(uptime / 3600);
    var minutes = Math.floor((uptime % 3600) / 60);

    var rows = [
      ['运行模式', data.demo ? '演示模式（构造流量，不需要 Npcap/管理员）' : '真实抓包'],
      ['采集状态', capture.state || '未知'],
      ['抓包过滤', stats.bpf_filter || '—'],
      ['归属率', stats.attribution_rate == null ? '—' : stats.attribution_rate + '%'],
      ['未归属流量', fmtBytes(stats.unattributed_bytes || 0)],
      ['队列丢弃包', String(stats.queue_dropped || 0)],
      ['队列长度', String(stats.queue_size || 0)],
      ['数据库行数', String(storage.rows || 0)],
      ['数据库大小', fmtBytes(storage.size_bytes || 0)],
      ['表结构版本', 'v' + (storage.schema_version || '?')],
      ['保留天数', (storage.retention_days || 0) + ' 天'],
      ['规则/阻断数', (rules.rules || 0) + ' / ' + ((rules.blocked || []).length)],
      ['管理员权限', rules.admin ? '是' : '否（断网不可用）'],
      ['断网模式', rules.dry_run ? '演练（不真正断网）' : '真实执行'],
      ['防火墙后端', rules.firewall_backend || '—'],
      ['IPC 请求数', String(ipc.requests || 0)],
      ['IPC 错误数', String(ipc.errors || 0)],
      ['采集运行时长', hours + ' 小时 ' + minutes + ' 分']
    ];
    $('healthList').innerHTML = rows.map(function (row) {
      return '<dt>' + esc(row[0]) + '</dt><dd>' + esc(row[1]) + '</dd>';
    }).join('');

    if (data.demo) {
      showBanner('演示模式：当前流量为构造数据，用于在无 Npcap / 无管理员权限的环境下验证全链路（IPC → 落库 → 页面）。');
    } else if (rules.blocked && rules.blocked.length) {
      showBanner('当前被防火墙阻断的进程：' + rules.blocked.join('、') +
        '（在“规则”页可解除）');
    } else if (capture.state && capture.state !== 'running') {
      showBanner('采集端状态：' + capture.state + (capture.error ? '（' + capture.error + '）' : ''));
    }
  }

  function loadHealth() {
    return api('/api/health').then(function (data) {
      renderHealth(data);
      if (state.tab !== 'system' && data.rules && data.rules.blocked &&
          data.rules.blocked.length) { /* 横幅已在 renderHealth 处理 */ }
      if (!data.rules || !data.rules.blocked || !data.rules.blocked.length) { showBanner(''); }
    }).catch(function (err) {
      if (err && err.status === 503) {
        $('healthList').innerHTML = '<dt>采集状态</dt><dd style="color:var(--danger)">未连接</dd>';
      }
      onApiError(err);
    });
  }

  /* ------------------------------------------------------------------ 轮询 */
  function stopTimer() {
    if (state.timer) { clearInterval(state.timer); state.timer = null; }
  }

  function startTimer(fn, seconds) {
    stopTimer();
    fn();
    state.timer = setInterval(fn, seconds * 1000);
  }

  function switchTab(tab) {
    state.tab = tab;
    Array.prototype.forEach.call(document.querySelectorAll('nav.tabs button'), function (btn) {
      btn.classList.toggle('active', btn.getAttribute('data-tab') === tab);
    });
    Array.prototype.forEach.call(document.querySelectorAll('section.tab'), function (section) {
      section.classList.toggle('active', section.id === 'tab-' + tab);
    });
    stopTimer();
    if (tab === 'realtime') {
      startTimer(loadRealtime, POLL);
    } else if (tab === 'history') {
      loadDates().then(function () { return loadHistory(); });
      state.timer = setInterval(loadHistory, Math.max(POLL * 5, 15) * 1000);
    } else if (tab === 'rules') {
      reloadRules();
      loadProcessOptions();
      state.timer = setInterval(reloadRules, 10000);
    } else if (tab === 'system') {
      startTimer(loadHealth, 5);
    }
    try { localStorage.setItem('tm.tab', tab); } catch (e) { /* 隐私模式忽略 */ }
    // 地址栏同步 #tab，便于直接把某个页签发给别人（也方便截图/自动化测试）
    if (('#' + tab) !== location.hash) {
      try { history.replaceState(null, '', '#' + tab); } catch (e) { /* file:// 下可能不支持 */ }
    }
  }

  /* ------------------------------------------------------------------ 绑定 */
  /** 状态灯 + 顶部横幅的常驻轮询（任何 Tab 都跑到，靠它发现采集端掉线） */
  function pollHealth() {
    return api('/api/health').then(function (data) {
      var capture = (data && data.capture) || {};
      var rules = (data && data.rules) || {};
      setStatus('ok', data && data.demo ? '演示模式' : '采集正常');
      if (data && data.demo) {
        showBanner('演示模式：当前流量为构造数据，用于在无 Npcap / 无管理员权限的环境下验证全链路（IPC → 落库 → 页面）。');
      } else if (rules.blocked && rules.blocked.length) {
        showBanner('当前被防火墙阻断的进程：' + rules.blocked.join('、') + '（在“规则”页可解除）');
      } else if (capture.state && capture.state !== 'running') {
        showBanner('采集端状态：' + capture.state + (capture.error ? '（' + capture.error + '）' : ''));
      } else {
        showBanner('');
      }
      return data;
    }).catch(function () {
      setStatus('bad', '采集服务未连接');
      showBanner('未检测到采集服务（collector/main.py），本页面会在其恢复后自动重连。');
    });
  }

  function bind() {
    Array.prototype.forEach.call(document.querySelectorAll('nav.tabs button'), function (btn) {
      btn.addEventListener('click', function () { switchTab(btn.getAttribute('data-tab')); });
    });

    $('btnRefreshRt').addEventListener('click', loadRealtime);
    $('btnQuery').addEventListener('click', function () {
      state.date = $('hdate').value || state.date;
      $('drillCard').classList.add('hidden');
      loadHistory();
    });
    $('hdate').addEventListener('change', function () {
      state.date = $('hdate').value;
      $('drillCard').classList.add('hidden');
      loadHistory();
    });
    $('btnExport').addEventListener('click', function () {
      if (!state.date) { toast('没有可导出的日期', true); return; }
      window.location.href = '/api/export?date=' + encodeURIComponent(state.date);
    });

    $('ruleForm').addEventListener('submit', function (event) {
      event.preventDefault();
      var name = $('ruleName').value.trim();
      var quota = Number($('ruleQuota').value);
      var action = $('ruleAction').value;
      if (!name) { toast('请填写进程名', true); return; }
      if (!(quota > 0)) { toast('配额必须大于 0', true); return; }
      var button = $('ruleSubmit');
      button.disabled = true;
      api('/api/rules', { method: 'POST', body: { proc_name: name, quota_mb: quota, action: action } })
        .then(function () {
          toast('已添加规则：' + name + ' / ' + quota + ' MB');
          $('ruleName').value = '';
          return reloadRules();
        })
        .catch(onApiError)
        .then(function () { button.disabled = false; });
    });

    $('btnRefreshHealth').addEventListener('click', loadHealth);
    $('btnDrillClose').addEventListener('click', function () {
      $('drillCard').classList.add('hidden');
    });

    var resizeTimer = null;
    window.addEventListener('resize', function () {
      clearTimeout(resizeTimer);
      resizeTimer = setTimeout(function () {
        if (state.tab === 'history' && state.date) { loadHistory(); }
        if (state.tab === 'realtime' && state.lastRealtime) { renderRealtime(state.lastRealtime); }
      }, 200);
    });

    // 状态灯常驻轮询：采集端掉线时无论停在哪个 Tab 都能立刻看出来。
    // 先立刻查一次，避免"演示模式"横幅要等 10 秒才出现。
    pollHealth();
    state.healthTimer = setInterval(pollHealth, 10000);
  }

  /* ------------------------------------------------------------------ 启动 */
  var TABS = ['realtime', 'history', 'rules', 'system'];

  function tabFromHash() {
    var hash = (location.hash || '').replace(/^#/, '');
    return TABS.indexOf(hash) >= 0 ? hash : null;
  }

  document.addEventListener('DOMContentLoaded', function () {
    bind();
    var saved = null;
    try { saved = localStorage.getItem('tm.tab'); } catch (e) { saved = null; }
    // 优先级：地址栏 hash > 上次停留的页签 > 默认「实时流量」
    switchTab(tabFromHash() || (TABS.indexOf(saved) >= 0 ? saved : 'realtime'));

    window.addEventListener('hashchange', function () {
      var tab = tabFromHash();
      if (tab && tab !== state.tab) { switchTab(tab); }
    });
  });
})();
