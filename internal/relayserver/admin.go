package relayserver

import (
	"crypto/subtle"
	"errors"
	"io"
	"net/http"
	"runtime"
	"strings"
	"time"
)

type countingReader struct {
	io.ReadCloser
	bytes int64
}

func (r *countingReader) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	r.bytes += int64(n)
	return n, err
}

type countingResponseWriter struct {
	http.ResponseWriter
	bytes int64
}

func (w *countingResponseWriter) WriteHeader(status int) {
	w.ResponseWriter.WriteHeader(status)
}

func (w *countingResponseWriter) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	w.bytes += int64(n)
	return n, err
}

func (s *Server) touchInstance(origin, ip string) {
	s.statsMu.Lock()
	s.lastSeen[origin] = instancePresence{seen: time.Now().UTC(), ip: ip}
	s.statsMu.Unlock()
}

func (s *Server) adminAuthorized(r *http.Request) bool {
	if strings.TrimSpace(s.cfg.AdminToken) == "" {
		return false
	}
	header := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(header) < 7 || !strings.EqualFold(header[:7], "bearer ") {
		return false
	}
	token := strings.TrimSpace(header[7:])
	return subtle.ConstantTimeCompare([]byte(token), []byte(s.cfg.AdminToken)) == 1
}

func (s *Server) requireAdmin(w http.ResponseWriter, r *http.Request) bool {
	if strings.TrimSpace(s.cfg.AdminToken) == "" {
		writeRelayError(w, http.StatusServiceUnavailable, "admin_not_configured", "relay admin_token is not configured")
		return false
	}
	if !s.adminAuthorized(r) {
		writeRelayError(w, http.StatusUnauthorized, "unauthorized", "valid relay admin token required")
		return false
	}
	return true
}

func (s *Server) dropPresence(origin string) {
	s.statsMu.Lock()
	delete(s.lastSeen, origin)
	s.statsMu.Unlock()
}

func (s *Server) handleAdminPage(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/admin" && r.URL.Path != "/admin/" {
		writeRelayError(w, http.StatusNotFound, "not_found", "endpoint not found")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(adminPageHTML))
}

func (s *Server) handleAdminOverview(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	now := time.Now().UTC()
	cpuNow := readCPUSample()
	rx := s.bytesIn.Load()
	tx := s.bytesOut.Load()

	s.statsMu.Lock()
	elapsed := now.Sub(s.lastSampleTime)
	systemCPU, processCPU := 0.0, 0.0
	rxRate, txRate := 0.0, 0.0
	if !s.lastSampleTime.IsZero() && elapsed > 0 {
		systemCPU, processCPU = cpuPercents(s.lastCPU, cpuNow)
		rxRate = float64(rx-s.lastRx) / elapsed.Seconds()
		txRate = float64(tx-s.lastTx) / elapsed.Seconds()
		if rxRate < 0 {
			rxRate = 0
		}
		if txRate < 0 {
			txRate = 0
		}
	}
	s.lastSampleTime = now
	s.lastCPU = cpuNow
	s.lastRx = rx
	s.lastTx = tx
	seenCopy := make(map[string]instancePresence, len(s.lastSeen))
	for origin, presence := range s.lastSeen {
		seenCopy[origin] = presence
	}
	s.statsMu.Unlock()

	memTotal, memUsed := memoryStats()
	memPercent := 0.0
	if memTotal > 0 {
		memPercent = 100 * float64(memUsed) / float64(memTotal)
	}
	var goMem runtime.MemStats
	runtime.ReadMemStats(&goMem)

	s.mu.Lock()
	pendingByTarget := map[string]int{}
	for _, req := range s.requests {
		pendingByTarget[req.TargetOrigin]++
	}
	pending := len(s.requests)
	s.mu.Unlock()

	instances := s.store.List()
	instanceList := make([]map[string]any, 0, len(instances))
	for _, inst := range instances {
		entry := map[string]any{
			"id":        inst.ID,
			"origin":    inst.Origin,
			"name":      inst.Name,
			"createdAt": inst.CreatedAt,
			"pending":   pendingByTarget[inst.Origin],
			"online":    false,
			"disabled":  inst.Disabled,
		}
		if !inst.Disabled {
			if presence, ok := seenCopy[inst.Origin]; ok {
				entry["lastSeenAt"] = presence.seen
				entry["online"] = now.Sub(presence.seen) < 60*time.Second
				if presence.ip != "" {
					entry["lastClientIp"] = presence.ip
				}
			}
		}
		instanceList = append(instanceList, entry)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"version":       Version,
		"protocol":      "np-relay/" + ProtocolVersion,
		"relay":         s.cfg.ExternalURL,
		"uptimeSeconds": now.Sub(s.startedAt).Seconds(),
		"instances":     instanceList,
		"instanceCount": len(instances),
		"pending":       pending,
		"cpu": map[string]any{
			"systemPercent":  systemCPU,
			"processPercent": processCPU,
			"cores":          runtime.NumCPU(),
			"goroutines":     runtime.NumGoroutine(),
		},
		"memory": map[string]any{
			"totalBytes":   memTotal,
			"usedBytes":    memUsed,
			"percent":      memPercent,
			"goAllocBytes": goMem.Alloc,
			"goSysBytes":   goMem.Sys,
			"goHeapInuse":  goMem.HeapInuse,
		},
		"network": map[string]any{
			"rxBytes":       rx,
			"txBytes":       tx,
			"rxBytesPerSec": rxRate,
			"txBytesPerSec": txRate,
		},
		"tunnel": map[string]any{
			"requestsTotal":     s.tunnelRequestsTotal.Load(),
			"requestsProxied":   s.tunnelRequestsProxied.Load(),
			"requestsTimedOut":  s.tunnelRequestsTimedOut.Load(),
			"responsesReceived": s.tunnelResponsesTotal.Load(),
		},
	})
}

func adminInstanceEntry(inst *Instance) map[string]any {
	return map[string]any{
		"id":        inst.ID,
		"origin":    inst.Origin,
		"name":      inst.Name,
		"disabled":  inst.Disabled,
		"createdAt": inst.CreatedAt,
		"pending":   0,
		"online":    false,
	}
}

func (s *Server) handleAdminUpdateInstance(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	var input struct {
		Disabled *bool `json:"disabled"`
	}
	if err := decodeLimitedJSON(r, &input, 4096); err != nil {
		writeRelayError(w, http.StatusBadRequest, "invalid_json", "invalid request body")
		return
	}
	if input.Disabled == nil {
		writeRelayError(w, http.StatusUnprocessableEntity, "validation_error", "disabled field is required")
		return
	}
	inst, err := s.store.SetDisabled(r.PathValue("id"), *input.Disabled)
	if errors.Is(err, ErrNotFound) {
		writeRelayError(w, http.StatusNotFound, "instance_not_found", "instance not found")
		return
	}
	if err != nil {
		s.logger.Error("update relay instance", "instance", r.PathValue("id"), "error", err)
		writeRelayError(w, http.StatusInternalServerError, "internal_error", "could not update instance")
		return
	}
	if *input.Disabled {
		s.clearTargetQueue(inst.Origin)
		s.dropPresence(inst.Origin)
	}
	writeJSON(w, http.StatusOK, map[string]any{"instance": adminInstanceEntry(inst)})
}

func (s *Server) handleAdminDeleteInstance(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	inst, err := s.store.Delete(r.PathValue("id"))
	if errors.Is(err, ErrNotFound) {
		writeRelayError(w, http.StatusNotFound, "instance_not_found", "instance not found")
		return
	}
	if err != nil {
		s.logger.Error("delete relay instance", "instance", r.PathValue("id"), "error", err)
		writeRelayError(w, http.StatusInternalServerError, "internal_error", "could not delete instance")
		return
	}
	s.clearTargetQueue(inst.Origin)
	s.dropPresence(inst.Origin)
	w.WriteHeader(http.StatusNoContent)
}

const adminPageHTML = `<!doctype html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Nexora Relay Admin</title>
<style>
:root { color-scheme: dark; --bg:#080d1a; --surface:#111a2e; --surface2:#17233d; --text:#edf2fb; --muted:#8f9db8; --border:#22304e; --accent:#2dd4bf; --danger:#f97066; --ok:#6ce9a6; }
* { box-sizing: border-box; }
body { margin:0; font-family: ui-sans-serif, system-ui, "Segoe UI", "Hiragino Sans", "Noto Sans JP", sans-serif; background:var(--bg); color:var(--text); }
header { border-bottom:1px solid var(--border); padding: 1rem 1.5rem; display:flex; justify-content:space-between; align-items:center; gap:1rem; }
h1 { margin:0; font-size:1.15rem; letter-spacing: .01em; }
main { padding: 1.25rem 1.5rem 2rem; max-width: 1280px; margin: 0 auto; }
.grid { display:grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 0.9rem; margin-bottom: 1.2rem; }
.card { background:var(--surface); border:1px solid var(--border); border-radius: 14px; padding: 1rem 1.1rem; }
.label { color:var(--muted); font-size: .8rem; text-transform: uppercase; letter-spacing: .06em; }
.value { font-size: 1.8rem; font-weight: 700; margin-top: .35rem; font-variant-numeric: tabular-nums; }
.sub { color:var(--muted); font-size: .82rem; margin-top: .3rem; }
.bar { height: 7px; border-radius: 999px; background: var(--surface2); margin-top: .6rem; overflow:hidden; }
.bar > div { height:100%; background: var(--accent); width:0%; transition: width .3s; }
table { width:100%; border-collapse: collapse; }
th, td { text-align:left; padding: .55rem .6rem; border-bottom:1px solid var(--border); font-size: .88rem; }
th { color:var(--muted); font-weight:600; font-size:.78rem; text-transform:uppercase; letter-spacing:.05em; }
.badge { display:inline-block; padding:.15rem .5rem; border-radius:999px; font-size:.75rem; background:var(--surface2); }
.online { color: var(--ok); }
.offline { color: var(--muted); }
code { font-family: ui-monospace, Consolas, monospace; font-size: .82rem; color:#c7d2e8; word-break: break-all; }
#login { max-width: 420px; margin: 3rem auto; }
input { width:100%; padding:.65rem .75rem; border-radius:9px; border:1px solid var(--border); background:var(--surface2); color:var(--text); font-size:.95rem; }
button { padding:.65rem 1rem; border-radius:9px; border:0; background:var(--accent); color:#04201d; font-weight:700; cursor:pointer; margin-top:.7rem; }
button:disabled { opacity:.6; cursor:default; }
.small-btn { margin: 0 .3rem .25rem 0; padding: .25rem .5rem; font-size: .72rem; border-radius: 6px; background: var(--surface2); color: var(--text); border: 1px solid var(--border); font-weight: 600; }
.small-btn:hover { border-color: var(--accent); color: var(--accent); }
.small-btn.danger:hover { border-color: var(--danger); color: var(--danger); }
.lang-btn { margin-top: 0; }
.toolbar { display:flex; align-items:center; gap:.6rem; }
.error { color: var(--danger); margin-top:.6rem; font-size:.85rem; min-height: 1.2em; }
.hidden { display:none !important; }
</style>
</head>
<body>
<header>
  <div><h1 data-i18n="title">Nexora Relay Admin</h1><div class="sub" id="relayMeta" data-i18n="metaDisconnected">Not connected</div></div>
  <div class="toolbar"><div class="sub" id="updated">—</div><button id="langBtn" class="small-btn lang-btn" type="button">EN</button></div>
</header>
<main>
  <section id="login" class="card">
    <div class="label" data-i18n="loginLabel">Admin token</div>
    <div class="sub" data-i18n="loginHelp">Enter the relay's admin_token to open the management dashboard.</div>
    <input id="tokenInput" type="password" placeholder="Admin token" autocomplete="off" data-i18n-placeholder="tokenPlaceholder" />
    <button id="loginBtn" type="button" data-i18n="openDashboard">Open dashboard</button>
    <div class="error" id="loginError"></div>
  </section>
  <div id="dashboard" class="hidden">
    <div class="grid">
      <div class="card">
        <div class="label" data-i18n="cpuLoad">CPU load</div>
        <div class="value" id="cpuVal">—</div>
        <div class="bar"><div id="cpuBar"></div></div>
        <div class="sub" id="cpuSub">—</div>
      </div>
      <div class="card">
        <div class="label" data-i18n="ramLoad">RAM load</div>
        <div class="value" id="ramVal">—</div>
        <div class="bar"><div id="ramBar"></div></div>
        <div class="sub" id="ramSub">—</div>
      </div>
      <div class="card">
        <div class="label" data-i18n="netRx">Network receive</div>
        <div class="value" id="rxVal">—</div>
        <div class="sub" id="rxSub">—</div>
      </div>
      <div class="card">
        <div class="label" data-i18n="netTx">Network send</div>
        <div class="value" id="txVal">—</div>
        <div class="sub" id="txSub">—</div>
      </div>
      <div class="card">
        <div class="label" data-i18n="instancesPending">Instances / pending</div>
        <div class="value" id="instVal">—</div>
        <div class="sub" id="instSub">—</div>
      </div>
      <div class="card">
        <div class="label" data-i18n="tunnelRequests">Tunnel requests</div>
        <div class="value" id="reqVal">—</div>
        <div class="sub" id="reqSub">—</div>
      </div>
    </div>
    <div class="card">
      <div class="label" style="margin-bottom:.6rem" data-i18n="participating">Participating Nexora servers</div>
      <div style="overflow-x:auto">
        <table>
          <thead><tr><th data-i18n="thStatus">Status</th><th data-i18n="thOrigin">Origin</th><th data-i18n="thName">Name</th><th data-i18n="thPending">Pending</th><th data-i18n="thLastIP">Last IP</th><th data-i18n="thLastSeen">Last seen</th><th data-i18n="thRegistered">Registered</th><th data-i18n="thActions">Actions</th></tr></thead>
          <tbody id="instancesBody"></tbody>
        </table>
      </div>
    </div>
  </div>
</main>
<script>
(function () {
  var tokenKey = 'nexora-relay-admin-token';
  var localeKey = 'nexora-locale';
  var timer = null;
  var lastData = null;
  var ja = {
    title: 'Nexora リレー管理',
    metaDisconnected: '未接続',
    metaLine: '{protocol} · {relay} · v{version} · 稼働 {uptime}',
    updated: '更新 {time}',
    loginLabel: '管理トークン',
    loginHelp: '管理画面を開くにはリレーの admin_token を入力してください。',
    tokenPlaceholder: '管理トークン',
    openDashboard: '管理画面を開く',
    cpuLoad: 'CPU 負荷',
    ramLoad: 'RAM 負荷',
    netRx: 'ネットワーク受信',
    netTx: 'ネットワーク送信',
    instancesPending: 'サーバー数 / 保留中',
    tunnelRequests: 'トンネルリクエスト',
    participating: '参加中の Nexora サーバー',
    thStatus: '状態', thOrigin: 'オリジン', thName: '名前', thPending: '保留中',
    thLastIP: '最終 IP', thLastSeen: '最終接続', thRegistered: '登録日時', thActions: '操作',
    online: '● オンライン', offline: '○ オフライン', disabled: '⏸ 無効',
    never: 'なし',
    servers: '{count} サーバー', pendingRequests: '保留中のトンネルリクエスト {count} 件',
    cpuSub: 'プロセス {process}% · {cores} コア · {goroutines} goroutines',
    ramSub: '{used} / {total} · Go ヒープ {heap}',
    rxSub: '受信 {rate}/s', txSub: '送信 {rate}/s',
    tunnelSub: '成功 {proxied} · タイムアウト {timedOut} · 応答 {responses}',
    disable: '無効化', enable: '有効化', remove: '削除',
    confirmRemove: '{origin} をこのリレーから削除しますか？トークンは無効になります。',
    tokenEmpty: '管理トークンを入力してください。',
    loadFailed: '概要を読み込めませんでした: {msg}',
    actionFailed: '操作に失敗しました: {msg}',
    secondsAgo: '{n}秒前', minutesAgo: '{n}分前', hoursAgo: '{n}時間前', daysAgo: '{n}日前'
  };
  var en = {
    title: 'Nexora Relay Admin',
    metaDisconnected: 'Not connected',
    metaLine: '{protocol} · {relay} · v{version} · uptime {uptime}',
    updated: 'Updated {time}',
    loginLabel: 'Admin token',
    loginHelp: "Enter the relay's admin_token to open the management dashboard.",
    tokenPlaceholder: 'Admin token',
    openDashboard: 'Open dashboard',
    cpuLoad: 'CPU load', ramLoad: 'RAM load', netRx: 'Network receive', netTx: 'Network send',
    instancesPending: 'Instances / pending', tunnelRequests: 'Tunnel requests',
    participating: 'Participating Nexora servers',
    thStatus: 'Status', thOrigin: 'Origin', thName: 'Name', thPending: 'Pending',
    thLastIP: 'Last IP', thLastSeen: 'Last seen', thRegistered: 'Registered', thActions: 'Actions',
    online: '● online', offline: '○ offline', disabled: '⏸ disabled',
    never: 'never',
    servers: '{count} servers', pendingRequests: '{count} pending tunnel requests',
    cpuSub: 'process {process}% · {cores} cores · {goroutines} goroutines',
    ramSub: '{used} / {total} · Go heap {heap}',
    rxSub: '{rate}/s received', txSub: '{rate}/s sent',
    tunnelSub: '{proxied} proxied · {timedOut} timed out · {responses} responses',
    disable: 'Disable', enable: 'Enable', remove: 'Remove',
    confirmRemove: 'Remove {origin} from this relay? Its token will stop working.',
    tokenEmpty: 'Enter the admin token.',
    loadFailed: 'Could not load overview: {msg}',
    actionFailed: 'Action failed: {msg}',
    secondsAgo: '{n}s ago', minutesAgo: '{n}m ago', hoursAgo: '{n}h ago', daysAgo: '{n}d ago'
  };
  function detectLang() {
    try {
      var saved = localStorage.getItem(localeKey);
      if (saved === 'ja' || saved === 'en') return saved;
    } catch (e) {}
    var nav = (navigator.language || '').toLowerCase();
    return nav.indexOf('en') === 0 ? 'en' : 'ja';
  }
  var lang = detectLang();
  function tr(key, vars) {
    var table = lang === 'ja' ? ja : en;
    var text = (table && table[key] !== undefined) ? table[key] : (en[key] !== undefined ? en[key] : key);
    if (vars) {
      Object.keys(vars).forEach(function (k) { text = text.split('{' + k + '}').join(String(vars[k])); });
    }
    return text;
  }
  function applyLanguage() {
    document.documentElement.lang = lang;
    document.title = tr('title');
    var nodes = document.querySelectorAll('[data-i18n]');
    for (var i = 0; i < nodes.length; i++) {
      nodes[i].textContent = tr(nodes[i].getAttribute('data-i18n'));
    }
    var placeholders = document.querySelectorAll('[data-i18n-placeholder]');
    for (var j = 0; j < placeholders.length; j++) {
      placeholders[j].setAttribute('placeholder', tr(placeholders[j].getAttribute('data-i18n-placeholder')));
    }
    document.getElementById('langBtn').textContent = lang === 'ja' ? 'EN' : '日本語';
    if (lastData) render(lastData);
  }
  function fmtBytes(n) {
    if (!n) return '0 B';
    var units = ['B','KB','MB','GB','TB'];
    var i = 0; var v = Number(n);
    while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
    return v.toFixed(i === 0 ? 0 : 1) + ' ' + units[i];
  }
  function elapsed(sec) {
    sec = Math.floor(Number(sec) || 0);
    var d = Math.floor(sec / 86400); sec %= 86400;
    var h = Math.floor(sec / 3600); sec %= 3600;
    var m = Math.floor(sec / 60); sec %= 60;
    if (d > 0) return d + 'd ' + h + 'h';
    if (h > 0) return h + 'h ' + m + 'm';
    if (m > 0) return m + 'm ' + sec + 's';
    return sec + 's';
  }
  function timeAgo(value) {
    if (!value) return tr('never');
    var diff = (Date.now() - new Date(value).getTime()) / 1000;
    if (diff < 60) return tr('secondsAgo', { n: Math.max(0, Math.floor(diff)) });
    if (diff < 3600) return tr('minutesAgo', { n: Math.floor(diff / 60) });
    if (diff < 86400) return tr('hoursAgo', { n: Math.floor(diff / 3600) });
    return tr('daysAgo', { n: Math.floor(diff / 86400) });
  }
  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }
  function cell(text, cls) {
    var td = document.createElement('td');
    if (cls) td.className = cls;
    td.textContent = text;
    return td;
  }
  function render(data) {
    lastData = data;
    document.getElementById('dashboard').classList.remove('hidden');
    document.getElementById('login').classList.add('hidden');
    document.getElementById('relayMeta').textContent = tr('metaLine', {
      protocol: data.protocol, relay: data.relay, version: data.version, uptime: elapsed(data.uptimeSeconds)
    });
    document.getElementById('updated').textContent = tr('updated', { time: new Date().toLocaleTimeString() });
    var cpu = data.cpu || {};
    var sys = Number(cpu.systemPercent || 0);
    document.getElementById('cpuVal').textContent = sys.toFixed(1) + '%';
    document.getElementById('cpuBar').style.width = Math.min(100, sys) + '%';
    document.getElementById('cpuSub').textContent = tr('cpuSub', {
      process: Number(cpu.processPercent || 0).toFixed(2), cores: cpu.cores, goroutines: cpu.goroutines
    });
    var mem = data.memory || {};
    var pct = Number(mem.percent || 0);
    document.getElementById('ramVal').textContent = pct.toFixed(1) + '%';
    document.getElementById('ramBar').style.width = Math.min(100, pct) + '%';
    document.getElementById('ramSub').textContent = tr('ramSub', {
      used: fmtBytes(mem.usedBytes), total: fmtBytes(mem.totalBytes), heap: fmtBytes(mem.goAllocBytes)
    });
    var net = data.network || {};
    document.getElementById('rxVal').textContent = fmtBytes(net.rxBytes);
    document.getElementById('rxSub').textContent = tr('rxSub', { rate: fmtBytes(net.rxBytesPerSec) });
    document.getElementById('txVal').textContent = fmtBytes(net.txBytes);
    document.getElementById('txSub').textContent = tr('txSub', { rate: fmtBytes(net.txBytesPerSec) });
    document.getElementById('instVal').textContent = tr('servers', { count: data.instanceCount });
    document.getElementById('instSub').textContent = tr('pendingRequests', { count: data.pending });
    var tunnel = data.tunnel || {};
    document.getElementById('reqVal').textContent = String(tunnel.requestsTotal || 0);
    document.getElementById('reqSub').textContent = tr('tunnelSub', {
      proxied: tunnel.requestsProxied || 0, timedOut: tunnel.requestsTimedOut || 0, responses: tunnel.responsesReceived || 0
    });
    var body = document.getElementById('instancesBody');
    clear(body);
    (data.instances || []).forEach(function (inst) {
      var tr_ = document.createElement('tr');
      if (inst.disabled) {
        tr_.appendChild(cell(tr('disabled'), 'offline'));
      } else {
        tr_.appendChild(cell(inst.online ? tr('online') : tr('offline'), inst.online ? 'online' : 'offline'));
      }
      var originTd = document.createElement('td'); var code = document.createElement('code'); code.textContent = inst.origin; originTd.appendChild(code); tr_.appendChild(originTd);
      tr_.appendChild(cell(inst.name || '—'));
      tr_.appendChild(cell(String(inst.pending || 0)));
      tr_.appendChild(cell(inst.lastClientIp || '—'));
      tr_.appendChild(cell(inst.lastSeenAt ? timeAgo(inst.lastSeenAt) : tr('never')));
      tr_.appendChild(cell(new Date(inst.createdAt).toLocaleString(lang === 'ja' ? 'ja-JP' : undefined)));
      var actionsTd = document.createElement('td');
      var toggleBtn = document.createElement('button');
      toggleBtn.type = 'button'; toggleBtn.className = 'small-btn';
      toggleBtn.textContent = inst.disabled ? tr('enable') : tr('disable');
      toggleBtn.addEventListener('click', function () { updateInstance(inst.id, !inst.disabled); });
      actionsTd.appendChild(toggleBtn);
      var removeBtn = document.createElement('button');
      removeBtn.type = 'button'; removeBtn.className = 'small-btn danger';
      removeBtn.textContent = tr('remove');
      removeBtn.addEventListener('click', function () { removeInstance(inst.id, inst.origin); });
      actionsTd.appendChild(removeBtn);
      tr_.appendChild(actionsTd);
      body.appendChild(tr_);
    });
  }
  async function adminAction(path, options) {
    var token = sessionStorage.getItem(tokenKey) || '';
    var resp = await fetch(path, Object.assign({}, options, { headers: { 'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json' } }));
    if (resp.status === 401) { sessionStorage.removeItem(tokenKey); showLogin(); return false; }
    if (!resp.ok) {
      var message = 'HTTP ' + resp.status;
      try { var data = await resp.json(); if (data && data.error && data.error.message) message = data.error.message; } catch (e) {}
      document.getElementById('loginError').textContent = tr('actionFailed', { msg: message });
      return false;
    }
    return true;
  }
  async function updateInstance(id, disabled) {
    if (await adminAction('/relay/v1/admin/instances/' + encodeURIComponent(id), { method: 'PATCH', body: JSON.stringify({ disabled: disabled }) })) {
      refresh();
    }
  }
  async function removeInstance(id, origin) {
    if (!confirm(tr('confirmRemove', { origin: origin }))) return;
    if (await adminAction('/relay/v1/admin/instances/' + encodeURIComponent(id), { method: 'DELETE' })) {
      refresh();
    }
  }
  async function refresh() {
    var token = sessionStorage.getItem(tokenKey) || '';
    if (!token) { showLogin(); return; }
    try {
      var resp = await fetch('/relay/v1/admin/overview', { headers: { 'Authorization': 'Bearer ' + token } });
      if (resp.status === 401) { sessionStorage.removeItem(tokenKey); showLogin(); return; }
      if (!resp.ok) throw new Error('HTTP ' + resp.status);
      render(await resp.json());
      clearTimeout(timer);
      timer = setTimeout(refresh, 2000);
    } catch (err) {
      document.getElementById('loginError').textContent = tr('loadFailed', { msg: err.message });
      timer = setTimeout(refresh, 5000);
    }
  }
  function showLogin() {
    document.getElementById('dashboard').classList.add('hidden');
    document.getElementById('login').classList.remove('hidden');
    var input = document.getElementById('tokenInput'); if (input) input.focus();
  }
  function login() {
    var input = document.getElementById('tokenInput');
    var token = input.value.trim();
    if (!token) { document.getElementById('loginError').textContent = tr('tokenEmpty'); return; }
    sessionStorage.setItem(tokenKey, token);
    document.getElementById('loginError').textContent = '';
    refresh();
  }
  document.getElementById('loginBtn').addEventListener('click', login);
  document.getElementById('tokenInput').addEventListener('keydown', function (e) { if (e.key === 'Enter') login(); });
  document.getElementById('langBtn').addEventListener('click', function () {
    lang = lang === 'ja' ? 'en' : 'ja';
    try { localStorage.setItem(localeKey, lang); } catch (e) {}
    applyLanguage();
  });
  applyLanguage();
  refresh();
})();
</script>
</body>
</html>
`
