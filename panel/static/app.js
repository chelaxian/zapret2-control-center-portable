"use strict";

const APP = {
  zapret: null,
  tasks: [],
  tasksPaused: false,
  events: [],
  dashboard: null,
  services: {},
  strategies: [],
  catalog: [],
  dns: null,
  provider: null,
  providerLoading: false,
  activePage: localStorage.getItem("zapret2-page") || "overview",
  expanded: new Set(JSON.parse(localStorage.getItem("zapret2-expanded-v2") || "[]")),
  dnsExpanded: new Set(),
  expandedStrategyGroups: new Set(),
  subdomains: {},
  subdomainPages: {},
  lastActiveTasks: new Set(),
};

const PAGE_META = {
  overview: ["Обзор", "Состояние обхода и последние измерения"],
  services: ["Сервисы", "Hostlist, стратегии и фактический эффект"],
  diagnostics: ["Диагностика", "Провайдер, DNS и методы блокировок"],
  strategies: ["Стратегии", "Каталог desync-профилей zapret2"],
  catalog: ["Каталог сервисов", "Готовые наборы популярных доменов"],
  dns: ["DNS-маршрутизация", "SmartDNS для сервисов с геоограничениями"],
  logs: ["Логи", "История запросов диагностики и подбора стратегий"],
  peers: ["Панели", "Переход между консолями устройств"],
  settings: ["Настройки", "Запуск, резервные копии и итоговая команда"],
};

const $ = (id) => document.getElementById(id);
// Служебные списки стратегий могут уже быть записаны как сервисы в старых данных.
// Скрываем их только в интерфейсе, не меняя рабочий пресет и содержимое списков.
function setServiceData(hosts, dashboard) {
  const entries = Object.entries(hosts.services || {});
  const visible = entries.filter(([, service]) => {
    const filename = String(service.list || "").toLowerCase();
    return filename !== "list-bypass.txt" && !filename.startsWith("list-custom-");
  });
  APP.services = Object.fromEntries(visible);
  const ids = new Set(visible.map(([id]) => id));
  APP.dashboard = {
    ...dashboard,
    totals: {...dashboard.totals, services: visible.length},
    services: (dashboard.services || []).filter((row) => ids.has(row.id)),
  };
}
const esc = (value) => String(value ?? "")
  .replaceAll("&", "&amp;").replaceAll("<", "&lt;")
  .replaceAll(">", "&gt;").replaceAll('"', "&quot;").replaceAll("'", "&#039;");

function toast(message, type = "info", timeout = 5200) {
  const node = document.createElement("div");
  node.className = `toast ${type}`;
  node.innerHTML = `<span>${esc(message)}</span><button type="button" aria-label="Закрыть">×</button>`;
  node.querySelector("button").onclick = () => node.remove();
  $("toast-stack").appendChild(node);
  window.setTimeout(() => node.remove(), timeout);
}

async function api(path, body, timeout = 30000) {
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), timeout);
  try {
    const response = await fetch(path, {
      method: body === undefined ? "GET" : "POST",
      headers: body === undefined ? {} : {"Content-Type": "application/json"},
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: controller.signal,
      cache: "no-store",
    });
    const text = await response.text();
    let data = {};
    try { data = text ? JSON.parse(text) : {}; }
    catch { data = {error: text || `HTTP ${response.status}`}; }
    if (!response.ok) throw new Error(data.error || data.message || `HTTP ${response.status}`);
    return data;
  } catch (error) {
    if (error.name === "AbortError") throw new Error(`таймаут операции (${Math.round(timeout / 1000)} с)`);
    throw error;
  } finally {
    clearTimeout(timer);
  }
}

async function withBusy(button, operation) {
  if (!button || button.disabled) return;
  const original = button.textContent;
  const label = button.dataset.busyLabel || original;
  button.disabled = true;
  button.classList.add("busy");
  button.textContent = label;
  try { return await operation(); }
  catch (error) {
    toast(error.message || String(error), "error", 8000);
    return undefined;
  } finally {
    button.textContent = original;
    button.classList.remove("busy");
    button.disabled = false;
    renderRuntime();
  }
}

function immediateApply() {
  return localStorage.getItem("zapret2-quick-apply") !== "false";
}

function setImmediateApply(value) {
  localStorage.setItem("zapret2-quick-apply", value ? "true" : "false");
  $("quick-apply").checked = value;
  $("settings-quick-apply").checked = value;
}

const STARTUP_SETTINGS = {
  "settings-startup-engine": "startup_update_engine",
  "settings-startup-services": "startup_update_services",
  "settings-startup-strategies": "startup_update_strategies",
  "settings-startup-dns": "startup_update_dns",
  "settings-startup-scan": "startup_auto_scan",
};

function renderStartupSettings(state) {
  const values = state?.startup_automation || {};
  for (const [control, key] of Object.entries(STARTUP_SETTINGS)) {
    const node = $(control);
    if (node && !node.dataset.busy) node.checked = values[key] !== false;
  }
}

function ago(ts) {
  if (!ts) return "нет замера";
  const seconds = Math.max(0, Date.now() / 1000 - ts);
  if (seconds < 80) return "только что";
  if (seconds < 3600) return `${Math.round(seconds / 60)} мин назад`;
  if (seconds < 86400) return `${Math.round(seconds / 3600)} ч назад`;
  return `${Math.round(seconds / 86400)} дн назад`;
}

function timeOnly(ts) {
  if (!ts) return "--:--";
  return new Date(ts * 1000).toLocaleTimeString("ru-RU", {hour: "2-digit", minute: "2-digit"});
}

function setPage(name) {
  if (!PAGE_META[name]) name = "overview";
  APP.activePage = name;
  localStorage.setItem("zapret2-page", name);
  document.querySelectorAll("[data-page-panel]").forEach((node) => {
    node.classList.toggle("active", node.dataset.pagePanel === name);
  });
  document.querySelectorAll(".nav-item").forEach((node) => {
    node.classList.toggle("active", node.dataset.page === name);
  });
  $("page-title").textContent = PAGE_META[name][0];
  $("page-subtitle").textContent = PAGE_META[name][1];
  if ((name === "overview" || name === "diagnostics") && !APP.provider && !APP.providerLoading) {
    loadProvider();
  }
  if (name === "dns" && !APP.dns) refreshDns(true);
  if (name === "logs") refreshLogs();
  if (name === "peers") refreshPeers();
  if (name === "settings") loadLogSettings();
  window.scrollTo({top: 0, behavior: "instant"});
}

function runtimeLabel(zapret) {
  if (!zapret) return {cls: "unknown", title: "Состояние неизвестно", detail: ""};
  if (zapret.stale) return {cls: "bad", title: "Capture не подтверждён", detail: "нужен перезапуск"};
  if (zapret.running) {
    return {
      cls: "ok",
      title: "zapret2 работает",
      detail: `PID ${zapret.pids.join(", ")} · драйвер ${zapret.driver}`,
    };
  }
  return {cls: "bad", title: "zapret2 остановлен", detail: `драйвер ${zapret.driver}`};
}

function renderRuntime() {
  const z = APP.zapret;
  const model = runtimeLabel(z);
  $("runtime-compact").innerHTML = `<span class="status-dot ${model.cls}"></span><span><strong>${esc(model.title)}</strong>${model.detail ? ` · ${esc(model.detail)}` : ""}</span>`;
  $("btn-start").disabled = !z || z.running;
  $("btn-stop").disabled = !z || !z.running;
  $("btn-restart").disabled = !z;
  if ($("autostart")) $("autostart").checked = Boolean(z?.autostart);
  renderSettingsRuntime();
}

function totalRescued() {
  return (APP.dashboard?.services || []).reduce((sum, row) => sum + row.rescued, 0);
}

function totalRegressions() {
  return (APP.dashboard?.services || []).reduce((sum, row) => sum + row.regressions, 0);
}

function renderOverview() {
  const dashboard = APP.dashboard;
  if (!dashboard) return;
  const z = runtimeLabel(APP.zapret);
  const after = dashboard.totals.after;
  const comparable = after.accessible + after.blocked;
  const score = dashboard.totals.score;
  const rescued = totalRescued();
  const regressions = totalRegressions();
  $("overview-metrics").innerHTML = [
    metricHtml("Движок", z.title, z.cls === "ok" ? "good" : "bad", z.detail || "Нет данных"),
    metricHtml("Последний замер с обходом", score == null ? "Нет замера" : `${score}%`, score === 100 ? "good" : score >= 80 ? "warning" : "bad", comparable ? `${after.accessible} отвечают · ${after.blocked} подавляются${after.nonblock ? ` · ${after.nonblock} отдельно` : ""} · ${ago(after.latest_ts)}` : "Сравнимых данных нет"),
    metricHtml("Обход восстановил", String(rescued), rescued ? "good" : "", `из ${dashboard.totals.hosts} отслеживаемых хостов`),
    metricHtml("Регрессии", String(regressions), regressions ? "bad" : "good", regressions ? "после обхода стало хуже" : "ухудшений не найдено"),
  ].join("");
  renderRecommendations();
  renderOverviewServices();
  renderEvents();
}

function metricHtml(label, value, valueClass, detail) {
  return `<article class="metric"><div><div class="metric-label">${esc(label)}</div><div class="metric-value ${valueClass}">${esc(value)}</div></div><div class="metric-detail">${esc(detail)}</div></article>`;
}

const SERVICE_STATUS = {
  effective: ["Обход работает", "effective"],
  healthy: ["Доступен", "healthy"],
  direct: ["Прямой трафик", "direct"],
  failing: ["Есть блокировки", "failing"],
  regressed: ["Стало хуже", "regressed"],
  unknown: ["Нет замера", "unknown"],
};

function serviceStatus(row) {
  if (row.after?.nonblock && ["effective", "healthy"].includes(row.status))
    return ["Есть хосты отдельно", "unknown"];
  return SERVICE_STATUS[row.status] || SERVICE_STATUS.unknown;
}

function measureHtml(measure) {
  if (!measure || !measure.measured) return `<span class="measure-inline"><i class="status-dot neutral"></i><b>Нет данных</b></span>`;
  const comparable = measure.accessible + measure.blocked;
  const cls = measure.blocked ? "bad" : measure.nonblock ? "neutral" : "ok";
  const rate = measure.success_rate == null ? "--" : `${measure.success_rate}%`;
  return `<span class="measure-inline"><i class="status-dot ${cls}"></i><b>${esc(rate)}</b><small>${measure.accessible}/${comparable}${measure.nonblock ? ` · ${measure.nonblock} отдельно` : ""}</small></span>`;
}

function effectHtml(row) {
  if (row.regressions) return `<strong class="effect-negative">-${row.regressions}</strong><small> регрессий</small>`;
  if (row.rescued) return `<strong class="effect-positive">+${row.rescued}</strong><small> восстановлено</small>`;
  return `<span class="effect-neutral">Без изменения</span>`;
}

const serviceGroupCollapsed = {
  services: {catalog: false, custom: false},
  overview: {catalog: false, custom: false},
  diagnostics: {catalog: false, custom: false},
};

function tableServiceGroups(table, page, rows, renderRow, columns) {
  const groups = [
    ['catalog', 'Каталог', rows.filter((row) => APP.services[row.id]?.catalog)],
    ['custom', 'Пользовательские', rows.filter((row) => !APP.services[row.id]?.catalog)],
  ];
  const body = groups.filter(([, , items]) => items.length).map(([key, title, items]) => {
    const collapsed = serviceGroupCollapsed[page][key];
    return `<tbody><tr class="table-group-row"><td colspan="${columns}"><button class="table-group-toggle" data-table-group="${key}" aria-expanded="${!collapsed}"><span aria-hidden="true">${collapsed ? '▸' : '▾'}</span> ${title} <span class="tag">${items.length}</span></button></td></tr>${collapsed ? '' : items.map(renderRow).join('')}</tbody>`;
  }).join('');
  table.insertAdjacentHTML('beforeend', body);
  table.querySelectorAll('[data-table-group]').forEach((button) => button.addEventListener('click', () => {
    const key = button.dataset.tableGroup;
    serviceGroupCollapsed[page][key] = !serviceGroupCollapsed[page][key];
    if (page === 'overview') renderOverviewServices(); else renderDiagnostics();
  }));
}

function renderOverviewServices() {
  const table = $("overview-services");
  const rows = APP.dashboard?.services || [];
  table.innerHTML = `<thead><tr><th style="width:26%">Сервис</th><th style="width:17%">Без обхода</th><th style="width:17%">С обходом</th><th style="width:16%">Эффект</th><th style="width:24%">Стратегия</th></tr></thead>`;
  tableServiceGroups(table, 'overview', rows, (row) => {
    const status = serviceStatus(row);
    return `<tr data-open-service="${esc(row.id)}"><td class="service-title-cell"><strong>${esc(row.name)}</strong><small>${esc(status[0])} · ${row.host_count} хостов</small></td><td>${measureHtml(row.before)}</td><td>${measureHtml(row.after)}</td><td>${effectHtml(row)}</td><td><span class="state-pill ${status[1]}">${esc(row.strategy_title)}</span></td></tr>`;
  }, 5);
}

function renderRecommendations() {
  const box = $("recommendations");
  const rows = APP.dashboard?.recommendations || [];
  if (!rows.length) {
    box.innerHTML = `<div class="empty-state">Нужны измерения, чтобы дать рекомендации.</div>`;
    return;
  }
  box.innerHTML = rows.map((rec) => `<article class="recommendation ${esc(rec.severity)}"><span class="recommendation-bar"></span><div><strong>${esc(rec.title)}</strong><p>${esc(rec.detail)}</p></div>${rec.action ? `<button class="btn small" data-recommendation="${esc(rec.id)}">${esc(rec.action.label)}</button>` : ""}</article>`).join("");
}

function renderEvents() {
  const box = $("event-list");
  if (!APP.events.length) {
    box.className = "event-list muted-empty";
    box.textContent = "Событий пока нет";
    return;
  }
  box.className = "event-list";
  box.innerHTML = APP.events.map((event) => `<div class="event-row ${esc(event.level)}"><span class="event-time">${esc(timeOnly(event.ts))}</span><span class="event-scope">${esc(event.scope)}</span><span class="event-message">${esc(event.message)}</span></div>`).join("");
}

function providerRows(provider) {
  const proxy = provider?.proxy_egress;
  return [
    ["Провайдерский IPv4", provider?.ipv4 || provider?.ip || "Не определён"],
    ["Провайдер", provider?.provider_label && provider.provider_label !== provider?.isp
      ? `${provider.provider_label} · ${provider.isp || ""}`.replace(/ · $/, "")
      : provider?.isp || "Не определён"],
    ["Автономная система", provider?.asn || "Не определена"],
    ["Прокси/VPN-выход", proxy ? `${proxy.ip}${proxy.isp ? ` · ${proxy.isp}` : ""}` : "Не обнаружен"],
    ["IPv6", provider?.ipv6 || "Не активен"],
    ["Расположение", [provider?.city, provider?.country].filter(Boolean).join(", ") || "Не определено"],
    ["DNS-маршрут", provider?.dns_proxy ? `${provider.dns_proxy.proxied} из ${provider.dns_proxy.total} через ControlD` : "Прямой или не измерен"],
  ];
}

function renderProvider() {
  const provider = APP.provider;
  if (APP.providerLoading) {
    $("provider-summary").innerHTML = `<div class="muted-empty">Определяю внешний канал...</div>`;
    $("provider-details").innerHTML = `<div class="muted-empty">Диагностика выполняется...</div>`;
    return;
  }
  const rows = providerRows(provider);
  $("provider-summary").innerHTML = rows.slice(0, 4).map(([key, value]) => `<div class="kv-line"><span>${esc(key)}</span><strong>${esc(value)}</strong></div>`).join("") + (provider?.error ? `<div class="provider-error">${esc(provider.error)}</div>` : "");
  $("provider-details").innerHTML = rows.map(([key, value]) => `<div class="kv-item"><span>${esc(key)}</span><strong>${esc(value)}</strong></div>`).join("") + (provider?.error ? `<div class="provider-error" style="grid-column:1/-1">${esc(provider.error)}</div>` : "");
  renderBlockingMethods();
}

function localBlockingMethods() {
  const states = {};
  for (const service of Object.values(APP.services)) {
    for (const host of service.hosts || []) {
      const state = host.off?.state;
      if (state && state !== "ok") states[state] = (states[state] || 0) + 1;
    }
  }
  const methods = [];
  const tls = (states.tls_rst || 0) + (states.tls_timeout || 0);
  const http = (states.http_rst || 0) + (states.http_timeout || 0);
  const tcp = (states.tcp_rst || 0) + (states.tcp_timeout || 0);
  if (tls) methods.push({name: "DPI по SNI / ClientHello", detail: `TLS обрывается у ${tls} хостов после успешного TCP-соединения.`, cure: "Подход: multisplit/multidisorder, затем fake или tcpseg."});
  if (http) methods.push({name: "DPI по содержимому HTTP", detail: `Незашифрованный запрос обрывается у ${http} хостов.`, cure: "Подход: fakeddisorder для HTTP/80."});
  if (tcp) methods.push({name: "Блокировка по IP или маршруту", detail: `TCP-соединение не устанавливается у ${tcp} хостов.`, cure: "zapret2 обычно не помогает: нужен другой DNS-маршрут, IP или туннель."});
  if (states.dns_blocked) methods.push({name: "Подмена DNS", detail: `Подставной адрес найден у ${states.dns_blocked} хостов.`, cure: "Нужен защищённый или проксируемый DNS."});
  return methods;
}

function renderBlockingMethods() {
  const box = $("blocking-methods");
  const methods = (APP.provider?.methods?.length ? APP.provider.methods : localBlockingMethods());
  if (!methods.length) {
    box.innerHTML = `<div class="method-item info"><strong>Нужен прямой замер</strong><p>Тип блокировки определяется по последней проверке без zapret2. HTTP-ответы, DNS/IP-сбои и разрыв ClientHello учитываются отдельно.</p></div>`;
    return;
  }
  box.innerHTML = methods.map((method) => `<article class="method-item"><strong>${esc(method.name)}</strong><p>${esc(method.detail)}</p><p class="method-cure">${esc(method.cure)}</p></article>`).join("");
}

async function loadProvider(force = false) {
  if (APP.providerLoading || (APP.provider && !force)) return;
  APP.providerLoading = true;
  renderProvider();
  try {
    APP.provider = await api("/api/isp", undefined, 12000);
  } catch (error) {
    APP.provider = {methods: [], error: `Диагностика канала: ${error.message}`};
  } finally {
    APP.providerLoading = false;
    renderProvider();
    renderStrategies();
  }
}

function strategyOptions(current, serviceId, inherited = null) {
  const options = [];
  if (inherited !== null) options.push(`<option value="" ${!current ? "selected" : ""}>Как у сервиса: ${esc(inherited)}</option>`);
  options.push(`<option value="bypass" ${current === "bypass" ? "selected" : ""}>Не трогать (прямой трафик)</option>`);
  for (const strategy of APP.strategies) {
    if (strategy.id === "ratu_mtproxy_ipset" && serviceId !== "mtproxy") continue;
    const selected = strategy.id === current ? "selected" : "";
    const cost = strategy.cost === "low" ? "лёгкая" : strategy.cost === "medium" ? "средняя" : "тяжёлая";
    options.push(`<option value="${esc(strategy.id)}" ${selected}>${esc(strategy.title)} · ${cost}</option>`);
  }
  return options.join("");
}

function measureBox(label, measure) {
  if (!measure || !measure.measured) return `<div class="measure-box"><span>${esc(label)}</span><strong>Нет замера</strong><small>данные отсутствуют</small></div>`;
  const comparable = measure.accessible + measure.blocked;
  const rate = measure.success_rate == null ? "--" : `${measure.success_rate}%`;
  return `<div class="measure-box"><span>${esc(label)}</span><strong>${esc(rate)}</strong><small>${measure.accessible}/${comparable} отвечают${measure.nonblock ? ` · ${measure.nonblock} отдельно` : ""}</small></div>`;
}

function hostSlot(slot) {
  if (!slot) return `<span class="host-status"><i class="status-dot neutral"></i><span>Нет данных</span></span>`;
  const category = slot.category || (slot.state === "ok" && slot.code ? "ok" : "blocked");
  const dot = category === "ok" ? "ok" : category === "warn" ? "warn" : category === "blocked" ? "bad" : "neutral";
  const text = slot.code ? `${slot.protocol === "smtp" || slot.detail?.startsWith("SMTP:") ? "SMTP" : "HTTP"} ${slot.code}` : (slot.hint || slot.state || "Неизвестно");
  const title = [slot.ip, slot.cert ? `сертификат ${slot.cert}` : "", slot.detail || ""].filter(Boolean).join(" · ");
  return `<span class="host-status" title="${esc(title)}"><i class="status-dot ${dot}"></i><span>${esc(text)}</span>${slot.ms ? `<small>${slot.ms} мс</small>` : ""}</span>`;
}

function legacyHostNote(host) {
  const name = host.toLowerCase().replace(/\.$/, '');
  if (name.startsWith('youtubego.')) return '<span class="host-meta" title="YouTube Go закрыт в 2022 году; автоматический подбор отключён, ручной доступен">устаревший продукт</span>';
  if (['tweetdeck.com', 'pbs-ak.twimg.com', 'telegram-cdn.org', 'discordpartygames.com'].includes(name)) return '<span class="host-meta" title="Низкий приоритет: автоматический подбор отключён, ручной доступен; статус сервиса не подтверждён">проверить актуальность</span>';
  return '';
}

const youtubeDomainGroups = [
  ['Региональные домены YouTube · A–C', `youtube.ae youtube.al youtube.am youtube.at youtube.az youtube.ba youtube.be youtube.bg youtube.bh youtube.bo youtube.by youtube.ca youtube.cat youtube.ch youtube.cl youtube.co`],
  ['Региональные домены YouTube · co', `youtube.co.ae youtube.co.at youtube.co.cr youtube.co.hu youtube.co.id youtube.co.il youtube.co.in youtube.co.jp youtube.co.ke youtube.co.kr youtube.co.ma youtube.co.nz youtube.co.th youtube.co.tz youtube.co.ug youtube.co.uk youtube.co.ve youtube.co.za youtube.co.zw`],
  ['Региональные домены YouTube · com', `youtube.com.ar youtube.com.au youtube.com.az youtube.com.bd youtube.com.bh youtube.com.bo youtube.com.br youtube.com.by youtube.com.co youtube.com.do youtube.com.ec youtube.com.ee youtube.com.eg youtube.com.es youtube.com.gh youtube.com.gr youtube.com.gt youtube.com.hk youtube.com.hn youtube.com.hr youtube.com.jm youtube.com.jo youtube.com.kw youtube.com.lb youtube.com.lv youtube.com.ly youtube.com.mk youtube.com.mt youtube.com.mx youtube.com.my youtube.com.ng youtube.com.ni youtube.com.om youtube.com.pa youtube.com.pe youtube.com.ph youtube.com.pk youtube.com.pt youtube.com.py youtube.com.qa youtube.com.ro youtube.com.sa youtube.com.sg youtube.com.sv youtube.com.tn youtube.com.tr youtube.com.tw youtube.com.ua youtube.com.uy youtube.com.ve`],
  ['Региональные домены YouTube · C–V', `youtube.cr youtube.cz youtube.de youtube.dk youtube.ee youtube.es youtube.fi youtube.fr youtube.ge youtube.gr youtube.gt youtube.hk youtube.hr youtube.hu youtube.ie youtube.in youtube.iq youtube.is youtube.it youtube.jo youtube.jp youtube.kr youtube.kz youtube.la youtube.lk youtube.lt youtube.lu youtube.lv youtube.ly youtube.ma youtube.md youtube.me youtube.mk youtube.mn youtube.mx youtube.my youtube.ng youtube.ni youtube.nl youtube.no youtube.pa youtube.pe youtube.ph youtube.pk youtube.pl youtube.pr youtube.pt youtube.qa youtube.ro youtube.rs youtube.ru youtube.sa youtube.se youtube.sg youtube.si youtube.sk youtube.sn youtube.soy youtube.sv youtube.tn youtube.tv youtube.ua youtube.ug youtube.uy youtube.vn`],
  ['Домены YouTube Go', `youtubego.co.id youtubego.co.in youtubego.com youtubego.com.br youtubego.id youtubego.in`],
].map(([title, domains]) => ({title, domains: new Set(domains.split(/\s+/))}));
const expandedYoutubeGroups = new Set();

function pruneInlineSubdomainActions(root = document) {
  root.querySelectorAll('.host-actions, .service-actions').forEach((box) => {
    box.querySelectorAll('[data-sub-check], [data-sub-service]').forEach((btn) => btn.remove());
  });
}

function renderHostRow(host, serviceId, service, showService = false) {
  const group = APP.subdomains[host.host];
  const hasSubdomainList = group && Number(group.total) >= 2;
  const page = hasSubdomainList ? APP.subdomainPages[host.host] : null;
  const childRows = page ? `<tr><td colspan="5"><div class="subdomain-list"><div class="catalog-bottom"><span>Поддомены ${page.offset + 1}–${page.offset + page.hosts.length} из ${page.total}</span><span><button class="btn small" data-sub-page="${esc(host.host)}" data-offset="${Math.max(0, page.offset - 100)}" ${page.offset === 0 ? 'disabled' : ''}>Назад</button> <button class="btn small" data-sub-page="${esc(host.host)}" data-offset="${page.offset + 100}" ${page.offset + 100 >= page.total ? 'disabled' : ''}>Далее</button></span></div><table class="host-table"><tbody>${page.hosts.map(item => `<tr><td>${esc(item.host)}${item.retry_paused ? ` <span class="host-meta">Проверки приостановлены</span> <button class="btn small" data-retry-enable="${esc(item.host)}">Снять отметку</button>` : ""}</td><td>${hostSlot(item.off)}</td><td>${hostSlot(item.on)}</td><td>${item.strategy ? esc(item.strategy) : (host.strategy === 'bypass' && !host.wildcard_scope ? 'Как у сервиса' : 'Как у домена')}</td><td><button class="btn small" data-sub-scan="${esc(item.host)}" data-root="${esc(host.host)}">Подобрать</button></td></tr>`).join('')}</tbody></table></div></td></tr>` : '';
  const conflict = group?.conflicts?.length ? `<details><summary>⚠ Общий домен: ${group.conflicts.length}</summary><small>${group.conflicts.map(c => `${esc(c.domain)} · ${esc(c.service_name || c.service)}${c.portal ? ` (${esc(c.portal)})` : ''}${c.strategy_title ? ` · ${esc(c.strategy_title)}` : ' · только в каталоге'}`).join('<br>')}</small></details>` : '';
  return `<tr class="${host.enabled ? '' : 'host-disabled'}"><td>${hasSubdomainList ? `<button class="btn small" data-sub-expand="${esc(host.host)}">${page ? '▾' : '▸'}</button> ` : ''}<span class="host-name">${esc(host.host)}</span>${host.retry_paused ? `<span class="host-meta">Подбор и проверка приостановлены</span> <button class="btn small" data-retry-enable="${esc(host.host)}">Снять отметку</button>` : ""}${showService ? `<span class="host-meta">${esc(service.display_name)}</span>` : ""}${legacyHostNote(host.host)}${group ? `<small> ${group.checked}/${group.total} проверено</small>${host.strategy === 'bypass' && !host.wildcard_scope ? '<span class="host-meta" title="Прямой режим только для этого адреса">прямой</span>' : ''}${conflict}` : ''}</td><td>${hostSlot(host.off)}</td><td>${hostSlot(host.on)}</td><td><select data-host-strategy="${esc(host.host)}" data-service-id="${esc(serviceId)}" aria-label="Стратегия ${esc(host.host)}">${strategyOptions(host.strategy, serviceId, service.strategy_title)}</select></td><td><div class="host-actions"><button class="btn small ${host.enabled ? 'toggle-on' : 'toggle-off'}" data-toggle-host="${esc(host.host)}" data-enabled="${host.enabled}">${host.enabled ? 'Вкл' : 'Выкл'}</button>${group ? `<button class="btn small" data-test-menu-host="${esc(host.host)}" aria-haspopup="menu" aria-expanded="false">Тест</button>` : `<button class="btn small" data-scan-host="${esc(host.host)}">Тест</button>`}<button class="btn small danger-quiet" data-delete-host="${esc(host.host)}">×</button></div></td></tr>${childRows}`;
}

function hostTableMarkup(rows) {
  return `<div class="table-scroll"><table class="host-table"><thead><tr><th style="width:24%">Хост</th><th style="width:18%">Без обхода</th><th style="width:18%">С обходом</th><th style="width:27%">Индивидуальная стратегия</th><th style="width:13%"></th></tr></thead><tbody>${rows}</tbody></table></div>`;
}

function hostTable(serviceId, service) {
  if (!service.hosts.length) return `<div class="empty-state">В списке пока нет хостов.</div>`;
  const childHosts = new Set(Object.values(APP.subdomains).flatMap(group => group.service === serviceId ? Object.keys(group.childOwners || {}) : []));
  const renderHost = (host) => renderHostRow(host, serviceId, service);
  const hosts = service.hosts.filter(host => !childHosts.has(host.host) || APP.subdomains[host.host]);
  const groups = serviceId === 'youtube' ? youtubeDomainGroups : [];
  const groupedNames = new Set(groups.flatMap(group => [...group.domains]));
  const mainRows = hosts.filter(host => !groupedNames.has(host.host)).map(renderHost).join('');
  const groupedRows = groups.map((group, index) => {
    const members = hosts.filter(host => group.domains.has(host.host));
    if (!members.length) return '';
    const expanded = expandedYoutubeGroups.has(index);
    return `<tr class="youtube-group-row"><td colspan="5"><button class="youtube-group-toggle" data-youtube-group="${index}" aria-expanded="${expanded}">${expanded ? '▾' : '▸'} ${esc(group.title)} <span class="tag">${members.length}</span></button></td></tr>${expanded ? members.map(renderHost).join('') : ''}`;
  }).join('');
  return hostTableMarkup(mainRows + groupedRows);
}

function renderStrategyGroups(box, search, category) {
  const allHosts = new Map(Object.values(APP.services).flatMap(service => service.hosts.map(host => [host.host, host])));
  const strategyTitles = new Map(APP.strategies.map(strategy => [strategy.id, strategy.title]));
  const parents = new Map();
  for (const [root, group] of Object.entries(APP.subdomains)) {
    for (const child of Object.keys(group.childOwners || {})) {
      if (root.length > (parents.get(child)?.length || 0)) parents.set(child, root);
    }
  }

  const groups = new Map();
  for (const [serviceId, service] of Object.entries(APP.services)) {
    if (category && service.category !== category) continue;
    const matchesService = [serviceId, service.display_name, service.description]
      .some(value => String(value ?? "").toLowerCase().includes(search));
    for (const host of service.hosts) {
      if (!matchesService && !host.host.toLowerCase().includes(search)) continue;
      const parent = allHosts.get(parents.get(host.host));
      const inherited = parent?.enabled && (parent.strategy !== "bypass" || parent.wildcard_scope)
        && strategyTitles.has(parent.strategy) ? parent.strategy : service.strategy;
      const assigned = strategyTitles.has(host.strategy) ? host.strategy : inherited;
      const strategy = !host.enabled ? "disabled"
        : [service.strategy, host.strategy, inherited].includes("bypass") ? "bypass" : assigned;
      const title = strategy === "disabled" ? "Отключённые хосты"
        : strategy === "bypass" ? "Прямой трафик"
        : strategyTitles.get(strategy) || service.strategy_title || strategy;
      if (!groups.has(strategy)) groups.set(strategy, {title, hosts: []});
      groups.get(strategy).hosts.push({host, serviceId, service});
    }
  }
  if (!groups.size) {
    box.innerHTML = '<div class="empty-state">Хосты по этому фильтру не найдены.</div>';
    return;
  }

  const specialOrder = ["bypass", "disabled"];
  const sorted = [...groups].sort(([a, first], [b, second]) =>
    specialOrder.indexOf(a) - specialOrder.indexOf(b) || first.title.localeCompare(second.title, "ru"));
  box.innerHTML = sorted.map(([id, group]) =>
    `<details class="custom-services" data-host-strategy-group="${esc(id)}" ${search || APP.expandedStrategyGroups.has(id) ? "open" : ""}><summary>${esc(group.title)} <span class="tag">${group.hosts.length}</span></summary><div></div></details>`
  ).join("");
  for (const section of box.querySelectorAll("[data-host-strategy-group]")) {
    const id = section.dataset.hostStrategyGroup;
    const table = section.lastElementChild;
    const fillTable = () => {
      if (table.firstChild) return;
      const hosts = groups.get(id).hosts;
      hosts.sort((a, b) => a.host.host.localeCompare(b.host.host));
      table.innerHTML = hostTableMarkup(hosts.map(({host, serviceId, service}) => renderHostRow(host, serviceId, service, true)).join(""));
    };
    if (section.open) fillTable();
    section.addEventListener("toggle", () => {
      if (section.open) {
        if (!search) APP.expandedStrategyGroups.add(id);
        fillTable();
      } else if (!search) {
        APP.expandedStrategyGroups.delete(id);
      }
    });
  }
}

function renderServices() {
  const box = $("service-list");
  if (box.querySelector('[data-rename-input]')) return;
  const search = $("service-search").value.trim().toLowerCase();
  const category = $("service-category").value;
  if ($("service-group-by").value === "strategy") {
    renderStrategyGroups(box, search, category);
    return;
  }
  const dashboards = new Map((APP.dashboard?.services || []).map((row) => [row.id, row]));
  const rows = Object.entries(APP.services).filter(([id, service]) => {
    if (category && service.category !== category) return false;
    if (!search) return true;
    return [id, service.display_name, service.description, ...service.hosts.map((h) => h.host)]
      .filter(Boolean).some((value) => String(value).toLowerCase().includes(search));
  });
  if (!rows.length) {
    box.innerHTML = `<div class="empty-state">Сервисы по этому фильтру не найдены.</div>`;
    return;
  }
  const renderRow = ([id, service]) => {
    const dashboard = dashboards.get(id) || {status: "unknown", before: {}, after: {}, rescued: 0, regressions: 0};
    const status = serviceStatus(dashboard);
    const expanded = APP.expanded.has(id);
    return `<section class="service-block ${expanded ? "expanded" : ""}" data-service-block="${esc(id)}"><div class="service-row"><div class="service-main"><button class="expand-btn" data-expand-service="${esc(id)}" aria-label="${expanded ? "Свернуть" : "Развернуть"} ${esc(service.display_name)}">${expanded ? "▾" : "›"}</button><div class="service-copy"><strong>${esc(service.display_name)}</strong><small>${esc(service.description || id)}</small><div class="service-tags"><span class="tag">${service.hosts.length} хостов</span>${service.quic ? `<span class="tag">QUIC</span>` : ""}<span class="tag">${esc(service.category)}</span></div></div></div><span class="state-pill ${status[1]}">${esc(status[0])}</span>${measureBox("Без обхода", dashboard.before)}${measureBox("С обходом", dashboard.after)}<div class="strategy-cell"><label>Стратегия сервиса</label><select data-service-strategy="${esc(id)}" aria-label="Стратегия ${esc(service.display_name)}">${strategyOptions(service.strategy, id)}</select></div><div class="service-actions">${Object.values(APP.subdomains).some(group => group.service === id) ? `<button class="btn small" data-test-menu-service="${esc(id)}" aria-haspopup="menu" aria-expanded="false">Подобрать</button>` : `<button class="btn small" data-scan-service="${esc(id)}">Подобрать</button>`}<button class="btn small danger-quiet" data-delete-service="${esc(id)}" title="Удалить сервис">×</button></div></div><div class="service-details">${hostTable(id, service)}</div></section>`;
  };
  const custom = rows.filter(([, service]) => !service.catalog);
  const regular = rows.filter(([, service]) => service.catalog);
  const group = (key, title, items) => items.length ? `<details class="custom-services" data-service-group="${key}" ${serviceGroupCollapsed.services[key] ? '' : 'open'}><summary>${title} <span class="tag">${items.length}</span></summary>${items.map(renderRow).join('')}</details>` : '';
  box.innerHTML = group('catalog', 'Каталог', regular) + group('custom', 'Пользовательские', custom);
  pruneInlineSubdomainActions(box);
  box.querySelectorAll('[data-service-group]').forEach((element) => element.addEventListener('toggle', () => { serviceGroupCollapsed.services[element.dataset.serviceGroup] = !element.open; }));
  box.querySelectorAll('[data-service-block]').forEach((block) => {
    const id = block.dataset.serviceBlock;
    if (!APP.services[id]?.catalog) {
      const title = block.querySelector('.service-copy strong');
      title.dataset.renameService = id;
      title.title = 'Нажмите, чтобы переименовать';
      title.classList.add('editable-service-title');
      title.tabIndex = 0;
      title.setAttribute('role', 'button');
    }
  });
}

function populateServiceFilters() {
  const categories = [...new Set(Object.values(APP.services).map((service) => service.category).filter(Boolean))].sort();
  const current = $("service-category").value;
  $("service-category").innerHTML = `<option value="">Все категории</option>${categories.map((category) => `<option value="${esc(category)}">${esc(category)}</option>`).join("")}`;
  $("service-category").value = categories.includes(current) ? current : "";
  $("new-host-service").innerHTML = Object.entries(APP.services).map(([id, service]) => `<option value="${esc(id)}">${esc(service.display_name)}</option>`).join("");
}

function renderDiagnostics() {
  const table = $("diagnostic-table");
  const rows = APP.dashboard?.services || [];
  table.innerHTML = `<thead><tr><th style="width:23%">Сервис</th><th style="width:18%">Без обхода</th><th style="width:18%">С обходом</th><th style="width:12%">Восстановлено</th><th style="width:12%">Регрессии</th><th style="width:17%">Свежесть</th></tr></thead>`;
  tableServiceGroups(table, 'diagnostics', rows, (row) => `<tr data-open-service="${esc(row.id)}"><td class="service-title-cell"><strong>${esc(row.name)}</strong><small>${row.host_count} хостов</small></td><td>${measureHtml(row.before)}</td><td>${measureHtml(row.after)}</td><td class="${row.rescued ? "effect-positive" : "effect-neutral"}">${row.rescued}</td><td class="${row.regressions ? "effect-negative" : "effect-neutral"}">${row.regressions}</td><td>${esc(ago(row.latest_ts))}</td></tr>`, 6);
  renderProvider();
}

function strategyUsage(strategyId) {
  return Object.entries(APP.services)
    .filter(([, service]) => service.strategy === strategyId)
    .map(([, service]) => service.display_name);
}

function renderStrategies() {
  const query = $("strategy-search").value.trim().toLowerCase();
  const cost = $("strategy-cost").value;
  const providerSelect = $("strategy-provider");
  const selectedProvider = providerSelect.value;
  const providerGroups = new Map(APP.strategies.map((item) => [item.provider_key, item.provider_group]));
  providerSelect.innerHTML = `<option value="">Все провайдеры</option>${[...providerGroups.entries()]
    .sort((a, b) => String(a[1]).localeCompare(String(b[1]), "ru"))
    .map(([key, label]) => `<option value="${esc(key)}">${esc(label)}</option>`).join("")}`;
  providerSelect.value = providerGroups.has(selectedProvider) ? selectedProvider : "";
  const provider = providerSelect.value;
  const rows = APP.strategies.filter((strategy) => {
    if (cost && strategy.cost !== cost) return false;
    if (provider && strategy.provider_key !== provider) return false;
    if (!query) return true;
    return [strategy.id, strategy.title, strategy.note, strategy.args, strategy.family,
      strategy.provider_group, strategy.source]
      .some((value) => String(value).toLowerCase().includes(query));
  });
  $("strategy-count").textContent = `${rows.length} из ${APP.strategies.length}`;
  const detected = APP.provider?.provider_key;
  const detectedLabel = APP.provider?.provider_label || APP.provider?.isp;
  $("strategy-provider-hint").textContent = detected && detected !== "other"
    ? `Определён ${detectedLabel}: его группа показана первой, но финальный выбор подтверждает только живой тест.`
    : "Тяжёлые стратегии применяйте после проверки конкретного сервиса.";
  const card = (strategy) => {
    const usage = strategyUsage(strategy.id);
    const costLabel = strategy.cost === "low" ? "Низкая нагрузка" : strategy.cost === "medium" ? "Средняя нагрузка" : "Высокая нагрузка";
    const match = detected && strategy.provider_key === detected ? `<span class="tag provider-match">Ваш канал</span>` : "";
    return `<article class="strategy-card ${strategy.family === "special" ? "special" : ""}"><div class="strategy-card-head"><div><h3>${esc(strategy.title)}</h3><div class="strategy-id">${esc(strategy.id)}</div></div><div class="strategy-badges">${match}<span class="tag">${esc(strategy.family)}</span><span class="cost-pill ${esc(strategy.cost)}">${esc(costLabel)}</span></div></div><p class="strategy-note">${esc(strategy.note)}</p><div class="strategy-use">${esc(strategy.recommended_for)}</div><div class="strategy-source">Источник: ${esc(strategy.source)}</div><div class="strategy-usage">${usage.length ? `Используют: ${esc(usage.join(", "))}` : "Сейчас не назначена сервисам"}</div><div class="strategy-card-actions"><button class="btn small" data-toggle-strategy-args="${esc(strategy.id)}">Показать аргументы</button><button class="btn small" data-copy-strategy="${esc(strategy.id)}">Копировать</button></div><pre class="code-block strategy-args hidden" data-strategy-args="${esc(strategy.id)}">${esc(strategy.args)}</pre></article>`;
  };
  const groups = new Map();
  rows.forEach((strategy) => {
    const key = strategy.provider_group || "Универсальные";
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(strategy);
  });
  const groupOrder = [...groups.keys()].sort((a, b) => {
    const aMatch = groups.get(a).some((item) => item.provider_key === detected);
    const bMatch = groups.get(b).some((item) => item.provider_key === detected);
    if (aMatch !== bMatch) return aMatch ? -1 : 1;
    if (a === "Универсальные") return -1;
    if (b === "Универсальные") return 1;
    return a.localeCompare(b, "ru");
  });
  $("strategy-list").innerHTML = rows.length ? groupOrder.map((group) => {
    const items = groups.get(group);
    return `<section class="strategy-group"><div class="strategy-group-head"><h2>${esc(group)}</h2><span class="tag">${items.length} стратегий</span></div><div class="strategy-list">${items.map(card).join("")}</div></section>`;
  }).join("") : `<div class="empty-state">Стратегии по этому фильтру не найдены.</div>`;
}

function catalogSymbol(name) {
  return name.split(/[\s/]+/).filter(Boolean).slice(0, 2).map((part) => part[0]).join("").toUpperCase();
}

function serviceIcon(entry, compact = false) {
  const candidates = [entry.iplist_site, entry.name, ...(entry.domains || entry.hosts || [])];
  const domain = candidates.map(value => String(value || '').toLowerCase().replace(/^\*\./, ''))
    .find(value => /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(value));
  const img = domain ? `<img src="https://www.google.com/s2/favicons?domain=${encodeURIComponent(domain)}&amp;sz=64" alt="" loading="lazy" referrerpolicy="no-referrer" onload="this.classList.add('loaded')" onerror="this.hidden=true">` : '';
  return `<span class="catalog-symbol service-icon${compact ? ' service-icon-small' : ''}" aria-hidden="true"><span>${esc(catalogSymbol(entry.name))}</span>${img}</span>`;
}

let catalogRefreshToken = null;
async function previewCatalogRefresh(ids, button) {
  await withBusy(button, async () => {
    const result = await api('/api/catalog/refresh-preview', {services: ids}, 130000);
    catalogRefreshToken = result.token;
    const name = (id) => APP.catalog.find((entry) => entry.id === id)?.name || id;
    const unsupported = result.unsupported.map(name);
    const sections = Object.entries(result.suggestions).map(([id, hosts]) => {
      const missing = result.missing[id] || [];
      return `<section class="service-block" style="padding:12px;margin:8px 0"><strong>${esc(name(id))}</strong><small> · предложено: ${hosts.length}</small><div>${hosts.map((host) => `<label style="display:block;padding:3px"><input type="checkbox" data-refresh-id="${esc(id)}" value="${esc(host)}"> ${esc(host)}</label>`).join('') || '<p>Новых записей нет.</p>'}</div>${missing.length ? `<details><summary>Нет в источнике: ${missing.length}</summary><small>${missing.map(esc).join(', ')}</small><p>Отсутствие в источнике не означает, что домен больше не используется.</p></details>` : ''}</section>`;
    }).join('');
    $('catalog-refresh-results').innerHTML = `<p>Источник: iplist.opencck.org, домены с охватом поддоменов. Некоторые домены общие для нескольких сервисов: проверьте их перед добавлением. Старые домены не удаляются автоматически.</p>${unsupported.length ? `<p>Нет подходящего списка: ${unsupported.map(esc).join(', ')}.</p>` : ''}${sections}`;
    $('catalog-refresh-dialog').showModal();
  });
}

const collapsedCatalogGroups = new Set();
function renderCatalog() {
  const query = $("catalog-search").value.trim().toLowerCase();
  const category = $("catalog-category").value;
  const rows = APP.catalog.filter((entry) => {
    if ($("catalog-installed").value === "installed" && !entry.installed) return false;
    if (category && entry.category !== category) return false;
    return !query || [entry.name, entry.description, entry.category, ...entry.hosts]
      .some((value) => String(value).toLowerCase().includes(query));
  }).sort((a, b) => Number(b.installed) - Number(a.installed));
  const groups = new Map();
  rows.forEach((entry) => { const key = entry.category || 'Другие'; if (!groups.has(key)) groups.set(key, []); groups.get(key).push(entry); });
  $("catalog-grid").innerHTML = rows.length ? [...groups].map(([group, entries]) => `<details class="catalog-group" data-catalog-group="${esc(group)}" ${collapsedCatalogGroups.has(group) ? '' : 'open'}><summary class="catalog-group-title">${esc(group)} <span class="tag">${entries.length}</span></summary><div class="catalog-group-cards">${entries.map((entry) => {
    const pct = entry.host_count ? Math.round(100 * entry.installed_hosts / entry.host_count) : 0;
    const complete = entry.installed && entry.installed_hosts >= entry.host_count;
    const button = complete
      ? `<button class="btn small" disabled>Установлено</button>`
      : `<button class="btn small ${entry.installed ? "" : "primary"}" data-install-service="${esc(entry.id)}">${entry.installed ? "Дополнить список" : "Добавить сервис"}</button>`;
    return `<article class="catalog-card"><div class="catalog-head">${serviceIcon(entry)}<span class="tag">${esc(entry.category)}</span></div><h3>${esc(entry.name)}</h3><p>${esc(entry.description)}</p><div class="catalog-meta"><span class="tag">${entry.host_count} доменов</span><span class="tag">${esc(entry.blocking || "РКН / ТСПУ")}</span>${entry.quic ? `<span class="tag">QUIC</span>` : ""}</div><div class="catalog-progress"><div class="progress-line"><span style="width:${pct}%"></span></div><div class="catalog-bottom"><span>${entry.installed ? `${entry.installed_hosts}/${entry.host_count} в списке` : "Не добавлен"}</span><span><button class="btn small" data-refresh-service="${esc(entry.id)}">Обновить</button> ${button}</span></div></div></article>`;
  }).join("")}</div></details>`).join("") : `<div class="empty-state">В каталоге ничего не найдено.</div>`;
  $("catalog-grid").querySelectorAll('[data-catalog-group]').forEach((element) => element.addEventListener('toggle', () => { if (element.open) collapsedCatalogGroups.delete(element.dataset.catalogGroup); else collapsedCatalogGroups.add(element.dataset.catalogGroup); }));
}

function dnsRuntimeLabel(runtime) {
  if (!runtime?.installed) return {value: "Не установлен", cls: "bad", detail: runtime?.error || "SmartDNS недоступен"};
  if (runtime.running) return {value: "Работает", cls: "good", detail: `PID ${runtime.pid || "?"} · ${runtime.endpoint || "адрес определяется"}`};
  return {value: "Остановлен", cls: "warning", detail: runtime.version || "готов к запуску"};
}

function resolverOptions(selected, includeEmpty = true) {
  const resolvers = APP.dns?.resolvers || [];
  const empty = includeEmpty ? `<option value="">Выберите резолвер</option>` : "";
  return empty + resolvers.map((resolver) => `<option value="${esc(resolver.id)}" ${resolver.id === selected ? "selected" : ""}>${esc(resolver.name)} · ${resolver.protocol.toUpperCase()}${resolver.smart ? " · Smart DNS" : ""}</option>`).join("");
}

function preferredResolver(service) {
  if (service.resolver) return service.resolver;
  return APP.dns?.resolvers.find((resolver) => resolver.smart)?.id || APP.dns?.default_resolver || "";
}

function renderDnsMetrics() {
  if (!APP.dns) return;
  const runtime = APP.dns.runtime || {};
  const label = dnsRuntimeLabel(runtime);
  const active = APP.dns.services.filter((service) => service.enabled).length;
  const smart = APP.dns.resolvers.filter((resolver) => resolver.smart).length;
  $("dns-metrics").innerHTML = [
    metricHtml("SmartDNS", label.value, label.cls, `${label.detail} · автовосстановление ${APP.dns.desired_running ? "включено" : "выключено"}`),
    metricHtml("DNS endpoint", runtime.wsl_ip || "Нет адреса", runtime.running ? "good" : "", `${runtime.distro || "среда не найдена"}`),
    metricHtml("Маршруты", `${active}/${APP.dns.services.length}`, active ? "good" : "", active ? "групп направляются отдельно" : "все группы выключены"),
    metricHtml("Smart DNS", String(smart), smart ? "good" : "warning", smart ? "резолверов отмечено как георазблокирующие" : "добавьте Control D или другой Smart DNS"),
  ].join("");
}

function renderDnsResolvers() {
  if (!APP.dns) return;
  const box = $("dns-resolvers");
  const rows = APP.dns.resolvers || [];
  box.innerHTML = rows.length ? rows.map((resolver) => `<div class="dns-resolver-row"><div class="dns-resolver-name"><strong>${esc(resolver.name)}</strong><small>${resolver.default ? "Обычные запросы" : resolver.smart ? "Геомаршруты" : "Дополнительный upstream"}</small></div><span class="tag">${esc(resolver.protocol.toUpperCase())}</span><div class="dns-endpoint">${esc(resolver.endpoint)}</div><div class="dns-resolver-actions">${resolver.default ? `<span class="tag dns-default">По умолчанию</span>` : `<button class="btn small" data-dns-default="${esc(resolver.id)}">По умолчанию</button>`}${resolver.smart ? `<span class="tag dns-smart">Smart DNS</span>` : ""}<button class="btn small" data-edit-resolver="${esc(resolver.id)}">Изменить</button><button class="btn small danger-quiet" data-delete-resolver="${esc(resolver.id)}" title="Удалить резолвер">×</button></div></div>`).join("") : `<div class="empty-state">Добавьте хотя бы один DNS-резолвер.</div>`;
}

function renderDnsRuntime() {
  if (!APP.dns) return;
  const runtime = APP.dns.runtime || {};
  const label = dnsRuntimeLabel(runtime);
  $("dns-runtime").innerHTML = [
    ["Состояние", label.value],
    ["Версия", runtime.version || "не определена"],
    ["Среда", runtime.distro || "не найдена"],
    ["Адрес", runtime.endpoint || "нет"],
    ["Служебный адрес", runtime.control_endpoint || "нет"],
    ["Автовосстановление", APP.dns.desired_running ? "включено" : "выключено"],
    ["Конфигурация", runtime.config_path || "нет"],
    ["Системный DNS", runtime.system_dns_managed ? "подключён" : "не изменялся"],
  ].map(([key, value]) => `<div class="kv-item"><span>${esc(key)}</span><strong>${esc(value)}</strong></div>`).join("");
  $("dns-log").textContent = (runtime.logs || []).join("\n") || "Журнал пока пуст";
  $("btn-dns-start").disabled = !runtime.installed || runtime.running;
  $("btn-dns-restart").disabled = !runtime.installed;
  $("btn-dns-stop").disabled = !runtime.running;
}

function renderDnsRoutes() {
  if (!APP.dns) return;
  const query = $("dns-service-search").value.trim().toLowerCase();
  const services = APP.dns.services.filter((service) => !query || [service.name, service.description, service.category, ...service.domains].some((value) => String(value).toLowerCase().includes(query)));
  const groups = [['catalog', 'Каталог'], ['main', 'Основной портал iplist'], ['beta', 'Прочие сервисы iplist'], ['russia', 'Российские сервисы iplist']];
  const previous = new Set([...document.querySelectorAll('#dns-routes details[data-dns-group][open]')].map(x => x.dataset.dnsGroup));
  const groupResolvers = Object.fromEntries([...document.querySelectorAll('[data-dns-group-resolver]')].map(x => [x.dataset.dnsGroupResolver, x.value]));
  const rowHtml = (service) => {
    const resolver = preferredResolver(service);
    const details = APP.dnsExpanded.has(service.id) ? `<div class="dns-domain-details">${service.domains.map(esc).join("  ·  ")}</div>` : "";
    return `<div class="dns-route-row ${service.enabled ? "route-enabled" : ""}" data-dns-route="${esc(service.id)}"><div class="dns-route-main"><div class="dns-route-title">${serviceIcon(service, true)}<strong>${esc(service.name)}</strong><span class="tag">${esc(service.category)}</span><span class="tag">${service.domain_count} доменов</span></div><p>${esc(service.description)}</p><div class="dns-domains">${esc(service.domains.slice(0, 5).join(" · "))}${service.domains.length > 5 ? " · …" : ""}</div></div><label class="dns-route-switch"><input type="checkbox" data-dns-toggle="${esc(service.id)}" ${service.enabled ? "checked" : ""}><span class="switch" aria-hidden="true"></span><span>${service.enabled ? "Включено" : "Выключено"}</span></label><select class="dns-route-select" data-dns-resolver="${esc(service.id)}" aria-label="Резолвер ${esc(service.name)}">${resolverOptions(resolver)}</select><div class="dns-route-actions"><button class="btn small" data-dns-domains="${esc(service.id)}">${APP.dnsExpanded.has(service.id) ? "Скрыть домены" : "Домены"}</button><button class="btn small" data-dns-test="${esc(service.id)}" ${!service.enabled || !APP.dns.runtime.running ? "disabled" : ""}>Проверить</button></div>${details}</div>`;
  };
  $('dns-routes').innerHTML = services.length ? groups.map(([id, label]) => {
    const entries = services.filter(service => (service.portal || 'catalog') === id);
    if (!entries.length) return '';
    const selected = groupResolvers[id] || APP.dns.default_resolver || '';
    return `<details data-dns-group="${id}" ${query || previous.has(id) ? 'open' : ''}><summary class="queue-card-heading dns-group-summary"><span class="dns-group-arrow" aria-hidden="true">▼</span><strong>${esc(label)}</strong><span class="tag">${entries.length}</span></summary><div class="dns-group-controls"><label>Резолвер для всей группы <select data-dns-group-resolver="${id}" aria-label="Резолвер для группы ${esc(label)}">${resolverOptions(selected)}</select></label><button class="btn small" data-dns-group-action="enable" data-group="${id}">Применить ко всем</button><button class="btn small" data-dns-group-action="disable" data-group="${id}">Выключить все</button><small>Действие затронет все сервисы группы, включая скрытые поиском.</small></div>${entries.map(rowHtml).join('')}</details>`;
  }).join('') : `<div class="empty-state">DNS-группы по этому фильтру не найдены.</div>`;
}

function renderDns() {
  if (!APP.dns) return;
  renderDnsMetrics();
  renderDnsResolvers();
  renderDnsRuntime();
  renderDnsRoutes();
  $("dns-config").textContent = APP.dns.config || "";
}

async function refreshDns(includeLogs = false) {
  try {
    APP.dns = await api(`/api/dns${includeLogs ? "?logs=1" : ""}`, undefined, 20000);
    renderDns();
  } catch (error) {
    toast(`DNS: ${error.message}`, "error", 8000);
  }
}

async function runDnsLifecycle(action, button) {
  await withBusy(button, async () => {
    const response = await api("/api/dns/runtime", {action}, 30000);
    if (!response.ok) throw new Error(response.message || "операция SmartDNS не выполнена");
    toast(response.message, "success");
    await refreshDns(true);
  });
}

function openResolverDialog(resolver = null) {
  $("resolver-dialog-title").textContent = resolver ? "Изменить DNS-резолвер" : "Добавить DNS-резолвер";
  $("resolver-id").value = resolver?.id || "";
  $("resolver-name").value = resolver?.name || "";
  $("resolver-protocol").value = resolver?.protocol || "doh";
  $("resolver-endpoint").value = resolver?.endpoint || "";
  $("resolver-smart").checked = Boolean(resolver?.smart);
  $("resolver-default").checked = Boolean(resolver?.default);
  updateResolverPlaceholder();
  $("resolver-dialog").showModal();
}

function updateResolverPlaceholder() {
  const protocol = $("resolver-protocol").value;
  const placeholders = {doh: "https://dns.example/dns-query", dot: "dns.example:853", udp: "1.1.1.1:53", tcp: "1.1.1.1:53"};
  $("resolver-endpoint").placeholder = placeholders[protocol];
}

function populateCatalogFilters() {
  const categories = [...new Set(APP.catalog.map((entry) => entry.category))].sort();
  const current = $("catalog-category").value;
  $("catalog-category").innerHTML = `<option value="">Все категории</option>${categories.map((category) => `<option value="${esc(category)}">${esc(category)}</option>`).join("")}`;
  $("catalog-category").value = categories.includes(current) ? current : "";
}

function renderSettingsRuntime() {
  if (!$("runtime-facts")) return;
  const z = APP.zapret;
  if (!z) {
    $("runtime-facts").innerHTML = `<div class="muted-empty">Состояние не получено</div>`;
    return;
  }
  $("runtime-facts").innerHTML = [
    ["Процесс", z.running ? `PID ${z.pids.join(", ")}` : "остановлен"],
    ["Драйвер", z.driver],
    ["Источник запуска", z.source === "task" ? "задача с повышенными правами" : z.source || "нет"],
    ["Capture", z.stale ? "не подтверждён" : z.running ? "подтверждён" : "не активен"],
  ].map(([key, value]) => `<div class="kv-line"><span>${esc(key)}</span><strong>${esc(value)}</strong></div>`).join("");

  const profiles = z.profiles || [];
  $("applied-profiles").className = profiles.length ? "profile-list" : "profile-list muted-empty";
  $("applied-profiles").innerHTML = profiles.length
    ? profiles.map((profile) => `<div class="profile-row">${esc(profile)}</div>`).join("")
    : "zapret2 выключен или профили не подтверждены";
}

function etaText(seconds) {
  if (seconds == null) return "оценивается";
  if (seconds <= 0) return "меньше минуты";
  const minutes = Math.ceil(seconds / 60);
  return minutes < 60 ? `≈ ${minutes} мин` : `≈ ${Math.floor(minutes / 60)} ч ${minutes % 60} мин`;
}

function queueEta(tasks) {
  return tasks.some(t => t.eta_seconds == null) ? null : tasks.reduce((sum, t) => sum + t.eta_seconds, 0);
}

function checkingText(task) {
  if (task.stage !== "checking") return "";
  const phase = task.check_phase === "retry" ? "Повторная проверка" : "Проверка хостов";
  return `${phase}: ${task.check_done || 0}/${task.check_total || task.hosts || 0} · осталось на этом этапе ${etaText(task.check_eta_seconds)}${task.kind === 'health' ? '; подбор пока не оценён' : ''}`;
}

function queueTaskRows(tasks, compact = false) {
  return tasks.map((t, i) => `<div class="queue-row ${t.status === "running" ? "is-running" : ""}">
    <span class="queue-order">${String(i + 1).padStart(2, "0")}</span>
    <span class="queue-copy"><strong>${esc(t.label)}</strong><small>${t.status === "running" ? "Выполняется" : "Ожидает"} · ${etaText(t.eta_seconds)}</small></span>
    <span class="queue-actions">${t.status === "queued" ? `<button class="btn small queue-arrow" data-queue-move="up" data-task-id="${t.id}" title="Выше" aria-label="Поднять задание">↑</button><button class="btn small queue-arrow" data-queue-move="down" data-task-id="${t.id}" title="Ниже" aria-label="Опустить задание">↓</button><button class="btn small danger-quiet" data-queue-cancel="${t.id}">Отменить</button>` : `<span class="queue-badge">В работе</span>`}${!compact ? `<button class="btn small" data-queue-view="${t.id}">Открыть</button>` : ""}</span>
  </div>`).join("");
}

function queueHostRows(task) {
  const hosts = task.host_queue || [];
  if (!hosts.length) return `<div class="queue-empty">${task.stage === "checking" ? "Список определится после проверки доступности" : "Нет ожидающих хостов"}</div>`;
  return hosts.map((host, i) => `<div class="queue-row queue-host"><span class="queue-order">${String(i + 1).padStart(2, "0")}</span><span class="queue-copy"><strong>${esc(host)}</strong></span><span class="queue-actions"><button class="btn small queue-arrow" data-host-action="up" data-task-id="${task.id}" data-host="${esc(host)}" title="Выше" aria-label="Поднять ${esc(host)}">↑</button><button class="btn small queue-arrow" data-host-action="down" data-task-id="${task.id}" data-host="${esc(host)}" title="Ниже" aria-label="Опустить ${esc(host)}">↓</button><button class="btn small danger-quiet" data-host-action="cancel" data-task-id="${task.id}" data-host="${esc(host)}">Отменить</button></span></div>`).join("");
}

function renderTasks() {
  const active = APP.tasks.filter((task) => task.status === "queued" || task.status === "running");
  const strip = $("task-strip");
  const pauseButton = $("btn-tasks-pause");
  pauseButton.textContent = APP.tasksPaused ? "Возобновить задания" : "Остановить задания";
  pauseButton.setAttribute("aria-pressed", APP.tasksPaused ? "true" : "false");
  pauseButton.classList.toggle("danger-quiet", !APP.tasksPaused);
  pauseButton.classList.toggle("primary", APP.tasksPaused);
  if (!active.length && !APP.tasksPaused) {
    strip.classList.add("hidden");
  } else if (!active.length) {
    strip.classList.remove("hidden");
    strip.innerHTML = '<div class="task-strip-main"><span class="status-dot warn"></span><strong>Фоновые задания остановлены</strong><span class="task-strip-divider"></span><span class="task-progress">Автопроверки и подборы не запускаются</span><span class="strip-eta">рубильник включён</span></div>';
  } else {
    const task = active.find((item) => item.status === "running") || active[0];
    const normalLabel = task.kind === "update" ? "Обновление zapret2" : task.kind === "baseline" ? "Замер без обхода" : task.kind === "health" ? "Проверка и подбор" : task.kind === 'subdomain_check' ? 'Проверка поддоменов' : "Подбор стратегии";
    const label = APP.tasksPaused ? "Останавливаю: " + normalLabel : normalLabel;
    const open = strip.querySelector("details")?.open;
    const scroll = strip.querySelector(".queue-popover-body")?.scrollTop || 0;
    strip.classList.remove("hidden");
    strip.innerHTML = `<div class="task-strip-main"><span class="status-dot warn"></span><strong>${esc(label)}</strong><span class="task-strip-divider"></span><span class="task-progress">${esc(task.stage === "checking" ? checkingText(task) : task.current_host ? `Хост: ${task.current_host}` : task.label)}</span><span class="strip-eta">${task.stage === "checking" ? etaText(task.check_eta_seconds) : etaText(task.eta_seconds)}</span><button class="btn small" data-open-task="${task.id}">Подробнее</button><details class="queue-dropdown" ${open ? "open" : ""}><summary class="queue-toggle">Очередь <span>${active.length}</span></summary><div class="queue-popover"><div class="queue-popover-head"><div><strong>Очередь заданий</strong><small>Осталось: ${etaText(queueEta(active))}</small></div><span class="queue-count">${active.length}</span></div><div class="queue-popover-body">${queueTaskRows(active, true)}<div class="queue-section-label">Ожидают проверки <span>${(task.host_queue || []).length}</span></div>${queueHostRows(task)}</div><div class="queue-popover-foot"><button class="btn small" data-open-task="${task.id}">Открыть детали и журнал</button></div></div></details></div>`;
    const body = strip.querySelector(".queue-popover-body"); if (body) body.scrollTop = scroll;
  }
  const activeIds = new Set(active.map((task) => task.id));
  if (APP.lastActiveTasks.size && [...APP.lastActiveTasks].some((id) => !activeIds.has(id))) {
    toast("Фоновое задание завершено", "success");
    refreshData();
  }
  APP.lastActiveTasks = activeIds;
  const dialog = $("task-dialog");
  if (dialog.open && dialog.dataset.taskId) updateTaskDialog(Number(dialog.dataset.taskId));
}

function openTaskDialog(taskId) {
  const dialog = $("task-dialog");
  dialog.dataset.taskId = String(taskId);
  updateTaskDialog(taskId);
  if (!dialog.open) dialog.showModal();
}

function updateTaskDialog(taskId) {
  const task = APP.tasks.find((item) => item.id === taskId);
  if (!task) return;
  $("task-title").textContent = task.kind === "update" || task.kind === 'subdomain_check' ? task.label : task.kind === "baseline" ? "Замер без обхода" : task.kind === "health" ? "Проверка и подбор" : "Подбор стратегии";
  $("task-status").textContent = task.label;
  const active = APP.tasks.filter(t => ["running", "queued"].includes(t.status));
  const waiting = active.filter(t => t.status === "queued");
  const detail = $("task-queue-detail");
  const expanded = detail.querySelector("details")?.open;
  const scroll = detail.querySelector(".queue-host-list")?.scrollTop || 0;
  const phase = task.stage === "checking" ? checkingText(task) : task.current_host ? `Стратегия ${Math.min(task.strategy_index + 1, task.strategy_total)} из ${task.strategy_total}` : "Ожидание результатов";
  detail.innerHTML = `<div class="task-metrics"><div class="task-metric"><span>ТЕКУЩЕЕ ЗАДАНИЕ</span><strong>${etaText(task.stage === "checking" ? task.check_eta_seconds : task.eta_seconds)}</strong><small>${task.stage === "checking" ? "Только этап проверки" : "Примерное время"}</small></div><div class="task-metric"><span>ВСЯ ОЧЕРЕДЬ</span><strong>${etaText(queueEta(active))}</strong><small>Ожидают заданий: ${waiting.length}</small></div><div class="task-metric"><span>ТЕКУЩИЙ ХОСТ</span><strong class="task-current-host">${esc(task.current_host || "—")}</strong><small>${esc(phase)}</small></div></div><section class="queue-card"><div class="queue-card-heading"><div><strong>Задания</strong><small>Порядок выполнения</small></div><span class="queue-count">${active.length}</span></div><div class="queue-task-list">${queueTaskRows(active) || `<div class="queue-empty">Нет активных заданий</div>`}</div></section><details class="queue-card queue-hosts" ${expanded ? "open" : ""}><summary class="queue-card-heading"><span><strong>Очередь хостов</strong><small>Ожидают проверки</small></span><span class="queue-count">${(task.host_queue || []).length}</span></summary><div class="queue-host-list">${queueHostRows(task)}</div></details><div class="task-log-heading"><strong>Журнал проверки</strong><span>Обновляется автоматически</span></div>`;
  const list = detail.querySelector(".queue-host-list"); if (list) list.scrollTop = scroll;
  $("task-log").textContent = (task.log || []).join("\n") || "Ожидание журнала...";
  $("task-log").scrollTop = $("task-log").scrollHeight;
  $("btn-cancel-task").classList.toggle("hidden", !["queued", "running"].includes(task.status) || (task.kind === "update" && task.status === "running"));
  $("btn-cancel-task").dataset.taskId = String(task.id);
}

function renderAll() {
  renderRuntime();
  renderOverview();
  populateServiceFilters();
  renderServices();
  renderDiagnostics();
  renderStrategies();
  populateCatalogFilters();
  renderCatalog();
  renderDns();
  renderProvider();
  renderTasks();
}

async function refreshState() {
  try {
    const state = await api("/api/state", undefined, 7000);
    APP.zapret = state.zapret;
    if (!$('btn-refresh-dns-catalog').classList.contains('busy')) $('btn-refresh-dns-catalog').disabled = !state.dns_catalog_refresh;
    if (!$('btn-dns-pending').classList.contains('busy')) $('btn-dns-pending').disabled = !state.dns_catalog_refresh;
    $('btn-refresh-dns-catalog').title = state.dns_catalog_refresh ? 'Обновить списки из iplist' : 'Доступно после перезапуска панели';
    $('btn-dns-pending').title = state.dns_catalog_refresh ? 'Просмотреть изменения включённых маршрутов' : 'Доступно после перезапуска панели';
    APP.tasks = state.tasks || [];
    APP.events = state.events || [];
    APP.tasksPaused = state.tasks_paused === true;
    $("settings-auto-scan").checked = state.auto_scan_degraded === true;
    $("settings-blockcheck-fallback").checked = state.blockcheck_fallback === true;
    $("settings-blockcheck-fallback").disabled = typeof state.blockcheck_fallback !== 'boolean';
    $("settings-auto-smartdns-ip").checked = state.auto_smartdns_ip === true;
    renderStartupSettings(state);
    renderRuntime();
    renderTasks();
    renderEvents();
  } catch (error) {
    $("runtime-compact").innerHTML = `<span class="status-dot bad"></span><span><strong>Панель не отвечает</strong> · ${esc(error.message)}</span>`;
  }
}

async function refreshData() {
  try {
    const [hosts, dashboard, catalogData, dnsData, subdomains, strategies] = await Promise.all([
      api("/api/hosts", undefined, 10000),
      api("/api/dashboard", undefined, 10000),
      api("/api/catalog", undefined, 10000),
      api("/api/dns", undefined, 20000),
      api('/api/subdomains', undefined, 20000),
      api('/api/strategies', undefined, 10000),
    ]);
    setServiceData(hosts, dashboard);
    APP.subdomains = subdomains.groups || {};
    await Promise.all(Object.keys(APP.subdomainPages).filter(root => APP.subdomains[root]).map(async root => {
      const offset = APP.subdomainPages[root].offset;
      APP.subdomainPages[root] = await api(`/api/subdomains?root=${encodeURIComponent(root)}&offset=${offset}`);
    }));
    APP.catalog = catalogData.services || [];
    APP.strategies = strategies.tls || [];
    APP.dns = dnsData;
    renderAll();
  } catch (error) {
    toast(`Не удалось обновить данные: ${error.message}`, "error", 8000);
  }
}

async function runLifecycle(action, button) {
  await withBusy(button, async () => {
    const response = await api("/api/zapret", {action}, 55000);
    if (!response.ok) throw new Error(response.message || "операция не выполнена");
    toast(`zapret2: ${response.message}`, "success");
    await refreshState();
    await refreshData();
  });
}

async function queueScan(service = null, hosts = null) {
  const payload = service ? {service} : {hosts};
  const response = await api("/api/scan", payload, 10000);
  toast(response.queued ? "Задание добавлено в очередь" : "Подбор стратегии запущен", "success");
  await refreshState();
}

async function runRecommendation(id, button) {
  const recommendation = APP.dashboard?.recommendations.find((item) => item.id === id);
  if (!recommendation?.action) return;
  const action = recommendation.action;
  if (action.kind === "start" || action.kind === "restart") {
    await runLifecycle(action.kind, button);
  } else if (action.kind === "baseline") {
    await queueBaseline(button);
  } else if (action.kind === "scan-service") {
    await withBusy(button, () => queueScan(action.service));
  } else if (action.kind === "set-bypass") {
    await withBusy(button, async () => {
      const response = await api("/api/services/strategy", {service: action.service, strategy: "bypass", apply: immediateApply()}, 55000);
      if (!response.ok) throw new Error(response.message || "не удалось применить исключение");
      toast(`${action.service}: прямой трафик`, "success");
      await refreshState();
      await refreshData();
    });
  }
}

async function queueBaseline(button) {
  if (!confirm("zapret2 будет временно остановлен для прямого замера, затем восстановлен. Продолжить?")) return;
  await withBusy(button, async () => {
    const response = await api("/api/baseline", {}, 10000);
    if (!response.ok) throw new Error(response.error || "не удалось поставить замер");
    toast("Замер без обхода поставлен в очередь", "success");
    await refreshState();
  });
}

function bindStaticActions() {
  $('catalog-refresh-all').onclick = () => previewCatalogRefresh(APP.catalog.map((entry) => entry.id), $('catalog-refresh-all'));
  $('catalog-refresh-apply').onclick = async () => {
    const selection = {};
    document.querySelectorAll('#catalog-refresh-results input[data-refresh-id]:checked').forEach((input) => {
      (selection[input.dataset.refreshId] ||= []).push(input.value);
    });
    if (!Object.keys(selection).length) { toast('Выберите домены для добавления', 'info'); return; }
    await withBusy($('catalog-refresh-apply'), async () => {
      const result = await api('/api/catalog/refresh-apply', {token: catalogRefreshToken, selection, apply: immediateApply()}, 60000);
      if (!result.ok) throw new Error(result.error || 'Не удалось применить изменения');
      $('catalog-refresh-dialog').close();
      toast(`Добавлено в установленные сервисы: ${result.added}; уже в других списках: ${result.skipped}`, 'success');
      await refreshState(); await refreshData();
    });
  };
  document.querySelectorAll(".nav-item").forEach((button) => button.addEventListener("click", () => setPage(button.dataset.page)));
  document.addEventListener("click", async (event) => {
    const dnsGroupAction = event.target.closest('[data-dns-group-action]');
    if (dnsGroupAction) {
      const group = dnsGroupAction.dataset.group;
      const resolver = dnsGroupAction.closest('[data-dns-group]')?.querySelector('[data-dns-group-resolver]')?.value || '';
      const enabled = dnsGroupAction.dataset.dnsGroupAction === 'enable';
      dnsGroupAction.disabled = true;
      try {
        const response = await api('/api/dns/group-routes', {group, resolver, enabled}, 60000);
        if (!response.ok) throw new Error(response.message || 'Не удалось изменить группу');
        toast(response.message, 'success');
        await refreshDns(true);
      } catch (error) { toast(error.message, 'error', 8000); await refreshDns(); }
      finally { dnsGroupAction.disabled = false; }
      return;
    }
    const menuButton = event.target.closest('[data-test-menu-host], [data-test-menu-service]');
    const oldMenu = document.querySelector('.test-mode-menu');
    if (menuButton) {
      const wasOpen = menuButton.getAttribute('aria-expanded') === 'true';
      document.querySelectorAll('[data-test-menu-host][aria-expanded="true"], [data-test-menu-service][aria-expanded="true"]').forEach(button => button.setAttribute('aria-expanded', 'false'));
      if (oldMenu) oldMenu.remove();
      if (wasOpen) return;
      const host = menuButton.dataset.testMenuHost;
      const service = menuButton.dataset.testMenuService;
      const key = host ? 'data-sub-check' : 'data-sub-service';
      const value = esc(host || service);
      const scanKey = host ? 'data-scan-host' : 'data-scan-service';
      const menu = document.createElement('div');
      menu.className = 'test-mode-menu';
      menu.setAttribute('role', 'menu');
      menu.innerHTML = `<button class="btn small" role="menuitem" ${scanKey}="${value}">Подобрать стратегию</button><button class="btn small" role="menuitem" ${key}="${value}" data-mode="quick">Быстрая проверка</button><button class="btn small" role="menuitem" ${key}="${value}" data-mode="full">Проверить все поддомены</button>`;
      document.body.appendChild(menu);
      const box = menuButton.getBoundingClientRect();
      const width = menu.offsetWidth, height = menu.offsetHeight;
      menu.style.left = `${Math.max(8, Math.min(box.right - width, window.innerWidth - width - 8))}px`;
      menu.style.top = `${box.bottom + height + 8 <= window.innerHeight ? box.bottom + 4 : Math.max(8, box.top - height - 4)}px`;
      menuButton.setAttribute('aria-expanded', 'true');
      return;
    }
    if (oldMenu && !event.target.closest('.test-mode-menu')) {
      oldMenu.remove();
      document.querySelectorAll('[data-test-menu-host][aria-expanded="true"], [data-test-menu-service][aria-expanded="true"]').forEach(button => button.setAttribute('aria-expanded', 'false'));
    }
    const pageLink = event.target.closest("[data-page-link]");
    if (pageLink) setPage(pageLink.dataset.pageLink);

    const overviewRow = event.target.closest("[data-open-service]");
    if (overviewRow && !event.target.closest("button,select,input")) {
      APP.expanded.add(overviewRow.dataset.openService);
      localStorage.setItem("zapret2-expanded-v2", JSON.stringify([...APP.expanded]));
      setPage("services");
      renderServices();
      document.querySelector(`[data-service-block="${CSS.escape(overviewRow.dataset.openService)}"]`)?.scrollIntoView({block: "start", behavior: "smooth"});
    }

    const recommendation = event.target.closest("[data-recommendation]");
    if (recommendation) await runRecommendation(recommendation.dataset.recommendation, recommendation);

    const expand = event.target.closest("[data-expand-service]");
    if (expand) {
      const id = expand.dataset.expandService;
      APP.expanded.has(id) ? APP.expanded.delete(id) : APP.expanded.add(id);
      localStorage.setItem("zapret2-expanded-v2", JSON.stringify([...APP.expanded]));
      renderServices();
    }

    const youtubeGroup = event.target.closest('[data-youtube-group]');
    if (youtubeGroup) {
      const index = Number(youtubeGroup.dataset.youtubeGroup);
      expandedYoutubeGroups.has(index) ? expandedYoutubeGroups.delete(index) : expandedYoutubeGroups.add(index);
      renderServices();
    }

    const scanService = event.target.closest("[data-scan-service]");
    if (scanService) await withBusy(scanService, () => queueScan(scanService.dataset.scanService));

    const retryEnable = event.target.closest("[data-retry-enable]");
    if (retryEnable) await withBusy(retryEnable, async () => {
      await api("/api/hosts/retry-enable", {host: retryEnable.dataset.retryEnable});
      for (const page of Object.values(APP.subdomainPages || {})) {
        for (const item of page?.hosts || []) if (item.host === retryEnable.dataset.retryEnable) item.retry_paused = false;
      }
      await refreshData();
    });

    const scanHost = event.target.closest("[data-scan-host]");
    if (scanHost) await withBusy(scanHost, () => queueScan(null, [scanHost.dataset.scanHost]));

    if (event.target.closest('.test-mode-menu')) {
      document.querySelector('.test-mode-menu')?.remove();
      document.querySelectorAll('[data-test-menu-host][aria-expanded="true"], [data-test-menu-service][aria-expanded="true"]').forEach(button => button.setAttribute('aria-expanded', 'false'));
    }

    const subExpand = event.target.closest('[data-sub-expand]');
    if (subExpand) {
      const root = subExpand.dataset.subExpand;
      if (APP.subdomainPages[root]) delete APP.subdomainPages[root];
      else APP.subdomainPages[root] = await api(`/api/subdomains?root=${encodeURIComponent(root)}`);
      renderServices();
    }
    const subPage = event.target.closest('[data-sub-page]');
    if (subPage) {
      const root = subPage.dataset.subPage;
      APP.subdomainPages[root] = await api(`/api/subdomains?root=${encodeURIComponent(root)}&offset=${Number(subPage.dataset.offset)}`);
      renderServices();
    }
    const subCheck = event.target.closest('[data-sub-check]');
    if (subCheck) await withBusy(subCheck, async () => {
      const response = await api('/api/subdomains/check', {root: subCheck.dataset.subCheck, mode: subCheck.dataset.mode});
      toast(`Проверка ${response.count} адресов добавлена в очередь`, 'success');
      await refreshState();
    });
    const subService = event.target.closest('[data-sub-service]');
    if (subService) await withBusy(subService, async () => {
      const response = await api('/api/subdomains/check', {service: subService.dataset.subService, mode: subService.dataset.mode});
      toast(`Проверка ${response.count} адресов добавлена в очередь`, 'success');
      await refreshState();
    });
    const subScan = event.target.closest('[data-sub-scan]');
    if (subScan) await withBusy(subScan, async () => {
      await api('/api/subdomains/scan', {root: subScan.dataset.root, host: subScan.dataset.subScan});
      toast('Индивидуальный подбор добавлен в очередь', 'success');
      await refreshState();
    });

    const toggleHost = event.target.closest("[data-toggle-host]");
    if (toggleHost) {
      await withBusy(toggleHost, async () => {
        const enabled = toggleHost.dataset.enabled !== "true";
        const response = await api("/api/hosts/toggle", {host: toggleHost.dataset.toggleHost, enabled, apply: immediateApply()}, 55000);
        if (!response.ok) throw new Error(response.message || "не удалось изменить хост");
        toast(`${toggleHost.dataset.toggleHost}: ${enabled ? "включён" : "исключён"}`, "success");
        await refreshState();
        await refreshData();
      });
    }

    const deleteHost = event.target.closest("[data-delete-host]");
    if (deleteHost) {
      const host = deleteHost.dataset.deleteHost;
      if (!confirm(`Удалить ${host} из панели и hostlist?`)) return;
      await withBusy(deleteHost, async () => {
        await api("/api/hosts/delete", {host});
        toast(`${host} удалён`, "success");
        await refreshData();
      });
    }

    const renameService = event.target.closest('[data-rename-service]');
    if (renameService) {
      const id = renameService.dataset.renameService;
      const original = APP.services[id]?.display_name || id;
      const input = document.createElement('input');
      input.type = 'text'; input.value = original; input.maxLength = 80;
      input.dataset.renameInput = id; input.setAttribute('aria-label', 'Название сервиса');
      renameService.replaceWith(input); input.focus(); input.select();
      let finished = false;
      const finish = async (cancel = false) => {
        if (finished) return;
        finished = true;
        const name = input.value.trim();
        if (!cancel && name && name !== original) {
          try { await api('/api/services/rename', {service: id, name}); await refreshData(); toast('Сервис переименован', 'success'); }
          catch (error) { toast(`Не удалось переименовать: ${error.message}`, 'error'); }
        }
        input.remove(); renderServices();
      };
      input.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); finish(); } else if (e.key === 'Escape') { e.preventDefault(); finish(true); } });
      input.addEventListener('blur', () => finish());
    }
    const deleteService = event.target.closest("[data-delete-service]");
    if (deleteService) {
      const serviceId = deleteService.dataset.deleteService;
      const svc = APP.services?.[serviceId];
      const name = svc?.display_name || serviceId;
      const count = svc?.hosts?.length || 0;
      if (!confirm(`Удалить сервис «${name}» вместе со всеми ${count} хостами из панели и hostlist zapret?`)) return;
      await withBusy(deleteService, async () => {
        const response = await api("/api/services/delete", {service: serviceId, apply: immediateApply()}, 55000);
        if (!response.ok) throw new Error(response.message || response.error || "не удалось удалить сервис");
        toast(`Сервис «${name}» удалён${response.removed != null ? ` (${response.removed} хостов)` : ""}`, "success");
        await refreshState();
        await refreshData();
      });
    }

    const install = event.target.closest("[data-install-service]");
    if (install) {
      await withBusy(install, async () => {
        const response = await api("/api/catalog/install", {service: install.dataset.installService, apply: immediateApply()}, 55000);
        if (!response.ok) throw new Error(response.message || "не удалось добавить сервис");
        toast(`Добавлено хостов: ${response.added}${response.skipped ? `, сохранено в других списках: ${response.skipped}` : ""}`, "success");
        await refreshState();
        await refreshData();
      });
    }

    const refreshService = event.target.closest('[data-refresh-service]');
    if (refreshService) await previewCatalogRefresh([refreshService.dataset.refreshService], refreshService);

    const dnsDefault = event.target.closest("[data-dns-default]");
    if (dnsDefault) {
      await withBusy(dnsDefault, async () => {
        const response = await api("/api/dns/default", {id: dnsDefault.dataset.dnsDefault}, 30000);
        if (!response.ok) throw new Error(response.message || "не удалось сменить основной DNS");
        toast(response.message, "success");
        await refreshDns(true);
      });
    }

    const editResolver = event.target.closest("[data-edit-resolver]");
    if (editResolver) {
      const resolver = APP.dns?.resolvers.find((item) => item.id === editResolver.dataset.editResolver);
      if (resolver) openResolverDialog(resolver);
    }

    const deleteResolver = event.target.closest("[data-delete-resolver]");
    if (deleteResolver) {
      const resolver = APP.dns?.resolvers.find((item) => item.id === deleteResolver.dataset.deleteResolver);
      if (!resolver || !confirm(`Удалить DNS-резолвер «${resolver.name}»? Связанные маршруты будут выключены.`)) return;
      await withBusy(deleteResolver, async () => {
        const response = await api("/api/dns/resolvers/delete", {id: resolver.id}, 30000);
        if (!response.ok) throw new Error(response.message || "резолвер не удалён");
        toast(response.message, "success");
        await refreshDns(true);
      });
    }

    const dnsDomains = event.target.closest("[data-dns-domains]");
    if (dnsDomains) {
      const id = dnsDomains.dataset.dnsDomains;
      APP.dnsExpanded.has(id) ? APP.dnsExpanded.delete(id) : APP.dnsExpanded.add(id);
      renderDnsRoutes();
    }

    const dnsTest = event.target.closest("[data-dns-test]");
    if (dnsTest) {
      await withBusy(dnsTest, async () => {
        const response = await api("/api/dns/test", {service: dnsTest.dataset.dnsTest}, 20000);
        if (!response.ok) throw new Error(response.message || "DNS-ответ не получен");
        toast(response.message, "success", 9000);
        await refreshDns(true);
      });
    }

    const argsToggle = event.target.closest("[data-toggle-strategy-args]");
    if (argsToggle) {
      const block = document.querySelector(`[data-strategy-args="${CSS.escape(argsToggle.dataset.toggleStrategyArgs)}"]`);
      block?.classList.toggle("hidden");
      argsToggle.textContent = block?.classList.contains("hidden") ? "Показать аргументы" : "Скрыть аргументы";
    }

    const copy = event.target.closest("[data-copy-strategy]");
    if (copy) {
      const strategy = APP.strategies.find((item) => item.id === copy.dataset.copyStrategy);
      if (strategy) {
        try {
          await navigator.clipboard.writeText(strategy.args);
          toast("Аргументы скопированы", "success");
        } catch (error) {
          toast(`Буфер обмена недоступен: ${error.message}`, "error");
        }
      }
    }

    const moveTask = event.target.closest("[data-queue-move]");
    const cancelTask = event.target.closest("[data-queue-cancel]");
    const hostAction = event.target.closest("[data-host-action]");
    const queueView = event.target.closest("[data-queue-view]");
    if (queueView) { $("task-dialog").dataset.taskId = queueView.dataset.queueView; updateTaskDialog(Number(queueView.dataset.queueView)); return; }
    if (moveTask || cancelTask || hostAction) {
      try {
        let response;
        if (moveTask) response = await api("/api/queue/move", {id:Number(moveTask.dataset.taskId), direction:moveTask.dataset.queueMove});
        else if (cancelTask) response = await api("/api/queue/cancel", {id:Number(cancelTask.dataset.queueCancel)});
        else response = await api("/api/queue/host", {id:Number(hostAction.dataset.taskId), host:hostAction.dataset.host, action:hostAction.dataset.hostAction});
        if (!response.ok) throw new Error(response.message);
        await refreshState();
      } catch (error) { toast(error.message, "error"); }
      return;
    }

    const openTask = event.target.closest("[data-open-task]");
    if (openTask) openTaskDialog(Number(openTask.dataset.openTask));

    const closeDialog = event.target.closest("[data-close-dialog]");
    if (closeDialog) $(closeDialog.dataset.closeDialog).close();
  });

  document.addEventListener("change", async (event) => {
    const serviceSelect = event.target.closest("[data-service-strategy]");
    if (serviceSelect) {
      serviceSelect.disabled = true;
      try {
        const response = await api("/api/services/strategy", {service: serviceSelect.dataset.serviceStrategy, strategy: serviceSelect.value, apply: immediateApply()}, 55000);
        if (!response.ok) throw new Error(response.message || "стратегия сохранена, но не применена");
        toast(`${serviceSelect.dataset.serviceStrategy}: ${response.message}`, "success");
        await refreshState();
        await refreshData();
      } catch (error) {
        toast(error.message, "error", 8000);
        await refreshData();
      } finally { serviceSelect.disabled = false; }
    }

    const hostSelect = event.target.closest("[data-host-strategy]");
    if (hostSelect) {
      hostSelect.disabled = true;
      try {
        const response = await api("/api/hosts/strategy", {host: hostSelect.dataset.hostStrategy, strategy: hostSelect.value || null, apply: immediateApply()}, 55000);
        if (!response.ok) throw new Error(response.message || "стратегия сохранена, но не применена");
        toast(`${hostSelect.dataset.hostStrategy}: ${response.message}`, "success");
        await refreshState();
        await refreshData();
      } catch (error) {
        toast(error.message, "error", 8000);
        await refreshData();
      } finally { hostSelect.disabled = false; }
    }

    const dnsToggle = event.target.closest("[data-dns-toggle]");
    if (dnsToggle) {
      const row = dnsToggle.closest("[data-dns-route]");
      const resolver = row?.querySelector("[data-dns-resolver]")?.value || "";
      dnsToggle.disabled = true;
      try {
        const response = await api("/api/dns/routes", {service: dnsToggle.dataset.dnsToggle, enabled: dnsToggle.checked, resolver}, 30000);
        if (!response.ok) throw new Error(response.message || "DNS-маршрут не изменён");
        toast(response.message, "success");
        await refreshDns(true);
      } catch (error) {
        toast(error.message, "error", 8000);
        await refreshDns();
      } finally { dnsToggle.disabled = false; }
    }

    const dnsResolver = event.target.closest("[data-dns-resolver]");
    if (dnsResolver) {
      const service = APP.dns?.services.find((item) => item.id === dnsResolver.dataset.dnsResolver);
      dnsResolver.disabled = true;
      try {
        const response = await api("/api/dns/routes", {service: dnsResolver.dataset.dnsResolver, enabled: Boolean(service?.enabled), resolver: dnsResolver.value}, 30000);
        if (!response.ok) throw new Error(response.message || "резолвер группы не изменён");
        toast(response.message, "success");
        await refreshDns(true);
      } catch (error) {
        toast(error.message, "error", 8000);
        await refreshDns();
      } finally { dnsResolver.disabled = false; }
    }
  });

  $("btn-start").onclick = () => runLifecycle("start", $("btn-start"));
  $("btn-restart").onclick = () => runLifecycle("restart", $("btn-restart"));
  $("btn-stop").onclick = () => runLifecycle("stop", $("btn-stop"));
  $("btn-tasks-pause").onclick = () => withBusy($("btn-tasks-pause"), async () => {
    const response = await api("/api/settings/tasks-pause", {enabled: !APP.tasksPaused}, 30000);
    if (!response.ok) throw new Error(response.error || response.message || "не удалось переключить рубильник");
    APP.tasksPaused = response.enabled === true;
    toast(response.message, response.enabled ? "warning" : "success", 9000);
    await refreshState();
  });
  $("btn-refresh-provider").onclick = () => loadProvider(true);
  $("btn-refresh-diagnostics").onclick = () => withBusy($("btn-refresh-diagnostics"), () => loadProvider(true));

  $("btn-check-all").onclick = () => withBusy($("btn-check-all"), async () => {
    const response = await api("/api/check", {}, 10000);
    $("diagnostic-note").textContent = "Проверка поставлена в очередь; результат появится после завершения";
    toast(`Проверка поставлена в очередь: #${response.task}`, "success");
    await refreshState();
  });
  $("btn-baseline").onclick = () => queueBaseline($("btn-baseline"));

  $("service-search").oninput = renderServices;
  $("service-category").onchange = renderServices;
  const groupBy = $("service-group-by");
  groupBy.value = localStorage.getItem("zapret2-service-group-by") === "strategy" ? "strategy" : "service";
  groupBy.onchange = () => {
    localStorage.setItem("zapret2-service-group-by", groupBy.value);
    renderServices();
  };
  $("strategy-search").oninput = renderStrategies;
  $("strategy-refresh").onclick = () => withBusy($("strategy-refresh"), async () => {
    const result = await api('/api/strategies/refresh', {}, 45000);
    const state = await api('/api/strategies', undefined, 10000);
    APP.strategies = state.tls || [];
    renderStrategies();
    toast(`Найдено совместимых: ${result.compatible}, новых: ${result.added}.${result.pending ? ' Новые стратегии подключатся после завершения очереди.' : ''}`, 'success', 9000);
  });
  $("strategy-cost").onchange = renderStrategies;
  $("strategy-provider").onchange = renderStrategies;
  $("catalog-search").oninput = renderCatalog;
  $("catalog-category").onchange = renderCatalog;
  $("catalog-installed").onchange = renderCatalog;
  $("dns-service-search").oninput = renderDnsRoutes;

  $("btn-dns-start").onclick = () => runDnsLifecycle("start", $("btn-dns-start"));
  $("btn-dns-restart").onclick = () => runDnsLifecycle("restart", $("btn-dns-restart"));
  $("btn-dns-stop").onclick = () => runDnsLifecycle("stop", $("btn-dns-stop"));
  $("btn-refresh-dns").onclick = () => withBusy($("btn-refresh-dns"), () => refreshDns(true));
  $("btn-refresh-dns-catalog").onclick = () => withBusy($("btn-refresh-dns-catalog"), async () => {
    const result = await api('/api/dns/catalog-refresh', {}, 150000);
    await refreshDns();
    toast(`DNS-списки обновлены: новых сервисов ${result.added}, дополнено ${result.updated}.` + (result.pending ? ` Для ${result.pending} включённых сервисов найдены новые домены; они сохранены отдельно и не включены автоматически.` : ''), 'success', 12000);
    if (result.pending) await showDnsPending();
  });
  async function showDnsPending() {
    const result = await api('/api/dns/catalog-pending');
    $('dns-pending-results').innerHTML = result.items.length ? result.items.map(item => `<label class="setting-row"><span><strong>${esc(item.name)}</strong><small>${item.domains.map(esc).join(' · ')}</small></span><input type="checkbox" data-dns-pending="${esc(item.id)}"></label>`).join('') : '<p>Ожидающих изменений нет.</p>';
    $('dns-pending-apply').disabled = !result.items.length;
    if (!$('dns-pending-dialog').open) $('dns-pending-dialog').showModal();
  }
  $('btn-dns-pending').onclick = () => withBusy($('btn-dns-pending'), showDnsPending);
  $('dns-pending-apply').onclick = () => withBusy($('dns-pending-apply'), async () => {
    const services = [...document.querySelectorAll('[data-dns-pending]:checked')].map(input => input.dataset.dnsPending);
    if (!services.length) throw new Error('Выберите хотя бы один сервис');
    const result = await api('/api/dns/catalog-apply', {services}, 60000);
    $('dns-pending-dialog').close();
    await refreshDns();
    toast(`Применено сервисов: ${result.applied}; осталось изменений: ${result.pending}`, 'success');
  });
  $("btn-add-resolver").onclick = () => openResolverDialog();
  $("btn-toggle-dns-config").onclick = () => {
    const output = $("dns-config");
    output.classList.toggle("hidden");
    $("btn-toggle-dns-config").textContent = output.classList.contains("hidden") ? "Показать конфиг" : "Скрыть конфиг";
  };

  $("quick-apply").onchange = (event) => setImmediateApply(event.target.checked);
  let updateVersion = null;
  $("btn-update-check").onclick = async () => {
    const button = $("btn-update-check");
    button.disabled = true;
    $("btn-update-install").classList.add("hidden");
    $("update-status").textContent = "Проверка официального релиза…";
    try {
      const result = await api("/api/update/check", undefined, 60000);
      updateVersion = result.available ? result.latest : null;
      $("update-status").textContent = `Установлено: ${result.installed}. Последний релиз: ${result.latest}. ${result.available ? "Доступно обновление." : "Обновлений нет."}`;
      $("btn-update-install").classList.toggle("hidden", !result.available);
    } catch (error) { $("update-status").textContent = `Не удалось проверить обновления: ${error.message}`; }
    finally { button.disabled = false; }
  };
  $("btn-update-install").onclick = async () => {
    if (!updateVersion || !confirm(`Обновить движок zapret2 до ${updateVersion}? Будет создана резервная копия, обход временно остановится.`)) return;
    const button = $("btn-update-install");
    button.disabled = true;
    try {
      const result = await api("/api/update/install", {version: updateVersion});
      $("update-status").textContent = "Обновление добавлено в общую очередь заданий.";
      await refreshState();
      openTaskDialog(result.task);
      button.classList.add("hidden");
    } catch (error) { toast(`Обновление: ${error.message}`, "error"); }
    finally { button.disabled = false; }
  };
  $("settings-quick-apply").onchange = (event) => setImmediateApply(event.target.checked);
  for (const [controlId, key] of Object.entries(STARTUP_SETTINGS)) {
    $(controlId).onchange = async (event) => {
      const control = event.target;
      const enabled = control.checked;
      control.disabled = true;
      control.dataset.busy = "1";
      try {
        await api("/api/settings/startup", {key, enabled}, 10000);
        toast("Настройка автоматики сохранена", "success");
      } catch (error) {
        control.checked = !enabled;
        toast("Автоматика при старте: " + error.message, "error");
      } finally {
        delete control.dataset.busy;
        control.disabled = false;
      }
    };
  }
  (async () => {
    const form = $("access-form");
    const load = async () => {
      const response = await fetch('/__access', {cache: 'no-store'});
      if (!response.ok) return false;
      const info = await response.json();
      $("access-username").value = info.username || '';
      $("access-enabled").checked = info.enabled !== false;
      const where = (info.addresses || []).join(', ');
      $("access-hint").textContent = 'Позволяет открывать панель с других устройств по логину и паролю. Ярлык на рабочем столе входит автоматически.' + (info.enabled && where ? ' Адрес: ' + where : '');
      return true;
    };
    try { if (!(await load())) return; } catch (error) { return; }
    form.hidden = false;
    form.onsubmit = async (event) => {
      event.preventDefault();
      const button = form.querySelector('button');
      button.disabled = true;
      try {
        const response = await fetch('/__access', {method: 'POST', headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({enabled: $("access-enabled").checked, username: $("access-username").value, password: $("access-password").value})});
        const result = await response.json();
        if (!response.ok || !result.ok) throw new Error(result.message || 'ошибка');
        $("access-password").value = '';
        toast(result.message, 'success');
        await load();
      } catch (error) { toast('Доступ: ' + error.message, 'error'); }
      finally { button.disabled = false; }
    };
  })();
  $("settings-auto-smartdns-ip").onchange = async (event) => {
    const control = event.target, enabled = control.checked;
    control.disabled = true;
    try {
      const result = await api('/api/settings/auto-smartdns-ip', {enabled}, 30000);
      if (!result.ok) throw new Error(result.message || 'ошибка SmartDNS');
      toast(result.message, 'success');
    } catch (error) { control.checked = !enabled; toast(`SmartDNS: ${error.message}`, 'error'); }
    finally { control.disabled = false; }
  };
  $("settings-blockcheck-fallback").onchange = async (event) => {
    const control = event.target, enabled = control.checked;
    control.disabled = true;
    try {
      await api('/api/settings/blockcheck-fallback', {enabled}, 10000);
      toast(enabled ? 'Резервный blockcheck2 включён' : 'Резервный blockcheck2 выключен', 'success');
    } catch (error) { control.checked = !enabled; toast(`blockcheck2: ${error.message}`, 'error'); }
    finally { control.disabled = false; }
  };
  $("settings-auto-scan").onchange = async (event) => {
    const control = event.target;
    const enabled = control.checked;
    control.disabled = true;
    try {
      await api("/api/settings/auto-scan", {enabled}, 10000);
      toast(enabled ? "Автоподбор включён" : "Автоподбор выключен", "success");
    } catch (error) {
      control.checked = !enabled;
      toast(`Не удалось сохранить настройку: ${error.message}`, "error");
    } finally { control.disabled = false; }
  };
  $("autostart").onchange = async (event) => {
    const requested = event.target.checked;
    event.target.disabled = true;
    try {
      const response = await api("/api/autostart", {enable: requested}, 30000);
      if (!response.ok) throw new Error(response.message || "не удалось изменить автозапуск");
      toast(`Автозапуск: ${response.message}`, "success");
    } catch (error) {
      toast(error.message, "error");
    } finally {
      event.target.disabled = false;
      await refreshState();
    }
  };

  $("btn-add-host").onclick = () => $("host-dialog").showModal();
  $("btn-add-service").onclick = () => $("service-dialog").showModal();
  $("host-form").onsubmit = async (event) => {
    event.preventDefault();
    const submit = event.submitter;
    if (submit?.value === "cancel") { $("host-dialog").close(); return; }
    await withBusy(submit, async () => {
      const response = await api("/api/hosts/add", {host: $("new-host").value.trim(), service: $("new-host-service").value, scan: $("new-host-scan").checked});
      if (!response.ok) throw new Error(response.error || "не удалось добавить хост");
      toast(`${response.host} добавлен`, "success");
      $("new-host").value = "";
      $("host-dialog").close();
      await refreshData();
      await refreshState();
    });
  };
  $("service-form").onsubmit = async (event) => {
    event.preventDefault();
    const submit = event.submitter;
    if (submit?.value === "cancel") { $("service-dialog").close(); return; }
    await withBusy(submit, async () => {
      const hosts = $("new-service-hosts").value.split(/[\s,;]+/).map((item) => item.trim()).filter(Boolean);
      const response = await api("/api/services/add", {name: $("new-service-name").value.trim(), hosts, quic: $("new-service-quic").checked, scan: $("new-service-scan").checked, apply: immediateApply()}, 55000);
      if (!response.ok) throw new Error(response.message || response.error || "не удалось создать список");
      toast(`Создано, хостов: ${response.added}`, "success");
      $("new-service-name").value = "";
      $("new-service-hosts").value = "";
      $("service-dialog").close();
      await refreshData();
      await refreshState();
    });
  };
  $("resolver-protocol").onchange = updateResolverPlaceholder;
  $("resolver-form").onsubmit = async (event) => {
    event.preventDefault();
    const submit = event.submitter;
    await withBusy(submit, async () => {
      const response = await api("/api/dns/resolvers/save", {
        id: $("resolver-id").value,
        name: $("resolver-name").value.trim(),
        protocol: $("resolver-protocol").value,
        endpoint: $("resolver-endpoint").value.trim(),
        smart: $("resolver-smart").checked,
        default: $("resolver-default").checked,
      }, 30000);
      if (!response.ok) throw new Error(response.message || "резолвер не сохранён");
      toast(response.message, "success");
      $("resolver-dialog").close();
      await refreshDns(true);
    });
  };

  $("btn-backup").onclick = () => withBusy($("btn-backup"), async () => {
    const response = await api("/api/backup", {});
    if (!response.ok) throw new Error(response.error || "резервная копия не создана");
    toast(`Копия сохранена: ${response.path}`, "success", 9000);
  });
  $("btn-export").onclick = () => { window.location.href = "/api/export"; };
  $("btn-import").onclick = () => $("import-file").click();
  $("import-file").onchange = async (event) => {
    const file = event.target.files?.[0];
    if (!file) return;
    try {
      const payload = JSON.parse(await file.text());
      const response = await api("/api/import", {payload}, 30000);
      toast(`Импортировано: ${response.services} сервисов, ${response.hosts} хостов`, "success");
      await refreshData();
    } catch (error) {
      toast(`Импорт не выполнен: ${error.message}`, "error", 8000);
    } finally { event.target.value = ""; }
  };
  $("btn-show-args").onclick = async () => {
    const output = $("args-output");
    if (!output.classList.contains("hidden")) { output.classList.add("hidden"); return; }
    const response = await api("/api/args");
    output.textContent = response.args;
    output.classList.remove("hidden");
  };
  $("btn-cancel-task").onclick = async () => {
    const taskId = Number($("btn-cancel-task").dataset.taskId);
    const response = await api("/api/queue/cancel", {id: taskId});
    toast(response.message, response.ok ? "success" : "warning");
    await refreshState();
  };
}

const logView = {offset: 0, sequence: 0, loading: false, data: null, collapsed: new Set()};
const logActions = {allow: "Allow", block: "Block", unblocked: "Unblocked", other: "Другое"};
const logSources = {health: "Диагностика", exact: "Точный хост", baseline: "Без обхода",
  strategy: "Подбор", blockcheck: "Blockcheck2", smartdns: "SmartDNS"};
const logLimits = ["days", "count", "size_mb"];

function logDayRange() {
  const day = $("logs-day").value;
  if (!day) return {};
  const start = new Date(day + "T00:00:00");
  const end = new Date(start);
  end.setDate(end.getDate() + 1);
  return {start: start.getTime() / 1000, end: end.getTime() / 1000};
}

function logQuery() {
  return {q: $("logs-search").value, action: $("logs-action").value,
    service: $("logs-service").value, order: $("logs-order").value,
    offset: logView.offset, limit: Number($("logs-limit").value), ...logDayRange()};
}

function logServiceName(id) {
  return APP.services[id]?.display_name || id || "Без сервиса";
}

function renderLogs() {
  if (!logView.data) return;
  const {records, total, count, bytes, settings, services} = logView.data;
  const selected = $("logs-service").value;
  $("logs-service").innerHTML = '<option value="">Все</option>' + [...new Set([...services, selected])].filter(Boolean)
    .map((id) => `<option value="${esc(id)}">${esc(logServiceName(id))}</option>`).join("");
  $("logs-service").value = selected;
  $("logs-summary").textContent = `${total ? logView.offset + 1 : 0}–${Math.min(logView.offset + records.length, total)} из ${total} · Всего ${count} · ${(bytes / 1048576).toFixed(2)} МиБ`
    + (settings.enabled ? "" : " · Запись выключена в настройках");
  $("logs-prev").disabled = logView.offset === 0;
  $("logs-next").disabled = logView.offset + records.length >= total;
  $("log-probe-submit").disabled = !settings.enabled || APP.tasksPaused;
  const key = $("logs-group").value;
  const groups = new Map();
  for (const row of records) {
    const group = key ? row[key] || "" : "";
    if (!groups.has(group)) groups.set(group, []);
    groups.get(group).push(row);
  }
  const rowHtml = (row) => {
    const status = logActions[row.action] || logActions.other;
    const title = APP.strategies.find((entry) => entry.id === row.strategy)?.title || row.strategy;
    const target = row.target && row.target !== row.host ? ` → ${row.target}` : "";
    return `<tr class="log-${esc(row.action)}">
      <td>${esc(new Date(row.ts * 1000).toLocaleString("ru-RU"))}</td>
      <td><strong>${esc(row.host)}</strong>${esc(target)}<small>${esc(row.ip)}</small></td>
      <td>${esc(logServiceName(row.service))}</td>
      <td class="log-action">${esc(status)}<small>${esc(row.code ? `${row.protocol === "smtp" ? "SMTP" : "HTTP"} ${row.code}` : row.state)}${row.ms == null ? "" : ` · ${esc(row.ms)} мс`}</small></td>
      <td>${esc(logSources[row.source] || row.source)}<small>${esc(title)}</small></td>
      <td>${row.action === "unblocked" ? "" : `<button class="btn small" data-log-scan="${esc(row.host)}" ${APP.tasksPaused ? "disabled" : ""}>В подбор</button>`}</td>
    </tr>`;
  };
  const table = (rows) => `<div class="log-table-wrap"><table class="log-table">
    <thead><tr><th>Время</th><th>Хост / IP</th><th>Сервис</th><th>Результат</th><th>Источник</th><th>Действие</th></tr></thead>
    <tbody>${rows.map(rowHtml).join("")}</tbody></table></div>`;
  $("logs-results").classList.toggle("log-colors", $("logs-colors").checked);
  $("logs-results").innerHTML = groups.size ? [...groups].map(([group, rows]) => {
    if (!key) return table(rows);
    const id = `${key}:${group}`;
    return `<details class="log-group" data-log-group="${esc(id)}" ${logView.collapsed.has(id) ? "" : "open"}>
      <summary>${esc(key === "service" ? logServiceName(group) : logActions[group])} · ${rows.length}</summary>${table(rows)}</details>`;
  }).join("") : '<p class="muted">Нет записей по выбранным условиям.</p>';
}

async function refreshLogs() {
  const sequence = ++logView.sequence;
  logView.loading = true;
  const query = logQuery();
  const params = new URLSearchParams(query);
  try {
    const data = await api(`/api/logs?${params}`);
    if (sequence !== logView.sequence) return;
    if (logView.offset && !data.records.length) {
      logView.offset = 0;
      return refreshLogs();
    }
    logView.query = query;
    if (JSON.stringify(logView.data) !== JSON.stringify(data) || $("logs-summary").dataset.loadError) {
      const scrollTop = $("logs-results").scrollTop;
      logView.data = data;
      renderLogs();
      delete $("logs-summary").dataset.loadError;
      $("logs-results").scrollTop = scrollTop;
    }
  } catch (error) {
    if (sequence === logView.sequence) {
      $("logs-summary").textContent = error.message;
      $("logs-summary").dataset.loadError = "1";
    }
  } finally {
    if (sequence === logView.sequence) logView.loading = false;
  }
}

async function loadLogSettings() {
  try {
    const {settings} = await api("/api/logs");
    $("log-settings-enabled").checked = settings.enabled;
    for (const key of logLimits) $(`log-settings-${key}`).value = settings[key];
    $("log-settings-save").disabled = false;
  } catch (error) { toast(error.message, "error"); }
}

async function scanLogBatch(scope) {
  if (APP.tasksPaused) throw new Error("Фоновые задания остановлены рубильником.");
  if (JSON.stringify(logView.query) !== JSON.stringify(logQuery())) await refreshLogs();
  if (!logView.data?.total || $("logs-summary").dataset.loadError) throw new Error("Нет записей для подбора.");
  const request = {...logView.query, scope, through: logView.data.through};
  const {matched} = await api("/api/logs/scan-bulk", {...request, preview: true});
  if (!matched) throw new Error("По этому фильтру нет подходящих хостов.");
  if (!window.confirm(`Уникальных хостов: ${matched}. Поставить их в очередь на подбор? Новые хосты попадут в [ LOGS ].`)) return;
  const result = await api("/api/logs/scan-bulk", request);
  const skipped = result.disabled + result.already_queued + (result.paused || 0);
  toast(`В очереди: ${result.queued} · добавлено в [ LOGS ]: ${result.added}`
    + (skipped ? ` · пропущено: ${skipped} (выключены или уже в очереди)` : ""),
    result.queued ? "success" : "info");
  await refreshState();
  await refreshData();
}

function bindLogs() {
  let debounce;
  const filter = () => {
    logView.offset = 0;
    $("logs-results").scrollTop = 0;
    refreshLogs();
  };
  $("logs-search").oninput = () => {
    clearTimeout(debounce);
    debounce = setTimeout(filter, 250);
  };
  for (const key of ["service", "action", "order", "day"]) $(`logs-${key}`).onchange = filter;
  const limit = $("logs-limit");
  const savedLimit = localStorage.getItem("zapret2-log-limit");
  if ([...limit.options].some((option) => option.value === savedLimit)) limit.value = savedLimit;
  limit.onchange = () => {
    localStorage.setItem("zapret2-log-limit", limit.value);
    filter();
  };
  const live = $("logs-live");
  live.checked = localStorage.getItem("zapret2-log-live") === "true";
  live.onchange = () => {
    localStorage.setItem("zapret2-log-live", String(live.checked));
    if (live.checked) refreshLogs();
  };
  window.setInterval(() => {
    if (live.checked && APP.activePage === "logs" && !document.hidden && !logView.loading
        && !$("log-scan-dialog").open && !document.activeElement?.matches("[data-log-scan]")) refreshLogs();
  }, 2000);
  $("logs-group").onchange = renderLogs;
  $("logs-colors").checked = localStorage.getItem("zapret2-log-colors") !== "false";
  $("logs-colors").onchange = (event) => {
    localStorage.setItem("zapret2-log-colors", String(event.target.checked));
    renderLogs();
  };
  $("logs-refresh").onclick = refreshLogs;
  $("logs-archive").onclick = () => {
    const link = document.createElement("a");
    link.href = "/api/logs/archive?" + new URLSearchParams(logDayRange());
    link.download = `zapret2-logs-${$("logs-day").value || "all"}.jsonl.gz`;
    link.click();
  };
  $("logs-clear").onclick = (event) => withBusy(event.currentTarget, async () => {
    const range = logDayRange();
    const day = $("logs-day").value;
    const {through} = await api("/api/logs?" + new URLSearchParams(range));
    const target = day ? `все записи за ${day}` : "весь журнал";
    if (!window.confirm(`Удалить ${target}? При необходимости сначала выгрузи архив.`)) return;
    const result = await api("/api/logs/clear", {...range, through});
    toast(`Удалено записей: ${result.removed}`, "success");
    logView.offset = 0;
    await refreshLogs();
  });
  $("logs-scan-all").onclick = (event) => withBusy(event.currentTarget, () => scanLogBatch("all"));
  $("logs-scan-page").onclick = (event) => withBusy(event.currentTarget, () => scanLogBatch("page"));
  function movePage(direction) {
    logView.offset = Math.max(0, logView.offset + direction * Number(limit.value));
    $("logs-results").scrollTop = 0;
    refreshLogs();
  }
  $("logs-prev").onclick = () => movePage(-1);
  $("logs-next").onclick = () => movePage(1);
  $("log-probe-form").onsubmit = (event) => {
    event.preventDefault();
    withBusy($("log-probe-submit"), async () => {
      const {task} = await api("/api/logs/probe", {host: $("log-probe-host").value.trim()});
      toast(`Проверка поставлена в очередь · №${task}`, "success");
      await refreshState();
    });
  };
  $("logs-results").addEventListener("toggle", (event) => {
    const id = event.target.dataset.logGroup;
    if (id && event.target.isConnected) {
      if (event.target.open) logView.collapsed.delete(id);
      else logView.collapsed.add(id);
    }
  }, true);
  const dialog = $("log-scan-dialog");
  $("logs-results").onclick = async (event) => {
    const button = event.target.closest("[data-log-scan]");
    if (!button) return;
    await withBusy(button, async () => {
      const host = button.dataset.logScan;
      const {services} = await api("/api/hosts");
      const existing = Object.values(services).some((service) => service.hosts.some((entry) => entry.host === host));
      const groups = Object.entries(services).filter(([, service]) => !service.catalog
        && service.list !== "list-bypass.txt" && !service.list.startsWith("list-custom-"));
      if (!existing && !groups.length) throw new Error("Сначала создайте пользовательский сервис на вкладке «Сервисы».");
      $("log-scan-host").textContent = host;
      $("log-scan-existing").hidden = !existing;
      $("log-scan-group").hidden = existing;
      $("log-scan-service").innerHTML = existing ? "" : groups
        .map(([id, service]) => `<option value="${esc(id)}">${esc(service.display_name || id)}</option>`).join("");
      dialog.showModal();
    });
  };
  $("log-scan-close").onclick = () => dialog.close();
  $("log-scan-form").onsubmit = (event) => {
    event.preventDefault();
    withBusy($("log-scan-submit"), async () => {
      const result = await api("/api/logs/scan", {host: $("log-scan-host").textContent, service: $("log-scan-service").value});
      dialog.close();
      toast(`Подбор поставлен в очередь · №${result.task}`, "success");
      await refreshState();
      await refreshData();
    });
  };
  $("log-settings-form").onsubmit = (event) => {
    event.preventDefault();
    withBusy($("log-settings-save"), async () => {
      const settings = {enabled: $("log-settings-enabled").checked};
      for (const key of logLimits) settings[key] = $(`log-settings-${key}`).valueAsNumber;
      await api("/api/logs/settings", settings);
      toast("Настройки журнала сохранены", "success");
    });
  };
}

let peers = [];
let peerState = {};
let peerStatus = {};
let peersUpdating = false;
let editedPeer = null;

function renderPeers() {
  $("peers-list").innerHTML = peers.map((peer, index) => {
    const info = peerStatus[peer.url];
    const status = info?.error || (info ? `${info.running ? "Работает" : "Остановлен"} · хостов ${info.hosts} · заданий ${info.active}` : "Ожидаю состояние");
    return `<article class="panel"><strong>${esc(peer.name)}</strong><p>${esc(status)}</p>
      <button type="button" class="btn" data-open-peer="${index}">Открыть</button>
      ${peer.local ? "" : `<button type="button" class="btn small" data-edit-peer="${index}">Данные входа${peer.has_credentials ? " ✓" : ""}</button>`}
      ${peer.local ? "" : `<button type="button" class="btn" data-pull-peer="${index}" ${info?.error || !peerState.paired ? "disabled" : ""}>Синхронизировать отсюда</button>`}
      <button type="button" class="btn small" data-remove-peer="${index}" aria-label="Убрать ${esc(peer.name)}">×</button></article>`;
  }).join("") || '<p class="muted">Панели пока не добавлены.</p>';
}

function renderPeerSettings() {
  $("peer-master").innerHTML = '<option value="">Не выбрана</option>' + peers.filter((peer) => !peer.local).map((peer) =>
    `<option value="${esc(peer.url)}">${esc(peer.name)}</option>`).join("");
  $("peer-master").value = peerState.master || "";
  $("peer-auto").checked = Boolean(peerState.auto);
  $("peer-sync-status").textContent = (peerState.paired ? "Ключ связи сохранён." : "Укажите общий ключ на панелях.")
    + (peerState.last ? ` Последняя синхронизация: ${new Date(peerState.last.timestamp * 1000).toLocaleString("ru-RU")} · хостов ${peerState.last.hosts}.` : "");
}

async function updatePeerStatus() {
  if (peersUpdating || $("peers-list").contains(document.activeElement)) return;
  peersUpdating = true;
  try {
    const {status} = await api("/api/peers/status");
    peerStatus = Object.fromEntries(status.map((info) => [info.url, info]));
    renderPeers();
  } catch (error) { toast(error.message, "error"); }
  finally { peersUpdating = false; }
}

async function refreshPeers() {
  try {
    ({peers, sync: peerState} = await api("/api/peers"));
    renderPeers();
    renderPeerSettings();
    await updatePeerStatus();
  } catch (error) { toast(error.message, "error"); }
}

function bindPeers() {
  function resetPeerForm() {
    editedPeer = null;
    $("peers-form").reset();
    $("peer-add").textContent = "Добавить панель";
    $("peer-clear-label").hidden = true;
    $("peer-cancel-edit").classList.add("hidden");
  }
  $("peer-cancel-edit").onclick = resetPeerForm;
  $("peers-refresh").onclick = refreshPeers;
  window.setInterval(() => {
    if (APP.activePage === "peers" && !document.hidden) updatePeerStatus();
  }, 15000);
  $("peer-sync-form").onsubmit = (event) => {
    event.preventDefault();
    withBusy($("peer-save-sync"), async () => {
      peerState = await api("/api/peers/settings", {key: $("peer-key").value.trim(),
        master: $("peer-master").value, auto: $("peer-auto").checked});
      $("peer-key").value = "";
      renderPeerSettings();
      await updatePeerStatus();
    });
  };
  $("peers-form").onsubmit = (event) => {
    event.preventDefault();
    withBusy($("peer-add"), async () => {
      const peer = {name: $("peer-name").value, url: $("peer-url").value, local: $("peer-local").checked};
      const username = $("peer-login").value.trim();
      const password = $("peer-password").value;
      if ($("peer-clear-login").checked) peer.clear_credentials = true;
      else if (username || password) peer.credentials = {username, password};
      const next = editedPeer === null ? [...peers, peer] : peers.map((entry) => entry.url === editedPeer ? peer : entry);
      ({peers} = await api("/api/peers", {peers: next}));
      await refreshPeers();
      return true;
    }).then((saved) => { if (saved) resetPeerForm(); });
  };
  $("peers-list").onclick = (event) => {
    const open = event.target.closest("[data-open-peer]");
    if (open) {
      const peer = peers[Number(open.dataset.openPeer)];
      const tab = window.open("about:blank", "_blank");
      if (!tab) return toast("Браузер заблокировал открытие вкладки.", "warning");
      tab.opener = null;
      if (peer.local) return tab.location.replace(location.origin + "/");
      if (!peerState.paired && !peer.has_credentials) return tab.location.replace(peer.url);
      return withBusy(open, async () => {
        try {
          const result = await api("/api/peers/open", {url: peer.url}, 15000);
          tab.location.replace(result.url);
        } catch (error) {
          tab.close();
          throw error;
        }
      });
    }
    const edit = event.target.closest("[data-edit-peer]");
    if (edit) {
      const peer = peers[Number(edit.dataset.editPeer)];
      resetPeerForm();
      editedPeer = peer.url;
      $("peer-name").value = peer.name;
      $("peer-url").value = peer.url;
      $("peer-local").checked = peer.local;
      $("peer-add").textContent = "Сохранить панель";
      $("peer-clear-label").hidden = !peer.has_credentials;
      $("peer-cancel-edit").classList.remove("hidden");
      $("peer-login").focus();
      return;
    }
    const pull = event.target.closest("[data-pull-peer]");
    if (pull) return withBusy(pull, async () => {
      const peer = peers[Number(pull.dataset.pullPeer)];
      if (!window.confirm(`Получить конфигурацию с «${peer.name}» и применить её на этой панели?`)) return;
      const result = await api("/api/peers/pull", {url: peer.url}, 180000);
      toast(result.changed ? `Конфигурация обновлена · хостов ${result.hosts}` : "Конфигурация уже совпадает", "success");
      await refreshPeers();
      await refreshData();
    });
    const button = event.target.closest("[data-remove-peer]");
    if (button) withBusy(button, async () => {
      ({peers} = await api("/api/peers", {peers: peers.filter((_, index) => index !== Number(button.dataset.removePeer))}));
      await refreshPeers();
    });
  };
}

async function init() {
  setImmediateApply(immediateApply());
  bindStaticActions();
  bindLogs();
  bindPeers();
  setPage(APP.activePage);
  try {
    const [state, hosts, dashboard, strategies, catalogData, dnsData, subdomains] = await Promise.all([
      api("/api/state", undefined, 10000),
      api("/api/hosts", undefined, 10000),
      api("/api/dashboard", undefined, 10000),
      api("/api/strategies", undefined, 10000),
      api("/api/catalog", undefined, 10000),
      api("/api/dns?logs=1", undefined, 20000),
      api("/api/subdomains", undefined, 20000).catch(() => ({groups: {}})),
    ]);
    APP.zapret = state.zapret;
    APP.tasks = state.tasks || [];
    APP.events = state.events || [];
    $("settings-auto-scan").checked = state.auto_scan_degraded === true;
    $("settings-blockcheck-fallback").checked = state.blockcheck_fallback === true;
    $("settings-blockcheck-fallback").disabled = typeof state.blockcheck_fallback !== 'boolean';
    $("settings-auto-smartdns-ip").checked = state.auto_smartdns_ip === true;
    renderStartupSettings(state);
    setServiceData(hosts, dashboard);
    APP.subdomains = subdomains.groups || {};
    APP.strategies = strategies.tls || [];
    APP.catalog = catalogData.services || [];
    APP.dns = dnsData;
    renderAll();
    if (APP.activePage === "logs") renderLogs();
    loadProvider();
    if (state.auto_scan_degraded) {
      api("/api/auto-check", {}, 10000).then(() => refreshState()).catch((error) => toast(`Автопроверка: ${error.message}`, "error"));
    }
  } catch (error) {
    toast(`Панель не загрузилась: ${error.message}`, "error", 12000);
  }
  window.setInterval(refreshState, 2500);
  window.setInterval(refreshData, 30000);
}

init();
