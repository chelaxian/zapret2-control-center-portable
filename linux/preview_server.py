# -*- coding: utf-8 -*-
"""Веб-панель управления zapret2. Только стандартная библиотека Python.

Слушает исключительно 127.0.0.1 и проверяет заголовок Host — иначе страница в браузере,
открытая на постороннем сайте, смогла бы дёргать API через DNS-rebinding. Панель работает
с правами администратора и грузит драйвер в ядро, поэтому лишних дверей быть не должно.
"""
from __future__ import annotations

import json
import os
import sys
import threading
import time
import webbrowser
from concurrent.futures import ThreadPoolExecutor, TimeoutError
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import engine
import updater
import catalog
import catalog_sources
import secrets
import dns_manager
import probe as probe_mod
import strategies as strat
import strategy_import
import linux_preview
linux_preview.install()

HOST = "127.0.0.1"
PORT = 18788
_diag_pool = ThreadPoolExecutor(max_workers=2)
STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
ALLOWED_HOSTS = {f"{HOST}:{PORT}", f"localhost:{PORT}"}
_events_lock = threading.Lock()
_events: list[dict] = []
_import_waiter_lock = threading.Lock()

def _activate_strategies_when_idle():
    if not _import_waiter_lock.acquire(blocking=False):
        return
    def wait_for_idle():
        try:
            while True:
                # Same lock as enqueue/worker: a new task cannot start midway.
                with engine._tasks_lock:
                    if not any(t['status'] in ('running', 'queued') for t in engine._tasks):
                        count = strat.activate_imported(strategy_import.valid_saved(strategy_import.read()))
                        if count:
                            _record_event(f'Добавлено стратегий из внешнего каталога: {count}', scope='strategies')
                        return
                time.sleep(5)
        finally:
            _import_waiter_lock.release()
    threading.Thread(target=wait_for_idle, daemon=True).start()


def _record_event(message: str, level: str = "info", scope: str = "panel") -> None:
    with _events_lock:
        _events.append({
            "ts": time.time(),
            "level": level,
            "scope": scope,
            "message": message,
        })
        del _events[:-80]


def _events_snapshot() -> list[dict]:
    with _events_lock:
        return list(reversed(_events[-30:]))


def _dns_result_message(saved_message: str, applied: tuple) -> str:
    if not applied[0]:
        return applied[1]
    applied_message = applied[1]
    if applied_message.startswith("конфигурация сохранена;"):
        return f"{saved_message}; SmartDNS остановлен"
    return f"{saved_message}; {applied_message}"


def _strategy_meta(entry: dict) -> dict:
    sid = entry["id"]
    args = " ".join(entry["args"])
    if "multisplit" in sid or "multidisorder" in sid:
        family = "split"
        cost = "low" if "seqovl" not in sid else "medium"
        risk = "low" if "seqovl" not in sid else "medium"
        use = "Первый выбор при DPI по SNI: мало лишнего трафика и хорошая совместимость."
    elif "oob" in sid:
        family, cost, risk = "oob", "medium", "medium"
        use = "Запасной вариант для каналов, где разрез ClientHello не помогает."
    elif "syndata" in sid:
        family, cost, risk = "syndata", "medium", "medium"
        use = "Для DPI, который теряет контекст при TLS-данных в SYN; проверять на конкретном канале."
    elif "tcpseg" in sid:
        family = "tcpseg"
        cost = "high" if "20" in sid or "repeats=20" in args else "medium"
        risk = "medium"
        use = "Для устойчивого DPI; проверяйте задержку и совместимость приложений."
    elif "fake" in sid or "wssize" in sid:
        family = "fake"
        cost = "high" if "repeats=11" in args or "repeats=6" in args else "medium"
        risk = "medium" if cost == "medium" else "high"
        use = "Для жёсткого SNI-DPI; шумнее и требует контрольного замера после применения."
    else:
        family, cost, risk = "other", "medium", "medium"
        use = "Использовать после проверки на конкретном сервисе."
    return {
        "family": family,
        "cost": cost,
        "risk": risk,
        "recommended_for": use,
        "provider_key": entry.get("provider_key", "universal"),
        "provider_group": entry.get("provider_group", "Универсальные"),
        "source": entry.get("source", "локальный каталог"),
    }


def _category(slot: dict | None, enabled: bool = True) -> str:
    if not enabled:
        return "excluded"
    if not slot:
        return "unknown"
    return slot.get("category") or (
        "ok" if slot.get("state") == "ok" and slot.get("code") else "blocked")


def _measurement(hosts: list[dict], key: str) -> dict:
    counts = {"ok": 0, "warn": 0, "blocked": 0, "nonblock": 0,
              "excluded": 0, "unknown": 0}
    latest = None
    for host in hosts:
        slot = host.get(key)
        cat = _category(slot, host.get("enabled") is not False)
        counts[cat] = counts.get(cat, 0) + 1
        if slot and slot.get("ts"):
            latest = max(latest or 0, slot["ts"])
    measured = counts["ok"] + counts["warn"] + counts["blocked"] + counts["nonblock"]
    comparable = counts["ok"] + counts["warn"] + counts["blocked"]
    counts.update({
        "measured": measured,
        "accessible": counts["ok"] + counts["warn"],
        "coverage": round(100 * measured / len(hosts)) if hosts else 0,
        "success_rate": round(100 * (counts["ok"] + counts["warn"]) / comparable)
        if comparable else None,
        "latest_ts": latest,
    })
    return counts


def _dashboard_payload(store: dict, services: dict, zapret: dict) -> dict:
    rows = []
    total_hosts = 0
    for name, svc in services.items():
        before = _measurement(svc["hosts"], "off")
        after = _measurement(svc["hosts"], "on")
        rescued = 0
        regressions = 0
        for host in svc["hosts"]:
            off = _category(host.get("off"), host.get("enabled") is not False)
            on = _category(host.get("on"), host.get("enabled") is not False)
            if off == "blocked" and on in ("ok", "warn"):
                rescued += 1
            if off in ("ok", "warn") and on == "blocked":
                regressions += 1
        if not after["measured"]:
            status = "unknown"
        elif regressions:
            status = "regressed"
        elif after["blocked"]:
            status = "failing"
        elif svc.get("strategy") == strat.BYPASS:
            status = "direct"
        elif rescued:
            status = "effective"
        else:
            status = "healthy"
        rows.append({
            "id": name,
            "name": svc.get("display_name") or name,
            "category": svc.get("category") or "Пользовательские",
            "description": svc.get("description"),
            "host_count": len(svc["hosts"]),
            "strategy": svc.get("strategy"),
            "strategy_title": svc.get("strategy_title"),
            "quic": bool(svc.get("quic")),
            "before": before,
            "after": after,
            "rescued": rescued,
            "regressions": regressions,
            "status": status,
            "latest_ts": max(before.get("latest_ts") or 0, after.get("latest_ts") or 0) or None,
        })
        total_hosts += len(svc["hosts"])

    all_hosts = [host for svc in services.values() for host in svc["hosts"]]
    before_all = _measurement(all_hosts, "off")
    after_all = _measurement(all_hosts, "on")
    recommendations = []

    def add(severity: str, title: str, detail: str, action: dict | None = None) -> None:
        recommendations.append({
            "id": f"r{len(recommendations) + 1}",
            "severity": severity,
            "title": title,
            "detail": detail,
            "action": action,
        })

    if zapret.get("stale"):
        add("critical", "Процесс не подтвердил захват трафика",
            "winws2 виден, но свежей строки capture is started нет.",
            {"kind": "restart", "label": "Перезапустить"})
    elif not zapret.get("running") and before_all["blocked"]:
        add("warning", "Обход сейчас выключен",
            f"По последнему прямому замеру подавляется {before_all['blocked']} хостов.",
            {"kind": "start", "label": "Запустить zapret2"})

    if before_all["coverage"] < 80:
        add("info", "Недостаточно исходных замеров",
            f"Без обхода измерено {before_all['coverage']}% хостов; рекомендации пока неполные.",
            {"kind": "baseline", "label": "Замерить без обхода"})

    for row in rows:
        if row["regressions"]:
            add("critical", f"{row['name']}: обход ухудшает доступ",
                f"После включения перестали отвечать {row['regressions']} хостов.",
                {"kind": "scan-service", "service": row["id"], "label": "Переподобрать"})
        elif row["after"]["blocked"]:
            add("warning", f"{row['name']}: стратегия не закрывает сервис",
                f"С обходом всё ещё подавляется {row['after']['blocked']} хостов.",
                {"kind": "scan-service", "service": row["id"], "label": "Подобрать стратегию"})
        elif (row["before"]["measured"] and not row["before"]["blocked"]
              and row["strategy"] != strat.BYPASS):
            add("info", f"{row['name']} не требует обхода",
                "По прямому замеру DPI-блокировки нет; исключение уменьшит риск побочных эффектов.",
                {"kind": "set-bypass", "service": row["id"], "label": "Не трогать"})

    if not recommendations and after_all["measured"]:
        if after_all.get("nonblock"):
            add("info", "Часть хостов учитывается отдельно",
                f"Блокировок среди сравнимых замеров нет; {after_all['nonblock']} хостов имеют отдельный или неподтверждённый результат.")
        else:
            add("success", "Конфигурация выглядит устойчивой",
                "Последний замер не обнаружил необойдённых блокировок или регрессий.")

    health_den = after_all["accessible"] + after_all["blocked"]
    score = round(100 * after_all["accessible"] / health_den) if health_den else None
    return {
        "generated_at": time.time(),
        "totals": {
            "services": len(services),
            "hosts": total_hosts,
            "before": before_all,
            "after": after_all,
            "score": score,
        },
        "services": rows,
        "recommendations": recommendations[:12],
    }


def _apply_if_running(store: dict, requested: bool) -> dict:
    if not requested:
        return {"applied": False, "message": "сохранено"}
    if not engine.winws_processes():
        return {"applied": False, "message": "сохранено; zapret2 сейчас выключен"}
    ok, message = engine.stop_zapret(unload_driver=False)
    if not ok:
        return {"applied": False, "error": f"сохранено, но остановка не удалась: {message}"}
    ok, message = engine.start_zapret(store)
    if not ok:
        return {"applied": False, "error": f"сохранено, но повторный запуск не удался: {message}"}
    return {"applied": True, "message": message}


_record_event("Панель управления запущена", "success")
_dns_ok, _dns_message, _dns_status = dns_manager.ensure_desired_runtime()
if _dns_status.get("running"):
    _record_event("SmartDNS восстановлен и отвечает в WSL", "success", "dns")
elif not _dns_ok:
    _record_event(f"SmartDNS не восстановлен: {_dns_message}", "error", "dns")


class Handler(BaseHTTPRequestHandler):
    server_version = "zapret2panel"

    # --- вспомогательное ---------------------------------------------------

    def log_message(self, fmt, *args):  # тише в консоли
        pass

    def _host_ok(self) -> bool:
        return (self.headers.get("Host") or "").lower() in ALLOWED_HOSTS

    def _send_json(self, data, code: int = 200) -> None:
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        try:
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
        except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError):
            # Браузер опрашивает состояние каждые 2 секунды; при перезагрузке страницы
            # он рвёт соединение на полуслове. Это норма, а не сбой — молчим.
            pass

    def _send_file(self, name: str) -> None:
        path = os.path.join(STATIC_DIR, name)
        if not os.path.isfile(path):
            self.send_error(404)
            return
        with open(path, "rb") as fh:
            body = fh.read()
        content_types = {
            ".html": "text/html; charset=utf-8",
            ".css": "text/css; charset=utf-8",
            ".js": "text/javascript; charset=utf-8",
            ".svg": "image/svg+xml",
        }
        ctype = content_types.get(os.path.splitext(name)[1], "application/octet-stream")
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _body(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length") or 0)
            if not length:
                return {}
            return json.loads(self.rfile.read(length).decode("utf-8"))
        except (ValueError, OSError):
            return {}

    # --- маршруты ----------------------------------------------------------

    def do_GET(self):
        if not self._host_ok():
            self.send_error(403, "bad host")
            return
        url = urlparse(self.path)
        path, query = url.path, parse_qs(url.query)

        if path in ("/", "/index.html"):
            self._send_file("index.html")
        elif path in ("/app.css", "/app.js"):
            self._send_file(path.lstrip("/"))
        elif path == "/api/update/check":
            try:
                info = updater.check()
                self._send_json({"ok": True, **{key: info[key] for key in ("installed", "latest", "available", "url")}})
            except Exception as exc:
                self._send_json({"ok": False, "error": str(exc)}, 502)
        elif path == "/api/state":
            store = engine.load_store()
            self._send_json({
                "zapret": engine.zapret_status(store),
                "auto_scan_degraded": engine.auto_scan_enabled(),
                "blockcheck_fallback": engine.blockcheck_fallback_enabled(),
                "dns_catalog_refresh": True,
                "auto_smartdns_ip": bool(dns_manager.load_state().get('auto_ip_enabled', False)),
                "tasks": engine.tasks_snapshot(),
                "events": _events_snapshot(),
            })
        elif path == "/api/hosts":
            self._send_json(self._hosts_payload())
        elif path == "/api/subdomains":
            import iplist_checks
            store = engine.load_store()
            groups = iplist_checks.groups(store)
            root = (query.get('root') or [''])[0]
            if root:
                if root not in groups:
                    self._send_json({'error': 'Неизвестный wildcard-домен'}, 404)
                    return
                try:
                    offset = max(0, int((query.get('offset') or ['0'])[0]))
                except ValueError:
                    self._send_json({'error': 'Некорректная страница'}, 400)
                    return
                checks = iplist_checks.read_checks()
                hosts = groups[root]['hosts']
                entries = []
                for host in hosts[offset:offset + 100]:
                    values = {**store.get('checks', {}).get(host, {}), **checks.get(host, {})}
                    metadata = store.get('hosts', {}).get(host, {})
                    entries.append({'host': host, 'on': _slot(values.get('on')), 'off': _slot(values.get('off')),
                                    'strategy': metadata.get('strategy'), 'owner': metadata.get('service')})
                self._send_json({'root': root, 'service': groups[root]['service'], 'total': len(hosts),
                                 'offset': offset, 'hosts': entries})
            else:
                import iplist_matching
                conflicts = iplist_matching.conflicts_for_groups(groups, store)
                checks = iplist_checks.read_checks()
                result = {}
                for root, info in groups.items():
                    known = sum(1 for h in info['hosts'] if h in checks)
                    for conflict in conflicts.get(root, []):
                        service = conflict.get('service')
                        other = store.get('services', {}).get(service, {})
                        conflict['service_name'] = other.get('display_name') or catalog.BY_ID.get(service, {}).get('name') or service
                        conflict['strategy_title'] = strat.describe(other.get('strategy') or strat.DEFAULT_TLS_STRATEGY) if other else None
                    result[root] = {'service': info['service'], 'total': len(info['hosts']),
                                    'checked': known, 'conflicts': conflicts.get(root, []),
                                    'childOwners': {h: store['hosts'][h].get('service') for h in info['hosts']
                                                    if h != root and h in store['hosts'] and store['hosts'][h].get('service') == info['service']}}
                self._send_json({'groups': result})
        elif path == "/api/dashboard":
            store = engine.load_store()
            zapret = engine.zapret_status(store)
            services = self._hosts_payload(store)["services"]
            self._send_json(_dashboard_payload(store, services, zapret))
        elif path == "/api/catalog":
            self._send_json({"services": catalog.public_catalog(engine.load_store())})
        elif path == "/api/dns/catalog-pending":
            try:
                import dns_catalog_refresh
                self._send_json({'items': dns_catalog_refresh.pending()})
            except Exception as exc:
                self._send_json({'error': str(exc)}, 500)
        elif path == "/api/dns":
            self._send_json(dns_manager.public_state(
                include_logs=(query.get("logs") or ["0"])[0] == "1"))
        elif path == "/api/strategies":
            self._send_json({
                "tls": [
                    {"id": s["id"], "title": s["title"], "note": s["note"],
                     "args": " ".join(s["args"]), **_strategy_meta(s)}
                    for s in strat.TLS_STRATEGIES
                ],
                "default": strat.DEFAULT_TLS_STRATEGY,
                "bypass": {"id": strat.BYPASS, "title": strat.describe(strat.BYPASS)},
            })
        elif path == "/api/isp":
            store = engine.load_store()
            fut = _diag_pool.submit(engine.isp_info, store)
            try:
                self._send_json(fut.result(timeout=8))
            except TimeoutError:
                self._send_json({
                    "ip": None, "ipv4": None, "ipv6": None,
                    "isp": None, "asn": None, "proxy_egress": None,
                    "provider_key": "other", "provider_label": None,
                    "country": None, "city": None, "dns_proxy": None,
                    "methods": [], "tspu": False,
                    "error": "таймаут внешних IP/DNS-источников: 8 секунд; локальные замеры сервисов доступны ниже",
                })
        elif path == "/api/export":
            store = engine.load_store()
            payload = {
                "version": 1,
                "services": store["services"],
                "hosts": {h: {"service": m.get("service"), "strategy": m.get("strategy")}
                          for h, m in store["hosts"].items()},
            }
            body = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="zapret2-strategies.json"')
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif path == "/api/args":
            store = engine.load_store()
            self._send_json({"args": " ".join(engine.build_args(store))})
        else:
            self.send_error(404)

    def do_POST(self):
        if not self._host_ok():
            self.send_error(403, "bad host")
            return
        path = urlparse(self.path).path
        data = self._body()
        store = engine.load_store()

        if path in ("/api/catalog/refresh-preview", "/api/catalog/refresh-apply", "/api/services/rename", "/api/strategies/refresh", "/api/dns/group-routes", "/api/dns/catalog-refresh", "/api/dns/catalog-apply"):
            if (self.headers.get("Origin", "") not in ("http://127.0.0.1:8788", "http://localhost:8788")
                    or self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json"):
                self._send_json({"error": "Недопустимый источник запроса"}, 403)
                return
        if path == "/api/dns/catalog-apply":
            try:
                import dns_catalog_refresh
                ids = data.get('services')
                if not isinstance(ids, list) or any(not isinstance(sid, str) for sid in ids):
                    raise ValueError('Некорректный выбор сервисов')
                with engine._tasks_lock:
                    if any(task['status'] in ('running', 'queued') for task in engine._tasks):
                        self._send_json({'error': 'Дождитесь завершения подбора: применение перезапускает SmartDNS'}, 409)
                        return
                    result = dns_catalog_refresh.apply_pending(ids)
                self._send_json({'ok': True, **result})
            except Exception as exc:
                self._send_json({'error': 'Не удалось применить изменения: ' + str(exc)}, 400)
        elif path == "/api/dns/catalog-refresh":
            try:
                import dns_catalog_refresh
                result = dns_catalog_refresh.refresh()
                self._send_json({'ok': True, **result})
            except Exception as exc:
                self._send_json({'error': 'Не удалось обновить DNS-списки: ' + str(exc)}, 502)
        elif path == "/api/strategies/refresh":
            try:
                imported, added, found = strategy_import.refresh(strat.TLS_STRATEGIES)
                with engine._tasks_lock:
                    pending = any(t['status'] in ('queued', 'running') for t in engine._tasks)
                    if not pending:
                        strat.activate_imported(imported)
                if pending:
                    _activate_strategies_when_idle()
                self._send_json({'ok': True, 'added': added, 'compatible': found, 'pending': pending})
            except Exception as exc:
                self._send_json({'error': 'Не удалось обновить стратегии: ' + str(exc)}, 502)
        elif path == "/api/services/rename":
            sid = str(data.get("service") or "")
            name = str(data.get("name") or "").strip()
            if sid not in store["services"] or sid in catalog.BY_ID or not name or len(name) > 80:
                self._send_json({"error": "Некорректное название или сервис"}, 400)
                return
            store["services"][sid]["display_name"] = name
            engine.save_store(store)
            self._send_json({"ok": True})
        elif path == "/api/catalog/refresh-preview":
            ids = [str(x) for x in (data.get("services") or [])]
            if not ids or any(x not in catalog.BY_ID for x in ids):
                self._send_json({"error": "Неизвестный сервис"}, 400)
                return
            try:
                found, unsupported = catalog_sources.fetch(ids)
                current = {e["id"]: set(e["hosts"]) for e in catalog.public_catalog(store)}
                for host, metadata in store.get("hosts", {}).items():
                    for sid in current:
                        if metadata.get("service") == catalog.BY_ID[sid].get("target_service", sid):
                            current[sid].add(host)
                suggestions = {sid: [h for h in values if h not in current[sid]] for sid, values in found.items()}
                missing = {sid: sorted(current[sid] - set(values)) for sid, values in found.items()}
                token = secrets.token_urlsafe(24)
                catalog_sources.PREVIEWS.clear()
                catalog_sources.PREVIEWS[token] = suggestions
                self._send_json({"token": token, "suggestions": suggestions, "missing": missing, "unsupported": unsupported})
            except Exception as exc:
                self._send_json({"error": f"Не удалось получить списки: {exc}"}, 502)
        elif path == "/api/catalog/refresh-apply":
            preview = catalog_sources.PREVIEWS.get(str(data.get("token") or ""))
            selection = data.get("selection")
            if preview is None or not isinstance(selection, dict):
                self._send_json({"error": "Результат проверки устарел"}, 400)
                return
            if any(not isinstance(items, list) or sid not in preview or any(h not in preview[sid] for h in items) for sid, items in selection.items()):
                self._send_json({"error": "Некорректный выбор доменов"}, 400)
                return
            if any(t.get("status") in ("running", "queued") for t in engine.tasks_snapshot()):
                self._send_json({"error": "Дождитесь завершения текущих заданий панели"}, 409)
                return
            store = engine.load_store()
            added = skipped = 0
            overlay = store.setdefault("catalog_updates", {})
            for sid, hosts in selection.items():
                target = catalog.BY_ID[sid].get("target_service", sid)
                values = overlay.setdefault(sid, [])
                for host in hosts:
                    if host not in values:
                        values.append(host)
                    if target in store["services"]:
                        if host in store["hosts"]:
                            if store["hosts"][host].get("service") != target:
                                skipped += 1
                        else:
                            store["hosts"][host] = {"service": target, "strategy": None, "enabled": True}
                            added += 1
            engine.save_store(store)
            engine.write_hostlists(store)
            engine.export_args_file(store)
            applied = _apply_if_running(store, bool(data.get("apply"))) if added else {"applied": False}
            catalog_sources.PREVIEWS.pop(str(data.get("token")), None)
            self._send_json({"ok": not applied.get("error"), "added": added, "skipped": skipped, **applied})
        elif path == "/api/update/install":
            origin = self.headers.get("Origin", "")
            if origin not in ("http://127.0.0.1:8788", "http://localhost:8788") or self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json":
                self._send_json({"ok": False, "error": "Недопустимый источник запроса"}, 403)
                return
            version = str(data.get("version") or "")
            if not updater.VERSION.fullmatch(version):
                self._send_json({"ok": False, "error": "Некорректная версия"}, 400)
                return
            task = engine.enqueue("update", "Обновление zapret2 " + version, [version])
            self._send_json({"ok": True, "task": task["id"]})
        elif path == "/api/hosts/add":
            host = (data.get("host") or "").strip().lower().strip(".")
            service = (data.get("service") or "other").strip()
            if not host or " " in host or "/" in host:
                self._send_json({"ok": False, "error": "некорректное имя хоста"}, 400)
                return
            if service not in store["services"]:
                store["services"][service] = {
                    "list": f"list-{service}.txt",
                    "strategy": strat.DEFAULT_TLS_STRATEGY,
                    "quic": False,
                }
            store["hosts"][host] = {"service": service, "strategy": None}
            engine.save_store(store)
            engine.write_hostlists(store)
            if data.get("scan", True):
                engine.enqueue("scan", host, [host])
            self._send_json({"ok": True, "host": host, "service": service})

        elif path == "/api/hosts/delete":
            host = (data.get("host") or "").strip().lower()
            store["hosts"].pop(host, None)
            store["checks"].pop(host, None)
            engine.save_store(store)
            engine.write_hostlists(store)
            engine.export_args_file(store)
            _record_event(f"Хост {host} удалён из отслеживания", "info", "hosts")
            self._send_json({"ok": True})

        elif path == "/api/hosts/move":
            host = (data.get("host") or "").strip().lower()
            service = (data.get("service") or "other").strip()
            if host in store["hosts"] and service in store["services"]:
                store["hosts"][host]["service"] = service
                engine.save_store(store)
                engine.write_hostlists(store)
                self._send_json({"ok": True})
            else:
                self._send_json({"ok": False, "error": "нет такого хоста или сервиса"}, 400)

        elif path == "/api/hosts/toggle":
            ok, msg = engine.set_enabled(
                (data.get("host") or "").strip().lower(), bool(data.get("enabled")), store)
            applied = _apply_if_running(store, bool(data.get("apply"))) if ok else {}
            host = (data.get("host") or "").strip().lower()
            if ok:
                _record_event(f"{host}: {msg}", "success", "hosts")
            self._send_json({"ok": ok and not applied.get("error"), "saved": ok,
                             "message": applied.get("error") or applied.get("message") or msg,
                             **applied})

        elif path == "/api/hosts/strategy":
            import iplist_checks
            selected_host = (data.get("host") or "").strip().lower()
            if selected_host in iplist_checks.groups(store):
                store['hosts'][selected_host]['wildcard_scope'] = True
            ok, msg = engine.set_strategy(
                selected_host, data.get("strategy"), store)
            applied = _apply_if_running(store, bool(data.get("apply"))) if ok else {}
            host = (data.get("host") or "").strip().lower()
            if ok:
                _record_event(f"{host}: стратегия {msg}", "success", "strategy")
            self._send_json({"ok": ok and not applied.get("error"), "saved": ok,
                             "message": applied.get("error") or applied.get("message") or msg,
                             **applied})

        elif path == "/api/services/strategy":
            service = (data.get("service") or "").strip()
            sid = (data.get("strategy") or "").strip()
            if service in store["services"] and (sid == strat.BYPASS or strat.get(sid)):
                store["services"][service]["strategy"] = sid
                engine.save_store(store)
                engine.write_hostlists(store)
                engine.export_args_file(store)
                applied = _apply_if_running(store, bool(data.get("apply")))
                _record_event(
                    f"{service}: стратегия {strat.describe(sid)}",
                    "success" if not applied.get("error") else "error", "strategy")
                self._send_json({
                    "ok": not applied.get("error"), "saved": True,
                    "message": applied.get("error") or applied.get("message"),
                    **applied,
                })
            else:
                self._send_json({"ok": False, "error": "неизвестный сервис или стратегия"}, 400)

        elif path == "/api/services/add":
            name = (data.get("name") or "").strip().lower()
            hosts = [h.strip().lower() for h in (data.get("hosts") or []) if h.strip()]
            if not name or not name.isidentifier():
                self._send_json({"ok": False, "error": "имя сервиса — латиница без пробелов"}, 400)
                return
            svc = {
                "list": f"list-{name}.txt",
                "strategy": data.get("strategy") or strat.DEFAULT_TLS_STRATEGY,
                "quic": bool(data.get("quic")),
            }
            store["services"].setdefault(name, svc)
            for host in hosts:
                store["hosts"][host] = {"service": name, "strategy": None}
            engine.save_store(store)
            engine.write_hostlists(store)
            engine.export_args_file(store)
            applied = _apply_if_running(store, bool(data.get("apply")))
            if data.get("scan") and hosts:
                engine.enqueue("scan", f"сервис {name}", hosts)
            _record_event(f"Создан сервис {name}: {len(hosts)} хостов", "success", "catalog")
            self._send_json({"ok": not applied.get("error"), "added": len(hosts),
                             "message": applied.get("error") or applied.get("message"),
                             **applied})

        elif path == "/api/services/delete":
            service = (data.get("service") or "").strip().lower()
            if not service:
                self._send_json({"ok": False, "error": "не указан сервис"}, 400)
                return
            if service not in store["services"]:
                self._send_json({"ok": False, "error": "нет такого сервиса"}, 404)
                return
            removed_host_count = 0
            for host in [h for h, m in store["hosts"].items()
                         if m.get("service") == service]:
                store["hosts"].pop(host, None)
                store["checks"].pop(host, None)
                removed_host_count += 1
            list_file = store["services"][service].get("list")
            store["services"].pop(service, None)
            if list_file:
                list_path = os.path.join(engine.FILES_DIR, list_file)
                try:
                    os.remove(list_path)
                except OSError:
                    pass
            engine.save_store(store)
            engine.write_hostlists(store)
            engine.export_args_file(store)
            applied = _apply_if_running(store, bool(data.get("apply")))
            _record_event(
                f"Сервис {service} удалён ({removed_host_count} хостов)",
                "success" if not applied.get("error") else "error", "hosts")
            self._send_json({
                "ok": not applied.get("error"), "saved": True,
                "removed": removed_host_count,
                "message": applied.get("error") or applied.get("message"),
                **applied,
            })

        elif path == "/api/catalog/install":
            service_id = (data.get("service") or "").strip().lower()
            preset = catalog.BY_ID.get(service_id)
            if not preset:
                self._send_json({"ok": False, "error": "неизвестный сервис из каталога"}, 400)
                return
            catalog_id = service_id
            service_id = preset.get("target_service", service_id)
            store["services"].setdefault(service_id, {
                "list": f"list-{service_id}.txt",
                "strategy": strat.DEFAULT_TLS_STRATEGY,
                "quic": bool(preset.get("quic")),
            })
            added = 0
            skipped = 0
            for host in next(e["hosts"] for e in catalog.public_catalog(store) if e["id"] == catalog_id):
                if host in store["hosts"]:
                    if store["hosts"][host].get("service") != service_id:
                        skipped += 1
                    continue
                store["hosts"][host] = {"service": service_id, "strategy": None,
                                        "enabled": True}
                added += 1
            engine.save_store(store)
            engine.write_hostlists(store)
            engine.export_args_file(store)
            applied = _apply_if_running(store, bool(data.get("apply")))
            if data.get("scan"):
                hosts = [h for h, meta in store["hosts"].items()
                         if meta.get("service") == service_id]
                if hosts:
                    engine.enqueue("scan", f"сервис {service_id}", hosts)
            _record_event(
                f"Каталог: {preset['name']}, добавлено {added} хостов",
                "success", "catalog")
            self._send_json({
                "ok": not applied.get("error"), "service": service_id,
                "added": added, "skipped": skipped,
                "message": applied.get("error") or applied.get("message"),
                **applied,
            })

        elif path == "/api/dns/resolvers/save":
            ok, message, resolver = dns_manager.save_resolver(data)
            applied = dns_manager.apply_if_running() if ok else (False, message, {})
            final_ok = ok and applied[0]
            final_message = _dns_result_message(message, applied) if ok else message
            _record_event(
                f"DNS: {final_message}", "success" if final_ok else "error", "dns")
            self._send_json({
                "ok": final_ok, "saved": ok, "message": final_message,
                "resolver": resolver, "runtime": applied[2],
            }, 200 if ok else 400)

        elif path == "/api/dns/resolvers/delete":
            ok, message = dns_manager.delete_resolver(str(data.get("id") or ""))
            applied = dns_manager.apply_if_running() if ok else (False, message, {})
            final_ok = ok and applied[0]
            final_message = _dns_result_message(message, applied) if ok else message
            _record_event(
                f"DNS: {final_message}", "success" if final_ok else "error", "dns")
            self._send_json({
                "ok": final_ok, "saved": ok, "message": final_message,
                "runtime": applied[2],
            }, 200 if ok else 400)

        elif path == "/api/dns/default":
            ok, message = dns_manager.set_default_resolver(str(data.get("id") or ""))
            applied = dns_manager.apply_if_running() if ok else (False, message, {})
            final_ok = ok and applied[0]
            final_message = _dns_result_message(message, applied) if ok else message
            _record_event(
                f"DNS: {final_message}", "success" if final_ok else "error", "dns")
            self._send_json({
                "ok": final_ok, "saved": ok, "message": final_message,
                "runtime": applied[2],
            }, 200 if ok else 400)

        elif path == "/api/dns/group-routes":
            if not isinstance(data.get('enabled'), bool):
                self._send_json({'ok': False, 'message': 'Некорректное действие'}, 400)
                return
            ok, message = dns_manager.set_portal_routes(str(data.get('group') or ''), data['enabled'], data.get('resolver'))
            if ok and data['enabled']:
                current = dns_manager.runtime_status()
                applied = dns_manager.apply_if_running() if current.get('running') else dns_manager.lifecycle('start')
            else:
                applied = dns_manager.apply_if_running() if ok else (False, message, {})
            self._send_json({'ok': ok and applied[0], 'saved': ok, 'message': _dns_result_message(message, applied) if ok else message}, 200 if ok else 400)

        elif path == "/api/dns/routes":
            service_id = str(data.get("service") or "").strip().lower()
            ok, message = dns_manager.set_route(
                service_id, bool(data.get("enabled")), data.get("resolver"))
            if ok and bool(data.get("enabled")):
                current = dns_manager.runtime_status()
                applied = (dns_manager.apply_if_running() if current.get("running")
                           else dns_manager.lifecycle("start"))
            else:
                applied = dns_manager.apply_if_running() if ok else (False, message, {})
            final_ok = ok and applied[0]
            final_message = _dns_result_message(message, applied) if ok else message
            _record_event(
                f"DNS {service_id}: {final_message}",
                "success" if final_ok else "error", "dns")
            self._send_json({
                "ok": final_ok, "saved": ok, "message": final_message,
                "runtime": applied[2],
            }, 200 if ok else 400)

        elif path == "/api/dns/runtime":
            action = str(data.get("action") or "")
            ok, message, status = dns_manager.lifecycle(action)
            _record_event(
                f"SmartDNS {action}: {message}",
                "success" if ok else "error", "dns")
            self._send_json({"ok": ok, "message": message, "runtime": status})

        elif path == "/api/dns/test":
            service_id = str(data.get("service") or "").strip().lower()
            ok, message, details = dns_manager.test_service(service_id)
            _record_event(
                f"DNS-проверка {service_id}: {message}",
                "success" if ok else "error", "dns")
            self._send_json({
                "ok": ok, "message": message, "details": details,
            })

        elif path == "/api/scan":
            hosts = [h.strip().lower() for h in (data.get("hosts") or []) if h.strip()]
            service = (data.get("service") or "").strip()
            if service:
                hosts = [h for h, m in store["hosts"].items() if m.get("service") == service]
                label = f"сервис {service}"
            else:
                label = ", ".join(hosts[:3]) + ("…" if len(hosts) > 3 else "")
            if not hosts:
                self._send_json({"ok": False, "error": "нечего сканировать"}, 400)
                return
            task = engine.enqueue("scan", label, hosts)
            _record_event(f"Подбор стратегии: {label}", "info", "scan")
            self._send_json({"ok": True, "task": task["id"], "queued": task["status"] == "queued"})

        elif path == "/api/subdomains/check":
            import iplist_checks
            if self.headers.get('Origin', '') not in ('http://127.0.0.1:8788', 'http://localhost:8788'):
                self._send_json({'error': 'Недопустимый источник запроса'}, 403)
                return
            root = str(data.get('root') or '')
            service = str(data.get('service') or '')
            mode = data.get('mode')
            groups = iplist_checks.groups(store)
            roots = [root] if root in groups else [r for r, info in groups.items() if service and info['service'] == service]
            if not roots or mode not in ('quick', 'full'):
                self._send_json({'error': 'Неизвестный домен или режим'}, 400)
                return
            hosts = iplist_checks.targets(store, roots=roots, full=(mode == 'full'))
            if not hosts:
                self._send_json({'error': 'Нет точечных доменов в iplist'}, 400)
                return
            task = engine.enqueue('subdomain_check', ('Полная' if mode == 'full' else 'Быстрая') + ' проверка ' + (root or service), hosts)
            self._send_json({'ok': True, 'task': task['id'], 'count': len(hosts)})

        elif path == "/api/subdomains/scan":
            import iplist_checks
            if self.headers.get('Origin', '') not in ('http://127.0.0.1:8788', 'http://localhost:8788'):
                self._send_json({'error': 'Недопустимый источник запроса'}, 403)
                return
            root, host = str(data.get('root') or ''), str(data.get('host') or '')
            groups = iplist_checks.groups(store)
            if root not in groups or host not in groups[root]['hosts']:
                self._send_json({'error': 'Хост не принадлежит wildcard-домену'}, 400)
                return
            owner = groups[root]['service']
            existing = store['hosts'].get(host)
            if existing and existing.get('service') != owner:
                self._send_json({'error': 'Хост уже принадлежит другому сервису; существующая стратегия сохранена'}, 409)
                return
            if not existing:
                store['hosts'][host] = {'service': owner, 'strategy': None, 'enabled': True, 'iplist_parent': root}
            elif host != root:
                store['hosts'][host]['iplist_parent'] = root
            engine.save_hosts(store, [host])
            task = engine.enqueue('scan', 'поддомен ' + host, [host])
            self._send_json({'ok': True, 'task': task['id']})

        elif path == "/api/check":
            task = engine.enqueue("health", "проверка текущего режима", list(store["hosts"]))
            _record_event("Проверка текущего режима поставлена в очередь", "info", "diagnostics")
            self._send_json({"ok": True, "task": task["id"]})

        elif path == "/api/auto-check":
            if not engine.auto_scan_enabled():
                self._send_json({"ok": True, "skipped": True})
                return
            task = engine.enqueue("health", "автоматическая проверка", list(store["hosts"]))
            self._send_json({"ok": True, "task": task["id"]})

        elif path == "/api/settings/auto-smartdns-ip":
            if self.headers.get('Origin', '') not in ('http://127.0.0.1:8788', 'http://localhost:8788') or not isinstance(data.get('enabled'), bool):
                self._send_json({'ok': False, 'error': 'Некорректный запрос'}, 400)
                return
            state = dns_manager.load_state()
            state['auto_ip_enabled'] = data['enabled']
            dns_manager.save_state(state)
            ok, message, _ = dns_manager.apply_if_running()
            self._send_json({'ok': ok, 'enabled': data['enabled'], 'message': message})

        elif path == "/api/settings/blockcheck-fallback":
            if self.headers.get('Origin', '') not in ('http://127.0.0.1:8788', 'http://localhost:8788') or not isinstance(data.get('enabled'), bool):
                self._send_json({'ok': False, 'error': 'Некорректный запрос'}, 400)
                return
            engine.set_blockcheck_fallback(data['enabled'])
            self._send_json({'ok': True, 'enabled': engine.blockcheck_fallback_enabled()})

        elif path == "/api/settings/auto-scan":
            if not isinstance(data.get("enabled"), bool):
                self._send_json({"ok": False, "error": "ожидается enabled: true или false"}, 400)
                return
            engine.set_auto_scan(data["enabled"])
            self._send_json({"ok": True, "enabled": engine.auto_scan_enabled()})

        elif path == "/api/baseline":
            task = engine.enqueue("baseline", "замер без обхода", list(store["hosts"]))
            _record_event("Поставлен замер без обхода", "info", "diagnostics")
            self._send_json({"ok": True, "task": task["id"]})

        elif path in ("/api/queue/move", "/api/queue/host"):
            origin = self.headers.get("Origin", "")
            if origin not in ("http://127.0.0.1:8788", "http://localhost:8788") or self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json":
                self._send_json({"ok": False, "error": "Недопустимый источник запроса"}, 403)
                return
            try:
                task_id = int(data.get("id") or 0)
            except (TypeError, ValueError):
                self._send_json({"ok": False, "error": "Некорректное задание"}, 400)
                return
            if path.endswith("/move"):
                ok, msg = engine.move_task(task_id, str(data.get("direction") or ""))
            else:
                ok, msg = engine.change_host(task_id, str(data.get("host") or ""), str(data.get("action") or ""))
            self._send_json({"ok": ok, "message": msg})

        elif path == "/api/queue/cancel":
            ok, msg = engine.cancel_task(int(data.get("id") or 0))
            self._send_json({"ok": ok, "message": msg})

        elif path == "/api/backup":
            ok, msg = engine.backup_to_desktop(store)
            self._send_json({"ok": ok, "path": msg if ok else None,
                             "error": None if ok else msg})

        elif path == "/api/zapret":
            action = data.get("action")
            if action == "start":
                ok, msg = engine.start_zapret(store)
            elif action == "stop":
                ok, msg = engine.stop_zapret()
            elif action == "restart":
                ok, stop_msg = engine.stop_zapret(unload_driver=False)
                if ok:
                    ok, msg = engine.start_zapret(store)
                else:
                    msg = stop_msg
            else:
                ok, msg = False, "неизвестное действие"
            level = "success" if ok else "error"
            _record_event(f"zapret2 {action}: {msg}", level, "runtime")
            self._send_json({"ok": ok, "message": msg})

        elif path == "/api/autostart":
            ok, msg = engine.autostart_set(bool(data.get("enable")))
            _record_event(f"Автозапуск: {msg}", "success" if ok else "error", "runtime")
            self._send_json({"ok": ok, "message": msg})

        elif path == "/api/import":
            payload = data.get("payload") or {}
            services = payload.get("services") or {}
            hosts = payload.get("hosts") or {}
            if not isinstance(services, dict) or not isinstance(hosts, dict):
                self._send_json({"ok": False, "error": "неверный формат"}, 400)
                return
            for name, svc in services.items():
                if isinstance(svc, dict) and svc.get("list"):
                    store["services"][name] = {
                        "list": svc["list"],
                        "strategy": svc.get("strategy") or strat.DEFAULT_TLS_STRATEGY,
                        "quic": bool(svc.get("quic")),
                    }
            for host, meta in hosts.items():
                if isinstance(meta, dict):
                    store["hosts"][host] = {
                        "service": meta.get("service") or "other",
                        "strategy": meta.get("strategy"),
                        "enabled": meta.get("enabled") is not False,
                    }
            engine.save_store(store)
            engine.write_hostlists(store)
            engine.export_args_file(store)
            _record_event(
                f"Импортировано: {len(services)} сервисов, {len(hosts)} хостов",
                "success", "settings")
            self._send_json({"ok": True, "services": len(services), "hosts": len(hosts)})

        else:
            self.send_error(404)

    # --- общее -------------------------------------------------------------

    def _hosts_payload(self, store: dict | None = None) -> dict:
        store = store or engine.load_store()
        services = {}
        for name, svc in store["services"].items():
            preset = catalog.BY_ID.get(name, {})
            services[name] = {
                "list": svc["list"],
                "strategy": svc.get("strategy") or strat.DEFAULT_TLS_STRATEGY,
                "strategy_title": strat.describe(svc.get("strategy") or strat.DEFAULT_TLS_STRATEGY),
                "quic": bool(svc.get("quic")),
                "display_name": svc.get("display_name") or preset.get("name") or name,
                "category": preset.get("category") or "Пользовательские",
                "description": preset.get("description"),
                "catalog": bool(preset),
                "hosts": [],
            }
        for host, meta in sorted(store["hosts"].items()):
            service = meta.get("service", "other")
            if service not in services:
                service = "other"
                services.setdefault("other", {
                    "list": "list-other.txt", "strategy": strat.DEFAULT_TLS_STRATEGY,
                    "strategy_title": strat.describe(strat.DEFAULT_TLS_STRATEGY),
                    "quic": False, "display_name": "Прочее",
                    "category": "Пользовательские", "description": None,
                    "catalog": False, "hosts": [],
                })
            checks = store["checks"].get(host, {})
            services[service]["hosts"].append({
                "host": host,
                "enabled": meta.get("enabled") is not False,
                # Только типы учёток и имена маскировки. Сами секреты наружу не отдаём:
                # панель слушает localhost, но это не повод класть ключи в HTTP-ответ.
                "strategy": meta.get("strategy"),
                "wildcard_scope": bool(meta.get('wildcard_scope')),
                "strategy_title": strat.describe(meta["strategy"]) if meta.get("strategy") else None,
                "on": _slot(checks.get("on")),
                "off": _slot(checks.get("off")),
            })
        return {"services": services}


def _slot(entry: dict | None) -> dict | None:
    if not entry:
        return None
    return {
        "state": entry.get("state"),
        "code": entry.get("code"),
        "ip": entry.get("ip"),
        "ms": entry.get("ms"),
        "cert": entry.get("cert"),
        "detail": entry.get("detail"),
        "category": entry.get("category"),
        "ts": entry.get("ts"),
        "hint": _hint(entry),
    }


def _hint(entry: dict) -> str:
    """Текстовое пояснение состояния. Если проба прошла через поддомен (fallback для
    суффиксных доменов) — показываем это, чтобы было видно: родитель не отвечает, но
    его поддомен работает."""
    base = probe_mod.BLOCK_HINTS.get(entry.get("state", ""), entry.get("state"))
    sub = entry.get("via_subdomain")
    if sub and entry.get("state") == "ok":
        return f"работает (через {sub})"
    return base


def main() -> int:
    os.makedirs(engine.DATA_DIR, exist_ok=True)
    store = engine.load_store()
    engine.export_args_file(store)

    try:
        httpd = ThreadingHTTPServer((HOST, PORT), Handler)
    except OSError as exc:
        print(f"Не удалось занять {HOST}:{PORT} — {exc}")
        print("Похоже, панель уже запущена. Откройте http://127.0.0.1:8788/")
        return 1

    url = f"http://{HOST}:{PORT}/"
    print("=" * 62)
    print("  Панель управления zapret2")
    print(f"  {url}")
    print("  Закройте это окно, чтобы остановить панель.")
    print("=" * 62)

    if "--no-browser" not in sys.argv:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nОстановка панели…")
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
