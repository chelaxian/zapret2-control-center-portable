# -*- coding: utf-8 -*-
"""Движок панели: хранилище, управление winws2, сканер стратегий, диагностика канала."""
from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import threading
import time
import urllib.parse
import urllib.request

import probe as probe_mod
import strategies as strat

ZAPRET_DIR = r"C:\zapret2"
WINWS_DIR = os.path.join(ZAPRET_DIR, "zapret-winws")
WINWS_EXE = os.path.join(WINWS_DIR, "winws2.exe")
STOP_ALL_CMD = os.path.join(ZAPRET_DIR, "stop_all.cmd")
FILES_DIR = os.path.join(WINWS_DIR, "files")
LUA_DIR = os.path.join(WINWS_DIR, "lua")
PANEL_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(PANEL_DIR, "data")
from request_log import RequestLog

REQUEST_LOG = RequestLog(DATA_DIR)
HOSTS_JSON = os.path.join(DATA_DIR, "hosts.json")
ARGS_FILE = os.path.join(DATA_DIR, "winws2.args")
SETTINGS_FILE = os.path.join(DATA_DIR, "panel-settings.json")
SCAN_LIST = os.path.join(DATA_DIR, "scan-host.txt")
TASK_NAME = "Zapret2Autostart"
RUN_LOG = os.path.join(ZAPRET_DIR, "zapret2_run.log")

NO_WINDOW = 0x08000000  # CREATE_NO_WINDOW — чтобы не мигали консоли

_lock = threading.RLock()
_owned: subprocess.Popen | None = None  # winws2, запущенный именно панелью

# Что было реально передано winws2 при последнем запуске. Командную строку
# запущенного процесса прочитать нельзя — он работает от администратора, и снаружи
# она недоступна. Поэтому панель запоминает её сама.
applied: dict = {"args": None, "started": None, "profiles": []}



# --- хранилище ---------------------------------------------------------------

DEFAULT_STORE = {
    "services": {
        "youtube": {"list": "list-youtube.txt", "strategy": strat.DEFAULT_TLS_STRATEGY, "quic": True},
        "meta": {"list": "list-meta.txt", "strategy": strat.DEFAULT_TLS_STRATEGY, "quic": False},
        "telegram": {"list": "list-telegram.txt", "strategy": strat.DEFAULT_TLS_STRATEGY, "quic": False},
        "twitter": {"list": "list-twitter.txt", "strategy": strat.DEFAULT_TLS_STRATEGY, "quic": False},
        "discord": {"list": "list-discord.txt", "strategy": strat.DEFAULT_TLS_STRATEGY, "quic": False},
        "other": {"list": "list-other.txt", "strategy": strat.DEFAULT_TLS_STRATEGY, "quic": False},
    },
    "hosts": {},   # host -> {"service": str, "strategy": str|None}
    "checks": {},  # host -> {"on": {...}, "off": {...}}
}


def _read_json(path: str, fallback):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return fallback


def _write_json(path: str, data) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


def auto_scan_enabled() -> bool:
    return _read_json(SETTINGS_FILE, {}).get("auto_scan_degraded", True) is True


def set_auto_scan(enabled: bool) -> None:
    settings = _read_json(SETTINGS_FILE, {})
    settings["auto_scan_degraded"] = bool(enabled)
    _write_json(SETTINGS_FILE, settings)


class TaskQueuePaused(RuntimeError):
    """Raised when a new panel task is requested while the emergency pause is active."""


def tasks_paused() -> bool:
    return _read_json(SETTINGS_FILE, {}).get("tasks_paused", False) is True


def set_tasks_paused(enabled: bool) -> None:
    with _tasks_lock:
        settings = _read_json(SETTINGS_FILE, {})
        settings["tasks_paused"] = bool(enabled)
        _write_json(SETTINGS_FILE, settings)


def pause_all_tasks() -> dict:
    """Enable the persistent emergency pause and cancel every interruptible task."""
    set_tasks_paused(True)
    cancelled = stopping = uninterruptible = 0
    with _tasks_lock:
        for task in _tasks:
            if task["status"] == "queued":
                task["status"] = "cancelled"
                task["finished"] = time.time()
                _tlog(task, "⛔ аварийный рубильник: задание снято с очереди")
                cancelled += 1
            elif task["status"] == "running":
                if task["kind"] == "update":
                    uninterruptible += 1
                    continue
                task["cancel"] = True
                _tlog(task, "⛔ аварийный рубильник: остановлюсь после текущего безопасного шага")
                stopping += 1
    return {
        "paused": True,
        "cancelled": cancelled,
        "stopping": stopping,
        "uninterruptible": uninterruptible,
    }


def blockcheck_fallback_enabled() -> bool:
    return _read_json(SETTINGS_FILE, {}).get('blockcheck_fallback', False) is True


def set_blockcheck_fallback(enabled: bool) -> None:
    settings = _read_json(SETTINGS_FILE, {})
    settings['blockcheck_fallback'] = bool(enabled)
    _write_json(SETTINGS_FILE, settings)


STARTUP_KEYS = (
    "startup_update_engine",
    "startup_update_services",
    "startup_update_strategies",
    "startup_update_dns",
    "startup_auto_scan",
)


def startup_settings() -> dict[str, bool]:
    settings = _read_json(SETTINGS_FILE, {})
    return {key: settings.get(key, True) is True for key in STARTUP_KEYS}


def set_startup_setting(key: str, enabled: bool) -> bool:
    if key not in STARTUP_KEYS:
        return False
    settings = _read_json(SETTINGS_FILE, {})
    settings[key] = bool(enabled)
    _write_json(SETTINGS_FILE, settings)
    return True


def _boot_id() -> str:
    if os.name == "nt":
        import ctypes
        tick_ms = ctypes.windll.kernel32.GetTickCount64()
        return "windows-" + str(int(time.time() - tick_ms / 1000))
    try:
        with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as source:
            return "linux-" + source.read().strip()
    except OSError:
        return "unknown-boot"


def claim_startup_automation() -> bool:
    """Run startup maintenance once per OS boot, not after every panel restart."""
    settings = _read_json(SETTINGS_FILE, {})
    boot_id = _boot_id()
    if settings.get("last_startup_boot_id") == boot_id:
        return False
    settings["last_startup_boot_id"] = boot_id
    _write_json(SETTINGS_FILE, settings)
    return True


def load_store() -> dict:
    store = _read_json(HOSTS_JSON, None)
    if store is None:
        store = json.loads(json.dumps(DEFAULT_STORE))
        _import_existing_lists(store)
        save_store(store)
    store.setdefault("services", {})
    store.setdefault("hosts", {})
    store.setdefault("checks", {})
    # Auto-discovery: на старте и при каждом обращении подхватываем ЛЮБЫЕ list-*.txt
    # из files/ (включая те, что пользователь положил вручную). Сервис создаётся с
    # дефолтной TLS-стратегией; стратегию потом можно поменять через веб-панель.
    if _discover_lists(store):
        save_store(store)
    return store


# list-*.txt, которые НЕ являются сервисами (технические: bypass, custom-стратегии).
# Их не нужно превращать в отдельные сервисы — они управляются другими механизмами.
_NON_SERVICE_LISTS = {
    "list-bypass.txt",
    "list-custom-multidisorder_1_midsld.txt",  # хосты со своей стратегией
}


def _list_to_service_name(filename: str) -> str:
    """list-youtube.txt -> youtube, list-other.txt -> other."""
    name = filename[len("list-"):] if filename.startswith("list-") else filename
    if name.endswith(".txt"):
        name = name[:-4]
    return name


def _discover_lists(store: dict) -> bool:
    """Сканирует files/ на предмет list-*.txt и создаёт недостающие сервисы +
    докидывает новые хосты из них в store['hosts']. Возвращает True, если что-то
    изменилось (тогда caller сохранит store)."""
    from host_exclusions import auto_excluded
    changed = False
    try:
        files = [f for f in os.listdir(FILES_DIR)
                 if f.startswith("list-") and f.endswith(".txt")]
    except OSError:
        return False
    files.sort()

    # Сначала сервисы из DEFAULT_STORE (каноничные имена и флаги: quic для youtube)
    for name, svc in DEFAULT_STORE["services"].items():
        if name not in store["services"]:
            store["services"][name] = json.loads(json.dumps(svc))
            _import_one_list(store, name, svc)
            changed = True

    # Затем — любые другие list-*.txt, не входящие в DEFAULT_STORE и не технические
    for filename in files:
        if filename in _NON_SERVICE_LISTS or filename.lower().startswith("list-custom-"):
            continue
        svc_list_attr = next((s.get("list") for s in store["services"].values()
                              if s.get("list") == filename), None)
        if svc_list_attr:
            continue  # уже привязан к существующему сервису
        name = _list_to_service_name(filename)
        if name in store["services"]:
            continue
        store["services"][name] = {
            "list": filename,
            "strategy": strat.DEFAULT_TLS_STRATEGY,
            "quic": False,
        }
        _import_one_list(store, name, store["services"][name])
        changed = True

    # Докидываем новые хосты из листов, к которым пользователь мог что-то дописать
    # вручную (не только новые файлы, но и новые строки в существующих). Мета
    # уже известных хостов не трогается.
    for name, svc in list(store["services"].items()):
        path = os.path.join(FILES_DIR, svc["list"])
        if not os.path.exists(path):
            continue
        try:
            with open(path, encoding="utf-8") as fh:
                for line in fh:
                    host = line.strip()
                    if host and not host.startswith("#") and not auto_excluded(host):
                        if host not in store["hosts"]:
                            store["hosts"][host] = {"service": name, "strategy": None}
                            changed = True
        except OSError:
            continue

    # Чистим «осиротевшие» авто-сервисы: их list-файл исчез из files/.
    # Канонические сервисы из DEFAULT_STORE не трогаем (пользователь мог временно
    # удалить лист). Удаление сервиса тянет за собой удаление его хостов.
    for name in list(store["services"].keys()):
        if name in DEFAULT_STORE["services"]:
            continue
        list_file = store["services"][name].get("list")
        if not list_file:
            continue
        path = os.path.join(FILES_DIR, list_file)
        if not os.path.exists(path):
            del store["services"][name]
            for host in [h for h, m in store["hosts"].items() if m.get("service") == name]:
                del store["hosts"][host]
                store["checks"].pop(host, None)
            changed = True
    return changed


def save_store(store: dict) -> None:
    _write_json(HOSTS_JSON, store)


def save_hosts(store: dict, hosts: list[str]) -> None:
    """Сохранить изменения ТОЛЬКО по перечисленным хостам, не затирая чужие правки.

    Подбор стратегий идёт минутами и держит свою копию store всё это время. Пока он идёт,
    пользователь щёлкает в панели, и та пишет в тот же файл. Сохранение целиком тогда
    откатывает всё, что было сделано за время задания, — ровно это и случилось:
    вручную выставленные стратегии у discord.gg и discord.media вернулись в «не трогать».
    Поэтому переносим в свежую копию только то, что задание действительно меняло.
    """
    fresh = _read_json(HOSTS_JSON, None)
    if fresh is None:
        save_store(store)
        return
    fresh.setdefault("hosts", {})
    fresh.setdefault("checks", {})
    for host in hosts:
        if host in store["hosts"]:
            fresh["hosts"][host] = store["hosts"][host]
        elif host in fresh["hosts"]:
            del fresh["hosts"][host]        # задание удалило хост
        if host in store["checks"]:
            fresh["checks"][host] = store["checks"][host]
    _write_json(HOSTS_JSON, fresh)
    # Копия задания должна догнать реальность, иначе следующая же запись снова откатит
    # чужие правки.
    store["hosts"] = fresh["hosts"]
    store["services"] = fresh.get("services", store.get("services", {}))


def _import_one_list(store: dict, name: str, svc: dict) -> None:
    """Подхватывает один хостлист из files/ в store['hosts'], не затирая уже известную мета."""
    from host_exclusions import auto_excluded
    path = os.path.join(FILES_DIR, svc["list"])
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                host = line.strip()
                if host and not host.startswith("#") and not auto_excluded(host):
                    store["hosts"].setdefault(host, {"service": name, "strategy": None})
    except OSError:
        pass


def _import_existing_lists(store: dict) -> None:
    """Первый запуск: подхватываем хостлисты, которые уже лежат в files/."""
    from host_exclusions import auto_excluded
    for name, svc in store["services"].items():
        path = os.path.join(FILES_DIR, svc["list"])
        try:
            with open(path, encoding="utf-8") as fh:
                for line in fh:
                    host = line.strip()
                    if host and not host.startswith("#") and not auto_excluded(host):
                        store["hosts"][host] = {"service": name, "strategy": None}
        except OSError:
            continue


def custom_lists(store: dict) -> dict[str, list[str]]:
    """Хосты, которым сканер подобрал СВОЮ стратегию, отличную от стратегии их сервиса.

    Такие хосты выносятся в отдельные списки: winws2 применяет первый подошедший профиль,
    поэтому индивидуальные профили должны идти раньше общих, а хост не должен попадать
    в оба списка сразу.
    """
    out: dict[str, list[str]] = {}
    for host, meta in store["hosts"].items():
        sid = meta.get("strategy")
        if sid == strat.BYPASS:
            continue  # такие хосты уходят в список исключений, а не в профиль
        if not sid or not strat.get(sid):
            continue
        svc = store["services"].get(meta.get("service", "other"), {})
        parent = store['hosts'].get(meta.get('iplist_parent'), {})
        inherited = parent.get('strategy') or svc.get('strategy') or strat.DEFAULT_TLS_STRATEGY
        if sid == inherited:
            continue  # совпадает с сервисной — отдельный профиль не нужен
        out.setdefault(sid, []).append(host)
    return out


def write_hostlists(store: dict) -> None:
    """Панель — источник правды: перезаписывает файлы списков из своих данных."""
    custom = custom_lists(store)
    individual = {h for hosts in custom.values() for h in hosts}

    write_bypass_list(store)

    # Выключенные хосты и bypass остаются в списке своего сервиса — их отсекает
    # --hostlist-exclude. Так настройка обратима и не теряет принадлежность к сервису.
    # Убираем из списка только те, у кого своя стратегия: они уехали в отдельный профиль,
    # а быть в двух списках сразу нельзя — сработает первый подошедший.
    by_service: dict[str, list[str]] = {name: [] for name in store["services"]}
    for host, meta in store["hosts"].items():
        if host in individual:
            continue
        by_service.setdefault(meta.get("service", "other"), []).append(host)

    for name, hosts in by_service.items():
        svc = store["services"].get(name)
        if not svc:
            continue
        path = os.path.join(FILES_DIR, svc["list"])
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            for host in sorted(hosts):
                fh.write(host + "\n")

    # старые custom-списки убираем, чтобы не остались хвосты от прошлых подборов
    for name in os.listdir(FILES_DIR):
        if name.startswith("list-custom-"):
            try:
                os.remove(os.path.join(FILES_DIR, name))
            except OSError:
                pass
    for sid, hosts in custom.items():
        ordinary = [h for h in hosts if not store['hosts'].get(h, {}).get('iplist_parent')]
        exact = [h for h in hosts if store['hosts'].get(h, {}).get('iplist_parent')]
        if ordinary:
            with open(custom_list_path(sid), "w", encoding="utf-8", newline="\n") as fh:
                for host in sorted(ordinary):
                    fh.write(host + "\n")
        if exact:
            with open(custom_exact_list_path(sid), "w", encoding="utf-8", newline="\n") as fh:
                for host in sorted(exact):
                    fh.write('^' + host + "\n")


def custom_list_path(strategy_id: str) -> str:
    return os.path.join(FILES_DIR, f"list-custom-{strategy_id}.txt")

def custom_exact_list_path(strategy_id: str) -> str:
    return os.path.join(FILES_DIR, f"list-custom-exact-{strategy_id}.txt")


BYPASS_LIST = os.path.join(FILES_DIR, "list-bypass.txt")


def bypass_hosts(store: dict) -> list[str]:
    """Хосты, которые winws2 не должен трогать. Две разные причины, один механизм:

    * стратегия сервиса `bypass` — обход мешает всей группе;
    * стратегия хоста `bypass`   — обход этому хосту мешает;
    * `enabled == False`         — пользователь временно выключил хост тумблером.

    В обоих случаях хост остаётся в своём списке и никуда не пропадает, но попадает в
    `--hostlist-exclude`, поэтому трафик идёт мимо обхода.
    """
    return sorted(
        h for h, m in store["hosts"].items()
        if (store["services"].get(m.get("service", "other"), {}).get("strategy") == strat.BYPASS
            or m.get("strategy") == strat.BYPASS
            or m.get("enabled") is False)
    )


def is_disabled(meta: dict) -> bool:
    return meta.get("enabled") is False


def write_bypass_list(store: dict) -> bool:
    hosts = bypass_hosts(store)
    if not hosts:
        if os.path.exists(BYPASS_LIST):
            try:
                os.remove(BYPASS_LIST)
            except OSError:
                pass
        return False
    # Старые исключения остаются точечными. Пользовательский выбор стратегии на
    # wildcard-домене явно включает wildcard_scope и распространяет обход на группу;
    # точечные индивидуальные профили располагаются раньше и не получают этот exclude.
    with open(BYPASS_LIST, "w", encoding="utf-8", newline="\n") as fh:
        for host in hosts:
            fh.write(("" if store['hosts'][host].get('wildcard_scope') else "^") + host + "\n")
    return True


def guess_service(host: str, store: dict) -> str:
    """Куда положить новый хост: к сервису, в котором уже есть его родительский домен."""
    best, best_len = "other", 0
    for known, meta in store["hosts"].items():
        if known == host:
            continue  # сам себя родителем не считает
        if host.endswith("." + known) and len(known) > best_len:
            best, best_len = meta.get("service", "other"), len(known)
    return best


# --- сборка аргументов winws2 -------------------------------------------------

def build_args(store: dict) -> list[str]:
    """Аргументы боевого запуска. Сервисы с одинаковой стратегией сливаются в один профиль."""
    args = [
        "--wf-tcp-out=80,443",
        "--wf-tcp-in=443",
        "--wf-udp-out=443",
        f"--lua-init=@{os.path.join(LUA_DIR, 'zapret-lib.lua')}",
        f"--lua-init=@{os.path.join(LUA_DIR, 'zapret-antidpi.lua')}",
        f"--blob=quic_google:@{os.path.join(FILES_DIR, 'quic_initial_www_google_com.bin')}",
    ]

    # Исключения действуют во всех профилях: хост может подпадать под родительский домен
    # в списке сервиса, и просто убрать его строку недостаточно.
    has_bypass = write_bypass_list(store)
    exclude = [f"--hostlist-exclude={BYPASS_LIST}"] if has_bypass else []

    # HTTP — один общий профиль
    args += ["--filter-tcp=80", "--filter-l7=http"] + exclude + strat.HTTP_STRATEGY["args"] + ["--new"]

    # TLS, индивидуальные стратегии — СТРОГО раньше сервисных: winws2 применяет
    # первый подошедший профиль, иначе общий перехватит хост и подбор будет впустую.
    individual_lists = custom_lists(store)
    for sid, hosts in individual_lists.items():
        exact = [h for h in hosts if store['hosts'].get(h, {}).get('iplist_parent')]
        entry = strat.get(sid)
        if entry and exact:
            args += ["--filter-tcp=443", "--filter-l7=tls", f"--hostlist={custom_exact_list_path(sid)}"]
            args += entry["args"] + ["--new"]
    for sid, hosts in individual_lists.items():
        hosts = [h for h in hosts if not store['hosts'].get(h, {}).get('iplist_parent')]
        entry = strat.get(sid)
        if not entry or not hosts:
            continue
        args += ["--filter-tcp=443", "--filter-l7=tls", f"--hostlist={custom_list_path(sid)}"]
        args += exclude + entry["args"] + ["--new"]

    # TLS — группировка сервисов по стратегии. Пропускаем сервисы, у которых
    # файла листа нет на диске (защита: winws2 падает на --hostlist с битым путём).
    groups: dict[str, list[str]] = {}
    for name, svc in store["services"].items():
        path = os.path.join(FILES_DIR, svc["list"])
        if not os.path.exists(path):
            continue
        sid = svc.get("strategy") or strat.DEFAULT_TLS_STRATEGY
        if sid == strat.BYPASS:
            continue
        groups.setdefault(sid, []).append(svc["list"])

    for sid, lists in groups.items():
        entry = strat.get(sid)
        if not entry:
            continue
        args += ["--filter-tcp=443", "--filter-l7=tls"]
        args += [f"--hostlist={os.path.join(FILES_DIR, name)}" for name in sorted(lists)]
        args += exclude + entry["args"]
        args += ["--new"]

    # QUIC — отдельно для сервисов с флагом, затем общий
    quic_lists = [svc["list"] for svc in store["services"].values()
                  if svc.get("quic")
                  and svc.get("strategy") != strat.BYPASS
                  and os.path.exists(os.path.join(FILES_DIR, svc["list"]))]
    if quic_lists:
        args += ["--filter-udp=443", "--filter-l7=quic"]
        args += [f"--hostlist={os.path.join(FILES_DIR, name)}" for name in sorted(quic_lists)]
        args += exclude + strat.QUIC_GOOGLE["args"] + ["--new"]
    # Общий QUIC-профиль ломает хендшейк, чтобы браузер откатился на TCP, где работают
    # TLS-стратегии. Для сервисов, которым обход по TCP не нужен, это чистый вред: сайт
    # доступен и так, а QUIC ему ломают. Поэтому их списки исключаем — фейк остаётся
    # только для сервисов с флагом QUIC и для всего неопознанного.
    quiet = [svc["list"] for svc in store["services"].values()
             if not svc.get("quic")
             and svc.get("strategy") != strat.BYPASS
             and os.path.exists(os.path.join(FILES_DIR, svc["list"]))]
    args += ["--filter-udp=443", "--filter-l7=quic"] + exclude
    args += [f"--hostlist-exclude={os.path.join(FILES_DIR, name)}" for name in sorted(quiet)]
    args += strat.QUIC_DEFAULT["args"]
    return args


def export_args_file(store: dict) -> None:
    """Кладёт аргументы туда, откуда их читает zapret2_run.cmd — чтобы ярлык и панель
    поднимали ОДИН И ТОТ ЖЕ пресет и не расходились."""
    line = " ".join(_quote(a) for a in build_args(store))
    os.makedirs(DATA_DIR, exist_ok=True)
    with open(ARGS_FILE, "w", encoding="ascii", errors="replace", newline="\r\n") as fh:
        fh.write(line + "\n")


def _quote(arg: str) -> str:
    return f'"{arg}"' if " " in arg else arg


# --- управление процессом -----------------------------------------------------

def _run(cmd: list[str], timeout: int = 20) -> tuple[int, str]:
    try:
        res = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout,
            creationflags=NO_WINDOW, errors="replace",
        )
        return res.returncode, (res.stdout or "") + (res.stderr or "")
    except (OSError, subprocess.SubprocessError) as exc:
        return 1, str(exc)


def winws_processes() -> list[int]:
    code, out = _run(["tasklist", "/FI", "IMAGENAME eq winws2.exe", "/FO", "CSV", "/NH"])
    if code != 0:
        return []
    pids = []
    for line in out.splitlines():
        parts = [p.strip('" ') for p in line.split('","')]
        if len(parts) >= 2 and parts[0].lower() == "winws2.exe":
            try:
                pids.append(int(parts[1]))
            except ValueError:
                pass
    return pids


def windivert_status() -> str:
    code, out = _run(["sc", "query", "windivert"])
    if code != 0 or "1060" in out:
        return "выгружен"
    if "RUNNING" in out.upper():
        return "загружен"
    return "остановлен"


def capture_recent(seconds: int = 120) -> bool:
    """Confirm capture from the current launcher log.

    ``zapret2_run.cmd`` truncates RUN_LOG before every winws2 launch, so the capture
    marker remains valid for the whole process lifetime. Expiring it after 120 seconds
    made a healthy task look stale whenever the panel itself was restarted.
    """
    try:
        with open(RUN_LOG, encoding="utf-8", errors="replace") as fh:
            startup = fh.read(32768)
        return "capture is started" in startup
    except OSError:
        return False


def stop_zapret(unload_driver: bool = True) -> tuple[bool, str]:
    global _owned
    with _lock:
        if _owned is not None and _owned.poll() is None:
            try:
                _owned.terminate()
                _owned.wait(timeout=5)
            except (OSError, subprocess.TimeoutExpired):
                pass
        _owned = None
        _run(["schtasks", "/End", "/TN", TASK_NAME], timeout=8)
        _run(["taskkill", "/F", "/IM", "winws2.exe"])
        deadline = time.time() + 10
        while time.time() < deadline and winws_processes():
            time.sleep(0.3)
            _run(["taskkill", "/F", "/IM", "winws2.exe"], timeout=5)
        if unload_driver:
            time.sleep(0.4)
            _run(["sc", "stop", "windivert"])
            time.sleep(0.3)
            _run(["sc", "delete", "windivert"])
            if windivert_status() != "выгружен" and not winws_processes() and os.path.exists(STOP_ALL_CMD):
                _run_elevated(STOP_ALL_CMD)
        if winws_processes():
            return False, "winws2 ещё работает; возможно, нужно подтвердить UAC или запустить панель от администратора"
        if unload_driver and windivert_status() != "выгружен":
            return True, "процесс остановлен; драйвер ещё выгружается через UAC"
        return True, "остановлен"


def start_zapret(store: dict) -> tuple[bool, str]:
    global _owned
    with _lock:
        stop_zapret(unload_driver=False)
        write_hostlists(store)
        export_args_file(store)
        args = build_args(store)
        ok, msg = _spawn(args)
        if not ok and "завершился сразу" in msg:
            # Обычно это гонка с драйвером: предыдущий winws2 только что закрылся, и
            # WinDivert ещё не отпустил своё устройство. Через секунду тот же запуск
            # проходит. Молча повторяем один раз, вместо того чтобы показывать
            # пользователю ошибку, которой на самом деле нет.
            time.sleep(1.5)
            ok, msg = _spawn(args)
        return ok, msg


def _run_elevated(path: str) -> tuple[bool, str]:
    """Запускает cmd-файл через UAC. Используется как аварийный cleanup из обычной панели."""
    try:
        subprocess.Popen(
            ["powershell", "-NoProfile", "-Command",
             f"Start-Process -FilePath '{path}' -Verb RunAs"],
            creationflags=NO_WINDOW,
        )
        return True, "запрошено повышение прав"
    except OSError as exc:
        return False, str(exc)


def _describe_profiles(args: list[str]) -> list[str]:
    """Человекочитаемая расшифровка того, что передано winws2: профиль = список + метод."""
    out, lists, methods = [], [], []
    for arg in args:
        if arg == "--new":
            if lists or methods:
                out.append(f"{', '.join(lists) or 'весь трафик'} → {'; '.join(methods) or '—'}")
            lists, methods = [], []
        elif arg.startswith("--hostlist="):
            lists.append(os.path.basename(arg.split("=", 1)[1]))
        elif arg.startswith("--lua-desync="):
            methods.append(arg.split("=", 1)[1])
    if lists or methods:
        out.append(f"{', '.join(lists) or 'весь трафик'} → {'; '.join(methods) or '—'}")
    return out


def _spawn(args: list[str]) -> tuple[bool, str]:
    global _owned
    if not os.path.exists(WINWS_EXE):
        return False, f"не найден {WINWS_EXE}"
    try:
        proc = subprocess.Popen(
            [WINWS_EXE] + args, cwd=WINWS_DIR,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            creationflags=NO_WINDOW, text=True, errors="replace",
        )
    except OSError as exc:
        if getattr(exc, "winerror", None) == 740 or "740" in str(exc):
            return _spawn_via_task(args)
        return False, str(exc)

    applied.update({
        "args": " ".join(args),
        "started": time.time(),
        "profiles": _describe_profiles(args),
    })

    # Ждём либо признак готовности, либо смерть процесса.
    deadline = time.time() + 12
    lines: list[str] = []
    while time.time() < deadline:
        if proc.poll() is not None:
            tail = "".join(lines[-6:]) or (proc.stdout.read() if proc.stdout else "")
            return False, f"winws2 завершился сразу: {tail.strip()[:400]}"
        line = proc.stdout.readline() if proc.stdout else ""
        if line:
            lines.append(line)
            if "capture is started" in line:
                _owned = proc
                threading.Thread(target=_drain, args=(proc,), daemon=True).start()
                return True, "запущен"
        else:
            time.sleep(0.1)
    _owned = proc
    threading.Thread(target=_drain, args=(proc,), daemon=True).start()
    return True, "запущен (без подтверждения готовности)"


def _spawn_via_task(args: list[str]) -> tuple[bool, str]:
    """Fallback для неповышенной панели.

    winws2/WinDivert требует админ-права. Если панель запущена обычным python,
    прямой Popen падает с WinError 740. В этом случае используем уже созданную
    задачу Zapret2Autostart с RL HIGHEST; она запускает zapret2_run.cmd, а тот
    берёт актуальные аргументы из panel\\data\\winws2.args.
    """
    applied.update({
        "args": " ".join(args),
        "started": time.time(),
        "profiles": _describe_profiles(args),
    })
    code, out = _run(["schtasks", "/Run", "/TN", TASK_NAME], timeout=20)
    if code != 0:
        return False, "нужны права администратора; fallback через задачу не сработал: " + out.strip()[:300]

    deadline = time.time() + 18
    while time.time() < deadline:
        if winws_processes() and capture_recent(seconds=30):
            return True, "запущен через задачу с повышением"
        time.sleep(0.4)
    if winws_processes():
        return False, "winws2 появился, но capture не стартовал; смотрите C:\\zapret2\\zapret2_run.log"
    return False, "задача запущена, но winws2 не появился за 18 секунд"


def _drain(proc: subprocess.Popen) -> None:
    """Читаем вывод, иначе процесс упрётся в переполненный пайп."""
    try:
        for _ in proc.stdout:  # type: ignore[union-attr]
            pass
    except (OSError, ValueError):
        pass


def zapret_status(store: dict) -> dict:
    pids = winws_processes()
    panel_owns = _owned is not None and _owned.poll() is None
    driver = windivert_status()
    task_capture = bool(pids) and capture_recent()
    if pids and driver != "загружен" and task_capture:
        driver = "загружен"
    profiles = applied["profiles"] if panel_owns else []
    source = "panel" if panel_owns else None
    if task_capture and not panel_owns:
        profiles = _describe_profiles(build_args(store))
        source = "task"
    return {
        "running": bool(pids),
        "pids": pids,
        "owned_by_panel": panel_owns,
        "driver": driver,
        "autostart": autostart_enabled(),
        "profiles": profiles,
        "started": applied["started"] if panel_owns else None,
        "source": source,
        "stale": bool(pids) and not panel_owns and not task_capture,
    }


# --- автозапуск ---------------------------------------------------------------

def backup_to_desktop(store: dict) -> tuple[bool, str]:
    """Складывает на рабочий стол всё, что нужно для восстановления пресета:
    сервисы, хосты, найденные стратегии, готовую строку аргументов и сами списки.

    Один самодостаточный файл — чтобы восстановление не зависело от того, уцелела ли
    папка C:\\zapret2.
    """
    desktop = os.path.join(os.environ.get("USERPROFILE", ""), "Desktop")
    if not os.path.isdir(desktop):
        return False, f"не найден рабочий стол: {desktop}"

    lists = {}
    for name in sorted(os.listdir(FILES_DIR)):
        if name.startswith("list-") and name.endswith(".txt"):
            try:
                with open(os.path.join(FILES_DIR, name), encoding="utf-8") as fh:
                    lists[name] = fh.read().split()
            except OSError:
                continue

    stamp = time.strftime("%Y-%m-%d_%H-%M")
    payload = {
        "version": 1,
        "created": stamp,
        "note": "Резервная копия пресета zapret2. Восстановление: кнопка «Импорт» в панели.",
        "services": store["services"],
        # enabled переносим целиком, а не «только если False»: восстановление должно
        # вернуть и выключенные тумблером хосты в том же состоянии, иначе после импорта
        # они молча вернутся в обход и снова начнут ломаться.
        "hosts": {h: {"service": m.get("service"), "strategy": m.get("strategy"),
                      "enabled": m.get("enabled") is not False}
                  for h, m in store["hosts"].items()},
        "disabled": sorted(h for h, m in store["hosts"].items()
                           if m.get("enabled") is False),
        "strategies_used": {
            h: {"id": m["strategy"], "args": strat.as_command(m["strategy"])}
            for h, m in store["hosts"].items() if m.get("strategy")
        },
        "service_strategies": {
            name: {"id": svc.get("strategy"), "args": strat.as_command(svc.get("strategy") or "")}
            for name, svc in store["services"].items()
        },
        "winws2_args": " ".join(build_args(store)),
        "hostlists": lists,
    }

    path = os.path.join(desktop, f"zapret2-preset-{stamp}.json")
    try:
        _write_json(path, payload)
    except OSError as exc:
        return False, str(exc)
    return True, path


def autostart_enabled() -> bool:
    code, out = _run(["schtasks", "/Query", "/TN", TASK_NAME])
    return code == 0 and TASK_NAME in out


def autostart_set(enable: bool) -> tuple[bool, str]:
    if enable:
        code, out = _run([
            "schtasks", "/Create", "/TN", TASK_NAME,
            "/TR", f'"{os.path.join(ZAPRET_DIR, "zapret2_run.cmd")}"',
            "/SC", "ONLOGON", "/RL", "HIGHEST", "/F",
        ])
    else:
        code, out = _run(["schtasks", "/Delete", "/TN", TASK_NAME, "/F"])
    return code == 0, out.strip()[:300]


# --- очередь заданий ----------------------------------------------------------
#
# Подбор стратегии монопольно распоряжается winws2: гасит рабочий пресет и поднимает
# свой. Поэтому одновременно может идти только одно задание, а остальные ждут очереди —
# отказывать пользователю «уже запущено» неправильно, он теряет намерение.

_tasks: list[dict] = []
_tasks_lock = threading.RLock()
_task_seq = 0
_worker: threading.Thread | None = None


def enqueue(kind: str, label: str, hosts: list[str]) -> dict:
    """Ставит задание в очередь. kind: 'scan' | 'baseline'."""
    global _task_seq, _worker
    with _tasks_lock:
        if tasks_paused():
            raise TaskQueuePaused("Фоновые задания остановлены рубильником")
        if kind in ("health", "update"):
            existing = next((t for t in _tasks if t["kind"] == kind and t["status"] in ("queued", "running")), None)
            if existing:
                return existing
        _task_seq += 1
        task = {
            "id": _task_seq, "kind": kind, "label": label, "hosts": list(hosts),
            "status": "queued", "log": [], "result": None, "cancel": False,
            "created": time.time(), "started": None, "finished": None,
            "host_queue": list(hosts) if kind == "scan" else [], "current_host": None,
            "strategy_index": 0, "strategy_started": None, "strategy_times": [], "stage": "queued",
        }
        _tasks.append(task)
        # Храним последние 30 заданий, чтобы история не росла бесконечно.
        if len(_tasks) > 30:
            finished = [t for t in _tasks if t["status"] in ("done", "cancelled", "error")]
            for old in finished[: len(_tasks) - 30]:
                _tasks.remove(old)
        if _worker is None or not _worker.is_alive():
            _worker = threading.Thread(target=_worker_loop, daemon=True)
            _worker.start()
    return task


def enqueue_logged_hosts(hosts: list[str]) -> dict:
    """Keep existing ownership; put new hosts in the journal's custom service."""
    with _tasks_lock:
        if tasks_paused():
            raise TaskQueuePaused("Фоновые задания остановлены рубильником")
        store = load_store()
        pending = {host for task in _tasks if task['status'] in ('running', 'queued')
                   for host in task.get('host_queue', [])}
        pending.update(task['current_host'] for task in _tasks
                       if task['status'] == 'running' and task.get('current_host'))
        disabled = {host for host in hosts if store['hosts'].get(host, {}).get('enabled') is False}
        import failed_hosts
        failures = failed_hosts.read()
        paused = {host for host in hosts if failed_hosts.paused(host, failures)}
        queued = [host for host in hosts if host not in pending and host not in disabled and host not in paused]
        added = [host for host in queued if host not in store['hosts']]
        if added:
            service_id = 'logs'
            service = store['services'].setdefault(service_id, {
                'list': 'list-logs.txt', 'display_name': '[ LOGS ]',
                'strategy': strat.DEFAULT_TLS_STRATEGY, 'quic': False,
            })
            service['display_name'] = '[ LOGS ]'
            for host in added:
                store['hosts'][host] = {'service': service_id, 'strategy': None}
            # Keep the new service discoverable without rewriting the working profiles.
            path = os.path.join(FILES_DIR, service['list'])
            with open(path, 'a', encoding='utf-8', newline='\n') as handle:
                handle.write('\n' + '\n'.join(added) + '\n')
            save_store(store)
        task = enqueue('scan', '[ LOGS ] · ' + str(len(queued)) + ' хостов', queued) if queued else None
        return {'matched': len(hosts), 'added': len(added), 'queued': len(queued),
                'already_queued': sum(host in pending and host not in disabled and host not in paused for host in hosts),
                'disabled': len(disabled - paused), 'paused': len(paused), 'task': task['id'] if task else None}


def cancel_task(task_id: int) -> tuple[bool, str]:
    with _tasks_lock:
        for task in _tasks:
            if task["id"] != task_id:
                continue
            if task["status"] == "queued":
                task["status"] = "cancelled"
                task["finished"] = time.time()
                return True, "снято из очереди"
            if task["status"] == "running":
                if task["kind"] == "update":
                    return False, "Обновление уже выполняется и не может быть прервано"
                task["cancel"] = True
                _tlog(task, "⛔ запрошена отмена — остановлюсь после текущей стратегии")
                return True, "останавливаю"
            return False, "задание уже завершено"
    return False, "задание не найдено"


def move_task(task_id: int, direction: str) -> tuple[bool, str]:
    with _tasks_lock:
        waiting = [t for t in _tasks if t["status"] == "queued"]
        index = next ( (i for i, t in enumerate(waiting) if t["id"] == task_id), -1 )
        other = index + (-1 if direction == "up" else 1) if direction in ("up", "down") else -1
        if index < 0 or other < 0 or other >= len(waiting):
            return False, "Нельзя переместить это задание"
        a, b = _tasks.index(waiting[index]), _tasks.index(waiting[other])
        _tasks[a], _tasks[b] = _tasks[b], _tasks[a]
        return True, "Порядок очереди изменён"


def change_host(task_id: int, host: str, action: str) -> tuple[bool, str]:
    with _tasks_lock:
        task = next((t for t in _tasks if t["id"] == task_id and t["status"] in ("queued", "running")), None)
        if not task or host not in task.get("host_queue", []):
            return False, "Хост уже обрабатывается или отсутствует в очереди"
        q = task["host_queue"]
        index = q.index(host)
        if action == "cancel":
            q.pop(index)
        elif action in ("up", "down"):
            other = index + (-1 if action == "up" else 1)
            if other < 0 or other >= len(q): return False, "Хост нельзя переместить дальше"
            q[index], q[other] = q[other], q[index]
        else:
            return False, "Неизвестное действие"
        return True, "Очередь хостов обновлена"


def check_eta(task: dict) -> int | None:
    if task.get("stage") != "checking" or not task.get("check_total"):
        return None
    done = task.get("check_done", 0)
    remaining = max(0, task["check_total"] - done)
    elapsed = max(0.0, time.monotonic() - task.get("check_started", time.monotonic()))
    initial = 8.0 / 16 if task.get("check_phase") == "primary" else 12.0
    rate = max(0.1, elapsed / done) if done else initial
    return int(remaining * rate)


def task_eta(task: dict) -> int | None:
    if task["status"] not in ("queued", "running"): return 0
    if task["kind"] == "startup": return None
    if task["kind"] == "update": return None
    if task["kind"] == "subdomain_check": return check_eta(task)
    if task["kind"] == "health" and task.get("stage") in ("queued", "checking"):
        return None  # Количество хостов для перебора ещё неизвестно.
    if task["kind"] == "baseline" or task.get("stage") in ("restoring", "verification"): return None
    times = task.get("strategy_times", [])
    per_test = max(3.0, min(60.0, sum(times[-20:]) / len(times[-20:]))) if times else 20.0
    count = len(strat.TLS_STRATEGIES)
    remaining = len(task.get("host_queue", [])) * count
    if task.get("current_host"):
        remaining += max(0, count - task.get("strategy_index", 0))
    return int(remaining * per_test)


def tasks_snapshot() -> list[dict]:
    with _tasks_lock:
        return [
            {
                "id": t["id"], "kind": t["kind"], "label": t["label"],
                "status": t["status"], "hosts": len(t["hosts"]),
                "log": t["log"][-60:], "result": t["result"],
                "started": t["started"], "finished": t["finished"],
                "host_queue": list(t.get("host_queue", [])), "current_host": t.get("current_host"),
                "strategy_index": t.get("strategy_index", 0), "strategy_total": len(strat.TLS_STRATEGIES),
                "stage": t.get("stage"), "eta_seconds": task_eta(t),
                "check_done": t.get("check_done", 0), "check_total": t.get("check_total", 0),
                "check_phase": t.get("check_phase"), "check_eta_seconds": check_eta(t),
            }
            for t in _tasks
        ]


def _worker_loop() -> None:
    while True:
        task = None
        with _tasks_lock:
            for candidate in _tasks:
                if candidate["status"] == "queued":
                    task = candidate
                    task["status"] = "running"
                    task["started"] = time.time()
                    break
        if task is None:
            time.sleep(0.4)
            continue

        store = load_store()
        try:
            if task["kind"] == "update":
                import updater
                with _lock:
                    task["result"] = updater.install(task["hosts"][0], __import__(__name__), lambda msg: _tlog(task, msg))
            elif task["kind"] == "startup":
                _run_startup(task, store)
            elif task["kind"] == "health":
                _run_health(task, store)
            elif task["kind"] == "baseline":
                _run_baseline(task, store)
            elif task["kind"] == "subdomain_check":
                import iplist_checks
                iplist_checks.run(task, store, __import__(__name__), task['hosts'])
            elif task["kind"] == "log_probe":
                if not task['cancel']:
                    host = task["hosts"][0]
                    import failed_hosts
                    if failed_hosts.paused(host):
                        task['result'] = {'host': host, 'paused': True}
                        _tlog(task, f'{host}: проверка приостановлена до ручного снятия отметки')
                    else:
                        result = probe_exact_host(host, store)
                        store['checks'].setdefault(host, {})['on'] = {**result, 'ts': time.time()}
                        save_hosts(store, [host])
                        task["result"] = {'host': host, 'state': result.get('state'), 'code': result.get('code')}
                        _tlog(task, f"{host}: {probe_mod.BLOCK_HINTS.get(result['state'], result['state'])}")
            else:
                _run_scan(task, store)
                if not task['cancel'] and winws_processes():
                    cutoff = time.time()
                    successful = {host for host, result in (task.get('result') or {}).items()
                                  if result.get('strategy') or result.get('reason') == 'Доступен через SmartDNS на рабочем профиле'}
                    if successful:
                        from concurrent.futures import ThreadPoolExecutor
                        fresh = load_store()
                        with ThreadPoolExecutor(max_workers=4) as pool:
                            measured = pool.map(lambda host: probe_exact_host(host, fresh) if not task['cancel'] else {}, successful)
                            confirmed = {host for host, result in zip(successful, measured)
                                         if result.get('category') == 'ok'}
                        if not task['cancel']:
                            try:
                                REQUEST_LOG.resolve(confirmed, cutoff)
                            except OSError as exc:
                                _tlog(task, f'Не удалось обновить журнал: {exc}')
            task["status"] = "cancelled" if task["cancel"] else "done"
        except Exception as exc:  # одно упавшее задание не должно ронять очередь
            task["status"] = "error"
            _tlog(task, f"ошибка: {exc}")
        finally:
            task["finished"] = time.time()


def _tlog(task: dict, msg: str) -> None:
    task["log"].append(msg)
    del task["log"][:-200]


def log_probe(host, store, result, source, strategy=None):
    meta = (store or {}).get('hosts', {}).get(host, {})
    service = meta.get('service')
    if not service:
        parent = host.partition('.')[2]
        while parent and not service:
            service = (store or {}).get('hosts', {}).get(parent, {}).get('service')
            parent = parent.partition('.')[2]
    REQUEST_LOG.record(host, service, result, source, strategy)
    return result


def probe_host(host: str, store: dict, source='health', strategy=None) -> dict:
    """Probe a host with the applicable generic checks."""
    meta = (store or {}).get("hosts", {}).get(host, {})
    if host.lower().rstrip('.') in probe_mod.TRACKER_HOSTS:
        result = probe_mod.probe_tracker(host)
    elif host.lower().rstrip('.') in getattr(probe_mod, 'SMTP_HOSTS', frozenset()):
        result = probe_mod.probe_smtp(host)
    else:
        result = probe_mod.probe(host, allow_subdomain_fallback=not bool(meta.get('iplist_parent')))
    return log_probe(host, store, result, source, strategy)

def probe_exact_host(host: str, store: dict) -> dict:
    """Measure the requested DNS name without replacing it by a fallback."""
    if host.lower().rstrip('.') in probe_mod.TRACKER_HOSTS:
        result = probe_mod.probe_tracker(host)
    elif host.lower().rstrip('.') in getattr(probe_mod, 'SMTP_HOSTS', frozenset()):
        result = probe_mod.probe_smtp(host)
    else:
        result = probe_mod.probe(host, allow_subdomain_fallback=False)
    return log_probe(host, store, result, 'exact')


def _probe_twice(host: str, store: dict | None = None, source='health', strategy=None) -> dict:
    first = probe_host(host, store, source, strategy)
    if probe_mod.probe_ok(first):
        return first
    time.sleep(0.6)
    return probe_host(host, store, source, strategy)


SMARTDNS_PRECHECK = {'tcp_timeout', 'tcp_rst', 'dns_blocked'}


def smartdns_before_scan(task, host, store, measurement):
    return smartdns_preflight(task, store, {host: measurement}).get(host, measurement)


def smartdns_preflight(task, store, measurements):
    """Verify proposed DNS routes and return the measurements with a reachable new IP."""
    import dns_catalog
    import dns_manager
    from request_log import HOST

    hosts = [host for host, measurement in measurements.items()
             if measurement.get('state') in SMARTDNS_PRECHECK
             and measurement.get('category') == 'blocked'
             and HOST.fullmatch(host)
             and store['hosts'].get(host, {}).get('service') != 'mtproxy']
    if not hosts or task.get('cancel'):
        return {}
    state = dns_manager.load_state()
    default = state.get('default_resolver')
    if not state.get('auto_ip_enabled') or not any(
            r.get('id') == default and r.get('enabled') and r.get('smart')
            for r in state.get('resolvers', [])):
        return {}
    if not dns_manager.runtime_status().get('running'):
        _tlog(task, 'SmartDNS остановлен')
        return {}
    manual = [domain for sid, route in state.get('routes', {}).items()
              if route.get('enabled') and route.get('resolver') != default
              for domain in dns_catalog.BY_ID.get(sid, {}).get('domains', [])]
    routes = state.setdefault('auto_ip_domains', {})
    existing = tuple(routes)
    added = {host: {'ts': time.time(), 'reason': 'tcp_unreachable'} for host in hosts
             if not any(host == domain or host.endswith('.' + domain) for domain in existing)
             and not any(host == domain or host.endswith('.' + domain) or domain.endswith('.' + host)
                         for domain in manual)}
    if not added:
        return {}
    routes.update(added)
    dns_manager.save_state(state)
    verified = {}
    try:
        ok, message, status = dns_manager.apply_if_running()
        _tlog(task, f'SmartDNS: проверка {len(added)} маршрутов — {message}')
        if not ok or not status.get('running') or task.get('cancel'):
            return {}
        from concurrent.futures import ThreadPoolExecutor
        def measure(host):
            if task.get('cancel'):
                return {}
            return log_probe(host, store, probe_mod.probe(host, allow_subdomain_fallback=False), 'smartdns')
        with ThreadPoolExecutor(max_workers=4) as pool:
            checked = dict(zip(added, pool.map(measure, added)))
        if not task.get('cancel'):
            verified = {host: result for host, result in checked.items()
                        if result.get('ip') and result['ip'] != measurements[host].get('ip')
                        and (result.get('state') == 'ok' or str(result.get('state', '')).startswith(('tls_', 'http_')))}
        return verified
    finally:
        if len(verified) != len(added):
            current = dns_manager.load_state()
            current_routes = current.get('auto_ip_domains', {})
            removed = [host for host, route in added.items() if host not in verified and current_routes.get(host) == route]
            if removed:
                for host in removed:
                    del current_routes[host]
                dns_manager.save_state(current)
                _, message, _ = dns_manager.apply_if_running()
                _tlog(task, f'SmartDNS: снято {len(removed)} неподтверждённых маршрутов — {message}')


def _run_scan(task: dict, store: dict) -> None:
    import failed_hosts
    failures = failed_hosts.read()
    with _tasks_lock:
        hosts = [host for host in task.get("host_queue", task["hosts"]) if not failed_hosts.paused(host, failures)]
        task['host_queue'] = hosts.copy()
        task["stage"] = "baseline"
    if not hosts:
        _tlog(task, 'Проверки приостановлены до снятия отметки')
        task['result'] = {}
        return
    was_running = bool(winws_processes())
    results: dict[str, dict] = {}

    try:
        _tlog(task, "Останавливаю zapret, чтобы замерить исходное состояние…")
        stop_zapret()
        time.sleep(1.0)

        from concurrent.futures import ThreadPoolExecutor

        pending = []
        with ThreadPoolExecutor(max_workers=12) as pool:
            baselines = list(pool.map(lambda h: _probe_twice(h, store, 'baseline'), hosts))
        for host, base in zip(hosts, baselines):
            with _tasks_lock:
                if host not in task.get("host_queue", []):
                    continue
            store["checks"].setdefault(host, {})["off"] = {**base, "ts": time.time()}
            hint = probe_mod.BLOCK_HINTS.get(base["state"], base["state"])
            if probe_mod.probe_ok(base):
                # Работает без обхода — значит трогать его нельзя. Просто «нет стратегии»
                # недостаточно: хост останется в списке сервиса и продолжит ломаться от
                # общей стратегии. Поэтому явно выносим в исключения.
                _tlog(task, f"{host}: без обхода работает ({base['code']}) → "
                            f"помечаю «не трогать», обход ему только мешает")
                if host not in store["hosts"]:
                    store["hosts"][host] = {"service": guess_service(host, store)}
                store["hosts"][host]["strategy"] = strat.BYPASS
                results[host] = {"strategy": strat.BYPASS, "reason": "работает без обхода"}
            elif base.get("category") == "nonblock":
                _tlog(task, f"{host}: {hint} — это не блокировка, подбирать нечего")
                results[host] = {"strategy": None, "reason": hint}
            else:
                _tlog(task, f"{host}: без обхода — {hint}")
                pending.append((host, base))
        save_hosts(store, hosts)

        pending_map = dict(pending)
        with _tasks_lock:
            task["host_queue"] = [h for h in task.get("host_queue", hosts) if h in pending_map]
            task["stage"] = "scanning"
        while True:
            with _tasks_lock:
                if not task["host_queue"] or task["cancel"]:
                    break
                host = task["host_queue"].pop(0)
                task["current_host"] = host
                task["strategy_index"] = 0
            if failed_hosts.paused(host):
                _tlog(task, f'{host}: подбор приостановлен до ручного снятия отметки')
                task['current_host'] = None
                continue
            base = pending_map[host]
            _tlog(task, f"Подбираю стратегию для {host}")
            if task["cancel"]:
                _tlog(task, "Отменено пользователем")
                break
            if base['state'] in SMARTDNS_PRECHECK:
                base = smartdns_before_scan(task, host, store, base)
                if probe_mod.probe_ok(base):
                    store['hosts'].setdefault(host, {'service': guess_service(host, store)})['strategy'] = strat.BYPASS
                    results[host] = {'strategy': strat.BYPASS, 'reason': 'Доступен через SmartDNS'}
                    save_hosts(store, [host])
                    continue
            if base['state'] in SMARTDNS_PRECHECK | {'dns_fail', 'tcp_fail'}:
                _tlog(task, f'{host}: соединение не дошло до TLS — подбор DPI пропущен')
                results[host] = {'strategy': None, 'reason': 'Недоступен на этапе DNS или TCP'}
                continue
            results[host] = _try_strategies(task, host, store)
            task["current_host"] = None

        task["current_host"] = None
        task["stage"] = "restoring"
        task["result"] = results
    finally:
        stop_zapret()
        # Списки и аргументы пересобираем ДО запуска: найденная стратегия должна
        # попасть в боевой пресет сразу, иначе подбор остаётся на бумаге.
        write_hostlists(store)
        export_args_file(store)
        if was_running:
            _tlog(task, "Возвращаю рабочий пресет с найденными стратегиями…")
            ok, msg = start_zapret(store)
            _tlog(task, f"zapret: {msg}")


def _try_strategies(task: dict, host: str, store: dict) -> dict:
    """Перебор в тех же условиях, в которых стратегия потом будет работать:
    профиль с хостлистом, а не глобальный фильтр. Иначе найденное не переносится."""
    os.makedirs(DATA_DIR, exist_ok=True)
    with open(SCAN_LIST, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(host + "\n")

    spawn_failed = False
    tested = 0
    for index, entry in enumerate(strat.TLS_STRATEGIES):
        task["strategy_index"] = index
        started_test = time.monotonic()
        if task["cancel"]:
            stop_zapret(unload_driver=False)
            return {"strategy": None, "reason": "отменено"}

        stop_zapret(unload_driver=False)
        args = [
            "--wf-tcp-out=80,443",
            "--wf-tcp-in=443",  # как в рабочем профиле: видны ответы сервера
            f"--lua-init=@{os.path.join(LUA_DIR, 'zapret-lib.lua')}",
            f"--lua-init=@{os.path.join(LUA_DIR, 'zapret-antidpi.lua')}",
            "--filter-tcp=443", "--filter-l7=tls", f"--hostlist={SCAN_LIST}",
        ] + entry["args"]

        ok, msg = _spawn(args)
        if not ok:
            spawn_failed = True
            _tlog(task, f"  {entry['title']}: winws2 не стартовал — пропускаю")
            continue
        if "без подтверждения готовности" in msg:
            # Only the exceptional unconfirmed startup needs a grace period.
            time.sleep(1.2)
        result = _probe_twice(host, store, 'strategy', entry['id'])
        tested += 1
        if result.get('category') != 'blocked' and not probe_mod.probe_ok(result):
            spawn_failed = True
        task["strategy_times"].append(time.monotonic() - started_test)
        task["strategy_index"] = index + 1
        if probe_mod.probe_ok(result):
            # One transient success is not sufficient: require a second probe
            # using the same candidate before persisting its assignment.
            confirmed = probe_host(host, store, 'strategy', entry['id'])
            if task["cancel"]:
                stop_zapret(unload_driver=False)
                return {"strategy": None, "reason": "отменено"}
            if not probe_mod.probe_ok(confirmed):
                spawn_failed = True
                hint = probe_mod.BLOCK_HINTS.get(confirmed.get("state"), confirmed.get("state"))
                _tlog(task, f"  ⚠ {entry['title']}: первый ответ есть, повторная проверка не прошла — {hint}")
                continue
            result = confirmed
            _tlog(task, f"  ✅ {entry['title']} — два ответа подряд ({result['code']}, {result['ms']} мс)")
            if host not in store["hosts"]:
                store["hosts"][host] = {"service": guess_service(host, store)}
            store["hosts"][host]["strategy"] = entry["id"]
            import failed_hosts
            failed_hosts.clear(host)
            store["checks"].setdefault(host, {})["on"] = {**result, "ts": time.time()}
            save_hosts(store, [host])
            stop_zapret(unload_driver=False)
            return {"strategy": entry["id"], "reason": f"HTTP {result['code']}"}
        hint = probe_mod.BLOCK_HINTS.get(result["state"], result["state"])
        _tlog(task, f"  ✗ {entry['title']} — {hint}")

    stop_zapret(unload_driver=False)
    _tlog(task, f"{host}: ни одна из {len(strat.TLS_STRATEGIES)} стратегий не помогла")
    if blockcheck_fallback_enabled() and not task['cancel']:
        fallback = _try_blockcheck_fallback(task, host, store)
        if tested and not spawn_failed and not task['cancel'] and fallback.get('reason') == 'blockcheck2 не нашёл совместимую стратегию':
            import failed_hosts
            failed_hosts.record_exhausted(host)
        elif fallback.get('strategy'):
            import failed_hosts
            failed_hosts.clear(host)
        return fallback
    if tested and not spawn_failed and not task['cancel']:
        import failed_hosts
        failed_hosts.record_exhausted(host)
    return {"strategy": None, "reason": "рабочая стратегия не найдена"}


def _try_blockcheck_fallback(task: dict, host: str, store: dict) -> dict:
    import blockcheck_fallback
    import strategy_import
    _tlog(task, f'{host}: запускаю резервный blockcheck2 (может занять длительное время)')
    try:
        entry = blockcheck_fallback.run(host, lambda: task['cancel'], lambda line: _tlog(task, line))
        if task['cancel']:
            return {'strategy': None, 'reason': 'отменено'}
        if not entry:
            _tlog(task, f'{host}: blockcheck2 не нашёл совместимую стратегию')
            return {'strategy': None, 'reason': 'blockcheck2 не нашёл совместимую стратегию'}
        stop_zapret(unload_driver=False)
        args = ['--wf-tcp-out=80,443', '--wf-tcp-in=443',
                f"--lua-init=@{os.path.join(LUA_DIR, 'zapret-lib.lua')}",
                f"--lua-init=@{os.path.join(LUA_DIR, 'zapret-antidpi.lua')}",
                '--filter-tcp=443', '--filter-l7=tls', f'--hostlist={SCAN_LIST}'] + entry['args']
        ok, msg = _spawn(args)
        if not ok:
            _tlog(task, f'blockcheck2: кандидат не запустился: {msg}')
            return {'strategy': None, 'reason': 'кандидат blockcheck2 не запустился'}
        if 'без подтверждения готовности' in msg:
            time.sleep(1.2)
        first = probe_host(host, store, 'blockcheck', entry['id'])
        confirmed = probe_host(host, store, 'blockcheck', entry['id']) if probe_mod.probe_ok(first) and not task['cancel'] else first
        if task['cancel'] or not probe_mod.probe_ok(first) or not probe_mod.probe_ok(confirmed):
            _tlog(task, 'blockcheck2: кандидат не подтвердился в рабочем профиле')
            return {'strategy': None, 'reason': 'кандидат blockcheck2 не подтвердился'}
        equivalent = next((item for item in strat.TLS_STRATEGIES if item.get('args') == entry['args']), None)
        if equivalent:
            entry = equivalent
        with strategy_import.LOCK:
            existing = strategy_import.read(strict=True)
            validated = strategy_import.valid_saved(existing)
            if len(existing) != len(validated):
                raise ValueError('Каталог импортированных стратегий содержит некорректные записи')
            if not equivalent and not any(item['id'] == entry['id'] for item in existing):
                _write_json(strategy_import.PATH, existing + [entry])
            strat.activate_imported(strategy_import.valid_saved(existing + ([] if equivalent else [entry])))
        store['hosts'].setdefault(host, {'service': guess_service(host, store)})['strategy'] = entry['id']
        store['checks'].setdefault(host, {})['on'] = {**confirmed, 'ts': time.time()}
        save_hosts(store, [host])
        _tlog(task, f"blockcheck2: стратегия подтверждена двумя проверками для {host}")
        return {'strategy': entry['id'], 'reason': f"HTTP {confirmed['code']}"}
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        _tlog(task, f'blockcheck2: {exc}')
        return {'strategy': None, 'reason': 'ошибка резервного blockcheck2'}
    finally:
        stop_zapret(unload_driver=False)


def set_enabled(host: str, enabled: bool, store: dict) -> tuple[bool, str]:
    """Тумблер «хост участвует в обходе». Из списка сервиса хост не удаляется —
    он лишь добавляется в исключения, так что настройка легко отменяется обратно."""
    if host not in store["hosts"]:
        return False, "нет такого хоста"
    store["hosts"][host]["enabled"] = bool(enabled)
    save_store(store)
    write_hostlists(store)
    export_args_file(store)
    return True, "включён" if enabled else "выключен"


def set_strategy(host: str, strategy_id: str | None, store: dict) -> tuple[bool, str]:
    """Ручное назначение стратегии хосту, включая «не трогать»."""
    if host not in store["hosts"]:
        return False, "нет такого хоста"
    if strategy_id and strategy_id != strat.BYPASS and not strat.get(strategy_id):
        return False, "неизвестная стратегия"
    store["hosts"][host]["strategy"] = strategy_id or None
    save_store(store)
    write_hostlists(store)
    export_args_file(store)
    return True, strat.describe(strategy_id) if strategy_id else "как у сервиса"


def _run_baseline(task: dict, store: dict) -> None:
    """Замер «как оно без обхода»: гасим zapret, проверяем всё, поднимаем обратно.

    Колонку «без zapret» иначе нечем заполнить — при работающем обходе такой замер
    физически невозможен.
    """
    was_running = bool(winws_processes())
    try:
        if was_running:
            _tlog(task, "Останавливаю zapret…")
            stop_zapret()
            time.sleep(1.0)
        _tlog(task, f"Проверяю {len(store['hosts'])} хостов без обхода…")
        res = check_all(store, task=task)
        blocked = sum(1 for r in res["results"].values() if r.get("category") == "blocked")
        other = sum(1 for r in res["results"].values() if r.get("category") == "nonblock")
        _tlog(task, f"Готово: подавляется — {blocked}, недоступно по другим причинам — {other}, "
                    f"всего {len(res['results'])}")
    finally:
        if was_running:
            ok, msg = start_zapret(store)
            _tlog(task, f"Возвращаю zapret: {msg}")


def check_all(store: dict, verify_all_blocked: bool = False, task: dict | None = None) -> dict:
    """Проверка всех хостов в текущем состоянии (с обходом или без — как есть).

    Хостов под сотню, каждый может ждать таймаут до 8 секунд, поэтому первый проход —
    параллельный: последовательный занял бы минуты.

    Но у параллельности есть цена. Значительная часть хостов может резолвиться
    в один Smart-DNS-пул; шестнадцать одновременных TLS-хендшейков
    в него упираются в его же лимиты, и часть соединений отваливается по таймауту.
    Внешне это неотличимо от «ClientHello дропается» — таблица краснеет на ровном месте.
    Поэтому всё, что в первом проходе выглядит заблокированным, перепроверяется вторым
    проходом на четырёх потоках. Красным остаётся только то, что не ответило дважды.
    """
    from concurrent.futures import ThreadPoolExecutor, as_completed

    initial_processes = set(winws_processes())
    running = bool(initial_processes)
    slot = "on" if running else "off"
    import failed_hosts
    failure_snapshot = failed_hosts.read()
    hosts = [host for host in store["hosts"] if not failed_hosts.paused(host, failure_snapshot)]
    out: dict[str, dict] = {}

    if task is not None:
        task.update(check_phase="primary", check_done=0, check_total=len(hosts), check_started=time.monotonic())
    with ThreadPoolExecutor(max_workers=16) as pool:
        futures = {pool.submit(probe_host, host, store): host for host in hosts}
        for future in as_completed(futures):
            host = futures[future]
            out[host] = future.result()
            if task is not None:
                task["check_done"] += 1
                if task.get("cancel"):
                    for pending in futures: pending.cancel()
                    return {"mode": slot, "results": out}

    # Второй проход строго последовательный: любая параллельность здесь возвращает ту же
    # самую помеху, от которой мы и защищаемся. Подозреваемых единицы, время терпит.
    #
    # Но если «заблокировано» больше трети списка — это не помеха от очереди, а замер без
    # обхода: там половина хостов лежит по делу. Перепроверять их по одному бессмысленно
    # и очень долго (таймаут 8 с на каждого), поэтому второй проход пропускаем.
    suspects = [h for h, r in out.items() if r.get("category") == "blocked"]
    if not verify_all_blocked and len(suspects) > max(30, len(hosts) // 3):
        suspects = []
    if suspects:
        if task is not None:
            task.update(check_phase="retry", check_done=0, check_total=len(suspects), check_started=time.monotonic())
        time.sleep(1.0)
        for host in suspects:
            if task is not None and task.get("cancel"):
                return {"mode": slot, "results": out}
            # Две попытки, а не одна: через прокси ControlD отказ случается и во втором
            # проходе. Красным помечаем только то, что не ответило трижды подряд.
            for attempt in (1, 2):
                res = probe_host(host, store)
                if res.get("category") != "blocked":
                    if probe_mod.probe_ok(res):
                        res["detail"] = f"ответил с попытки {attempt + 1} — возможна временная перегрузка"
                    out[host] = res
                    break
                time.sleep(0.4)
            time.sleep(0.3)
            if task is not None:
                task["check_done"] += 1

    if set(winws_processes()) != initial_processes:
        if task is not None:
            _tlog(task, 'Процесс обхода изменился во время замера; результаты не сохранены.')
        return {'mode': slot, 'results': {}, 'interrupted': True}
    now = time.time()
    for host, res in out.items():
        store["checks"].setdefault(host, {})[slot] = {**res, "ts": now}

    # A full check may take minutes: preserve host and service edits made meanwhile.
    fresh = _read_json(HOSTS_JSON, None)
    if fresh is not None:
        fresh.setdefault("checks", {})
        for host, res in out.items():
            if host in fresh.get("hosts", {}):
                fresh["checks"].setdefault(host, {})[slot] = {**res, "ts": now}
        save_store(fresh)
    else:
        save_store(store)

    # Keep the unreachable registry in sync with reality: hosts that came back to life
    # leave it automatically; confirmed external failures enter it and stop wasting scan time.
    try:
        import dns_manager
        routed = set(dns_manager.load_state().get("auto_ip_domains", {}) or {})
    except Exception:
        routed = set()
    for host, res in out.items():
        if res.get("category") in ("ok", "warn"):
            probe_mod.unregister_unreachable(host)
        elif res.get("category") == "blocked":
            if host in routed and res.get("state") == "tcp_timeout":
                probe_mod.register_unreachable(host, "IP-блокировка вне пула SmartDNS — нужен внешний прокси или VPN")
            elif probe_mod.legacy_endpoint(host):
                probe_mod.register_unreachable(host, "неактуальный endpoint — проверяется вручную")
    return {"mode": slot, "results": out}


def _startup_update_services(task: dict) -> dict:
    import catalog
    import catalog_sources

    store = load_store()
    ids = [sid for sid, entry in catalog.BY_ID.items()
           if entry.get("iplist_site")
           and entry.get("target_service", sid) in store.get("services", {})]
    if not ids:
        return {"checked": 0, "added": 0, "skipped": 0}
    found, unsupported = catalog_sources.fetch(ids)
    fresh = load_store()
    added = skipped = 0
    for sid, hosts in found.items():
        target = catalog.BY_ID[sid].get("target_service", sid)
        if target not in fresh.get("services", {}):
            skipped += len(hosts)
            continue
        overlay = fresh.setdefault("catalog_updates", {}).setdefault(sid, [])
        for host in hosts:
            existing = fresh["hosts"].get(host)
            if existing and existing.get("service") != target:
                skipped += 1
                continue
            if existing:
                continue
            if host not in overlay:
                overlay.append(host)
            fresh["hosts"][host] = {
                "service": target, "strategy": None, "enabled": True
            }
            added += 1
    if added:
        save_store(fresh)
        write_hostlists(fresh)
        export_args_file(fresh)
        if winws_processes():
            ok, message = start_zapret(fresh)
            _tlog(task, f"Сервисы: применено {added} новых доменов; {message}")
            if not ok:
                raise RuntimeError("Не удалось применить обновление сервисов: " + message)
    return {"checked": len(ids), "added": added, "skipped": skipped,
            "unsupported": len(unsupported)}


def _run_startup(task: dict, store: dict) -> None:
    """Sequential boot maintenance; every step is opt-in and independently logged."""
    options = startup_settings()
    task["stage"] = "maintenance"
    summary: dict = {"options": options, "steps": {}}
    _tlog(task, "Автоматика при старте ОС запущена")

    if options["startup_update_strategies"] and not task["cancel"]:
        try:
            import strategy_import
            imported, added, found = strategy_import.refresh(strat.TLS_STRATEGIES)
            strat.activate_imported(imported)
            summary["steps"]["strategies"] = {"added": added, "compatible": found}
            _tlog(task, f"Стратегии: совместимых {found}, новых {added}")
        except Exception as exc:
            summary["steps"]["strategies"] = {"error": str(exc)[:300]}
            _tlog(task, f"Стратегии: обновление не удалось — {exc}")

    if options["startup_update_dns"] and not task["cancel"]:
        try:
            import dns_catalog_refresh
            result = dns_catalog_refresh.refresh()
            summary["steps"]["dns_catalog"] = result
            _tlog(task, "DNS-каталог: новых сервисов {added}, дополнено {updated}, ожидают подтверждения {pending}".format(**result))
        except Exception as exc:
            summary["steps"]["dns_catalog"] = {"error": str(exc)[:300]}
            _tlog(task, f"DNS-каталог: обновление не удалось — {exc}")

    if options["startup_update_services"] and not task["cancel"]:
        try:
            result = _startup_update_services(task)
            summary["steps"]["services"] = result
            _tlog(task, "Сервисы: проверено {checked}, добавлено {added}, пропущено {skipped}".format(**result))
        except Exception as exc:
            summary["steps"]["services"] = {"error": str(exc)[:300]}
            _tlog(task, f"Сервисы: обновление не удалось — {exc}")

    if options["startup_update_engine"] and not task["cancel"]:
        import updater
        try:
            release = updater.check()
            summary["steps"]["engine"] = {
                "installed": release.get("installed"), "latest": release.get("latest"),
                "updated": False,
            }
            if release.get("available"):
                with _lock:
                    result = updater.install(release["latest"], __import__(__name__),
                                             lambda message: _tlog(task, message))
                summary["steps"]["engine"].update({"updated": True, "result": result})
            else:
                _tlog(task, "Движок: официальный релиз новее установленного не найден")
        except Exception as exc:
            summary["steps"]["engine"] = {"error": str(exc)[:300]}
            _tlog(task, f"Движок: обновление не удалось — {exc}")

    if options["startup_auto_scan"] and not task["cancel"]:
        _tlog(task, "Запускаю быструю проверку и подбор только подтверждённых недоступных хостов")
        _run_health(task, load_store())
        summary["health"] = task.get("result")
    elif task["cancel"]:
        summary["cancelled"] = True
        _tlog(task, "Автоматика при старте отменена")
    else:
        _tlog(task, "Автоматика при старте завершена")

    task["result"] = summary


def _automatic_strategy_candidate(measurement: dict) -> bool:
    """Only retry confirmed DPI-like failures in automatic TLS selection."""
    return (measurement.get('category') == 'blocked'
            and measurement.get('state') not in ('dns_blocked', 'dns_fail', 'tcp_timeout', 'tcp_rst'))


def _repair_control_d_before_scan(task: dict, store: dict, measurements: dict, initial_processes: set) -> dict:
    """Confirm alternative proxy IPs on the current profile before expensive strategy scans."""
    import dns_manager
    from concurrent.futures import ThreadPoolExecutor

    failures = {host: result['ip'] for host, result in measurements.items()
                if result.get('category') == 'blocked'
                and result.get('state') in ('tls_timeout', 'tls_rst', 'tls_error',
                                            'http_timeout', 'http_rst', 'http_empty')
                and str(result.get('ip') or '').startswith('206.253.')}
    if not failures or task.get('cancel'):
        return {}
    state = dns_manager.load_state()
    default = state.get('default_resolver')
    if (not state.get('auto_ip_enabled') or not dns_manager.runtime_status().get('running')
            or not any(r.get('id') == default and r.get('enabled') and r.get('smart')
                       for r in state.get('resolvers', []))):
        return {}
    original = dns_manager.pinned_hosts()
    changes = dns_manager.repair_proxy_pins(failures)
    if not changes:
        return {}
    confirmed = {}
    try:
        ok, message, _ = dns_manager.apply_if_running()
        _tlog(task, f'ControlD: проверка альтернативных адресов ({len(changes)}) — {message}')
        if not ok or task.get('cancel') or set(winws_processes()) != initial_processes:
            return {}
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = dict(zip(changes, pool.map(lambda host: _probe_twice(host, store), changes)))
        if not task.get('cancel') and set(winws_processes()) == initial_processes:
            confirmed = {host: result for host, result in results.items()
                         if result.get('ip') == changes[host] and probe_mod.probe_ok(result)}
        return confirmed
    finally:
        unconfirmed = set(changes) - set(confirmed)
        if unconfirmed:
            data = dns_manager._read_json(dns_manager.PINS_FILE, {})
            pins = data.setdefault('pins', {})
            restored = []
            for host in unconfirmed:
                if pins.get(host) != changes[host]:
                    continue
                if host in original:
                    pins[host] = original[host]
                else:
                    pins.pop(host, None)
                restored.append(host)
            if restored:
                data['updated'] = time.time()
                dns_manager._write_json(dns_manager.PINS_FILE, data)
                dns_manager.apply_if_running()
                _tlog(task, f'ControlD: неподтверждённых адресов отменено: {len(restored)}')


def _run_health(task: dict, store: dict) -> None:
    """Check the live preset and scan confirmed blocked, enabled TLS hosts."""
    task["stage"] = "checking"
    before = set(winws_processes())
    quick_result = {}
    _tlog(task, "Проверяю доступность хостов в текущем режиме…")
    result = check_all(store, verify_all_blocked=bool(before), task=task)
    task["result"] = {"mode": result["mode"], "checked": len(result["results"]), "selected": []}
    if not task.get('cancel') and set(winws_processes()) == before:
        import iplist_checks
        quick = iplist_checks.targets(store, full=False)
        # Existing child entries are already measured exactly by check_all.
        # Reuse only successful measurements; failures still receive an independent
        # exact-name check before they can be considered for strategy selection.
        reused = {host: result['results'][host] for host in quick
                  if host in result['results']
                  and store.get('hosts', {}).get(host, {}).get('iplist_parent')
                  and probe_mod.probe_ok(result['results'][host])}
        if reused:
            iplist_checks.save_batch(result['mode'], reused)
            quick = [host for host in quick if host not in reused]
        if quick:
            _tlog(task, f'Быстрая проверка поддоменов: {len(quick)} адресов.')
            quick_result = iplist_checks.run(task, store, __import__(__name__), quick)
            task['result'] = {'mode': result['mode'], 'checked': len(result['results']),
                              'selected': [], 'quick_subdomains': quick_result}
    # Route only current, independently confirmed TCP failures. The diagnostic
    # summary is based on older baseline results and must never drive this list.
    if before and result['mode'] == 'on' and not task.get('cancel'):
        import dns_manager
        dns_state = dns_manager.load_state()
        if dns_state.get('auto_ip_enabled'):
            from concurrent.futures import ThreadPoolExecutor
            possible = {host for host, measurement in result['results'].items()
                        if measurement.get('state') in ('tcp_timeout', 'tcp_rst', 'dns_blocked')
                        and not probe_mod.legacy_endpoint(host)
                        and store.get('hosts', {}).get(host, {}).get('enabled') is not False
                        and store.get('hosts', {}).get(host, {}).get('service') != 'mtproxy'}
            if quick_result.get('mode') == 'on' and not quick_result.get('interrupted'):
                checks = iplist_checks.read_checks()
                possible.update(host for host in quick_result.get('blocked', [])
                                if not probe_mod.legacy_endpoint(host)
                                and checks.get(host, {}).get('on', {}).get('state') in ('tcp_timeout', 'tcp_rst', 'dns_blocked'))
            if possible and set(winws_processes()) == before:
                with ThreadPoolExecutor(max_workers=4) as pool:
                    confirmed = dict(zip(sorted(possible), pool.map(lambda host: probe_exact_host(host, store), sorted(possible))))
                if set(winws_processes()) == before and not task.get('cancel'):
                    verified = smartdns_preflight(task, store, confirmed)
                    for host, measurement in verified.items():
                        if host in result['results']:
                            result['results'][host] = measurement
                            store['checks'].setdefault(host, {})['on'] = {**measurement, 'ts': time.time()}
                    if verified:
                        save_hosts(store, [host for host in verified if host in store['hosts']])
                    if quick_result.get('mode') == 'on':
                        if verified:
                            iplist_checks.save_batch('on', {host: measurement for host, measurement in verified.items()
                                                             if host in quick_result.get('blocked', [])})
                        quick_result['blocked'] = [host for host in quick_result.get('blocked', [])
                                                   if host not in verified or _automatic_strategy_candidate(verified[host])]
    if not before or result["mode"] != "on":
        _tlog(task, "Обход выключен: автоподбор не запускается.")
        return
    if set(winws_processes()) != before:
        _tlog(task, "Процесс обхода изменился во время проверки; автоподбор отменён.")
        return
    if task["cancel"] or not auto_scan_enabled():
        _tlog(task, "Автоподбор выключен или задание отменено.")
        return
    fresh = load_store()
    candidates = []
    legacy_skipped = set()
    for host, measurement in result["results"].items():
        meta = fresh["hosts"].get(host)
        if probe_mod.legacy_endpoint(host):
            if measurement.get('category') == 'blocked':
                legacy_skipped.add(host)
            continue
        if not meta or meta.get("enabled") is False or measurement.get("category") != "blocked":
            continue
        if measurement.get("state") in ("dns_blocked", "dns_fail"):
            continue  # TLS strategies cannot repair DNS responses.
        service = fresh["services"].get(meta.get("service"), {})
        if meta.get("strategy") == strat.BYPASS or service.get("strategy") == strat.BYPASS:
            continue
        if meta.get("service") == "mtproxy":
            continue
        candidates.append(host)
    if quick_result.get('mode') == 'on' and not quick_result.get('interrupted'):
        import iplist_checks
        import iplist_matching
        groups = iplist_checks.groups(fresh)
        conflicts = iplist_matching.conflicts_for_groups(groups, fresh)
        for host in quick_result.get('blocked', []):
            if probe_mod.legacy_endpoint(host):
                legacy_skipped.add(host)
                continue
            matching = [root for root, info in groups.items() if host in info['hosts']]
            if not matching:
                continue
            root = max(matching, key=len)
            owner = groups[root]['service']
            root_meta = fresh['hosts'].get(root, {})
            svc = fresh['services'].get(owner, {})
            existing = fresh['hosts'].get(host)
            if (conflicts.get(root) or root_meta.get('strategy') == strat.BYPASS
                    or svc.get('strategy') == strat.BYPASS or owner == 'mtproxy'
                    or (existing and (existing.get('service') != owner or existing.get('enabled') is False))):
                continue
            if not existing:
                fresh['hosts'][host] = {'service': owner, 'strategy': None,
                                         'enabled': True, 'iplist_parent': root}
                save_hosts(fresh, [host])
            elif host != root:
                fresh['hosts'][host]['iplist_parent'] = root
                save_hosts(fresh, [host])
            if host not in candidates:
                candidates.append(host)
    if legacy_skipped:
        _tlog(task, 'Низкий приоритет: автоматический подбор пропущен для ' +
              ', '.join(sorted(legacy_skipped)) + '. Ручной тест доступен.')
    # The initial measurement may be several minutes old. Recheck only failed
    # candidates against the still-running preset before disrupting it for scans.
    if candidates:
        from concurrent.futures import ThreadPoolExecutor
        _tlog(task, f"Повторно проверяю {len(candidates)} кандидатов перед подбором…")
        with ThreadPoolExecutor(max_workers=4) as pool:
            rechecked = dict(zip(candidates, pool.map(lambda host: _probe_twice(host, fresh), candidates)))
        if task.get('cancel') or set(winws_processes()) != before:
            _tlog(task, "Подбор отменён: состояние обхода изменилось во время перепроверки.")
            return
        try:
            repaired = _repair_control_d_before_scan(task, fresh, rechecked, before)
        except Exception as exc:
            _tlog(task, f'ControlD: проверка альтернативных адресов не удалась: {exc}')
            repaired = {}
        if repaired:
            rechecked.update(repaired)
            now = time.time()
            latest = _read_json(HOSTS_JSON, None)
            if latest is not None:
                for host, measurement in repaired.items():
                    if host in latest.get('hosts', {}):
                        latest.setdefault('checks', {}).setdefault(host, {})['on'] = {**measurement, 'ts': now}
                save_store(latest)
            import iplist_checks
            iplist_checks.save_batch('on', repaired)
            _tlog(task, 'ControlD: подтверждён ответ для ' + ', '.join(sorted(repaired)))
        if task.get('cancel') or set(winws_processes()) != before:
            _tlog(task, 'Подбор отменён: состояние обхода изменилось во время проверки ControlD.')
            return
        ip_failures = [host for host in candidates if rechecked[host].get('state') in ('tcp_timeout', 'tcp_rst')]
        if ip_failures:
            _tlog(task, f"Не перебираю TLS-стратегии для {len(ip_failures)} хостов с проблемой TCP/IP: "
                        + ', '.join(ip_failures) + '. При необходимости доступна ручная проверка.')
        candidates = [host for host in candidates if _automatic_strategy_candidate(rechecked[host])]
    task["result"]["selected"] = candidates
    _tlog(task, f"Проверено: {len(result['results'])}; для подбора: {len(candidates)}.")
    if candidates:
        task["hosts"] = candidates
        task["host_queue"] = list(candidates)
        _run_scan(task, fresh)
        active = set(winws_processes())
        if not active or task["cancel"]:
            _tlog(task, "Итоговая проверка пропущена: обход остановлен или задание отменено.")
            return
        task["stage"] = "verification"
        _tlog(task, "Проверяю выбранные хосты на восстановленном рабочем пресете…")
        current = load_store()
        verified = {host: _probe_twice(host, current) for host in candidates if host in current["hosts"]}
        if set(winws_processes()) != active:
            _tlog(task, "Процесс изменился во время итоговой проверки; результаты не сохранены.")
            return
        latest = _read_json(HOSTS_JSON, None)
        if latest is not None:
            now = time.time()
            for host, result in verified.items():
                if host in latest.get("hosts", {}):
                    latest.setdefault("checks", {}).setdefault(host, {})["on"] = {**result, "ts": now}
            save_store(latest)
        remaining = sum(1 for result in verified.values() if result.get("category") == "blocked")
        for host, measurement in verified.items():
            if isinstance(task.get("result"), dict) and isinstance(task["result"].get(host), dict):
                task["result"][host]["verified"] = probe_mod.probe_ok(measurement)
                if not task["result"][host]["verified"]:
                    _tlog(task, f"{host}: результат подбора не подтвердился на общем пресете ({measurement.get('state')}).")
        _tlog(task, f"Итоговая проверка: {len(verified)} хостов, красных осталось {remaining}.")


# --- диагностика канала --------------------------------------------------------

SMARTDNS_IP_PREFIXES = tuple(
    prefix.strip() + "." if prefix.strip() and not prefix.strip().endswith(".")
    else prefix.strip()
    for prefix in os.environ.get("ZAPRET_SMARTDNS_IP_PREFIXES", "").split(",")
    if prefix.strip()
)


def _asn(data: dict) -> str | None:
    conn = data.get("connection") or {}
    asn, org = conn.get("asn"), conn.get("org")
    if asn and org:
        return f"AS{asn} {org}"
    return org or (f"AS{asn}" if asn else None)


_IP_SOURCES = [
    # Plain HTTP is intentional. In zapretns a direct TLS handshake to these
    # diagnostics endpoints can be dropped by DPI, while ControlD-routed HTTPS
    # reports the geo-proxy exit instead of the physical provider channel.
    ("http://ipwho.is/", lambda d: {
        "ip": d.get("ip"), "isp": (d.get("connection") or {}).get("isp"),
        "asn": _asn(d), "country": d.get("country"), "city": d.get("city")}),
    ("http://ipinfo.io/json", lambda d: {
        "ip": d.get("ip"), "isp": d.get("org"), "asn": d.get("org"),
        "country": d.get("country"), "city": d.get("city")}),
    ("http://ifconfig.co/json", lambda d: {
        "ip": d.get("ip"), "isp": d.get("asn_org"), "asn": d.get("asn"),
        "country": d.get("country"), "city": d.get("city")}),
]


def _lookup_public_path(opener, timeout: float = 3.0) -> tuple[dict | None, list[str]]:
    errors = []
    for url, extract in _IP_SOURCES:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 zapret2-panel"})
            with opener.open(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8", "replace"))
            values = extract(data)
            if values.get("ip"):
                return values, errors
        except (OSError, ValueError) as exc:
            errors.append(f"{urllib.parse.urlsplit(url).netloc}: {exc}")
    return None, errors


def _lookup_ipv4(opener, timeout: float = 3.0) -> str | None:
    try:
        req = urllib.request.Request(
            "http://ipv4.icanhazip.com", headers={"User-Agent": "zapret2-panel"})
        with opener.open(req, timeout=timeout) as resp:
            value = resp.read().decode("ascii", "replace").strip()
        return value if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", value) else None
    except (OSError, ValueError):
        return None


def _provider_identity(info: dict) -> tuple[str, str]:
    text = " ".join(str(info.get(key) or "") for key in ("isp", "asn")).lower()
    if "25513" in text or "moscow city telephone" in text or "mgts" in text or "мгтс" in text:
        return "mgts", "МГТС / МТС"
    if "12389" in text or "rostelecom" in text or "ростелеком" in text:
        return "rostelecom", "Ростелеком"
    if "3216" in text or "vimpel" in text or "beeline" in text or "билайн" in text:
        return "beeline", "Билайн"
    if "31133" in text or "megafon" in text or "мегафон" in text:
        return "megafon", "МегаФон"
    if "12958" in text or "tele2" in text or "t2 mobile" in text:
        return "tele2", "T2 / Tele2"
    if "9049" in text or "er-telecom" in text or "dom.ru" in text or "дом.ру" in text:
        return "domru", "Дом.ру"
    if "mts" in text or "mobile telesystems" in text or "мтс" in text:
        return "mgts", "МТС"
    return "other", info.get("isp") or "Другой провайдер"


def isp_info(store: dict) -> dict:
    info = {
        "ip": None, "isp": None, "asn": None, "country": None, "city": None,
        "ipv4": None, "ipv6": None, "proxy_egress": None,
        "provider_key": "other", "provider_label": None,
        "dns_proxy": None, "methods": [], "error": None,
    }
    # urllib по умолчанию уважает системный proxy. Для карточки провайдера это было
    # неверно: панель показывала Oracle/VPN вместо физического канала МГТС. Сначала
    # идём строго без proxy, а системный выход измеряем отдельно и явно подписываем.
    direct_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    direct, errors = _lookup_public_path(direct_opener)
    if direct:
        info.update(direct)
        if ":" in (direct.get("ip") or ""):
            info["ipv6"] = direct["ip"]
        else:
            info["ipv4"] = direct["ip"]
    info["ipv4"] = _lookup_ipv4(direct_opener) or info.get("ipv4")
    if info["ipv4"]:
        info["ip"] = info["ipv4"]
    if not info["ip"]:
        info["error"] = "не удалось определить прямой провайдерский IP — " + "; ".join(errors)[:300]

    info["ipv6_active"] = bool(info.get("ipv6"))
    info["provider_key"], info["provider_label"] = _provider_identity(info)

    proxy, _proxy_errors = _lookup_public_path(urllib.request.build_opener(), timeout=2.0)
    direct_addresses = {info.get("ip"), info.get("ipv4"), info.get("ipv6")}
    if proxy and proxy.get("ip") not in direct_addresses:
        info["proxy_egress"] = proxy

    # DNS-проксирование: быстрый срез. Не даём одному зависшему резолву повесить кнопку
    # «Обновить диагностику».
    proxied, total = 0, 0
    try:
        from concurrent.futures import ThreadPoolExecutor, as_completed

        sample = list(store["hosts"])[:20]
        with ThreadPoolExecutor(max_workers=8) as pool:
            futs = {pool.submit(socket.gethostbyname, host): host for host in sample}
            deadline = time.time() + 2.5
            for fut in as_completed(futs, timeout=2.5):
                if time.time() > deadline:
                    break
                try:
                    ip = fut.result(timeout=0)
                except OSError:
                    continue
                total += 1
                if SMARTDNS_IP_PREFIXES and ip.startswith(SMARTDNS_IP_PREFIXES):
                    proxied += 1
    except Exception as exc:
        if info["error"]:
            info["error"] += f"; DNS-срез не удался: {exc}"
        else:
            info["error"] = f"DNS-срез не удался: {exc}"
    if total:
        info["dns_proxy"] = {"proxied": proxied, "total": total}

    # Методы подавления — по последним замерам БЕЗ обхода
    states: dict[str, int] = {}
    for checks in store["checks"].values():
        off = checks.get("off")
        if off and off.get("state") != "ok":
            states[off["state"]] = states.get(off["state"], 0) + 1
    methods = []
    if states.get("tls_rst") or states.get("tls_timeout"):
        methods.append({
            "name": "DPI по SNI",
            "detail": f"обрыв на ClientHello у {states.get('tls_rst', 0) + states.get('tls_timeout', 0)} хостов",
            "cure": "лечится zapret",
        })
    if states.get("http_rst") or states.get("http_timeout"):
        methods.append({
            "name": "DPI по содержимому HTTP",
            "detail": f"обрыв на запросе у {states.get('http_rst', 0) + states.get('http_timeout', 0)} хостов",
            "cure": "лечится zapret",
        })
    if states.get("tcp_rst") or states.get("tcp_timeout"):
        methods.append({
            "name": "Блокировка по IP",
            "detail": f"соединение не устанавливается у {states.get('tcp_rst', 0) + states.get('tcp_timeout', 0)} хостов",
            "cure": "zapret не поможет — нужен проксируемый резолв или VPN",
        })
    if states.get("dns_blocked"):
        methods.append({
            "name": "Подмена DNS",
            "detail": f"заглушка вместо адреса у {states['dns_blocked']} хостов",
            "cure": "смените резолвер или профиль ControlD",
        })
    if info.get("ipv6_active"):
        methods.append({
            "name": "Внимание: активен IPv6",
            "detail": f"наружу выходит адрес {info['ip']}",
            "cure": "часть трафика может идти мимо обхода — проверьте, что пресет ловит и IPv6",
        })

    info["methods"] = methods
    info["tspu"] = bool(methods) and any(m["name"].startswith("DPI") for m in methods)
    return info
