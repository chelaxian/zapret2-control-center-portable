# -*- coding: utf-8 -*-
"""SmartDNS configuration and WSL runtime owned by the local panel."""
from __future__ import annotations

import json
import ipaddress
import os
import re
import shutil
import subprocess
import time
from urllib.parse import urlparse

import dns_catalog


PANEL_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(PANEL_DIR, "data")
STATE_FILE = os.path.join(DATA_DIR, "dns.json")
CONFIG_FILE = os.path.join(DATA_DIR, "smartdns.conf")
RUN_LOG = os.path.join(DATA_DIR, "smartdns.log")
WSL_DISTRO = "Ubuntu-24.04"
WSL_CONFIG = "/mnt/c/zapret2/panel/data/smartdns.conf"
UNIT = "zapret-panel-smartdns.service"
NO_WINDOW = 0x08000000
PROTOCOLS = {"doh", "dot", "udp", "tcp"}
DIAGNOSTIC_IP_DOMAINS = (
    "ipwho.is",
    "ipinfo.io",
    "ifconfig.co",
    "ipv4.icanhazip.com",
)
_owned: subprocess.Popen | None = None
_NRPT_MARKER = "zapret2-control-center:auto-smartdns"
_nrpt_status = {"managed": False, "rules": 0, "error": None}


DEFAULT_STATE = {
    "version": 1,
    "listen_port": 6053,
    "bind_ip": None,
    "desired_running": False,
    "default_resolver": "cloudflare_doh",
    "resolvers": [
        {
            "id": "cloudflare_doh",
            "name": "Cloudflare DoH",
            "protocol": "doh",
            "endpoint": "https://cloudflare-dns.com/dns-query",
            "enabled": True,
            "smart": False,
        },
        {
            "id": "quad9_dot",
            "name": "Quad9 DoT",
            "protocol": "dot",
            "endpoint": "dns.quad9.net:853",
            "enabled": True,
            "smart": False,
        },
        {
            "id": "google_udp",
            "name": "Google DNS",
            "protocol": "udp",
            "endpoint": "8.8.8.8:53",
            "enabled": True,
            "smart": False,
        },
    ],
    "routes": {},
}


def _clone_default() -> dict:
    return json.loads(json.dumps(DEFAULT_STATE, ensure_ascii=False))


def _read_json(path: str, fallback):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return fallback


def _write_json(path: str, data) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if os.path.isfile(path):
        shutil.copy2(path, path + ".bak")
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    os.replace(tmp, path)


def load_state() -> dict:
    state = _read_json(STATE_FILE, None)
    if not isinstance(state, dict):
        state = _clone_default()
        save_state(state)
    state.setdefault("version", 1)
    state.setdefault("listen_port", 6053)
    state.setdefault("bind_ip", None)
    state.setdefault("desired_running", False)
    state.setdefault("default_resolver", "cloudflare_doh")
    state.setdefault("resolvers", [])
    state.setdefault("routes", {})
    return state


def save_state(state: dict) -> None:
    _write_json(STATE_FILE, state)
    write_config(state)


def _safe_id(value: str) -> str:
    value = re.sub(r"[^a-z0-9_]+", "_", value.strip().lower()).strip("_")
    return value[:48]


def _validate_endpoint(protocol: str, endpoint: str) -> str:
    endpoint = endpoint.strip()
    if not endpoint or any(char in endpoint for char in "\r\n\t "):
        raise ValueError("адрес резолвера пуст или содержит пробел")
    if protocol == "doh":
        parsed = urlparse(endpoint)
        if parsed.scheme != "https" or not parsed.hostname:
            raise ValueError("для DoH нужен полный https:// URL")
    elif protocol == "dot":
        endpoint = endpoint.removeprefix("tls://")
        if not endpoint:
            raise ValueError("для DoT нужен хост или IP")
    elif "://" in endpoint:
        raise ValueError("для UDP/TCP укажите host:port без URL-схемы")
    return endpoint


def _resolver_map(state: dict) -> dict[str, dict]:
    return {item["id"]: item for item in state.get("resolvers", []) if item.get("id")}


def save_resolver(payload: dict) -> tuple[bool, str, dict | None]:
    state = load_state()
    name = str(payload.get("name") or "").strip()
    protocol = str(payload.get("protocol") or "").strip().lower()
    if not name:
        return False, "задайте имя резолвера", None
    if protocol not in PROTOCOLS:
        return False, "неизвестный протокол DNS", None
    try:
        endpoint = _validate_endpoint(protocol, str(payload.get("endpoint") or ""))
    except ValueError as exc:
        return False, str(exc), None
    resolver_id = _safe_id(str(payload.get("id") or ""))
    if not resolver_id:
        resolver_id = _safe_id(name) or f"resolver_{int(time.time())}"
    resolver = {
        "id": resolver_id,
        "name": name[:80],
        "protocol": protocol,
        "endpoint": endpoint,
        "enabled": payload.get("enabled") is not False,
        "smart": bool(payload.get("smart")),
    }
    items = state["resolvers"]
    for index, current in enumerate(items):
        if current.get("id") == resolver_id:
            items[index] = resolver
            break
    else:
        items.append(resolver)
    if payload.get("default") or not state.get("default_resolver"):
        state["default_resolver"] = resolver_id
    save_state(state)
    return True, "резолвер сохранён", resolver


def delete_resolver(resolver_id: str) -> tuple[bool, str]:
    state = load_state()
    resolver_id = _safe_id(resolver_id)
    before = len(state["resolvers"])
    state["resolvers"] = [item for item in state["resolvers"] if item.get("id") != resolver_id]
    if len(state["resolvers"]) == before:
        return False, "резолвер не найден"
    for route in state["routes"].values():
        if route.get("resolver") == resolver_id:
            route["enabled"] = False
            route["resolver"] = None
    if state.get("default_resolver") == resolver_id:
        enabled = [item for item in state["resolvers"] if item.get("enabled")]
        state["default_resolver"] = enabled[0]["id"] if enabled else None
    save_state(state)
    return True, "резолвер удалён; связанные маршруты выключены"


def set_default_resolver(resolver_id: str) -> tuple[bool, str]:
    state = load_state()
    resolver = _resolver_map(state).get(_safe_id(resolver_id))
    if not resolver or not resolver.get("enabled"):
        return False, "выберите включённый резолвер"
    state["default_resolver"] = resolver["id"]
    save_state(state)
    return True, "резолвер назначен для обычных DNS-запросов"


def set_route(service_id: str, enabled: bool, resolver_id: str | None) -> tuple[bool, str]:
    state = load_state()
    if service_id not in dns_catalog.BY_ID:
        return False, "неизвестная DNS-группа"
    resolver_id = _safe_id(resolver_id or "") or None
    resolver = _resolver_map(state).get(resolver_id) if resolver_id else None
    if enabled and (not resolver or not resolver.get("enabled")):
        return False, "сначала выберите включённый резолвер"
    if enabled:
        domains = dns_catalog.BY_ID[service_id]['domains']
        if state.get('auto_ip_enabled') and state.get('default_resolver') != resolver_id:
            for left in domains:
                for right in state.get('auto_ip_domains', {}):
                    if left == right or left.endswith('.' + right) or right.endswith('.' + left):
                        return False, f'Конфликт доменов {left} и {right}: используется автоматическая маршрутизация'
        for other_id, route in state.get('routes', {}).items():
            if other_id == service_id or not route.get('enabled') or route.get('resolver') == resolver_id:
                continue
            other = dns_catalog.BY_ID.get(other_id)
            if not other:
                continue
            for left in domains:
                for right in other['domains']:
                    if left == right or left.endswith('.' + right) or right.endswith('.' + left):
                        return False, f"Конфликт доменов {left} и {right}: сервис {other['name']} использует другой резолвер"
    state["routes"][service_id] = {"enabled": bool(enabled), "resolver": resolver_id}
    save_state(state)
    suffix = "включена" if enabled else "выключена"
    return True, f"DNS-маршрутизация группы {suffix}"


def set_portal_routes(portal: str, enabled: bool, resolver_id: str | None) -> tuple[bool, str]:
    if portal not in ('catalog', 'main', 'beta', 'russia'):
        return False, 'неизвестная группа'
    state = load_state()
    entries = [item for item in dns_catalog.GEO_SERVICES if item.get('portal', 'catalog') == portal]
    if not entries:
        return False, 'в группе нет сервисов'
    resolver_id = _safe_id(resolver_id or '') or None
    if enabled and not (_resolver_map(state).get(resolver_id) or {}).get('enabled'):
        return False, 'сначала выберите включённый резолвер'
    selected = {item['id'] for item in entries}
    if enabled:
        domains = {domain for item in entries for domain in item['domains']}
        external = [(domain, item['name']) for item in dns_catalog.GEO_SERVICES
                    if item['id'] not in selected
                    and state.get('routes', {}).get(item['id'], {}).get('enabled')
                    and state['routes'][item['id']].get('resolver') != resolver_id
                    for domain in item['domains']]
        if state.get('auto_ip_enabled') and state.get('default_resolver') != resolver_id:
            external.extend((domain, 'автоматическая маршрутизация') for domain in state.get('auto_ip_domains', {}))
        for left in domains:
            for right, name in external:
                if left == right or left.endswith('.' + right) or right.endswith('.' + left):
                    return False, f'Конфликт доменов {left} и {right}: {name} использует другой резолвер'
    routes = state.setdefault('routes', {})
    for item in entries:
        previous = routes.get(item['id'], {})
        routes[item['id']] = {'enabled': enabled, 'resolver': resolver_id if enabled else previous.get('resolver')}
    save_state(state)
    return True, f"{'Включено' if enabled else 'Выключено'} сервисов: {len(entries)}"


def _server_line(resolver: dict, default_id: str | None) -> str:
    protocol = resolver["protocol"]
    endpoint = resolver["endpoint"]
    group = f"dns_{resolver['id']}"
    flags = f"-group {group}"
    if resolver["id"] != default_id:
        flags += " -exclude-default-group"
    if protocol == "doh":
        return f"server-https {endpoint} {flags}"
    if protocol == "dot":
        return f"server tls://{endpoint} {flags}"
    if protocol == "tcp":
        return f"server-tcp {endpoint} {flags}"
    return f"server {endpoint} {flags}"


PINS_FILE = os.path.join(DATA_DIR, "dns-pins.json")
# Пул прокси ControlD: провайдер режет часть пар «адрес + SNI», поэтому для упавшего хоста подбираем рабочий адрес.
_PROXY_POOL = [("206.253.89.", range(84, 92)), ("206.253.90.", range(146, 152)), ("206.253.90.", range(224, 232))]
_HOST_RE = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def pinned_hosts() -> dict[str, str]:
    data = _read_json(PINS_FILE, {})
    pins = data.get("pins") if isinstance(data, dict) else {}
    out = {}
    for host, ip in (pins or {}).items():
        try:
            if _HOST_RE.fullmatch(host):
                out[host] = str(ipaddress.IPv4Address(ip))
        except ValueError:
            continue
    return out


def _proxy_responds(ip: str, sni: str, timeout: float = 4.0) -> bool:
    """Require an HTTP response, since a successful TLS handshake can still stall."""
    import socket
    import ssl
    try:
        with socket.create_connection((ip, 443), timeout=timeout) as raw_socket:
            raw_socket.settimeout(timeout)
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            with context.wrap_socket(raw_socket, server_hostname=sni) as conn:
                conn.sendall(f'GET / HTTP/1.1\r\nHost: {sni}\r\nConnection: close\r\n\r\n'.encode('ascii'))
                response = b''
                while b'\n' not in response and len(response) < 512:
                    chunk = conn.recv(512 - len(response))
                    if not chunk:
                        break
                    response += chunk
                first = response.split(b'\n', 1)[0].split()
                return len(first) >= 2 and first[0].startswith(b'HTTP/') and len(first[1]) == 3 and first[1].isdigit()
    except (OSError, ssl.SSLError):
        return False


def repair_proxy_pins(blocked: dict[str, str], observed: list[str] | None = None) -> dict[str, str]:
    """Для хостов, недоступных через прокси ControlD, ищет другой рабочий адрес пула и закрепляет его в SmartDNS.

    blocked: {хост: адрес, на котором он сейчас не открывается}. Возвращает {хост: новый адрес} для изменённых."""
    from concurrent.futures import ThreadPoolExecutor
    pool = {prefix + str(last) for prefix, span in _PROXY_POOL for last in span}
    pool.update(ip for ip in (observed or []) if ip.startswith("206.253."))
    ordered = sorted(pool, key=lambda ip: tuple(int(part) for part in ip.split(".")))
    pins = pinned_hosts()
    changed = {}

    def stable(ip: str, host: str) -> bool:
        # Two independent HTTP responses: the ControlD pool flaps minute to minute,
        # so a single success is not enough evidence for a durable pin.
        return _proxy_responds(ip, host) and _proxy_responds(ip, host)

    for host, current in blocked.items():
        if not _HOST_RE.fullmatch(host):
            continue
        if pins.get(host) and stable(pins[host], host):
            continue
        candidates = [ip for ip in ordered if ip != current]
        with ThreadPoolExecutor(max_workers=12) as executor:
            first = list(executor.map(lambda ip: _proxy_responds(ip, host), candidates))
            survivors = [ip for ip, ok in zip(candidates, first) if ok]
            second = list(executor.map(lambda ip: _proxy_responds(ip, host), survivors)) if survivors else []
        working = [ip for ip, ok in zip(survivors, second) if ok]
        if working:
            choice = working[(hash(host) + int(time.time() // 600)) % len(working)]
            if pins.get(host) != choice:
                pins[host] = choice
                changed[host] = choice
    if changed:
        _write_json(PINS_FILE, {"pins": pins, "updated": time.time()})
    return changed


def generate_config(state: dict | None = None) -> str:
    state = state or load_state()
    port = int(state.get("listen_port") or 6053)
    port = min(65535, max(1024, port))
    resolvers = [item for item in state.get("resolvers", []) if item.get("enabled")]
    resolver_ids = {item["id"] for item in resolvers}
    default_id = state.get("default_resolver")
    if default_id not in resolver_ids:
        default_id = resolvers[0]["id"] if resolvers else None
    lines = [
        "# Generated by zapret2 panel. Manual edits will be overwritten.",
        "server-name zapret-panel-smartdns",
        f"bind 0.0.0.0:{port}",
        f"bind-tcp 0.0.0.0:{port}",
        "cache-size 32768",
        "prefetch-domain yes",
        "serve-expired yes",
        "serve-expired-ttl 86400",
        "speed-check-mode none",
        "log-level notice",
        "server 1.1.1.1:53 -bootstrap-dns -exclude-default-group",
        "",
        "# Upstream resolvers",
    ]
    bind_ip = state.get("bind_ip")
    try:
        bind_ip = str(ipaddress.ip_address(bind_ip)) if bind_ip else None
    except ValueError:
        bind_ip = None
    if bind_ip:
        lines[4:4] = [
            f"bind {bind_ip}:53",
            f"bind-tcp {bind_ip}:53",
        ]
    lines.extend(_server_line(item, default_id) for item in resolvers)
    lines.extend([
        "",
        "# Public-IP diagnostics must never inherit a geo-proxy resolver.",
        "server 1.1.1.1:53 -group dns_provider_diagnostics -exclude-default-group",
        "server 1.0.0.1:53 -group dns_provider_diagnostics -exclude-default-group",
    ])
    lines.extend(f"nameserver /{domain}/dns_provider_diagnostics" for domain in DIAGNOSTIC_IP_DOMAINS)
    lines.extend(["", "# Per-service DNS routing"])
    resolver_map = _resolver_map(state)
    for service in dns_catalog.GEO_SERVICES:
        route = state.get("routes", {}).get(service["id"], {})
        resolver = resolver_map.get(route.get("resolver"))
        if not route.get("enabled") or not resolver or not resolver.get("enabled"):
            continue
        lines.append(f"# {service['name']} -> {resolver['name']}")
        group = f"dns_{resolver['id']}"
        for domain in dict.fromkeys(service["domains"]):
            lines.append(f"nameserver /{domain}/{group}")
    if state.get('auto_ip_enabled') and default_id:
        lines.extend(['', '# Automatic routes for confirmed TCP failures'])
        for domain in sorted(state.get('auto_ip_domains', {})):
            if re.fullmatch(r'(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', domain):
                lines.append(f'nameserver /{domain}/dns_{default_id}')
        pins = pinned_hosts()
        if pins:
            lines.extend(['', '# Pinned ControlD proxy addresses for hosts blocked on other pool members'])
            lines.extend(f'address /{host}/{ip}' for host, ip in sorted(pins.items()))
    return "\n".join(lines).rstrip() + "\n"


def write_config(state: dict | None = None) -> str:
    config = generate_config(state)
    os.makedirs(DATA_DIR, exist_ok=True)
    tmp = CONFIG_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(config)
    os.replace(tmp, CONFIG_FILE)
    return config


def _run_wsl(command: str, timeout: int = 15) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["wsl.exe", "-d", WSL_DISTRO, "-u", "root", "--", "bash", "-lc", command],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        creationflags=NO_WINDOW,
    )


def _current_wsl_ip() -> str | None:
    try:
        result = _run_wsl("hostname -I | cut -d' ' -f1", 12)
        for raw in result.stdout.replace("\x00", "").splitlines():
            value = raw.strip()
            try:
                address = ipaddress.ip_address(value)
                if address.version == 4:
                    return str(address)
            except ValueError:
                continue
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def _attach_nrpt_status(status: dict) -> dict:
    status["system_dns_managed"] = bool(_nrpt_status.get("managed"))
    status["system_dns_rules"] = int(_nrpt_status.get("rules") or 0)
    status["system_dns_error"] = _nrpt_status.get("error")
    return status


def _run_nrpt_powershell(script: str, payload: dict) -> dict:
    marker = "__ZAPRET2_JSON__"
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
        input=json.dumps(payload, ensure_ascii=False),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
        creationflags=NO_WINDOW,
    )
    line = next((item for item in reversed(result.stdout.splitlines()) if item.startswith(marker)), "")
    if result.returncode or not line:
        error = (result.stderr or result.stdout or f"exit code {result.returncode}").strip()
        return {"managed": False, "rules": 0, "error": error[-400:]}
    try:
        value = json.loads(line[len(marker):])
        return {
            "managed": bool(value.get("managed")),
            "rules": int(value.get("rules") or 0),
            "error": value.get("error"),
        }
    except (TypeError, ValueError) as exc:
        return {"managed": False, "rules": 0, "error": f"invalid NRPT response: {exc}"}


_NRPT_SCRIPT = r'''
$ErrorActionPreference = 'Stop'
$data = [Console]::In.ReadToEnd() | ConvertFrom-Json
$existing = @(Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq $data.marker })
$desired = @{}
foreach ($domain in @($data.domains)) { $desired[[string]$domain] = $true }
$present = @{}
$removed = 0
foreach ($rule in $existing) {
    $namespace = [string]$rule.Namespace
    $servers = @($rule.NameServers | ForEach-Object { [string]$_ })
    $keep = $desired.ContainsKey($namespace) -and $servers.Count -eq 1 -and $servers[0] -eq [string]$data.server
    if ($keep) {
        $present[$namespace] = $true
    } else {
        Remove-DnsClientNrptRule -Guid ([string]$rule.Guid) -Force
        $removed++
    }
}
$added = 0
if ($data.server) {
    foreach ($domain in @($data.domains)) {
        if (-not $present.ContainsKey([string]$domain)) {
            Add-DnsClientNrptRule -Namespace ([string]$domain) -NameServers @([string]$data.server) -DisplayName ('zapret2: ' + [string]$domain) -Comment ([string]$data.marker)
            $added++
        }
    }
}
$final = @(Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq $data.marker })
$managed = ($final.Count -eq @($data.domains).Count)
$result = [ordered]@{ managed = $managed; rules = $final.Count; removed = $removed; added = $added; error = $null }
[Console]::Out.Write(('__ZAPRET2_JSON__' + ($result | ConvertTo-Json -Compress)))
'''


def _sync_windows_nrpt_rules(state: dict, status: dict, force_windows: bool = False) -> None:
    """Route only panel-owned auto-SmartDNS domains through the WSL endpoint.

    NRPT keeps the machine's global DNS and YogaDNS untouched. Every rule is
    tagged and reconciled, so stale endpoints are removed when WSL restarts.
    """
    global _nrpt_status
    if os.name != "nt" and not force_windows:
        _nrpt_status = {"managed": False, "rules": 0, "error": None}
        return
    domain_re = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
    active = bool(status.get("running") and state.get("auto_ip_enabled"))
    domains = sorted(domain for domain in state.get("auto_ip_domains", {})
                     if isinstance(domain, str) and domain_re.fullmatch(domain)) if active else []
    server = status.get("wsl_ip") if domains else None
    try:
        _nrpt_status = _run_nrpt_powershell(_NRPT_SCRIPT, {
            "marker": _NRPT_MARKER,
            "domains": domains,
            "server": server,
        })
    except (OSError, subprocess.SubprocessError) as exc:
        _nrpt_status = {"managed": False, "rules": 0, "error": str(exc)}


def runtime_status(include_logs: bool = False) -> dict:
    status = {
        "runtime": "wsl",
        "distro": WSL_DISTRO,
        "installed": False,
        "running": False,
        "version": None,
        "pid": None,
        "wsl_ip": None,
        "endpoint": None,
        "control_endpoint": None,
        "unit": "wsl.exe /usr/sbin/smartdns -f",
        "config_path": CONFIG_FILE,
        "system_dns_managed": False,
        "logs": [],
    }
    try:
        command = (
            "printf 'INSTALLED='; command -v smartdns >/dev/null && echo yes || echo no; "
            "printf 'VERSION='; smartdns -v 2>/dev/null || true; "
            "printf 'ACTIVE='; pgrep -x smartdns >/dev/null && echo active || echo inactive; "
            "printf 'PID='; pgrep -x smartdns | head -1; "
            "printf 'IP='; hostname -I | cut -d' ' -f1"
        )
        result = _run_wsl(command, 12)
        for raw in result.stdout.splitlines():
            line = raw.strip().replace("\x00", "")
            if line.startswith("INSTALLED="):
                status["installed"] = line.partition("=")[2] == "yes"
            elif line.startswith("VERSION="):
                status["version"] = line.partition("=")[2] or None
            elif line.startswith("ACTIVE="):
                status["running"] = line.partition("=")[2] == "active"
            elif line.startswith("PID="):
                value = line.partition("=")[2]
                status["pid"] = int(value) if value.isdigit() and value != "0" else None
            elif line.startswith("IP="):
                status["wsl_ip"] = line.partition("=")[2] or None
        port = int(load_state().get("listen_port") or 6053)
        if status["wsl_ip"]:
            status["endpoint"] = f"{status['wsl_ip']}:53"
            status["control_endpoint"] = f"{status['wsl_ip']}:{port}"
        if include_logs and os.path.isfile(RUN_LOG):
            with open(RUN_LOG, "rb") as fh:
                raw_log = fh.read()[-32768:]
            text_log = raw_log.decode("utf-8", errors="replace").replace("\x00", "")
            clean = [line.strip() for line in text_log.splitlines()
                     if line.strip() and not line.lower().startswith("wsl:")]
            status["logs"] = clean[-12:]
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        status["error"] = f"WSL недоступен: {exc}"
    return _attach_nrpt_status(status)


def lifecycle(action: str) -> tuple[bool, str, dict]:
    global _owned
    state = load_state()
    enabled = [item for item in state["resolvers"] if item.get("enabled")]
    if action in {"start", "restart"} and not enabled:
        return False, "нет ни одного включённого резолвера", runtime_status()
    if action in {"start", "restart"}:
        state["desired_running"] = True
        state["bind_ip"] = _current_wsl_ip() or state.get("bind_ip")
    elif action == "stop":
        state["desired_running"] = False
    save_state(state)
    write_config(state)
    try:
        if action == "stop":
            result = _run_wsl("pkill -TERM -x smartdns 2>/dev/null || true", 15)
            if _owned and _owned.poll() is None:
                try:
                    _owned.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    _run_wsl("pkill -KILL -x smartdns 2>/dev/null || true", 10)
            _owned = None
        elif action in {"start", "restart"}:
            _run_wsl("pkill -TERM -x smartdns 2>/dev/null || true", 15)
            time.sleep(0.3)
            os.makedirs(DATA_DIR, exist_ok=True)
            with open(RUN_LOG, "ab", buffering=0) as log:
                log.write(f"\n--- start {time.strftime('%Y-%m-%d %H:%M:%S')} ---\n".encode("ascii"))
                _owned = subprocess.Popen(
                    ["wsl.exe", "-d", WSL_DISTRO, "-u", "root", "--",
                     "/usr/sbin/smartdns", "-f", "-x", "-p", "-", "-c", WSL_CONFIG],
                    stdin=subprocess.DEVNULL,
                    stdout=log,
                    stderr=subprocess.STDOUT,
                    creationflags=NO_WINDOW,
                )
            result = subprocess.CompletedProcess([], 0, stdout="")
        else:
            return False, "неизвестное действие", runtime_status()
        time.sleep(0.7)
        status = runtime_status(include_logs=True)
        _sync_windows_nrpt_rules(load_state(), status)
        _attach_nrpt_status(status)
        if action == "stop":
            ok = not status["running"]
            message = "SmartDNS остановлен" if ok else "SmartDNS не остановился"
        else:
            ok = status["running"]
            if ok:
                message = "SmartDNS перезапущен" if action == "restart" else "SmartDNS запущен"
            else:
                message = "SmartDNS не запустился"
        if not ok:
            output = result.stdout.strip().replace("\x00", "")
            if output:
                message += f": {output.splitlines()[-1]}"
        return ok, message, status
    except (OSError, subprocess.SubprocessError) as exc:
        status = runtime_status(include_logs=True)
        return False, f"ошибка WSL: {exc}", status


def apply_if_running() -> tuple[bool, str, dict]:
    status = runtime_status()
    if not status.get("running"):
        return True, "конфигурация сохранена; SmartDNS сейчас остановлен", status
    return lifecycle("restart")


def ensure_desired_runtime() -> tuple[bool, str, dict]:
    state = load_state()
    if not state.get("desired_running"):
        return True, "автовосстановление SmartDNS выключено", {"running": False}
    status = runtime_status()
    if status.get("running"):
        state["bind_ip"] = status.get("wsl_ip") or state.get("bind_ip")
        save_state(state)
        _sync_windows_nrpt_rules(state, status)
        return True, "состояние SmartDNS соответствует настройке", _attach_nrpt_status(status)
    return lifecycle("start")


def test_service(service_id: str) -> tuple[bool, str, dict]:
    service = dns_catalog.BY_ID.get(service_id)
    if not service:
        return False, "неизвестная DNS-группа", {}
    status = runtime_status()
    if not status.get("running"):
        return False, "SmartDNS остановлен", {"runtime": status}
    domain = service["domains"][0]
    port = int(load_state().get("listen_port") or 6053)
    try:
        result = _run_wsl(
            f"dig +time=4 +tries=1 +short @127.0.0.1 -p {port} {domain} A", 10)
        answers = []
        for raw in result.stdout.replace("\x00", "").splitlines():
            value = raw.strip()
            try:
                answers.append(str(ipaddress.ip_address(value)))
            except ValueError:
                continue
        ok = result.returncode == 0 and bool(answers)
        message = f"{domain}: {', '.join(answers[:6])}" if ok else f"{domain}: DNS-ответ не получен"
        return ok, message, {"domain": domain, "answers": answers, "runtime": status}
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"проверка DNS не выполнена: {exc}", {"runtime": status}


def public_state(include_logs: bool = False) -> dict:
    state = load_state()
    resolvers = []
    for item in state["resolvers"]:
        resolvers.append({**item, "default": item.get("id") == state.get("default_resolver")})
    return {
        "listen_port": state["listen_port"],
        "desired_running": bool(state.get("desired_running")),
        "default_resolver": state.get("default_resolver"),
        "resolvers": resolvers,
        "services": dns_catalog.public_catalog(state.get("routes", {})),
        "runtime": runtime_status(include_logs=include_logs),
        "config": generate_config(state),
    }
