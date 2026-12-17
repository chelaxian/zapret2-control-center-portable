# -*- coding: utf-8 -*-
"""Проверка доступности хоста с разбором ТОГО, ЧЕМ ИМЕННО она сломана.

Обычный HTTP-код отвечает только на вопрос «работает или нет». Для подбора стратегии
нужнее знать стадию, на которой рвётся соединение, — она прямо указывает на тип блокировки:

    dns_blocked  — резолвер вернул 0.0.0.0 / 127.0.0.1 → режет DNS (или профиль ControlD)
    tcp_rst      — RST ещё на установке соединения    → блокировка по IP
    tcp_timeout  — молчание на SYN                    → блокировка по IP (drop)
    tls_rst      — соединились, RST на ClientHello    → DPI по SNI, лечится zapret
    tls_timeout  — то же, но пакеты дропаются
    http_rst     — TLS поднялся, рвётся на запросе    → DPI по содержимому
    ok           — есть HTTP-код
"""
from __future__ import annotations

import socket
import ssl
import time
import json
import threading
import os
import ipaddress
import urllib.parse
import urllib.request

try:
    import dns.exception
    import dns.resolver
except ImportError:
    dns = None

if dns is not None:
    _DNS_ERRORS = (dns.exception.DNSException, OSError, ValueError)
else:
    _DNS_ERRORS = (OSError, ValueError)

TIMEOUT = 8.0
DNS_SERVER = os.environ.get("ZAPRET_DNS_SERVER", "").strip()
DNS_PORT = int(os.environ.get("ZAPRET_DNS_PORT", "53"))
_resolver = None
if DNS_SERVER and dns is not None:
    _resolver = dns.resolver.Resolver(configure=False)
    _resolver.nameservers = [DNS_SERVER]
    _resolver.port = DNS_PORT
    _resolver.timeout = 4.0
    _resolver.lifetime = 4.0
_panel_dns_cache = {"mtime": None, "state": None, "resolvers": {}}


# Известные «суффиксные» домены — у самого домена нет A-записи (или нет TLS-сервиса),
# но его поддомены рабочие. При dns_fail/tls_eof на таком родителе probe() автоматически
# перепробует перечисленные поддомены и вернёт результат первого, который ответил.
# Список пополняем по мере обнаружения (см. classify() — туда же можно складывать
# находки, не зашивая сюда).
# Каждый поддомен здесь проверен вручную скриптом find_subdomains.py — он резолвится и
# отвечает по HTTPS. Добавлять «на глазок» нельзя: несуществующий поддомен просто съест
# таймаут на каждой проверке.
SUBDOMAIN_FALLBACK = {
    # YouTube / Google
    "ggpht.com": ["yt3.ggpht.com", "yt4.ggpht.com", "lh3.ggpht.com"],
    "gvt1.com": ["redirector.gvt1.com", "edgedl.me.gvt1.com"],
    # У gvt2.com нет ни A-записи, ни «говорящих» поддоменов вроде redirector: настоящие
    # хосты называются r1---sn-<случайное>.gvt2.com и живут недолго. Из статических
    # отвечают только beacons* — их и берём.
    "gvt2.com": ["beacons.gvt2.com", "beacons2.gvt2.com", "beacons3.gvt2.com"],
    "ytimg.com": ["i.ytimg.com", "s.ytimg.com", "i9.ytimg.com"],
    # Meta
    "fbpigeon.com": ["graph.fbpigeon.com"],
    "cdninstagram.com": ["scontent.cdninstagram.com", "static.cdninstagram.com"],
    "facebook.net": ["developers.facebook.net", "connect.facebook.net"],
    "instagram.fhel1-1.fna.fbcdn.net": ["scontent.cdninstagram.com"],
    "edge-snap.facebook.com": ["edge-chat.facebook.com"],
    "oculuscdn.com": ["scontent.oculuscdn.com", "securecdn.oculus.com"],
    # Twitter
    "twimg.com": ["abs.twimg.com", "pbs.twimg.com", "ton.twimg.com"],
    "p.twitter.com": ["t.co"],
    "twitter.map.fastly.net": ["abs.twimg.com"],
    # rutracker
    "rutracker.cc": ["static.rutracker.cc", "api.rutracker.cc"],
    "t-ru.org": ["bt.t-ru.org"],
    # Telegram
    "cdn-telegram.org": ["cdn1.cdn-telegram.org", "cdn4.cdn-telegram.org"],
    # Discord
    "discord-activities.com": ["discordactivities.com"],
    "discordapp.net": ["media.discordapp.net", "images.discordapp.net"],
    # Без записи и без живых поддоменов (проверено): gvt2.com, metaapps.net, metaverse.com,
    # telegram-cdn.org, discord.co. Остаются серыми — это не блокировка, а пустой домен.
}

# Low-priority legacy endpoints: exclude only from automatic strategy selection.
# Keep the exact address measurable and available to manually triggered scans.
LEGACY_EXACT = frozenset({'tweetdeck.com', 'pbs-ak.twimg.com', 'discordapp.io',
                          'telegram-cdn.org', 'discordpartygames.com'})


def legacy_endpoint(host: str) -> bool:
    host = host.lower().rstrip('.')
    return (host in LEGACY_EXACT or host == 'youtubego.com'
            or host.startswith('youtubego.'))


TRACKER_HOSTS = frozenset({'bt.t-ru.org', 'bt2.t-ru.org', 'bt3.t-ru.org', 'bt4.t-ru.org'})
SMTP_HOSTS = frozenset({'mx101.telegram.org'})

try:
    import engine as _engine_mod
    UNREACHABLE_FILE = os.path.join(_engine_mod.DATA_DIR, "unreachable-hosts.json")
except Exception:
    UNREACHABLE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "unreachable-hosts.json")


def load_unreachable() -> dict:
    """Hosts confirmed unreachable by this stack (dead endpoint or IP block outside the Smart-DNS pool)."""
    try:
        with open(UNREACHABLE_FILE, encoding="utf-8") as handle:
            data = json.load(handle)
        return data.get("hosts", {}) if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_unreachable(hosts: dict) -> None:
    os.makedirs(os.path.dirname(UNREACHABLE_FILE), exist_ok=True)
    temporary = UNREACHABLE_FILE + ".tmp"
    with open(temporary, "w", encoding="utf-8") as handle:
        json.dump({"hosts": hosts, "updated": time.time()}, handle, ensure_ascii=False, indent=2)
    os.replace(temporary, UNREACHABLE_FILE)


def register_unreachable(host: str, reason: str) -> None:
    host = host.lower().rstrip(".")
    hosts = load_unreachable()
    if hosts.get(host, {}).get("reason") != reason:
        hosts[host] = {"reason": reason, "ts": time.time()}
        save_unreachable(hosts)


def unregister_unreachable(host: str) -> None:
    host = host.lower().rstrip(".")
    hosts = load_unreachable()
    if host in hosts:
        del hosts[host]
        save_unreachable(hosts)



def probe_tracker(host: str, timeout: float = TIMEOUT) -> dict:
    """Check the documented HTTP announce endpoint without a torrent passkey.

    An HTTP response proves only reachability, not that an announce succeeds.
    """
    started = time.monotonic()
    try:
        connection = socket.create_connection((host, 80), timeout)
        with connection:
            ip = connection.getpeername()[0]
            connection.settimeout(timeout)
            connection.sendall(f'GET /ann HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n'.encode('ascii'))
            first = connection.recv(256).split(b'\r\n', 1)[0].split()
            if len(first) < 2 or not first[1].isdigit():
                return {**_empty('tracker_unknown', ip=ip), 'category': 'nonblock',
                        'detail': 'HTTP-трекер: ответ не распознан; проверка торрент-клиентом необходима'}
            return {'state': 'ok', 'category': 'warn', 'code': int(first[1]), 'ip': ip,
                    'ms': int((time.monotonic() - started) * 1000), 'cert': None,
                    'detail': 'HTTP /ann ответил без passkey; работа announce не проверена'}
    except OSError as exc:
        return {**_empty('tracker_unknown'), 'category': 'nonblock',
                'detail': 'HTTP-трекер: нет подтверждённого ответа; проверьте в торрент-клиенте: ' + str(exc)[:100]}


def _empty(state: str, **extra) -> dict:
    out = {"state": state, "code": None, "ip": None, "ms": None, "cert": None}
    out.update(extra)
    return out


def _panel_dns_target_from_state(host: str, state: dict) -> tuple[str, int] | None:
    if not state.get("auto_ip_enabled") or not state.get("desired_running"):
        return None
    raw_server = state.get("bind_ip")
    try:
        server = str(ipaddress.IPv4Address(raw_server))
    except (TypeError, ValueError):
        return None
    port = int(state.get("listen_port") or 6053)
    port = min(65535, max(1, port))
    host = host.lower().rstrip(".")
    for domain in state.get("auto_ip_domains", {}):
        if not isinstance(domain, str):
            continue
        domain = domain.lower().rstrip(".")
        if host == domain or host.endswith("." + domain):
            return server, port
    return None


def _panel_dns_target(host: str) -> tuple[str, int] | None:
    if DNS_SERVER or os.name != "nt":
        return None
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "dns.json")
    try:
        mtime = os.path.getmtime(path)
    except OSError:
        return None
    if _panel_dns_cache["mtime"] != mtime or not isinstance(_panel_dns_cache["state"], dict):
        try:
            with open(path, encoding="utf-8") as handle:
                _panel_dns_cache["state"] = json.load(handle)
            _panel_dns_cache["mtime"] = mtime
        except (OSError, ValueError):
            _panel_dns_cache["state"] = None
            _panel_dns_cache["mtime"] = None
            return None
    state = _panel_dns_cache["state"]
    return _panel_dns_target_from_state(host, state) if isinstance(state, dict) else None


def _panel_resolver(host: str):
    target = _panel_dns_target(host)
    if target is None:
        return None
    if dns is None:
        return None
    server, port = target
    key = (server, port)
    resolver = _panel_dns_cache["resolvers"].get(key)
    if resolver is None:
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = [server]
        resolver.port = port
        resolver.timeout = 4.0
        resolver.lifetime = 4.0
        _panel_dns_cache["resolvers"][key] = resolver
    return resolver


def _resolve_ipv4(host: str) -> str | None:
    if DNS_SERVER:
        if _resolver is None:
            return None
        try:
            return str(_resolver.resolve(host, "A")[0])
        except Exception:
            return None
    panel_resolver = _panel_resolver(host)
    if panel_resolver is not None:
        try:
            return str(panel_resolver.resolve(host, "A")[0])
        except _DNS_ERRORS:
            return None
    try:
        infos = socket.getaddrinfo(host, 0, socket.AF_INET, socket.SOCK_STREAM)
    except socket.gaierror:
        return None
    return infos[0][4][0] if infos else None


def _resolve_ipv4_all(host: str) -> list[str]:
    if DNS_SERVER:
        if _resolver is None:
            return []
        try:
            return sorted({str(answer) for answer in _resolver.resolve(host, "A")})
        except _DNS_ERRORS:
            return []
    panel_resolver = _panel_resolver(host)
    if panel_resolver is not None:
        try:
            return sorted({str(answer) for answer in panel_resolver.resolve(host, "A")})
        except _DNS_ERRORS:
            return []
    try:
        return sorted({info[4][0] for info in
                       socket.getaddrinfo(host, 0, socket.AF_INET, socket.SOCK_STREAM)})
    except socket.gaierror:
        return []


# A negative answer requires both independent resolvers to return NXDOMAIN,
# SOA-backed NODATA, or only non-public IPv4 addresses. Network failures and
# disagreements remain inconclusive.
_dns_negative_cache = {}
_dns_negative_lock = threading.Lock()

def _public_dns_negative(host: str) -> bool:
    now = time.monotonic()
    with _dns_negative_lock:
        cached = _dns_negative_cache.get(host)
        if cached and cached[0] > now:
            return cached[1]
    q = urllib.parse.quote(host, safe="")
    urls = ("https://cloudflare-dns.com/dns-query?name=" + q + "&type=A",
            "https://dns.google/resolve?name=" + q + "&type=A")
    negative = True
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        for url in urls:
            request = urllib.request.Request(url, headers={"Accept": "application/dns-json"})
            with opener.open(request, timeout=5) as response:
                data = json.loads(response.read(65536))
            status = data.get("Status")
            answers = data.get("Answer", [])
            soa = any(r.get("type") == 6 for r in data.get("Authority", []))
            # Accept SOA-backed NODATA, or A answers that are exclusively
            # non-public (for example an authoritative 127.0.0.1 sinkhole).
            # Invalid data and any public A remain inconclusive, never negative.
            a_records = [r for r in answers if r.get('type') == 1]
            other_records = any(r.get('type') not in (1, 5) for r in answers)
            try:
                public_or_invalid = any(ipaddress.IPv4Address(r.get('data', '')).is_global for r in a_records)
            except (ValueError, TypeError):
                public_or_invalid = True
            if (status not in (0, 3) or other_records or public_or_invalid
                    or (status == 0 and not a_records and not soa)):
                negative = False
                break
    except (OSError, ValueError, KeyError, TypeError):
        negative = False
    with _dns_negative_lock:
        if len(_dns_negative_cache) >= 512:
            _dns_negative_cache.clear()
        _dns_negative_cache[host] = (now + (300 if negative else 30), negative)
    return negative


def probe_smtp(host: str, timeout: float = TIMEOUT) -> dict:
    """Check the SMTP greeting; failure alone does not establish DPI or IP blocking."""
    started = time.monotonic()
    ip = None
    try:
        ip = _resolve_ipv4(host)
        if not ip or ipaddress.ip_address(ip).is_unspecified or ipaddress.ip_address(ip).is_loopback:
            raise OSError('DNS не вернул публичный адрес')
        with socket.create_connection((ip, 25), timeout) as connection:
            connection.settimeout(timeout)
            greeting = connection.recv(512)
        if greeting.startswith(b'220'):
            return {'state': 'ok', 'category': 'ok', 'code': 220, 'protocol': 'smtp', 'ip': ip,
                    'ms': int((time.monotonic() - started) * 1000), 'cert': None,
                    'detail': 'SMTP: сервер ответил на порту 25; доставка почты не проверена'}
        raise OSError('нет приветствия SMTP 220')
    except (OSError, ValueError) as exc:
        return {**_empty('smtp_unverified', ip=ip), 'category': 'nonblock', 'protocol': 'smtp',
                'detail': 'SMTP: ответ на порту 25 не подтверждён; причина не установлена: ' + str(exc)[:100]}


def probe(host: str, port: int = 443, timeout: float = TIMEOUT, allow_subdomain_fallback: bool = True) -> dict:
    """Один прогон DNS → TCP → TLS → HTTP с разбором причины. Не бросает исключений.

    Для «суффиксных» доменов (нет A-записи / нет TLS на самом домене, но поддомены
    рабочие) автоматически перепробует известные поддомены и вернёт результат первого
    ответившего — с пометкой via_subdomain. Так панель показывает зелёный там, где
    раньше горел серый «нет A-записи».
    """
    if host.lower().rstrip('.') == 'mx101.telegram.org' and port == 443:
        return probe_smtp(host, timeout)
    result = _probe_raw(host, port, timeout)

    # A DNS proxy may synthesize an address (or a 0.0.0.0 stub) for a name which
    # does not exist. Neither outcome is evidence of DPI. Never treat it as a
    # successful host probe or silently substitute a different name.
    check_negative = (result.get('state') in ('dns_blocked', 'tls_timeout')
                      or (result.get('state') in ('tls_eof', 'http_timeout')
                          and str(result.get('ip') or '').startswith('206.253.')))
    if check_negative and _public_dns_negative(host):
        result["state"] = "dns_no_public_a"
        result["detail"] = ("Cloudflare и Google не подтвердили публичный IPv4-адрес; "
                            "текущий DNS вернул заглушку или нерелевантный адрес")

    # Fallback на поддомен: только для «нейтральных» состояний (dns_fail/tls_eof),
    # которые означают «сам домен не отвечает, но это не блокировка». Для tls_rst/
    # tcp_timeout fallback НЕ делаем — там блокировка, её надо лечить стратегией.
    if allow_subdomain_fallback and result.get("state") in ("dns_fail", "tls_eof"):
        for sub in SUBDOMAIN_FALLBACK.get(host, []):
            # A sibling or unrelated domain cannot establish that this name or
            # wildcard is reachable; report the original failure instead.
            if not sub.lower().endswith('.' + host.lower().rstrip('.')):
                continue
            sub_res = _probe_raw(sub, port, timeout)
            if sub_res.get("state") == "ok" and sub_res.get("code") is not None:
                sub_res["via_subdomain"] = sub
                sub_res["hint_parent"] = host
                return classify(sub_res, sub)

    return classify(result, host)



def _probe_raw(host: str, port: int = 443, timeout: float = TIMEOUT,
               ip_override: str | None = None, http_host: str | None = None) -> dict:
    started = time.monotonic()

    if ip_override:
        ip = ip_override
    else:
        ip = _resolve_ipv4(host)
        if not ip:
            return _empty("dns_fail")
    if ip in ("0.0.0.0", "127.0.0.1", "::"):
        return _empty("dns_blocked", ip=ip)

    sock = None
    try:
        try:
            sock = socket.create_connection((ip, port), timeout)
        except socket.timeout:
            return _empty("tcp_timeout", ip=ip)
        except ConnectionResetError:
            return _empty("tcp_rst", ip=ip)
        except OSError:
            return _empty("tcp_fail", ip=ip)

        ctx = ssl.create_default_context()
        # Сертификат намеренно не проверяем: задача — узнать, доходит ли трафик,
        # а не доверять ли ему. Чужой сертификат на хосте — отдельная находка,
        # его subject возвращается в поле cert.
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(["http/1.1"])

        try:
            tls = ctx.wrap_socket(sock, server_hostname=host)
        except socket.timeout:
            return _empty("tls_timeout", ip=ip)
        except ConnectionResetError:
            return _empty("tls_rst", ip=ip)
        except ssl.SSLEOFError as exc:
            # Сервер закрыл соединение посреди handshake. На практике это почти всегда
            # apex-домен CDN без TLS-сервиса (cdninstagram.com, twimg.com, t-ru.org):
            # тот же IP с SNI рабочего поддомена отвечает нормально. Настоящая блокировка
            # выглядит иначе — RST или таймаут.
            return _empty("tls_eof", ip=ip, detail=str(exc)[:120])
        except ssl.SSLError as exc:
            return _empty("tls_error", ip=ip, detail=str(exc)[:120])
        except OSError:
            return _empty("tls_fail", ip=ip)

        sock = tls
        cert_cn = _cert_name(tls)

        request = (
            f"GET / HTTP/1.1\r\nHost: {http_host or host}\r\n"
            "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\n"
            "Accept: */*\r\nConnection: close\r\n\r\n"
        ).encode()

        try:
            tls.sendall(request)
            tls.settimeout(timeout)
            head = tls.recv(256)
        except socket.timeout:
            return _empty("http_timeout", ip=ip, cert=cert_cn)
        except ConnectionResetError:
            return _empty("http_rst", ip=ip, cert=cert_cn)
        except OSError:
            return _empty("http_fail", ip=ip, cert=cert_cn)

        if not head:
            return _empty("http_empty", ip=ip, cert=cert_cn)

        code = None
        first = head.split(b"\r\n", 1)[0].decode("latin-1", "replace")
        parts = first.split()
        if len(parts) >= 2 and parts[1].isdigit():
            code = int(parts[1])

        ms = int((time.monotonic() - started) * 1000)
        return {"state": "ok", "code": code, "ip": ip, "ms": ms, "cert": cert_cn}
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _cert_name(tls: ssl.SSLSocket) -> str | None:
    """CN владельца сертификата. Без верификации getpeercert() пуст, поэтому разбираем DER.

    В сертификате commonName встречается дважды: сначала у издателя, потом у владельца.
    Нужен второй — именно он показывает, что хост отдаёт чужой сертификат.
    """
    try:
        der = tls.getpeercert(binary_form=True)
    except (ValueError, OSError):
        return None
    if not der:
        return None
    try:
        import re

        text = der.decode("latin-1")
        found = re.findall(r"\x55\x04\x03.(.)([\x20-\x7e]{2,80})", text)
        if not found:
            return None
        chosen = found[1] if len(found) > 1 else found[0]
        return chosen[1][: ord(chosen[0])]
    except (ValueError, IndexError):
        return None


# Категории для окраски: блокировка это или нет. Красным помечаем ТОЛЬКО то,
# что действительно похоже на подавление трафика, иначе таблица горит без причины.
#
#   blocked  — трафик подавляют (лечится подбором стратегии или проксированием)
#   nonblock — хост недоступен по своей причине: нет записи, нет TLS-сервиса, сервер молчит
#   ok/warn  — сервер ответил
CATEGORY = {
    "ok": "ok",
    "dns_blocked": "blocked",
    "dns_fail": "nonblock",
    "dns_no_public_a": "nonblock",
    "tcp_rst": "blocked",
    "tcp_timeout": "blocked",
    "tcp_fail": "nonblock",
    "tls_rst": "blocked",
    "tls_timeout": "blocked",
    "tls_eof": "nonblock",
    "tls_error": "nonblock",
    "tls_fail": "nonblock",
    "http_rst": "blocked",
    "http_timeout": "blocked",
    "http_empty": "nonblock",
    "http_fail": "nonblock",
}


def classify(result: dict, host: str) -> dict:
    """Уточняет категорию дополнительными пробами там, где по одному симптому не решить.

    Два неоднозначных случая:

    1. Молчание/RST на 443. Если при этом порт 80 у того же адреса отвечает — адрес
       доступен, значит дело не в блокировке, а в отсутствии HTTPS на этом хосте.
       Если молчат оба порта — это подавление по IP.

    2. Обрыв TLS. RST (`ConnectionResetError`) характерен для DPI; вежливое закрытие
       по FIN (`SSLEOFError`) — почерк сервера, который не знает такого имени.
       Различие уже сделано в probe(), здесь оно только используется.
    """
    state = result.get("state", "")
    category = CATEGORY.get(state, "nonblock")

    if state == "ok":
        code = result.get("code") or 0
        result["category"] = "ok" if code < 400 else "warn"
        return result

    if state in ("tcp_timeout", "tcp_rst") and result.get("ip"):
        # У крупных CDN за одним именем несколько адресов, и подавлен может быть не весь
        # набор, а часть. Именно так выглядит «то работает, то нет»: резолвер отдаёт
        # адреса по кругу, и раз в несколько попыток клиент попадает на мёртвый. Браузер
        # при этом обычно перебирает остальные и всё-таки соединяется, поэтому называть
        # это блокировкой хоста нельзя — но и молчать нельзя.
        alive, dead = _survey_addresses(host, result["ip"])
        if alive:
            result["category"] = "warn"
            result["detail"] = (f"подавлено {dead} из {alive + dead} адресов — "
                                f"клиент попадает на мёртвый примерно раз из {alive + dead}")
            return result
        if _port_open(result["ip"], 80):
            category = "nonblock"
            result["detail"] = "порт 80 отвечает, 443 закрыт — на хосте нет HTTPS"
        else:
            result["detail"] = "оба порта молчат — подавление по IP"

    entry = load_unreachable().get(host)
    if entry and category == "blocked":
        # Confirmed unreachable for this stack: keep diagnostics visible, but count separately
        # so the health score reflects only what DPI bypass + Smart DNS can actually serve.
        result["category"] = "nonblock"
        reason = entry.get("reason") if isinstance(entry, dict) else str(entry)
        result["detail"] = reason or "недоступен для этого канала"
        return result

    result["category"] = category
    return result


def _survey_addresses(host: str, failed_ip: str, limit: int = 6) -> tuple[int, int]:
    """Сколько адресов хоста принимают соединение на 443, а сколько молчат.

    Проверяем только установку TCP: этого достаточно, чтобы отличить «подавлен весь
    хост» от «подавлена часть адресов», а полный хендшейк на каждый адрес стоил бы
    слишком дорого.
    """
    try:
        ips = _resolve_ipv4_all(host)
    except OSError:
        return 0, 1
    if not ips:
        return 0, 1
    alive = dead = 0
    for ip in ips[:limit]:
        if ip == failed_ip:
            dead += 1
            continue
        if _port_open(ip, 443, timeout=3.0):
            alive += 1
        else:
            dead += 1
    return alive, dead


def _port_open(ip: str, port: int, timeout: float = 4.0) -> bool:
    try:
        with socket.create_connection((ip, port), timeout):
            return True
    except OSError:
        return False


def probe_ok(result: dict) -> bool:
    """Считаем хост рабочим при любом осмысленном HTTP-ответе, включая 3xx/4xx.

    403 от Cloudflare или 404 — это ответ сервера, значит канал до него живой,
    а именно это и проверяет подбор стратегии.
    """
    return result.get("state") == "ok" and result.get("code") is not None


BLOCK_HINTS = {
    'tracker_unknown': 'HTTP-трекер: проверка не дала результата',
    'smtp_unverified': 'SMTP: ответ на порту 25 не подтверждён',
    "dns_blocked": "DNS отдаёт заглушку",
    "dns_fail": "нет данных — нет A-записи и известных поддоменов",
    "dns_no_public_a": "публичный IPv4 не подтверждён независимыми DNS",
    "tcp_rst": "RST на TCP — похоже на блокировку по IP",
    "tcp_timeout": "молчание на SYN — блокировка по IP",
    "tcp_fail": "TCP не устанавливается",
    "tls_rst": "RST на ClientHello — DPI по SNI",
    "tls_timeout": "тайм-аут TLS после ClientHello — причина не установлена",
    "tls_eof": "нет TLS-сервиса на домене — проверяем поддомен",
    "tls_error": "ошибка TLS",
    "tls_fail": "TLS не поднялся",
    "http_rst": "RST на HTTP-запросе — DPI по содержимому",
    "http_timeout": "нет ответа на запрос",
    "http_empty": "соединение закрыто без ответа",
    "http_fail": "обрыв на HTTP",
    "ok": "работает",
}
