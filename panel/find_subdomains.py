# -*- coding: utf-8 -*-
"""Поиск живого поддомена для доменов, у которых сам apex не отвечает.

Зачем: у CDN-доменов (ytimg.com, twimg.com, cdninstagram.com) apex часто вообще без
A-записи или без TLS-сервиса. Проверять по нему бессмысленно — он никогда не «позеленеет»,
хотя сервис работает. Панель в таких случаях пробует известный поддомен; этот скрипт
такие поддомены и находит: берёт словарь префиксов, резолвит, и оставляет тот, который
реально отвечает по HTTPS.

    python find_subdomains.py ytimg.com gvt1.com ...
    python find_subdomains.py --all        # все хосты панели без данных
"""
from __future__ import annotations

import socket
import sys
from concurrent.futures import ThreadPoolExecutor

import probe as probe_mod

# Префиксы, которые реально встречаются у CDN и API этих сервисов.
PREFIXES = [
    "www", "cdn", "cdn1", "cdn2", "cdn3", "cdn4", "static", "s", "i", "i1", "i9",
    "img", "images", "media", "api", "app", "web", "edge", "assets", "content",
    "scontent", "video", "files", "dl", "download", "status", "support", "help",
    "blog", "developers", "dev", "docs", "store", "shop", "connect", "graph",
    "redirector", "edgedl", "clients1", "lh3", "abs", "pbs", "ton", "bt", "forum",
]

# Точечные подсказки там, где угадать префиксом нельзя.
KNOWN = {
    "gvt1.com": ["redirector.gvt1.com", "edgedl.me.gvt1.com", "r1---sn-4g5e6nez.gvt1.com"],
    "gvt2.com": ["redirector.gvt2.com", "www.gvt2.com"],
    "ggpht.com": ["yt3.ggpht.com", "yt4.ggpht.com", "lh3.ggpht.com"],
    "ytimg.com": ["i.ytimg.com", "s.ytimg.com", "i9.ytimg.com"],
    "cdn-telegram.org": ["cdn1.cdn-telegram.org", "cdn4.cdn-telegram.org",
                         "cdn5.cdn-telegram.org"],
    "telegram-cdn.org": ["cdn1.telegram-cdn.org", "cdn4.telegram-cdn.org"],
    "fbpigeon.com": ["pigeon.facebook.com"],
    "cdninstagram.com": ["scontent.cdninstagram.com", "static.cdninstagram.com"],
    "facebook.net": ["connect.facebook.net", "staticxx.facebook.net"],
    "oculuscdn.com": ["scontent.oculuscdn.com", "securecdn.oculus.com"],
    "twimg.com": ["abs.twimg.com", "pbs.twimg.com", "ton.twimg.com"],
    "discordapp.net": ["media.discordapp.net", "cdn.discordapp.net", "images-ext-1.discordapp.net"],
    "discord-activities.com": ["discordactivities.com"],
    "discord.co": ["www.discord.co", "canary.discord.co"],
    "metaapps.net": ["www.metaapps.net"],
    "metaverse.com": ["www.metaverse.com"],
    "t-ru.org": ["bt.t-ru.org", "forum.t-ru.org", "static.t-ru.org"],
    "rutracker.cc": ["static.rutracker.cc", "www.rutracker.cc"],
    "instagram.fhel1-1.fna.fbcdn.net": ["scontent.cdninstagram.com"],
    "twitter.map.fastly.net": ["abs.twimg.com"],
    "p.twitter.com": ["t.co"],
    "edge-snap.facebook.com": ["edge-chat.facebook.com"],
}


def resolves(name: str) -> bool:
    try:
        socket.getaddrinfo(name, 443, socket.AF_INET, socket.SOCK_STREAM)
        return True
    except socket.gaierror:
        return False


def candidates(domain: str) -> list[str]:
    seen, out = set(), []
    for name in KNOWN.get(domain, []) + [f"{p}.{domain}" for p in PREFIXES]:
        if name not in seen:
            seen.add(name)
            out.append(name)
    return out


def find(domain: str, limit: int = 3) -> list[tuple[str, str, int | None]]:
    """Возвращает список (поддомен, состояние, код) для тех, что реально отвечают."""
    names = candidates(domain)
    with ThreadPoolExecutor(24) as pool:
        alive = [n for n, ok in zip(names, pool.map(resolves, names)) if ok]
    found = []
    with ThreadPoolExecutor(8) as pool:
        for name, res in zip(alive, pool.map(lambda n: probe_mod._probe_raw(n), alive)):
            if res["state"] == "ok" and res["code"] is not None:
                found.append((name, res["state"], res["code"]))
                if len(found) >= limit:
                    break
    return found


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__)
        return 1
    for domain in argv:
        found = find(domain)
        if found:
            pretty = ", ".join(f"{n} ({c})" for n, _, c in found)
            print(f"{domain}: {pretty}")
        else:
            print(f"{domain}: живых поддоменов не найдено")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
