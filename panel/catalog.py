# -*- coding: utf-8 -*-
"""Curated RKN/TSPU service presets exposed by the local panel.

The catalog is local and deliberately excludes vendor-side Russian IP geo-blocks:
those belong to ``dns_catalog.py``. Existing user lists always win; installing a
preset only adds missing hosts and never removes anything.
"""
from __future__ import annotations


POPULAR_SERVICES: list[dict] = [
    {
        "id": "youtube",
        "name": "YouTube",
        "category": "Видео",
        "description": "Видео, превью, API и CDN Google Video.",
        "quic": True,
        "hosts": [
            "youtube.com", "www.youtube.com", "youtu.be", "googlevideo.com",
            "manifest.googlevideo.com", "redirector.googlevideo.com",
            "youtubei.googleapis.com", "youtube.googleapis.com", "ytimg.com",
            "i.ytimg.com", "yt3.ggpht.com", "ggpht.com", "gvt1.com", "gvt2.com",
        ],
    },
    {
        "id": "discord",
        "name": "Discord",
        "category": "Общение",
        "description": "Клиент, шлюз, медиа, обновления и голосовая инфраструктура.",
        "quic": False,
        "hosts": [
            "discord.com", "discord.gg", "gateway.discord.gg", "cdn.discordapp.com",
            "media.discordapp.net", "discordapp.com", "discordapp.net",
            "discord.media", "updates.discord.com", "status.discord.com",
        ],
    },
    {
        "id": "telegram",
        "name": "Telegram",
        "category": "Общение",
        "description": "Web-клиент, API, медиа и короткие ссылки Telegram.",
        "quic": False,
        "hosts": [
            "telegram.org", "web.telegram.org", "t.me", "telegram.me",
            "telegram.dog", "telegra.ph", "telesco.pe", "cdn-telegram.org",
            "api.telegram.org",
        ],
    },
    {
        "id": "meta",
        "name": "Meta",
        "category": "Соцсети",
        "description": "Instagram, Facebook, Threads и их CDN.",
        "quic": False,
        "hosts": [
            "instagram.com", "www.instagram.com", "cdninstagram.com",
            "facebook.com", "www.facebook.com", "fbcdn.net", "fbsbx.com",
            "messenger.com", "threads.net", "www.threads.net",
        ],
    },
    {
        "id": "twitter",
        "name": "X / Twitter",
        "category": "Соцсети",
        "description": "Лента, API, изображения и видео X.",
        "quic": False,
        "hosts": [
            "x.com", "twitter.com", "api.x.com", "api.twitter.com",
            "t.co", "twimg.com", "pbs.twimg.com", "video.twimg.com",
        ],
    },
    {
        "id": "signal",
        "name": "Signal",
        "category": "Общение",
        "description": "Мессенджер, обновления, вложения и служебные API Signal.",
        "quic": False,
        "hosts": [
            "signal.org", "www.signal.org", "chat.signal.org",
            "storage.signal.org", "updates.signal.org", "signal.art",
        ],
    },
    {
        "id": "viber",
        "name": "Viber",
        "category": "Общение",
        "description": "Мессенджер, медиа, загрузки и служебные узлы Viber.",
        "quic": False,
        "hosts": [
            "viber.com", "www.viber.com", "account.viber.com",
            "vb.me", "viber.co.jp", "viber.it", "vibercdn.com",
        ],
    },
    {
        "id": "linkedin",
        "name": "LinkedIn",
        "category": "Соцсети",
        "description": "Сайт, авторизация, API и статические ресурсы LinkedIn.",
        "quic": False,
        "hosts": [
            "linkedin.com", "www.linkedin.com", "api.linkedin.com",
            "licdn.com", "static.licdn.com", "media.licdn.com",
        ],
    },
    {
        "id": "whatsapp",
        "name": "WhatsApp",
        "category": "Общение",
        "description": "Web-клиент, API, медиа и служебные узлы WhatsApp.",
        "quic": False,
        "hosts": [
            "whatsapp.com", "www.whatsapp.com", "web.whatsapp.com",
            "api.whatsapp.com", "whatsapp.net", "static.whatsapp.net",
            "mmg.whatsapp.net", "dit.whatsapp.net",
        ],
    },
    {
        "id": "snapchat",
        "name": "Snapchat",
        "category": "Общение",
        "description": "Аккаунты, web-клиент, API и CDN Snapchat.",
        "quic": False,
        "hosts": [
            "snapchat.com", "www.snapchat.com", "accounts.snapchat.com",
            "app.snapchat.com", "feelinsonice.appspot.com", "sc-cdn.net",
            "snapkit.com",
        ],
    },
    {
        "id": "matrix",
        "name": "Matrix / Element",
        "category": "Общение",
        "description": "Открытая сеть Matrix, Element Web и служебные API.",
        "quic": False,
        "hosts": [
            "matrix.org", "element.io", "app.element.io", "vector.im",
            "matrix-client.matrix.org",
        ],
    },
    {
        "id": "twitch",
        "name": "Twitch",
        "category": "Видео",
        "description": "Стримы, плеер, GraphQL API, изображения и видеосегменты.",
        "quic": True,
        "hosts": [
            "twitch.tv", "www.twitch.tv", "player.twitch.tv", "gql.twitch.tv",
            "usher.ttvnw.net", "ttvnw.net", "jtvnw.net", "twitchcdn.net",
            "ext-twitch.tv", "static-cdn.jtvnw.net",
        ],
    },
    {
        "id": "soundcloud",
        "name": "SoundCloud",
        "category": "Музыка",
        "description": "Сайт, API, авторизация, обложки и аудиопотоки SoundCloud.",
        "quic": False,
        "hosts": [
            "soundcloud.com", "api.soundcloud.com", "api-v2.soundcloud.com",
            "sndcdn.com", "cf-media.sndcdn.com", "secure.soundcloud.com",
        ],
    },
    {
        "id": "roblox",
        "name": "Roblox",
        "category": "Игры",
        "description": "Клиент, авторизация, API, игровые ресурсы и обновления Roblox.",
        "quic": False,
        "hosts": [
            "roblox.com", "www.roblox.com", "api.roblox.com", "auth.roblox.com",
            "setup.rbxcdn.com", "rbxcdn.com", "roblox-api.arkoselabs.com",
            "apis.roblox.com", "games.roblox.com",
        ],
    },
    {
        "id": "steam",
        "name": "Steam Community",
        "category": "Игры",
        "description": "Сообщество, магазин, изображения, контент и обновления Steam.",
        "quic": False,
        "hosts": [
            "steamcommunity.com", "store.steampowered.com", "steampowered.com",
            "steamstatic.com", "steamusercontent.com", "steamcontent.com",
            "steamserver.net", "steam-chat.com",
        ],
    },
    {
        "id": "riot",
        "name": "Riot Games",
        "category": "Игры",
        "description": "Riot Client, Valorant, League of Legends и игровые CDN.",
        "quic": False,
        "hosts": [
            "riotgames.com", "auth.riotgames.com", "pvp.net", "playvalorant.com",
            "riotcdn.net", "riotcdn.com", "leagueoflegends.com",
        ],
    },
    {
        "id": "epic",
        "name": "Epic Games",
        "category": "Игры",
        "description": "Магазин, авторизация, лаунчер и CDN Epic Games.",
        "quic": False,
        "hosts": [
            "epicgames.com", "store.epicgames.com", "accounts.epicgames.com",
            "epicgamescdn.com", "unrealengine.com", "ol.epicgames.com",
        ],
    },
    {
        "id": "rutracker",
        "name": "RuTracker",
        "category": "Файлы",
        "description": "Основные зеркала, статика и короткие домены RuTracker.",
        "quic": False,
        "hosts": [
            "rutracker.org", "rutracker.net", "rutracker.cc",
            "static.rutracker.cc", "t-ru.org", "rutrk.org",
        ],
    },
    {
        "id": "rutor",
        "name": "RuTor",
        "category": "Файлы",
        "description": "Основные домены и актуальные зеркала RuTor.",
        "quic": False,
        "hosts": ["rutor.info", "rutor.is", "rutor.lib"],
    },
    {
        "id": "nnmclub",
        "name": "NNM-Club",
        "category": "Файлы",
        "description": "Форум, зеркала и статические ресурсы NNM-Club.",
        "quic": False,
        "hosts": ["nnmclub.to", "nnm-club.me", "nnmstatic.win"],
    },
    {
        "id": "libraries",
        "name": "Flibusta / Z-Library",
        "category": "Книги",
        "description": "Электронные библиотеки, зеркала и страницы авторизации.",
        "quic": False,
        "hosts": [
            "flibusta.is", "flibusta.site", "z-lib.gs", "z-lib.id", "z-lib.io",
            "z-library.sk", "zlibrary.to", "singlelogin.re", "singlelogin.se",
        ],
    },
    {
        "id": "hdrezka",
        "name": "HDRezka / Lordfilm",
        "category": "Видео",
        "description": "Популярные онлайн-кинотеатры, зеркала и видеодомены.",
        "quic": False,
        "hosts": [
            "hdrezka.ag", "hdrezka.me", "hdrezka.website", "rezka.ag",
            "lordfilm.llc", "lordfilms.day", "bigvideo.net", "doppiocdn.live",
            "doppiocdn.media",
        ],
    },
    {
        "id": "anime",
        "name": "Anime-сервисы",
        "category": "Видео",
        "description": "AnimeGo, Jut.su, MyAnimeList и близкие видеокаталоги.",
        "quic": False,
        "hosts": [
            "animego.org", "animego.online", "jut.su", "myanimelist.net",
            "animejoy.ru", "doramy.club", "shikimori.one",
        ],
    },
    {
        "id": "fourpda",
        "name": "4PDA",
        "category": "Технологии",
        "description": "Форум, статьи и зеркала 4PDA.",
        "quic": False,
        "hosts": ["4pda.to", "4pda.ws", "4pda.ru"],
    },
    {
        "id": "medium",
        "name": "Medium",
        "category": "Публикации",
        "description": "Публикации, изображения и статические ресурсы Medium.",
        "quic": False,
        "hosts": ["medium.com", "miro.medium.com", "cdn-images-1.medium.com"],
    },
    {
        "id": "patreon",
        "name": "Patreon",
        "category": "Публикации",
        "description": "Страницы авторов, API и пользовательский контент Patreon.",
        "quic": False,
        "hosts": [
            "patreon.com", "www.patreon.com", "api.patreon.com",
            "patreonusercontent.com", "c10.patreonusercontent.com",
        ],
    },
    {
        "id": "archive",
        "name": "Internet Archive",
        "category": "Архивы",
        "description": "Archive.org, Wayback Machine и выдача архивных файлов.",
        "quic": False,
        "hosts": [
            "archive.org", "www.archive.org", "web.archive.org",
            "archive-it.org", "ia801500.us.archive.org",
        ],
    },
    {
        "id": "bbc",
        "name": "BBC",
        "category": "Новости",
        "description": "BBC News, русский раздел, статика и медиаресурсы.",
        "quic": False,
        "hosts": ["bbc.com", "www.bbc.com", "bbc.co.uk", "bbci.co.uk", "bbc.in"],
    },
    {
        "id": "dw",
        "name": "Deutsche Welle",
        "category": "Новости",
        "description": "Сайт DW, русская редакция, видео и статические ресурсы.",
        "quic": False,
        "hosts": ["dw.com", "www.dw.com", "static.dw.com", "dwcdn.net"],
    },
    {
        "id": "rferl",
        "name": "Радио Свобода / Настоящее Время",
        "category": "Новости",
        "description": "RFE/RL, Радио Свобода, Current Time и медиадомены.",
        "quic": False,
        "hosts": [
            "rferl.org", "svoboda.org", "currenttime.tv", "polygraph.info",
            "gdb.rferl.org",
        ],
    },
    {
        "id": "meduza",
        "name": "Meduza",
        "category": "Новости",
        "description": "Сайт, API, изображения и короткие ссылки Meduza.",
        "quic": False,
        "hosts": ["meduza.io", "mdza.io", "meduza.global.ssl.fastly.net"],
    },
    {
        "id": "moscowtimes",
        "name": "The Moscow Times",
        "category": "Новости",
        "description": "Русская и английская версии The Moscow Times.",
        "quic": False,
        "hosts": ["themoscowtimes.com", "www.themoscowtimes.com", "moscowtimes.ru"],
    },
    {
        "id": "mediazona",
        "name": "Медиазона",
        "category": "Новости",
        "description": "Основной сайт, международное зеркало и медиаресурсы Медиазоны.",
        "quic": False,
        "hosts": ["zona.media", "mediazona.ca", "static.zona.media"],
    },
    {
        "id": "novayagazeta",
        "name": "Новая газета Европа",
        "category": "Новости",
        "description": "Сайт издания, статьи и статические ресурсы.",
        "quic": False,
        "hosts": ["novayagazeta.eu", "novaya.media", "novayagazeta.ru"],
    },
    {
        "id": "investigations",
        "name": "Расследовательские медиа",
        "category": "Новости",
        "description": "The Insider, Bellingcat, Важные истории, DOXA и Холод.",
        "quic": False,
        "hosts": [
            "theins.ru", "bellingcat.com", "istories.media", "doxa.team",
            "holod.media", "republic.ru", "proekt.media",
        ],
    },
    {
        "id": "quora",
        "name": "Quora",
        "category": "Публикации",
        "description": "Сайт вопросов и ответов, изображения и CDN Quora.",
        "quic": False,
        "hosts": ["quora.com", "www.quora.com", "quoracdn.net"],
    },
    {
        "id": "rumble",
        "name": "Rumble",
        "category": "Видео",
        "description": "Видеохостинг, плеер и CDN Rumble.",
        "quic": False,
        "hosts": ["rumble.com", "rumble.cloud", "rumblevideo.com"],
    },
    {
        "id": "pixiv",
        "name": "Pixiv",
        "category": "Творчество",
        "description": "Галереи, API и изображения Pixiv.",
        "quic": False,
        "hosts": ["pixiv.net", "www.pixiv.net", "pximg.net", "i.pximg.net"],
    },
    {
        "id": "deviantart",
        "name": "DeviantArt",
        "category": "Творчество",
        "description": "Галереи DeviantArt, изображения и CDN Wix.",
        "quic": False,
        "hosts": ["deviantart.com", "www.deviantart.com", "deviantart.net", "wixmp.com"],
    },
    {
        "id": "mega",
        "name": "MEGA",
        "category": "Файлы",
        "description": "Облачное хранилище, web-клиент и файловые узлы MEGA.",
        "quic": False,
        "hosts": ["mega.nz", "mega.co.nz", "mega.io", "mega-cdn.com"],
    },
    {
        "id": "ao3_wattpad",
        "name": "AO3 / Wattpad",
        "category": "Книги",
        "description": "Литературные платформы Archive of Our Own и Wattpad.",
        "quic": False,
        "hosts": [
            "archiveofourown.org", "download.archiveofourown.org",
            "wattpad.com", "www.wattpad.com",
        ],
    },
]


import json
import os
import hashlib

_snapshot = os.path.join(os.path.dirname(__file__), 'data', 'iplist_catalog.json')
_original = list(POPULAR_SERVICES)
_by_original = {entry['id']: entry for entry in _original}
_aliases = {'youtube.com': 'youtube', 'discord.com': 'discord', 'discord.gg': 'discord',
            'discord.media': 'discord', 'telegram.org': 'telegram', 'instagram.com': 'meta',
            'facebook.com': 'meta', 'messenger.com': 'meta', 'x.com': 'twitter',
            'twitter.com': 'twitter', 'rutracker.org': 'rutracker'}
for entry in _original:
    for host in entry['hosts']:
        if not host.startswith('www.'):
            _aliases.setdefault(host, entry['id'])

def load_iplist_catalog():
    with open(_snapshot, encoding='utf-8') as f:
        rows = json.load(f)
    used = set()
    entries = []
    for row in rows:
        site = row['site']
        target = _aliases.get(site)
        if target and target not in used:
            ident = target
            used.add(target)
        else:
            ident = 'iplist-' + hashlib.sha256((row['group'] + '\0' + site).encode()).hexdigest()[:16]
        base = _by_original.get(target, {})
        entries.append({**base, 'id': ident, 'target_service': target or ident,
                        'name': base.get('name', site) if ident == target else site,
                        'category': row['group'], 'iplist_site': site,
                        'description': base.get('description', 'Список доменов iplist.opencck.org'),
                        'hosts': list(dict.fromkeys(base.get('hosts', []) + row['domains'])) if ident == target else row['domains'],
                        'quic': base.get('quic', False)})
    return entries + [e for e in _original if e['id'] not in used]

try:
    POPULAR_SERVICES = load_iplist_catalog()
except (OSError, ValueError, KeyError):
    POPULAR_SERVICES = _original
BY_ID = {entry["id"]: entry for entry in POPULAR_SERVICES}


def public_catalog(store: dict) -> list[dict]:
    """Return install state without exposing or mutating the store."""
    from host_exclusions import auto_excluded
    services = store.get("services", {})
    hosts = store.get("hosts", {})
    result = []
    for entry in POPULAR_SERVICES:
        entry = {**entry, "hosts": [host for host in dict.fromkeys(entry["hosts"] + store.get("catalog_updates", {}).get(entry["id"], [])) if not auto_excluded(host)]}
        target = entry.get('target_service', entry['id'])
        installed_hosts = sum(
            1 for host in entry["hosts"]
            if host in hosts and hosts[host].get("service") == target
        )
        result.append({
            **entry,
            "blocking": entry.get("blocking", "РКН / ТСПУ"),
            "installed": target in services,
            "installed_hosts": installed_hosts,
            "host_count": len(entry["hosts"]),
        })
    return result
