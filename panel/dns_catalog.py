# -*- coding: utf-8 -*-
"""Domain groups for vendor-side geo restrictions.

These groups belong to DNS routing, not to zapret2 hostlists. A root domain rule in
SmartDNS also covers its subdomains, while explicit FQDNs document important entry
points and make the panel searchable.
"""
from __future__ import annotations


GEO_SERVICES: list[dict] = [
    {
        "id": "openai",
        "name": "OpenAI / ChatGPT",
        "category": "AI",
        "description": "ChatGPT, API, авторизация, статика и пользовательские файлы.",
        "domains": [
            "chatgpt.com", "openai.com", "api.openai.com", "auth.openai.com",
            "platform.openai.com", "oaistatic.com", "oaiusercontent.com",
            "chat.openai.com", "cdn.openai.com",
        ],
    },
    {
        "id": "anthropic",
        "name": "Anthropic / Claude",
        "category": "AI",
        "description": "Claude, API Anthropic, консоль и пользовательский контент.",
        "domains": [
            "claude.ai", "anthropic.com", "api.anthropic.com",
            "console.anthropic.com", "claudeusercontent.com",
        ],
    },
    {
        "id": "google_ai",
        "name": "Google AI / Gemini",
        "category": "AI",
        "description": "Gemini, AI Studio и Generative Language API.",
        "domains": [
            "gemini.google.com", "aistudio.google.com", "ai.google.dev",
            "generativelanguage.googleapis.com", "proactivebackend-pa.googleapis.com",
            "bard.google.com", "makersuite.google.com",
        ],
    },
    {
        "id": "microsoft",
        "name": "Microsoft Cloud",
        "category": "Корпоративные",
        "description": "Microsoft 365, Azure, вход в учётную запись и облачные CDN.",
        "domains": [
            "microsoft.com", "microsoftonline.com", "microsoftonline-p.com",
            "office.com", "office.net", "live.com", "login.live.com",
            "azure.com", "azure.net", "azureedge.net", "windows.net",
            "msauth.net", "msftauth.net", "msocdn.com", "visualstudio.com",
        ],
    },
    {
        "id": "cisco",
        "name": "Cisco",
        "category": "Сети и безопасность",
        "description": "Cisco, Webex, Meraki, Duo и Umbrella.",
        "domains": [
            "cisco.com", "cisco.io", "cisco.net", "webex.com",
            "webexcontent.com", "wbx2.com", "meraki.com", "meraki.net",
            "duo.com", "duosecurity.com", "umbrella.com", "opendns.com",
        ],
    },
    {
        "id": "fortinet",
        "name": "Fortinet",
        "category": "Сети и безопасность",
        "description": "Порталы Fortinet, FortiGuard, FortiCloud и обновления.",
        "domains": [
            "fortinet.com", "fortinet.net", "fortiguard.com", "fortiguard.net",
            "forticloud.com", "forticloud.net", "forticare.com",
            "fortinetweb.s3.amazonaws.com",
        ],
    },
    {
        "id": "oracle",
        "name": "Oracle",
        "category": "Корпоративные",
        "description": "Oracle Cloud, поддержка, Java и загрузки VirtualBox.",
        "domains": [
            "oracle.com", "oraclecloud.com", "oraclecloud.net", "oraclecdn.com",
            "java.com", "java.net", "virtualbox.org", "sun.com",
        ],
    },
    {
        "id": "adobe",
        "name": "Adobe",
        "category": "Творческие инструменты",
        "description": "Creative Cloud, авторизация, лицензирование и CDN Adobe.",
        "domains": [
            "adobe.com", "adobelogin.com", "adobe.io", "adobecc.com",
            "adobesc.com", "adobe.net", "behance.net", "typekit.net",
            "adobedtm.com", "adobecqms.net",
        ],
    },
    {
        "id": "atlassian",
        "name": "Atlassian",
        "category": "Разработка",
        "description": "Jira, Confluence, Atlassian Cloud и Bitbucket.",
        "domains": [
            "atlassian.com", "atlassian.net", "jira.com", "bitbucket.org",
            "bitbucket.io", "statuspage.io", "trello.com", "trellocdn.com",
        ],
    },
    {
        "id": "docker",
        "name": "Docker",
        "category": "Разработка",
        "description": "Docker Hub, реестр образов, авторизация и CDN.",
        "domains": [
            "docker.com", "docker.io", "hub.docker.com", "registry-1.docker.io",
            "auth.docker.io", "dockerusercontent.com", "dockerstatic.com",
            "production.cloudflare.docker.com",
        ],
    },
    {
        "id": "jetbrains",
        "name": "JetBrains",
        "category": "Разработка",
        "description": "Аккаунт, лицензирование, Marketplace и загрузки IDE.",
        "domains": [
            "jetbrains.com", "jetbrains.net", "account.jetbrains.com",
            "plugins.jetbrains.com", "download.jetbrains.com",
            "download-cdn.jetbrains.com",
        ],
    },
    {
        "id": "nvidia",
        "name": "NVIDIA",
        "category": "Разработка",
        "description": "Developer, NGC, лицензирование и загрузки NVIDIA.",
        "domains": [
            "nvidia.com", "nvidia.ru", "developer.nvidia.com", "ngc.nvidia.com",
            "nvcr.io", "nvidiausercontent.com", "geforce.com", "geforcenow.com",
            "gfn.am", "install.launcher.omniverse.nvidia.com",
        ],
    },
    {
        "id": "xai",
        "name": "xAI / Grok",
        "category": "AI",
        "description": "Grok, API xAI, авторизация и пользовательский контент.",
        "domains": [
            "x.ai", "grok.com", "grok.x.com", "api.x.ai", "console.x.ai",
        ],
    },
    {
        "id": "notion",
        "name": "Notion",
        "category": "Работа",
        "description": "Notion, опубликованные страницы, статика и файловые вложения.",
        "domains": [
            "notion.so", "notion.com", "notion.new", "notion.site",
            "notion-static.com", "notionusercontent.com",
        ],
    },
    {
        "id": "hashicorp",
        "name": "HashiCorp",
        "category": "Разработка",
        "description": "Terraform, Vagrant Cloud, Vault и реестры HashiCorp.",
        "domains": [
            "hashicorp.com", "terraform.io", "registry.terraform.io",
            "vagrantcloud.com", "releases.hashicorp.com",
        ],
    },
    {
        "id": "salesforce",
        "name": "Salesforce",
        "category": "Корпоративные",
        "description": "Salesforce Cloud, Trailhead, вход и пользовательские сайты.",
        "domains": [
            "salesforce.com", "force.com", "force-user-content.com",
            "salesforce-experience.com", "salesforce-sites.com", "site.com",
            "trailblazer.me", "trailhead.com",
        ],
    },
    {
        "id": "vmware_broadcom",
        "name": "VMware / Broadcom",
        "category": "Корпоративные",
        "description": "VMware, Broadcom Support, Tanzu, Bitnami и загрузки Omnissa.",
        "domains": [
            "vmware.com", "broadcom.com", "broadcom.net", "bitnami.com",
            "tanzu.vmware.com", "omnissa.com", "download3.omnissa.com",
        ],
    },
    {
        "id": "ibm_redhat",
        "name": "IBM / Red Hat",
        "category": "Корпоративные",
        "description": "IBM Cloud, Red Hat, контейнерные реестры и документация.",
        "domains": [
            "ibm.com", "ibmcloud.com", "cloud.ibm.com", "redhat.com",
            "access.redhat.com", "quay.io", "registry.redhat.io",
        ],
    },
    {
        "id": "autodesk",
        "name": "Autodesk",
        "category": "Творческие инструменты",
        "description": "Autodesk Account, лицензирование, Fusion и загрузки продуктов.",
        "domains": [
            "autodesk.com", "autodesk.net", "autodesk360.com",
            "accounts.autodesk.com", "manage.autodesk.com", "fusion360.com",
        ],
    },
    {
        "id": "netflix",
        "name": "Netflix",
        "category": "Видео",
        "description": "Каталог, авторизация, изображения и видеопотоки Netflix.",
        "domains": [
            "netflix.com", "netflix.net", "nflxext.com", "nflximg.com",
            "nflximg.net", "nflxsearch.net", "nflxso.net", "nflxvideo.net",
            "fast.com",
        ],
    },
    {
        "id": "amazon_video",
        "name": "Prime Video / Amazon Gaming",
        "category": "Видео",
        "description": "Prime Video, Amazon Gaming, авторизация и медиаконтент.",
        "domains": [
            "primevideo.com", "amazonvideo.com", "media-amazon.com",
            "gaming.amazon.com", "primevideo.info",
        ],
    },
    {
        "id": "disney_warner",
        "name": "Disney+ / Max",
        "category": "Видео",
        "description": "Disney+, Max, HBO Max и их потоковые CDN.",
        "domains": [
            "disneyplus.com", "disney-plus.net", "bamgrid.com", "dssott.com",
            "max.com", "hbomax.com", "hbo.com", "warnermediacdn.com",
        ],
    },
    {
        "id": "spotify",
        "name": "Spotify",
        "category": "Музыка",
        "description": "Web Player, аккаунты, API, обложки и аудиопотоки Spotify.",
        "domains": [
            "spotify.com", "open.spotify.com", "accounts.spotify.com",
            "spotifycdn.com", "scdn.co", "spotifycdn.net", "spoti.fi",
        ],
    },
    {
        "id": "hifi_music",
        "name": "Deezer / TIDAL / Qobuz",
        "category": "Музыка",
        "description": "Музыкальные каталоги, авторизация, обложки и потоки Hi-Fi сервисов.",
        "domains": [
            "deezer.com", "dzcdn.net", "tidal.com", "tidalhifi.com",
            "qobuz.com", "qobuzapi.com", "qobuzcdn.com",
        ],
    },
    {
        "id": "crunchyroll",
        "name": "Crunchyroll",
        "category": "Видео",
        "description": "Каталог, аккаунты, субтитры и видеопотоки Crunchyroll.",
        "domains": [
            "crunchyroll.com", "crunchyrollcdn.com", "v.vrv.co",
            "a-vrv.akamaized.net", "vrv.co",
        ],
    },
    {
        "id": "supercell",
        "name": "Supercell",
        "category": "Игры",
        "description": "Clash of Clans, Brawl Stars, Clash Royale и Hay Day.",
        "domains": [
            "supercell.com", "clashofclans.com", "brawlstarsgame.com",
            "clashroyaleapp.com", "squadbustersgame.com", "haydaygame.com",
        ],
    },
    {
        "id": "canva",
        "name": "Canva",
        "category": "Творческие инструменты",
        "description": "Редактор Canva, API, изображения и фоновые сервисы.",
        "domains": [
            "canva.com", "canva.dev", "canva.cn", "kaleido.ai",
            "remove.bg", "unscreen.com",
        ],
    },
    {
        "id": "figma",
        "name": "Figma",
        "category": "Творческие инструменты",
        "description": "Figma, FigJam, API, шрифты и файловые ресурсы.",
        "domains": [
            "figma.com", "www.figma.com", "api.figma.com", "figmausercontent.com",
            "figma-alpha-api.s3.us-west-2.amazonaws.com",
        ],
    },
    {
        "id": "ai_coding",
        "name": "Cursor / Windsurf / Codeium",
        "category": "AI",
        "description": "AI-редакторы, API моделей, авторизация и обновления клиентов.",
        "domains": [
            "cursor.com", "cursor.sh", "cursorapi.com", "cursor-cdn.com",
            "windsurf.com", "codeium.com", "codeiumdata.com",
        ],
    },
    {
        "id": "ai_inference",
        "name": "Groq / ElevenLabs",
        "category": "AI",
        "description": "Консоли, API инференса, синтез речи и медиаресурсы.",
        "domains": [
            "groq.com", "console.groq.com", "api.groq.com",
            "elevenlabs.io", "api.elevenlabs.io", "elevenlabs-usercontent.com",
        ],
    },
    {
        "id": "openrouter",
        "name": "OpenRouter",
        "category": "AI",
        "description": "Каталог моделей, API, авторизация и статистика OpenRouter.",
        "domains": [
            "openrouter.ai", "api.openrouter.ai", "openrouter.com",
        ],
    },
    {
        "id": "netlify_vercel",
        "name": "Netlify / Vercel",
        "category": "Разработка",
        "description": "Панели, API, сборки и служебные CDN frontend-платформ.",
        "domains": [
            "netlify.com", "netlify.app", "netlifyglobalcdn.com",
            "vercel.com", "vercel.app", "vercel-dns.com", "vercel-storage.com",
        ],
    },
    {
        "id": "security_vendors",
        "name": "Sophos / Bitdefender",
        "category": "Сети и безопасность",
        "description": "Порталы, базы репутации, обновления и облачные консоли защиты.",
        "domains": [
            "sophos.com", "sophosupd.com", "sophosxl.net", "bitdefender.com",
            "bitdefender.net", "bitdefendercentral.com", "pandasecurity.com",
        ],
    },
    {
        "id": "remote_access",
        "name": "TeamViewer / AnyDesk",
        "category": "Работа",
        "description": "Удалённый доступ, авторизация, обновления и служебные API.",
        "domains": [
            "teamviewer.com", "teamviewer.cn", "anydesk.com", "net.anydesk.com",
            "download.anydesk.com", "support.anydesk.com",
        ],
    },
    {
        "id": "work_platforms",
        "name": "Miro / Slack",
        "category": "Работа",
        "description": "Рабочие пространства, доски, авторизация и файловые CDN.",
        "domains": [
            "miro.com", "mirostatic.com", "slack.com", "slack-edge.com",
            "slack-files.com", "slack-msgs.com",
        ],
    },
    {
        "id": "wise_upwork",
        "name": "Wise / Upwork",
        "category": "Финансы и работа",
        "description": "Платёжный сервис Wise и фриланс-платформа Upwork.",
        "domains": [
            "wise.com", "transferwise.com", "upwork.com", "upworkcdn.com",
        ],
    },
    {
        "id": "commerce",
        "name": "iHerb / Etsy",
        "category": "Покупки",
        "description": "Магазины, аккаунты, каталоги и медиаресурсы iHerb и Etsy.",
        "domains": [
            "iherb.com", "iherbimages.com", "etsy.com", "etsystatic.com",
            "etsycdn.com",
        ],
    },
    {
        "id": "creative_pro",
        "name": "Chaos / SketchUp / Maxon",
        "category": "Творческие инструменты",
        "description": "Лицензирование, аккаунты и загрузки профессиональных 3D-пакетов.",
        "domains": [
            "chaos.com", "chaosgroup.com", "sketchup.com", "trimble.com",
            "maxon.net", "maxon.com", "redshift3d.com",
        ],
    },
]


import hashlib
import json
import os
import re

_DATA = os.path.join(os.path.dirname(__file__), 'data')
_DOMAIN = re.compile(r'^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$')

def _iplist_catalog():
    rows = []
    with open(os.path.join(_DATA, 'iplist_catalog.json'), encoding='utf-8') as source:
        rows.extend(('main', row['group'], row['site'], row['domains']) for row in json.load(source))
    for portal in ('beta', 'russia'):
        groups = {}
        with open(os.path.join(_DATA, 'iplist-' + portal + '-wild.txt'), encoding='utf-8') as source:
            for line in source:
                parts = line.strip().split('|')
                if len(parts) == 3:
                    group, site, domain = parts
                    domain = domain.lower().removeprefix('*.')
                    if _DOMAIN.fullmatch(domain):
                        groups.setdefault((group, site), set()).add(domain)
        rows.extend((portal, group, site, sorted(domains)) for (group, site), domains in groups.items())
    entries = []
    for portal, group, site, domains in rows:
        valid = sorted({domain.lower().removeprefix('*.') for domain in domains if _DOMAIN.fullmatch(domain.lower().removeprefix('*.'))})
        if valid:
            ident = 'iplist_' + portal + '_' + hashlib.sha256((group + '\0' + site).encode()).hexdigest()[:16]
            entries.append({'id': ident, 'name': site, 'category': group, 'description': 'Список доменов iplist', 'domains': valid, 'portal': portal})
    return entries

try:
    GEO_SERVICES = [{**entry, 'portal': 'catalog'} for entry in GEO_SERVICES] + _iplist_catalog()
except (OSError, ValueError, KeyError):
    GEO_SERVICES = [{**entry, 'portal': 'catalog'} for entry in GEO_SERVICES]

BY_ID = {entry["id"]: entry for entry in GEO_SERVICES}

def load_dns_snapshot():
    """Load the DNS-only snapshot without changing the separate DPI catalog."""
    global GEO_SERVICES, BY_ID
    path = os.path.join(_DATA, 'dns_iplist_snapshot.json')
    if not os.path.exists(path):
        return
    with open(path, encoding='utf-8') as source:
        entries = json.load(source)
    if not isinstance(entries, list) or not entries:
        raise ValueError('Некорректный DNS-каталог')
    old = {entry['id']: entry for entry in GEO_SERVICES}
    for entry in entries:
        if (not isinstance(entry, dict) or entry.get('portal') not in ('main', 'beta', 'russia')
                or not re.fullmatch(r'iplist_(main|beta|russia)_[a-f0-9]{16}', entry.get('id', ''))
                or not isinstance(entry.get('domains'), list)
                or not all(isinstance(x, str) and _DOMAIN.fullmatch(x) for x in entry['domains'])
                or not isinstance(entry.get('name'), str) or not isinstance(entry.get('category'), str)):
            raise ValueError('Некорректная запись DNS-каталога')
        old[entry['id']] = entry
    GEO_SERVICES = list(old.values())
    BY_ID = {entry['id']: entry for entry in GEO_SERVICES}

try:
    load_dns_snapshot()
except (OSError, ValueError, TypeError, KeyError):
    pass


def public_catalog(routes: dict) -> list[dict]:
    result = []
    for entry in GEO_SERVICES:
        route = routes.get(entry["id"], {})
        result.append({
            **entry,
            "source": entry.get("source", "itdoginfo/allow-domains GeoBlock + vendor domains"),
            "domain_count": len(entry["domains"]),
            "enabled": bool(route.get("enabled")),
            "resolver": route.get("resolver"),
        })
    return result
