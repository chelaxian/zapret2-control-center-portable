# -*- coding: utf-8 -*-
"""Каталог стратегий обхода и сборка аргументов winws2.

Синтаксис каждой строки взят из вариантов, которые blockcheck2 подтвердил на этом
канале (логи C:\\zapret2\\blockcheck), либо из работающего боевого пресета. Выдуманных
комбинаций здесь нет — иначе winws2 молча не стартует, а сканер спишет это на «не помогло».

Порядок в списке = порядок перебора при сканировании: сверху дешёвые и безобидные,
ниже тяжёлые (много повторов, лишний трафик).
"""
from __future__ import annotations

# --- TLS (443) ---------------------------------------------------------------
# args описывают профиль ЦЕЛИКОМ, кроме --filter-* и --hostlist, которые добавляются сборщиком.

TLS_STRATEGIES: list[dict] = [
    {
        "id": "multisplit_1_midsld",
        "title": "multisplit pos=1,midsld",
        "note": "Режет ClientHello в двух точках. Самая дешёвая из рабочих.",
        "args": ["--payload=tls_client_hello", "--lua-desync=multisplit:pos=1,midsld"],
    },
    {
        "id": "multisplit_midsld",
        "title": "multisplit pos=midsld",
        "note": "Один разрез посреди домена второго уровня.",
        "args": ["--payload=tls_client_hello", "--lua-desync=multisplit:pos=midsld"],
    },
    {
        "id": "multisplit_host1",
        "title": "multisplit pos=host+1",
        "note": "Разрез сразу после начала имени хоста.",
        "args": ["--payload=tls_client_hello", "--lua-desync=multisplit:pos=host+1"],
    },
    {
        "id": "multisplit_sniext1",
        "title": "multisplit pos=sniext+1",
        "note": "Разрез по расширению SNI.",
        "args": ["--payload=tls_client_hello", "--lua-desync=multisplit:pos=sniext+1"],
    },
    {
        "id": "multidisorder_1_midsld",
        "title": "multidisorder pos=1,midsld",
        "note": "То же, но сегменты уходят в обратном порядке.",
        "args": ["--payload=tls_client_hello", "--lua-desync=multidisorder:pos=1,midsld"],
    },
    {
        "id": "multidisorder_1",
        "title": "multidisorder pos=1",
        "note": "Один разрез в начале, обратный порядок.",
        "args": ["--payload=tls_client_hello", "--lua-desync=multidisorder:pos=1"],
    },
    {
        "id": "fake_tls_mod",
        "title": "fake + tls_mod (rnd, dupsid, padencap)",
        "note": "Подсовывает DPI поддельный ClientHello с изменёнными полями.",
        "args": [
            "--payload=tls_client_hello",
            "--lua-desync=fake:blob=fake_default_tls:tls_mod=rnd,dupsid,padencap:repeats=1",
        ],
    },
    {
        "id": "fake_tls_md5_mod",
        "title": "fake + tcp_md5 + tls_mod",
        "note": "Фейк с опцией TCP-MD5: настоящий сервер её игнорирует, DPI — нет.",
        "args": [
            "--payload=tls_client_hello",
            "--lua-desync=fake:blob=fake_default_tls:tcp_md5:tls_mod=rnd,dupsid,padencap:repeats=1",
        ],
    },
    {
        "id": "wssize_fake_md5",
        "title": "wssize + fake tcp_md5 (боевой пресет)",
        "note": (
            "Связка из текущего пресета. Внимание: wssize работает на этапе TCP-окна, "
            "когда SNI ещё неизвестен, поэтому в профиле с хостлистом фактически "
            "отрабатывает только вторая часть."
        ),
        "args": [
            "--lua-desync=wssize:wsize=1:scale=6",
            "--payload=tls_client_hello",
            "--lua-desync=fake:blob=fake_default_tls:tcp_md5:tls_mod=rnd,dupsid,padencap:repeats=1",
        ],
    },
    {
        "id": "tcpseg_0_midsld",
        "title": "tcpseg pos=0,midsld",
        "note": "Пересборка TCP-сегментов со случайным ip_id.",
        "args": [
            "--payload=tls_client_hello",
            "--lua-desync=tcpseg:pos=0,midsld:ip_id=rnd:repeats=1",
        ],
    },
    {
        "id": "tcpseg_0_1_x20",
        "title": "tcpseg pos=0,1 ×20",
        "note": "Тяжелее: 20 повторов. Заметно добавляет трафика.",
        "args": [
            "--payload=tls_client_hello",
            "--lua-desync=tcpseg:pos=0,1:ip_id=rnd:repeats=20",
        ],
    },
    {
        "id": "oob_midsld",
        "title": "oob urp=midsld",
        "note": "Out-of-band байт. Работает по --in-range, а не по payload.",
        "args": ["--in-range=-s1", "--lua-desync=oob:urp=midsld"],
    },
    {
        "id": "oob_b",
        "title": "oob urp=b",
        "note": "Вариант OOB с другим указателем.",
        "args": ["--in-range=-s1", "--lua-desync=oob:urp=b"],
    },
    {
        "id": "fake_autottl",
        "title": "fake + ip_autottl",
        "note": "Фейк живёт ровно до DPI и не доходит до сервера.",
        "args": [
            "--payload=tls_client_hello",
            "--lua-desync=fake:blob=fake_default_tls:ip_autottl=-1,3-20:repeats=1",
        ],
    },
    # --- тяжёлая артиллерия ---------------------------------------------------
    # Ниже идут связки из двух desync подряд и приёмы с перекрытием sequence. Они дороже
    # по трафику и заметнее, поэтому пробуются последними — но именно они вытягивают
    # хосты, на которых одиночные приёмы бессильны. Синтаксис взят из preset2_example.cmd
    # и preset_mgts.cmd, поставляемых с zapret2, — не выдуман.
    {
        "id": "fake_sni_google_multidisorder",
        "title": "fake SNI=www.google.com ×6 + multidisorder",
        "note": (
            "DPI видит поддельный ClientHello с чужим именем и выносит вердикт по нему, "
            "а настоящий запрос доезжает разрезанным. Связка из штатного пресета zapret2 "
            "для самых упрямых хостов."
        ),
        "args": [
            "--payload=tls_client_hello",
            "--lua-desync=fake:blob=fake_default_tls:tcp_md5:repeats=6:tls_mod=rnd,dupsid,sni=www.google.com",
            "--lua-desync=multidisorder:pos=1,midsld",
        ],
    },
    {
        "id": "fake_seq_multidisorder",
        "title": "fake tcp_seq=-10000 ×6 + multidisorder midsld",
        "note": "Фейк уезжает далеко назад по sequence — сервер его отбросит, DPI учтёт.",
        "args": [
            "--payload=tls_client_hello",
            "--lua-desync=fake:blob=fake_default_tls:tcp_md5:tcp_seq=-10000:repeats=6",
            "--lua-desync=multidisorder:pos=midsld",
        ],
    },
    {
        "id": "multisplit_seqovl",
        "title": "multisplit + seqovl",
        "note": (
            "Первый сегмент выходит за левую границу TCP-окна: сервер лишнее отбросит, "
            "а DPI, если не следит за sequence, проглотит целиком и ошибётся."
        ),
        "args": [
            "--payload=tls_client_hello",
            "--lua-desync=multisplit:pos=1,midsld:seqovl=1",
        ],
    },
    {
        "id": "multidisorder_seqovl",
        "title": "multidisorder + seqovl midsld-1",
        "note": "Перекрытие переписывает буфер сокета. На серверах Windows не работает.",
        "args": [
            "--payload=tls_client_hello",
            "--lua-desync=multidisorder:pos=midsld:seqovl=midsld-1",
        ],
    },
    {
        "id": "fakedsplit_autottl",
        "title": "fakedsplit + ip_autottl + tcp_md5",
        "note": "Разрез с подмешанным фейком, который не доживает до сервера.",
        "args": [
            "--payload=tls_client_hello",
            "--lua-desync=fakedsplit:pos=midsld:ip_autottl=-2,3-20:tcp_md5",
        ],
    },
    {
        "id": "hostfakesplit_md5",
        "title": "hostfakesplit + tcp_md5",
        "note": "Режет ровно по границам имени хоста и вставляет фейки вокруг него.",
        "args": [
            "--payload=tls_client_hello",
            "--lua-desync=hostfakesplit:tcp_md5",
        ],
    },
    {
        "id": "wssize_multidisorder",
        "title": "wssize + multidisorder",
        "note": "Крошечное TCP-окно вынуждает сервер отвечать мелкими сегментами.",
        "args": [
            "--lua-desync=wssize:wsize=1:scale=6",
            "--payload=tls_client_hello",
            "--lua-desync=multidisorder:pos=1,midsld",
        ],
    },
    {
        "id": "fake_sni_x11_autottl",
        "title": "fake SNI=www.google.com ×11 + autottl",
        "note": "Самый шумный вариант: одиннадцать фейков с чужим именем и точным TTL.",
        "args": [
            "--payload=tls_client_hello",
            "--lua-desync=fake:blob=fake_default_tls:ip_autottl=-1,3-20:repeats=11"
            ":tls_mod=rnd,dupsid,sni=www.google.com",
        ],
    },
    {
        "id": "dense_fake_multidisorder",
        "title": "fake badsum/tcp_ts ×6 + multidisorder ×7",
        "note": (
            "Production community-вариант: шесть битых ClientHello и семь точек "
            "разреза вокруг SNI. Для жёсткого DPI после более лёгких split-стратегий."
        ),
        "args": [
            "--payload=tls_client_hello",
            "--lua-desync=fake:blob=fake_default_tls:badsum:tcp_ts=-600000:repeats=6",
            "--lua-desync=multidisorder:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1",
        ],
        "source": "zapret2-mcp community strategies, 2026-04",
    },
    {
        "id": "syndata_multisplit_sld",
        "title": "syndata + multisplit sld/endsld",
        "note": (
            "Инъекция TLS-данных в SYN, затем split по границам SLD. Community-профиль "
            "для googlevideo и DPI, который теряет контекст на SYN payload."
        ),
        "args": [
            "--payload=tls_client_hello",
            "--lua-desync=syndata:blob=fake_default_tls",
            "--lua-desync=multisplit:pos=1,sld+1,endsld-2:seqovl=1",
        ],
        "source": "zapret2-mcp community strategies, 2026-04",
    },
    {
        "id": "hostfakesplit_rzd",
        "title": "hostfakesplit SNI=rzd.ru",
        "note": (
            "Подменяет fake-часть белым российским SNI и перекрывает область расширения. "
            "Используется community-конфигами против SNI-ориентированного DPI."
        ),
        "args": [
            "--payload=tls_client_hello",
            "--lua-desync=hostfakesplit:host=rzd.ru:midhost=host-2:seqovl=sniext+3:badsum:tcp_md5",
        ],
        "source": "zapret2-mcp community strategies, 2026-04",
    },
    {
        "id": "fakeddisorder_seqovl336",
        "title": "fakeddisorder + seqovl 336",
        "note": (
            "Большое sequence-overlap с шаблоном ClientHello. Для DPI, который отслеживает "
            "TCP window; заметно тяжелее обычного split."
        ),
        "args": [
            "--payload=tls_client_hello",
            "--lua-desync=fakeddisorder:pos=10,midsld:seqovl=336:seqovl_pattern=fake_default_tls:badsum",
        ],
        "source": "zapret2-mcp community strategies, 2026-04",
    },
    {
        "id": "fake_hex_fonts_multidisorder",
        "title": "fake hex SNI=fonts.google.com + multidisorder",
        "note": (
            "Inline fake без внешнего blob-файла, затем разрез по SLD. Удобный запасной "
            "вариант для фильтров, распознающих стандартный fake_default_tls."
        ),
        "args": [
            "--payload=tls_client_hello",
            "--lua-desync=fake:blob=0x0F0F0F0F:tls_mod=rnd,dupsid,sni=fonts.google.com:badsum:repeats=4",
            "--lua-desync=multidisorder:pos=7,sld+1",
        ],
        "source": "zapret2-mcp community strategies, 2026-04",
    },
    {
        "id": "fake_seq1m_multisplit2",
        "title": "fake tcp_seq=1000000 + multisplit pos=2",
        "note": (
            "Минимальная community-связка для менее агрессивного DPI: один fake вне "
            "TCP window и короткий split настоящего ClientHello."
        ),
        "args": [
            "--payload=tls_client_hello",
            "--lua-desync=fake:blob=fake_default_tls:tcp_seq=1000000:repeats=1",
            "--lua-desync=multisplit:pos=2",
        ],
        "source": "zapret2-mcp community strategies, 2026-04",
    },
    {
        "id": "rostelecom_dense_multidisorder",
        "title": "Ростелеком: dense multidisorder + seqovl",
        "note": (
            "Профиль из готового пресета Ростелекома: семь точек вокруг hostname/SNI "
            "и минимальный sequence overlap."
        ),
        "args": [
            "--out-range=-d8",
            "--payload=tls_client_hello",
            "--lua-desync=multidisorder:pos=1,host+2,sld+2,sld+5,sniext+1,sniext+2,endhost-2:seqovl=1",
        ],
        "provider_key": "rostelecom",
        "provider_group": "Ростелеком",
        "source": "youtubediscord/zapret2-youtube-discord preset 2.11, 2026-02",
    },
    {
        "id": "rostelecom_syndata_legacy",
        "title": "Ростелеком: syndata + multidisorder legacy",
        "note": (
            "Вторая TLS-связка из готового пресета Ростелекома: SYN data injection "
            "и legacy-перестановка сегментов."
        ),
        "args": [
            "--out-range=-d10",
            "--lua-desync=syndata",
            "--lua-desync=multidisorder_legacy:pos=1,midsld",
        ],
        "provider_key": "rostelecom",
        "provider_group": "Ростелеком",
        "source": "youtubediscord/zapret2-youtube-discord preset 2.11, 2026-02",
    },
]


_MGTS_IDS = {
    "wssize_fake_md5", "fake_sni_google_multidisorder",
    "fake_sni_x11_autottl",
}

for _entry in TLS_STRATEGIES:
    if _entry["id"] in _MGTS_IDS:
        _entry.setdefault("provider_key", "mgts")
        _entry.setdefault("provider_group", "МГТС / МТС")
        _entry.setdefault("source", "локальный blockcheck2 AS25513, 2026-07-27")
    else:
        _entry.setdefault("provider_key", "universal")
        _entry.setdefault("provider_group", "Универсальные")
        _entry.setdefault("source", "официальный zapret2 или production community")

# --- HTTP (80) ---------------------------------------------------------------

HTTP_STRATEGY = {
    "id": "http_fakeddisorder",
    "title": "fakeddisorder method+2,midsld",
    "args": [
        "--out-range=-d10",
        "--payload=http_req",
        "--lua-desync=fakeddisorder:pos=method+2,midsld:tcp_ts=-1000",
    ],
}

# --- QUIC (UDP 443) ----------------------------------------------------------

QUIC_GOOGLE = {
    "id": "quic_google",
    "title": "fake QUIC google ×11",
    "args": ["--payload=quic_initial", "--lua-desync=fake:blob=quic_google:repeats=11"],
}

QUIC_DEFAULT = {
    "id": "quic_default",
    "title": "fake QUIC default ×11",
    "args": ["--payload=quic_initial", "--lua-desync=fake:blob=fake_default_quic:repeats=11"],
}

DEFAULT_TLS_STRATEGY = "wssize_fake_md5"

# Особая «стратегия»: не трогать хост вообще. Нужна там, где обход не помогает, а мешает —
# найдены хосты (threads.net, pscp.tv), которые без zapret отвечают 301, а с ним получают
# RST. Такие хосты выносятся в список исключений `--hostlist-exclude`.
BYPASS = "bypass"

BY_ID = {s["id"]: s for s in TLS_STRATEGIES}

def activate_imported(entries):
    """Append only; existing IDs and in-use definitions never change."""
    known = {tuple(item['args']) for item in TLS_STRATEGIES}
    added = 0
    for item in entries:
        if item['id'] not in BY_ID and tuple(item['args']) not in known:
            TLS_STRATEGIES.append(item)
            BY_ID[item['id']] = item
            known.add(tuple(item['args']))
            added += 1
    return added

import strategy_import as _strategy_import
activate_imported(_strategy_import.valid_saved(_strategy_import.read()))


def get(strategy_id: str) -> dict | None:
    return BY_ID.get(strategy_id)


def describe(strategy_id: str) -> str:
    if strategy_id == BYPASS:
        return "без обхода (прямой трафик)"
    s = BY_ID.get(strategy_id)
    return s["title"] if s else (strategy_id or "—")


def as_command(strategy_id: str) -> str:
    """Строка стратегии для показа в панели и для экспорта."""
    s = BY_ID.get(strategy_id)
    return " ".join(s["args"]) if s else ""
