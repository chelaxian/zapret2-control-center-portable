# -*- coding: utf-8 -*-
"""Official release inspection and staged Windows engine update."""
import hashlib, json, os, re, shutil, tempfile, time, urllib.request, zipfile, uuid
from pathlib import Path

API = "https://api.github.com/repos/bol-van/zapret2/releases/latest"
ROOT = Path(r"C:\zapret2\zapret-winws")
BACKUPS = Path(r"C:\zapret2\update-backups")
FILES = ("winws2.exe", "cygwin1.dll", "WinDivert.dll", "WinDivert64.sys")
VERSION = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?")

def _fetch(url, limit):
    request = urllib.request.Request(url, headers={"User-Agent": "zapret2-control-panel", "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(request, timeout=45) as response:
        data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Ответ сервера превышает допустимый размер")
    return data

def _version(value):
    if not VERSION.fullmatch(value):
        raise ValueError("Неизвестный формат версии")
    return tuple(int(x) for x in value[1:].split("."))

def installed_version():
    data = (ROOT / "winws2.exe").read_bytes()
    versions = {m.decode("ascii") for m in re.findall(rb"v[0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?", data)}
    if len(versions) != 1:
        raise ValueError("Не удалось однозначно определить версию winws2.exe")
    return versions.pop()

def check():
    installed = installed_version()
    release = json.loads(_fetch(API, 2_000_000))
    tag = release.get("tag_name", "")
    if release.get("draft") or release.get("prerelease"):
        raise ValueError("Получен предварительный релиз")
    newer = _version(tag) > _version(installed)
    assets = {a["name"]: a for a in release.get("assets", [])}
    archive = assets.get("zapret2-" + tag + ".zip")
    sums = assets.get("sha256sum.txt")
    if not archive or not sums:
        raise ValueError("В официальном релизе отсутствуют архив или контрольные суммы")
    return {"installed": installed, "latest": tag, "available": newer, "url": "https://github.com/bol-van/zapret2/releases/tag/" + tag,
            "archive": archive, "sums": sums}

def _asset(asset, limit):
    url = asset.get("browser_download_url", "")
    if not url.startswith("https://github.com/bol-van/zapret2/releases/download/"):
        raise ValueError("Недопустимый адрес файла релиза")
    digest = asset.get("digest", "")
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise ValueError("GitHub не предоставил SHA-256 файла релиза")
    data = _fetch(url, limit)
    if hashlib.sha256(data).hexdigest() != digest[7:]:
        raise ValueError("Контрольная сумма загруженного файла не совпала")
    return data

def prepare(release, directory):
    import io
    tag = release["latest"]
    sums = _asset(release["sums"], 5_000_000).decode("utf-8")
    checks = {}
    for line in sums.splitlines():
        match = re.match(r"^([a-fA-F0-9]{64})\s+[*]?(.+)$", line)
        if match:
            checks[match.group(2)] = match.group(1).lower()
    archive = _asset(release["archive"], 200_000_000)
    stage = Path(directory)
    with zipfile.ZipFile(io.BytesIO(archive)) as z:
        prefix = "zapret2-" + tag + "/"
        names = {prefix + "binaries/windows-x86_64/" + name: name for name in FILES}
        for name in z.namelist():
            if re.fullmatch(re.escape(prefix) + r"lua/[A-Za-z0-9_-]+\.lua", name):
                names[name] = "lua/" + name.rsplit("/", 1)[1]
        if prefix + "lua/zapret-lib.lua" not in names or prefix + "lua/zapret-antidpi.lua" not in names:
            raise ValueError("В релизе отсутствуют необходимые Lua-модули")
        for source, dest in names.items():
            info = z.getinfo(source)
            if info.file_size > 20_000_000 or (source not in checks and not dest.startswith("lua/")):
                raise ValueError("Отсутствует контрольная сумма: " + source)
            data = z.read(info)
            if source in checks and hashlib.sha256(data).hexdigest() != checks[source]:
                raise ValueError("Файл не прошёл проверку: " + source)
            path = stage / dest
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
    return list(names.values())

def install(expected, engine, log):
    release = check()
    if not release["available"] or release["latest"] != expected:
        raise ValueError("Релиз изменился или обновление уже установлено; проверьте снова")
    with tempfile.TemporaryDirectory(prefix="zapret2-update-") as tmp:
        log("Загружаю официальный релиз и проверяю SHA-256…")
        files = prepare(release, tmp)
        backup = BACKUPS / (time.strftime("%Y%m%d-%H%M%S") + "-" + release["installed"] + "-" + uuid.uuid4().hex[:8])
        backup.mkdir(parents=True, exist_ok=False)
        missing = []
        for rel in files:
            old = ROOT / rel
            target = backup / rel
            if old.exists():
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(old, target)
            else:
                missing.append(rel)
        log("Резервная копия: " + str(backup))
        was_running = bool(engine.winws_processes())
        stopped = False
        changed = False
        try:
            if was_running:
                ok, msg = engine.stop_zapret()
                if not ok: raise RuntimeError(msg)
                stopped = True
            for rel in files:
                dest = ROOT / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                changed = True
                shutil.copy2(Path(tmp) / rel, dest)
            if installed_version() != expected: raise RuntimeError("Версия после копирования не совпала")
            if was_running:
                ok, msg = engine.start_zapret(engine.load_store())
                if not ok: raise RuntimeError("Новый движок не запустился: " + msg)
            log("Обновление завершено: " + expected)
            return {"version": expected, "backup": str(backup), "running": was_running}
        except Exception:
            if stopped and changed:
                engine.stop_zapret()
            for rel in files if changed else ():
                dest = ROOT / rel
                if rel in missing:
                    dest.unlink(missing_ok=True)
                elif (backup / rel).exists():
                    shutil.copy2(backup / rel, dest)
            if was_running and stopped:
                ok, msg = engine.start_zapret(engine.load_store())
                log("Восстановление прежнего движка: " + msg)
            raise
