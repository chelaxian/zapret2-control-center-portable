# Operations guide

## Daily checks

On **Panels**, add each device by its LAN or Tailscale IP and the panel gateway port. Enable authenticated network access on each device and enter the same randomly generated 32-byte hex pairing key on the panels you own. Generate the key locally with `python -c "import secrets; print(secrets.token_hex(32))"` and keep it out of the repository.

Device summaries refresh while the tab is open. Use **Sync from here** to pull a peer's portable configuration. On each follower, choose the desired master and turn on automatic synchronization to check it every minute while the local queue is idle. On the master, leave that switch off. Automatic synchronization drops formerly tracked hosts removed from the master; independently configured local hosts stay in place. The panel validates imported profiles, saves a local recovery copy, and rebuilds the platform-specific configuration. DNS credentials and choices, platform settings, logs, and health measurements stay local.

**Open** uses a short-lived, single-use sign-in link when the two panels share a pairing key. For a compatible panel at an HTTPS URL, the same button can use credentials saved under **Login details**. These passwords are kept in the local panel's private data directory and are excluded from configuration sync. Direct access to an unrecognized browser still requires authentication.

Use **Overview** for the current score and regressions. A high score means that measured endpoints answered through the selected path. It is not proof that every application feature works.

The **Logs** page contains the panel's own diagnostic and strategy probes. It does not capture browser or operating system traffic. Enable the journal in **Settings** and set the maximum age, record count and file size. The oldest records expire first. A successful response is shown as **Allow**, likely filtering as **Block**, and other results separately. Use **Check host** to measure a domain outside your lists, then **Scan** to add it to a custom service or check it again in its existing service. Logs are local to each installation.

When automatic IP routing is enabled, a confirmed DNS stub or TCP path failure can be tested through the active default Smart DNS resolver. The panel keeps a new route only after the returned IP changes and the TCP connection gets through. If TLS still fails, zapret2 tries the compatible presets. With the Blockcheck fallback enabled, it runs the upstream exhaustive TLS scan and verifies a compatible result before saving it.

Use **Diagnostics** to distinguish failure classes:

| Observation | Meaning | Useful action |
|---|---|---|
| TLS reset/timeout after ClientHello | DPI-like behavior | Try a desync strategy |
| TCP SYN timeout/reset | IP path failure | Smart DNS or VPN |
| DNS stub/negative answer | Resolver path failure | Change resolver/route |
| HTTP 401/403/404 with live channel | Service response, not DPI | Do not spend time on desync |
| No A record / no service | Endpoint may be obsolete | Exclude or keep separately |

## Service and subdomain checks

- **Quick check** is used by automatic scans. It measures representative addresses and avoids unnecessary full expansion.
- **Full check** is manual. Use it when a wildcard group looks unstable or after adding many domains.
- Automatic selection retries only enabled hosts that remain unavailable with bypass and look DPI-like. Hosts already working are not reselected.
- A found strategy must answer twice in isolation and again on the restored production profile before it is kept.
- If many strategies produce the same TLS timeout to the same IP, the scan stops early and reports a likely unavailable endpoint. The fallback blockcheck2 can still be enabled deliberately.

## Startup automation

Startup maintenance runs once per OS boot. Available toggles:

- official engine update;
- iplist service catalog update;
- compatible strategy catalog update;
- DNS catalog update;
- quick health check and selection.

Service updates add new domains and preserve assignments and strategies. Old domains are not deleted automatically. DNS catalog changes for enabled routes remain pending until you apply them.

## SmartDNS behavior

SmartDNS changes answers, not DPI behavior. A resolver marked Smart DNS must return addresses of its own proxy network. Ordinary public resolvers only change the resolution path and cannot unlock IP-blocked content by themselves.

If automatic IP-failure routing is enabled, the panel confirms a TCP/IP failure and sends that domain to the default Smart DNS resolver. Manual routes override automatic routing. Review the DNS page after changing the default resolver.

DNS-stub answers (for example a domain that resolves to 127.0.0.1) are routed through the default Smart DNS resolver as well, after the failure is confirmed. This covers hosts whose public records are globally broken, not only direct IP blocks.

For Smart-DNS providers with a proxy pool, the panel additionally detects the case where one pool address serves one hostname but times out for another. A background task (once every 10 minutes, only when no scan is running) tests the pool with the affected hostname and pins the first working address via an `address /host/ip` line in the SmartDNS config. Pins live in `data/dns-pins.json` and survive restarts; they are removed only by editing that file.

## blockcheck2 fallback

The setting is off by default because a complete fallback scan can take a long time. When enabled, it runs only after compatible built-in/imported strategies fail. A candidate is validated before it is applied.

## Logs and diagnostics

The optional `ZAPRET_SMARTDNS_IP_PREFIXES` environment variable accepts a comma-separated list of IPv4 prefixes. The channel diagnostic can use it to show how many sampled domains resolve into your Smart-DNS provider's pool. Leave it empty if you do not want to identify a provider in the local process environment.

### Windows

```powershell
Get-Content C:\zapret2\zapret2_run.log -Tail 100
Get-Content C:\zapret2\panel\data\smartdns.log -Tail 100
Get-ScheduledTaskInfo -TaskName Zapret2PanelAutostart
```

### Linux

```bash
systemctl status zapret-panel-backend --no-pager
journalctl -u zapret-panel-backend -n 200 --no-pager
journalctl -u zapret-panel-smartdns -n 200 --no-pager
journalctl -u zapret2-nfqws-ns -n 200 --no-pager
```

## Recommended backup

Back up the entire data directory:

- Windows: `C:\zapret2\panel\data`
- Linux: `/opt/zapret2/panel-linux/data`

Store it encrypted or with restricted permissions. It may contain private resolver endpoints.

## Troubleshooting

### Panel port is busy

The Windows launcher removes an old panel-owned Python listener before starting. If a non-panel process owns port 8788, find it and move that service or change this panel's port in code. Do not blindly kill unrelated processes.

### Linux gateway returns 401

This is expected without credentials. Read the generated credentials file as root. If credentials are lost, stop `zapret-panel.service`, remove only `data/linux-access.json`, and start the service to generate a new random password.

### SmartDNS does not start

Check the bootstrap DNS service, SmartDNS journal, and generated config. The clean setup uses a public encrypted bootstrap resolver; your selected SmartDNS providers are configured later in the web UI.

### Engine does not start

Run the Linux dry-run validator:

```bash
cd /opt/zapret2/panel-linux
python3 linux_profiles.py
```

Inspect `netns/nfqws2.args`, Lua paths, and the service journal. Restore the latest engine backup if an update caused the failure.

## Доступ по сети и ярлык

Обе панели используют общий шлюз (`panel/access_gateway.py`). Он принимает либо Basic-логин, либо cookie `z2s`. Настройки находятся в разделе «Настройки → Доступ к панели по сети»: там можно включить или выключить сетевой доступ, задать логин и пароль. Пароль нужен только для сетевого входа; локальный запрос с того же компьютера на Windows продолжает открывать панель напрямую.

- **Windows**: сетевой доступ по умолчанию выключен. При включении панель слушает порт 8765 и открывает его в брандмауэре Windows для частных и доменных сетей; при выключении слушатель и правило брандмауэра удаляются. Учетные данные лежат в `C:\zapret2\panel\data\access.json` (не коммитится).
- **Linux**: отдельный сервис `zapret-panel` слушает порт 8765 всегда; при выключенном флаге он отвечает 503 всем, кроме localhost. Учетные данные лежат в `data/linux-access.json` (не коммитится).

Ярлык на рабочем столе открывает `/__launch?t=<launch_token>`; токен лежит рядом с учетными данными и не зависит от пароля, поэтому смена логина и пароля ярлык не ломает. Чтобы отозвать токен, удалите поле `launch_token` из файла учетных данных и перезапустите панель — будет выдан новый токен, а старый ярлык перестанет работать.

## Синхронизация панелей (peer autosync)

На странице **Панели** одна консоль может тянуть совместимые настройки с другой: сервисы, хосты, назначения стратегий и реестр **unreachable-hosts.json** (IP-блок / неактуальные endpoint). DNS, пароли, журналы и машинные SmartDNS-пути остаются локальными.

При необходимости на получателе можно сохранить отдельные стратегии в локальном поле `local_strategy_overrides` файла `data/panel-sync.json`: это объект, где ключ — имя хоста, а значение — идентификатор совместимой стратегии. Исключения применяются только к хостам, которые присутствуют в снимке мастера; остальные свойства хоста, состав сервисов и удаление хостов по-прежнему определяются мастером. Удаление записи возвращает стратегию мастера при следующей синхронизации. Сами результаты измерений между устройствами не копируются.

Файл синхронизации содержит ключ связи: сохраняйте его резервную копию с ограниченными правами и не помещайте в репозиторий. Изменения файла выполняйте при остановленном бэкенде после завершения активных заданий, чтобы текущая синхронизация не перезаписала правки. Локальное исключение не доказывает доступность хоста — после применения проверьте его на самом устройстве.

### Windows (мастер или получатель)

```powershell
python C:\zapret2\peer_autosync_helper.py --port 8765 --action read C:\zapret2\panel
python C:\zapret2\peer_autosync_helper.py --port 8765 --action enable --master http://<IP-мастера>:8765 --wait-seconds 60 C:\zapret2\panel
```

Локальный backend — **8788**, LAN-шлюз — **8765**. Helper всегда бьёт в `http://127.0.0.1:<port>` на той же машине.

### Linux mini / сервер (получатель)

Backend живёт в `ip netns exec zapretns` на порту **8788**. Снаружи netns `127.0.0.1:8788` не слушает — helper нужно запускать так:

```bash
ip netns exec zapretns python3 /opt/zapret2/panel-linux/scripts/peer_autosync_helper.py \
  --port 8788 --action enable --master http://<IP-мастера>:8765 --wait-seconds 90 /opt/zapret2/panel-linux
```

Проверка состояния:

```bash
ip netns exec zapretns python3 /opt/zapret2/panel-linux/scripts/peer_autosync_helper.py --port 8788 --action read /opt/zapret2/panel-linux
```

В `data/panel-sync.json` должны быть `"auto": true`, `"master": "http://…:8765"` и обновляющийся `last.timestamp`. Ключ связи в отчёты не выводить.

### Сверка метрик «Эффект по сервисам»

Сводка читает **checks** внутри `hosts.json`, не поля в `hosts`. На всех устройствах должен быть один и тот же `zapret_hosts_summary.py`:

```bash
python C:/zapret2/zapret_hosts_summary.py C:/zapret2/panel/data/hosts.json
ip netns exec zapretns python3 /opt/zapret2/panel-linux/zapret_hosts_summary.py /opt/zapret2/panel-linux/data/hosts.json
```

При авторитетном pull реестр unreachable сохраняется **до** переклассификации проверок (`peer_sync.py`).

## Откат пробной установки

На чистой VM снимок до запуска установщика — основной способ отката. Он
восстановит не только файлы панели, но и службы, сетевые правила и настройки.
На Windows используйте штатный `windows/uninstall.ps1` только после чтения
его действий и локальной резервной копии. Перед удалением проверьте отдельно,
что убрана задача `Zapret2PanelAutostart` и нет запущенного процесса панели.
На Linux не выполняйте общую очистку сетевых правил или удаление namespace
на действующей машине. Для реальной установки без снимка предварительно
согласуйте поэтапный откат с владельцем устройства.

После отката проверьте адреса прослушивания панели, исходные DNS/маршруты
и запуск других служб. Не публикуйте состояние, логи и резервные копии.
