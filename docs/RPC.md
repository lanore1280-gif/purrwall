# Контракт RPC PurrWall (ubus / JSON-RPC)

Обновлено: **2026-12-30** (RC1+adblock/doh/premium-switch/dns-priority/apply-job). Серверная реализация: `crates/purrwall-controller/src/rpc.rs` (`handle_rpc` → `RpcServer::dispatch`).

## Транспорт и безопасность

Браузер LuCI вызывает `POST /ubus` (`credentials: 'same-origin'`, JSON-RPC 2.0 `method: "call"`, параметры `[sessionId, "purrwall", "<method>", { ... }]`). Сессию и `endpoint` `/ubus` передаёт LuCI view `main.js` через `window.PurrwallRuntime` (для production-бандла API берётся из реальной LuCI сессии, Preview-режим в сборке пакета не используется).

- Имя ubus-объекта: **`purrwall`**.
- Права в `usr/share/rpcd/acl.d/luci-app-purrwall.json`: в `read` разрешены `snapshot`, `traffic` и `adblock_check`; в `write` — все 40 методов ubus-объекта (списки `list` в rpcd, `case` и ACL полностью синхронизированы — все 40 имён совпадают). Никаких `file`/`uci` широких разрешений.
- Wrapper `/usr/libexec/rpcd/purrwall` принимает только строго фиксированный список имён методов в `case` и вызывает `/usr/bin/purrwall rpc <method>` (JSON на stdin, без интерполяции shell). Произвольное имя метода отклоняется кодом выхода 1.
- Секреты (ключи AWG, UUID/пароли прокси, секрет API, URL подписок) редактируются (`redact`) в ошибках и не попадают в `snapshot` и ответы RPC. Профили AmneziaWG в снапшоте отдаются без приватных ключей (`id, name, interfaceName, server, port, countryCode, mtu, hasObfuscation`).

## Полный список RPC-методов (всего 40 методов)

| Метод | Параметры | Назначение и возврат |
|---|---|---|
| `snapshot` | `{}` | Полный снапшот (`AppSnapshot`): `revision`, `dirty`, `applying`, `applyJob`, `service`, `traffic`, `router`, `updates`, `updateJob`, `proxies`, `groups`, `rules`, `userLists`, `clients`, `diagnostics`, `events`, `settings`, `dns`, `dnsPriority`, `adblock`, `doh`, `subscriptions`, `amneziawg`, `amneziaPremium`, `features` (редакция и допы из `/etc/purrwall/features.json`), `kernel` (какая сборка ядра сейчас установлена и каталог доступных сборок для смены) |
| `service` | `{ action: "start"\|"stop"\|"restart" }` | Управление службой через procd (`/etc/init.d/purrwall`) |
| `select_proxy` | `{ group, proxy }` | Мгновенное переключение `select`-группы через Meow API `PUT /proxies/{group}` — **без перезапуска службы**. Ответ содержит свежий `snapshot` |
| `test_proxy` | `{ proxy }` | Проверка задержки одного узла. Если `proxy` — имя профиля из `amneziawg`, выполняется ICMP-пинг через сетевой интерфейс туннеля до `1.1.1.1` (тот же источник, что и `proxies[].latency`), возвращает `{message: "<name>: <ms> мс (ICMP через туннель)", snapshot}` и сразу обновляет строку. Для узлов Meow — HTTP-задержка через узел до `generate_204` (или URL группы); результат записывается в `working_dir/proxy-delay.json` и попадает в возвращаемый `snapshot`, поэтому число в `message` равно `snapshot.proxies[].latency`. Для `DIRECT`/`REJECT` возвращает информационное сообщение без замера |
| `test_group` | `{ group }` | Параллельный опрос узлов группы с **жёстким общим бюджетом < 12 с** (ранний возврат уже проверенных при зависании). Задержки узлов Meow (`> 0`) сохраняются в `proxy-delay.json`, AWG-туннели обновляют `awg-ping.json`, поэтому в возвращаемом `snapshot` строки сразу показывают свежие замеры. `DIRECT`/`REJECT` из HTTP-опроса пропускаются |
| `traffic` | `{}` | Лёгкий снимок скорости WAN и отклика DNS (`traffic` и `router.dnsPingMs`) для обновления каждые 2 с без блокировки UI |
| `set_service_flags` | `{ enabled?, vpnEnabled?, autoReconnect? }` | Быстрое включение/выключение службы, тумблера VPN и автопереподключения интернета |
| `delete_proxy` | `{ name }` | Удаляет узел прокси из черновика (для AmneziaWG-интерфейса перенаправляет в `delete_amneziawg`) |
| `update_settings` | `{ settings: PurrwallSettingsDto }` | Сохраняет настройки в **черновик** (`draft`) без немедленной смены работающей сети; возвращает `dirty: true` |
| `dns_probe` | `{ servers: string[]? }` | Параллельно проверяет отклик DNS-серверов (не более 16, жёсткий бюджет ~3 с, далеко внутри таймаута ubus 30 с): для обычного IP/UDP 53 — реальный DNS-запрос `A` (`pingMs` = время ответа DNS), для DoH/DoT URL — TCP-соединение с endpoint. Возвращает `{ message, dnsProbe: [{ server, ok, pingMs }] }` без изменения конфигурации. Ошибка: `INVALID_PARAMS` |
| `update_dns` | `{ dns: DnsSettingsDto }` | Сохраняет DNS-настройки в черновик с валидацией: список `nameservers` очищается от пробелов, дедуплицируется с сохранением порядка (**приоритет сверху вниз**, индекс 0 — самый высокий), максимум 16 адресов. Ошибка: `INVALID_DNS` |
| `save_rule`, `delete_rule`, `move_rule` | DTO правила / `id` / `id, direction` | Изменение правил в черновике. Финальный `MATCH` защищён от удаления и перемещения |
| `save` | `{}` | Сохраняет черновик в стейдж без перезапуска службы |
| `apply` | `{}` | Запускает фоновое транзакционное применение в отдельном процессе `apply-worker` и мгновенно возвращает `{ message, snapshot }`, где `snapshot.applyJob` содержит `{ running, done, percent, stage, error, updated_epoch }` (файл `working_dir/apply-job.json`). Сам рабочий процесс выполняет `meow -t` → AWG sync → firewall → перезапуск → readiness check с откатом при ошибке и сбросом зависшего `meta.applying` при сбое |
| `revert` | `{}` | Отклоняет черновик, возвращая сохранённую конфигурацию |
| `validate` | `{}` | Внутренняя валидация схемы + реальный прогон `meow -t` на кандидате |
| `diagnostics` | `{}` | Проверка компонентов (`config`, `meow`, `api`, `dns`, `gateway`) с результатами в `snapshot.diagnostics` |
| `import_proxy` | `{ link }` | Импорт share-ссылки (`vless://`, `trojan://`, `ss://`, `vmess://`, `hy2://`) в черновик |
| `save_subscription`, `delete_subscription` | `{ name, url?, interval?, proxy? }` / `{ name }` | Управление подписками в черновике; URL не раскрываются в снапшоте |
| `import_amneziawg` | `{ content, format: "auto"\|"conf"\|"vpn", name?, countryCode?, interfaceName? }` | Импорт `.conf` или `vpn://` в черновик. Если внутри `vpn://` находится подписочный ключ Amnezia Premium (`api_config`/`auth_data`) и `countryCode` не задан — выполняется безопасная проверка через `v1/account_info` официального шлюза без траты слота, ключ сохраняется, а ответ содержит `premiumCatalogLoaded: true` (UI показывает выбор страны). Если `countryCode` задан — выдаёт и импортирует конфигурацию выбранной страны через `v1/native_config` |
| `amnezia_premium_login` | `{ key, mirrorUrl? }` | Проверяет подписочный ключ `vpn://` через **официальный API-шлюз Amnezia** (`https://gw.amnezia.org`, метод `v1/account_info`) конвертом RSA-4096 PKCS#1 v1.5 + AES-256-CBC (`key_payload`/`api_payload`, `X-Client-Request-ID`). Из `vpn://` (base64url + 4-байтный BE-заголовок `qCompress` + zlib JSON) извлекаются `auth_data.api_key`, `api_config.service_type/service_protocol/user_country_code`. Веб-кабинет и cookie `v_sid` не используются. `mirrorUrl` — необязательный override базового URL шлюза (`https://` или `http://`). Сетевой запрос делает встроенный `/usr/libexec/purrwall/curl` через локальный HTTP-прокси Meow (`general.mixed_port`, fallback напрямую при недоступности прокси), тело конверта передаётся через stdin. Сохраняет ключ в `/etc/purrwall/amnezia-premium.key` (`0600`) и белый список полей каталога в `state_dir/amnezia-premium.json` (`0600`). Слоты **не тратятся**. Ошибки: `INVALID_PARAMS`, `AMNEZIA_PREMIUM_LOGIN_FAILED` |
| `amnezia_premium_catalog` | `{ mirrorUrl? }` | Обновляет данные подписки по сохранённому ключу (`v1/account_info` шлюза): план, срок, счётчик устройств, страны и выданные конфигурации. Только чтение, слоты не тратятся. Ошибка: `AMNEZIA_PREMIUM_UNAVAILABLE` |
| `amnezia_premium_import` | `{ countryCode, key?, interfaceName? }` | Получает нативный `.conf` AmneziaWG выбранной страны через `v1/native_config` шлюза (передаёт свежий клиентский X25519 `public_key` и заменяет плейсхолдер `$WIREGUARD_CLIENT_PRIVATE_KEY` в ответе на приватный ключ клиента; под общей блокировкой от двойного клика и с защитой от повторной выдачи). Для **уже выданной** страны новый слот не занимается; для новой страны занимается 1 слот. Проверяет профиль AmneziaWG, сохраняет в черновик (имя `AWG-<XX>`) и обновляет кэш счётчика устройств. Ошибки: `AMNEZIA_PREMIUM_CONFIG_FAILED`, `INVALID_PARAMS` |
| `amnezia_premium_revoke` | `{ countryCode }` | Освобождает выданный `country_config` слот страны через `v1/revoke_native_config` шлюза и возвращает его в подписку, затем обновляет кэш каталога (запрос также идёт через локальный прокси Meow). Вызывается **только по явной кнопке пользователя**. Не трогает `gateway_account` устройства приложения. Ошибки: `AMNEZIA_PREMIUM_REVOKE_FAILED` |
| `amnezia_premium_switch` | `{ countryCode }` | **Смена страны подписки в одно нажатие** по ключу, сохранённому пользователем через `amnezia_premium_login`. Работает исключительно с **одним своим управляемым профилем** (записан в `state_dir/amnezia-premium-managed.json` и помечается чипом «Подписка»): при смене страны прежний управляемый профиль удаляется из черновика, а новый создаётся с именем и интерфейсом **новой страны** (`Premium-<XX>`, интерфейс `<XX>` или `<XX>2`, если имя занято ручным профилем) — старые `Premium-PL`/`PL` после перехода на NL больше не остаются. Ручные `.conf` файлы пользователя никогда не заменяются и не удаляются. Логика ротации слота (`plan_switch`): ① если выбранная страна уже активна и профиль в работающем Meow — мгновенный `select_proxy` в группе `VPN` без `apply` и обращения к шлюзу (`premiumSwitchedInstant: true`); ② иначе если страна уже выдана или есть свободный слот — сначала выдача/скачивание нового `.conf` и запись в черновик, затем отзыв прежнего слота **только если** `portal_owned_slot == true` (слот создан самим менеджером) и `lastDownloaded` на шлюзе не менялся с нашей выдачи; ③ если свободных слотов 0 и прежний слот наш — сначала `v1/revoke_native_config` прежнего на шлюзе, затем выдача нового через `v1/native_config` (при неудаче новой выдачи честно сообщает, что слот уже освобождён, и отключает повторный авто-отзыв); ④ если слоты заняты чужими/ручными файлами — отказ без отзыва (`AMNEZIA_SWITCH_NOT_POSSIBLE`). После сохранения черновика пишется `working_dir/pending-select.json` (`restartService: true`) и **сам RPC сразу запускает фоновый `apply-worker`** (не полагаясь на второй браузерный `apply`, который мог оборваться по 25-с таймауту или получить `BUSY`). `apply-worker` при конфликте `rpc-operation.lock` не падает сразу, а ждёт до 60 с с обновлением прогресса `applyJob`; после успешного `apply` при `restartService: true` выполняет **принудительный `/etc/init.d/purrwall restart`** (без `PURRWALL_APPLY`, полный цикл `recover` + `gateway apply` + `awg sync` + чистый procd-старт Meow — иначе новый netifd-интерфейс не начинал передавать трафик до ручного перезапуска службы) и затем выбирает новый профиль в группе `VPN` через `select_proxy` (ретраи до 20 с). Возвращает `{ message, snapshot (с applyJob.running), premiumSwitched: true, profileName }` — UI больше не вызывает `apply` повторно, показывает стадию `applyJob.stage` и блокирует таблетки стран до конца `applyJob.running`. Ошибки: `INVALID_PARAMS`, `AMNEZIA_PREMIUM_UNAVAILABLE`, `AMNEZIA_SWITCH_NOT_POSSIBLE`, `AMNEZIA_PREMIUM_CONFIG_FAILED`, `AMNEZIA_PREMIUM_REVOKE_FAILED`, `AMNEZIA_PREMIUM_SWITCH_PARTIAL` |
| `amnezia_premium_clear` | `{}` | **Удаляет подписку с роутера**: удаляет `/etc/purrwall/amnezia-premium.key`, кэш каталога `state_dir/amnezia-premium.json` и привязку менеджера `amnezia-premium-managed.json` (идемпотентно). К шлюзу не обращается и слоты там не отзывает, профили и ручные `.conf` в `config.json` не удаляет — пользователь удаляет их сам кнопкой корзины. |
| `set_doh` | `{ enabled?, httpPort?, httpsPort?, clientIp?, serverUrl? }` | Включает/выключает DoH и меняет адрес профиля **мгновенно без перезапуска Meow** (DoH — отдельный procd-сервис `purrwall-doh` на своих портах, по умолчанию HTTP 8053 и HTTPS 8443). Непереданные поля **сохраняют текущие значения**. Обновляет сертификаты SAN, `.mobileconfig`, синхронизирует UCI-правила фаервола (приём порта на `wan` и проброс внешнего `443`) и ждёт готовности порта |
| `update_adblock` | `{ adblock: {...} }` | Сохраняет настройки блокировки рекламы в черновик |
| `adblock_refresh` | `{ force?, adblock? }` | Запускает фоновое скачивание/обновление списков рекламы с записью прогресса в `adblockJob` |
| `adblock_check` | `{ domain }` | Проверяет, попадает ли домен под правила блокировки/белого списка |
| `delete_amneziawg` | `{ name }` | Удаление профиля AmneziaWG из черновика |
| `check_updates` | `{}` | Раздельная проверка релизов PurrWall и Meow через GitHub Releases API (независимые друг от друга статусы). Возвращает `{ message, updates, snapshot }`; ничего не устанавливает |
| `update_meow` | `{}` или `{ profile: "tiny"|"meow"|"full"|"tiny-upx"|"upstream", tag?: string }` | Запускает фоновый `update-worker meow` и сразу возвращает `{ message, snapshot }` с `updateJob` (`kind: "meow"`). Без `profile` обновляет **текущую сборку** ядра на свежую версию того же профиля (установленная `meow-tiny` не подменяется тяжёлым upstream). С явным `profile` **меняет сборку ядра** на выбранную: скачивание идёт во flash через официальный GitHub API asset endpoint (`Accept: application/octet-stream`, работает там, где прямой `github.com/.../releases/download` недоступен), SHA-256 проверяется по `SHA256SUMS` релиза форка или `.sha256` upstream, для `tiny-upx` из `.ipk`/`.apk` извлекается `usr/bin/meow` (без `opkg`/`apk`), затем `meow -t` на текущем конфиге **до замены**, бэкап `/usr/bin/meow.bak`, атомарный `mv`, перезапуск службы и проверка готовности API. При любой ошибке прежний бинарник остаётся или возвращается из `meow.bak` с повторным перезапуском, а текст ошибки пишется в `updateJob.error`. Тег `tag` опционален (например `owrt-v0.33.3-3` для форка или `v0.34.1` для upstream). Число методов RPC не меняется — **40**. |
| `update_purrwall` | `{}` | Ручное обновление PurrWall: скачивание архива, проверка SHA-256, запуск bundled `install.sh` (сохраняет UCI и `config.json`), откат при ошибке. Ошибка RPC — `UPDATE_PURRWALL_FAILED` |

## Структуры в `snapshot` и `settings`

### `snapshot.settings` (PurrwallSettingsDto — camelCase)

Базовые: `enabled, allowLan, ipv6, transparentProxy, tcpMode ("redirect"|"tproxy"), udp, dnsHijack, killSwitch, logLevel, mixedPort, apiPort, routingMark`.

Сетевые параметры и совместимость (новые поля в DTO имеют `#[serde(default)]` для совместимости со старыми клиентами, но `settings_view` отдаёт их всегда):
- `fixMtu` (bool, default false), `mtu` (u16, default 1280, валидация **576..=1500**);
- `blockIpv6Leak` (bool, default false);
- `dnsTunnelIsolation` (bool, default false) — при включении контроллер также ставит `dns.enabled = true`;
- `blockLanDoh` (bool, default false);
- `utlsFingerprint` (bool, default false), `utlsProfile` (`"chrome"` | `"random"`, default `"chrome"`, значение `randomized` отвергается валидацией);
- `tlsFragment` (bool, default false) — при `true` валидатор отклоняет с ошибкой «не поддерживается Meow 0.33.3»;
- `blockQuic` (bool, default false);
- `autoCheckUpdates` (bool, default **true**) — только проверка наличия новых версий раз в сутки;
- `autoUpdateMeow` и `autoUpdatePurrwall` (bool, optional, default **false**) — независимое автообновление Meow и PurrWall раз в сутки (устанавливают только при наличии новой версии);
- `purrwallRepo` (string, default `https://github.com/lanore1280-gif/purrwall`), `meowRepo` (string, default `https://github.com/madeye/meow-rs`).

Важно: `settings_view` возвращает строго те поля, которые принимает `PurrwallSettingsDto` (`deny_unknown_fields`) — полный `snapshot.settings` можно передавать обратно в `update_settings` без ошибки round-trip.

### `snapshot.updates`

```json
{
  "lastCheckedAt": null,
  "lastCheckedEpoch": 0,
  "purrwall": { "current": "0.1.0", "latest": "", "updateAvailable": false, "assetName": null, "error": null },
  "meow": { "current": "0.33.3", "latest": "", "updateAvailable": false, "assetName": null, "error": null }
}
```
Сохраняется в `<state_dir>/updates.json` (`/etc/purrwall/state/updates.json`). Статус одного компонента не затирается ошибкой другого.

### `snapshot.router` (живые метрики OpenWrt)

`model` (из `/tmp/sysinfo/model` или `/proc/device-tree/model`), `cpuModel` и `cpuCores` (из `/proc/cpuinfo`), `cpuUsagePercent` (по дельте `/proc/stat` между вызовами, хранится в `cpu-sample.json`; `null` при первом снимке), `loadAverage` (3 числа), `temperatureC` (°C, `null` если термодатчиков нет), `ramTotalMb`, `ramUsedMb`, `ramPercent`, `flashTotalMb`, `flashUsedMb`, `flashPercent` (через `statvfs` `/overlay` или `/`).

### `snapshot.features` (редакция Lite/Full и выбранные допы)

Объект `features` читается из `/etc/purrwall/features.json` (при отсутствии файла — если есть маркер `/etc/purrwall/lite`, возвращаются дефолты Lite, иначе дефолты Full). Поля camelCase:
- `lite` (bool, default `false`) — выбрана редакция Lite;
- `adblockStats` (bool, default `true` в Full / `false` в Lite) — запускать ли фоновый `adblock-stats-daemon` в `/etc/init.d/purrwall`;
- `dohServer` (bool, default `true` в Full / `false` в Lite) — флаг доступности допа DoH-сервера; при `false` `features` CLI также ставит `doh.enabled=false` (но последующее ручное включение в UI через `set_doh` не блокируется);
- `dnsPriorityDaemon` (bool, default `true` в Full / `false` в Lite) — запускать ли фоновый `dns-priority-daemon`;
- `watchdog` (bool, default `true` в Full / `false` в Lite) — запускается ли `purrwall-watchdog` и добавляется ли cron-строка проверки обновлений;
- `kernelProfile` (string) — последний выбранный профиль ядра (`tiny`, `meow`, `full`, `tiny-upx`, `upstream` или пустая строка).

Управление этим файлом и переключением `adblock.enabled` / `doh.enabled` вне web-черновика выполняется командой контроллера `purrwall features` (`install.sh` вызывает её сам): команда атомарно синхронизирует `config.json`, активное поколение `Store` и `current.meow.json`, очищает черновик `Store` и `draft`/`staged` в `rpc-meta.json`, чтобы старый черновик UI не вернул отключённые допы. **Число методов RPC не меняется — остаётся ровно 40.**

### `snapshot.proxies[].latency` и `snapshot.router.dnsPingMs` (источники пинга)

- Для профилей AmneziaWG (`protocol: "wireguard"`, имя из `amneziawg`) — ICMP `ping -I <iface> -c 1 -W 2` с роутера через интерфейс туннеля до `1.1.1.1` (резерв `9.9.9.9`), кэш `working_dir/awg-ping.json` с TTL 2,5 с.
- Для прокси-узлов Meow — сначала свежий записанный нами замер из `working_dir/proxy-delay.json` (возраст < 30 минут, пишется `test_proxy` и `test_group`, значения `0` игнорируются), иначе `history.last().delay` из `/proxies` Meow (только если `delay > 0`).
- Для `DIRECT` и `REJECT` `latency` всегда `null` (в UI `DIRECT` отображается как «напрямую», а не `0 мс`).
- `router.dnsPingMs` (`traffic.router.dnsPingMs`) — отдельная величина: прямой ICMP `ping` с роутера до IP первого DNS-резолвера (`dns_ping_server_ip`, по умолчанию `8.8.8.8`), идёт мимо туннеля по системному маршруту роутера и **не сравнивается** с пингом VPN-туннеля.

### `snapshot.kernel` (текущая сборка ядра и меню её смены)

Объект формируется `updates::kernel_info_view`:
- `profile`: `tiny` | `meow` | `full` | `tiny-upx` | `upstream` — текущий профиль ядра. Определяется по записи `/etc/purrwall/state/meow-kernel.json`, чей `sha256` сверяется с фактическим файлом `/usr/bin/meow` (если бинарник меняли вручную и хеш не совпал — честно возвращается `upstream` как базовый профиль). `install.sh` и воркер `update_meow` записывают `meow-kernel.json` сами при установке ядра.
- `label` (строка для UI, например «meow-tiny (лёгкое)» или «meow-rs (официальное полное)»), `hint` (описание протоколов и кому подходит), `source` (`fork` или `upstream`), `version` (вывод `meow -v`), `binaryMb` (размер файла `/usr/bin/meow` в МБ), `rssMb` (текущий `VmRSS` процесса `meow` из `/proc/<pid>/status` или `null`).
- `profiles`: массив 5 объектов `{ id, label, hint, available, approxMb, packageMb }` — готовый список для выпадающего меню смены ядра в карточке «Ядро Meow» (`UpdatesPanel`). `approxMb` — ожидаемый размер бинарника на flash в МиБ под архитектуру текущего CPU; `packageMb` — размер скачиваемого пакета (для `tiny-upx` отличается от `approxMb`); `available: false` ставится профилям форка, для которых у форка нет raw-сборки под этот CPU (`riscv64`, `x86_64`).

### `snapshot.doh` и `snapshot.amneziaPremium`

- `snapshot.doh`: `{ enabled, clientIp, clientHostKind, customServerUrl, lanIp, wanIp, wanGateway, doubleNat, warnings: string[], httpPort, httpsPort, serverUrl, lanServerUrl, httpServerUrl, profileUrl, httpsProfileUrl, lanProfileUrl, serverAddresses, caUrl, running, activity: { queriesTotal, okQueries, lastQueryEpoch, secondsSinceLast, lastClientIp, lastDomain, activeNow } }`. Секретные ключи и приватные ключи сертификатов в снимок не выводятся.
- `snapshot.amneziaPremium`: `{ storedKey, hasCatalog, planName, subscriptionEndDate, activeDeviceCount, maxDeviceCount, countries: [{ code, name, protocols }], issuedConfigs: [{ countryCode, lastDownloaded, portalUpdatedAt, sourceType }] | null, managed: { countryCode, profileName, interfaceName, lastDownloaded, portalOwnedSlot } | null, mirrorUrl, updatedEpoch }`. `managed` — единственный профиль, которым управляет переключатель подписки; `null`, если ещё ни одного туннеля подписки не создавалось. Сам ключ подписки и `auth_data.api_key` в `snapshot` отсутствуют по построению (whitelist-сериализация).
- `snapshot.adblock.stats`: `{ last1h, last24h, week, topDevices: [{ ip, name, count }] }` — пассивные счётчики блокировок, выведены в карточку «Заблокировано рекламы» рядом с пингом DNS на странице «Обзор».
- `snapshot.dnsPriority`: `{ running, total, reachable, activeIndex, activeServer, failover, pingMs, lastError, updatedEpoch }` — состояние фонового демона `dns-priority-daemon` (отдельный procd-инстанс в `/etc/init.d/purrwall`, пишет `working_dir/dns-priority-status.json`). Демон каждые ~10 с проверяет отрендеренный список `dns.nameserver` сверху вниз и применяет в Meow через `PATCH /configs` только **первый доступный** сервер (без перезапуска Meow). Для DoH в список добавляется `?proxy=<тег>` (или `&proxy=`, если query уже есть), для обычного IP/DoT — `#<тег>` прокси-группы; список берётся из `config.dns.nameserver` пользователя, а не фиксированных адресов.
- `snapshot.applyJob`: `{ running, done, percent, stage, error, updated_epoch }` — прогресс фонового `apply`. Пока `running: true`, UI показывает баннер «Применяем изменения на роутере…» и блокирует кнопки применения в шапке (страница автоматически опрашивает `snapshot` каждые 3 с).

## Коды ошибок

Ответ JSON-RPC 2.0 при бизнес-ошибке: `{"jsonrpc":"2.0","id":...,"result":[0,{"error":{"code":"...","message":"..."}}]}` (контракт LuCI harness и `api.ts` обрабатывает поле `error` внутри result). Коды включают `INVALID_PARAMS`, `VALIDATION_ERROR`/`VALIDATION_FAILED` (из валидатора), `UPDATE_MEOW_FAILED`, `UPDATE_PURRWALL_FAILED`, `METHOD_NOT_FOUND` и коды стора/конфига. `message` очищается от секретов.
