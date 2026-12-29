# Контракт RPC PurrWall (ubus / JSON-RPC)

Обновлено: **2026-12-29** (RC1). Серверная реализация: `crates/purrwall-controller/src/rpc.rs` (`handle_rpc` → `RpcServer::dispatch`).

## Транспорт и безопасность

Браузер LuCI вызывает `POST /ubus` (`credentials: 'same-origin'`, JSON-RPC 2.0 `method: "call"`, параметры `[sessionId, "purrwall", "<method>", { ... }]`). Сессию и `endpoint` `/ubus` передаёт LuCI view `main.js` через `window.PurrwallRuntime` (для production-бандла API берётся из реальной LuCI сессии, Preview-режим в сборке пакета не используется).

- Имя ubus-объекта: **`purrwall`**.
- Права в `usr/share/rpcd/acl.d/luci-app-purrwall.json`: в `read` разрешён **только** `snapshot`; в `write` — 22 мутирующих/выполняющих методов. Никаких `file`/`uci` широких разрешений.
- Wrapper `/usr/libexec/rpcd/purrwall` принимает только строго фиксированный список имён методов в `case` и вызывает `/usr/bin/purrwall rpc <method>` (JSON на stdin, без интерполяции shell). Произвольное имя метода отклоняется кодом выхода 1.
- Секреты (ключи AWG, UUID/пароли прокси, секрет API, URL подписок) редактируются (`redact`) в ошибках и не попадают в `snapshot` и ответы RPC. Профили AmneziaWG в снапшоте отдаются без приватных ключей (`id, name, interfaceName, server, port, countryCode, mtu, hasObfuscation`).

## Все 23 метода

| Метод | Параметры | Назначение и возврат |
|---|---|---|
| `snapshot` | `{}` | Полный снапшот (`AppSnapshot`): `revision`, `dirty`, `applying`, `service`, `traffic`, `router`, `updates`, `proxies`, `groups`, `rules`, `clients`, `diagnostics`, `events`, `settings`, `dns`, `subscriptions`, `amneziawg` |
| `service` | `{ action: "start"\|"stop"\|"restart" }` | Управление службой через procd (`/etc/init.d/purrwall`) |
| `select_proxy` | `{ group, proxy }` | Мгновенное переключение `select`-группы через Meow API `PUT /proxies/{group}` — **без перезапуска службы**. Ответ содержит свежий `snapshot` |
| `test_proxy` | `{ proxy }` | Проверка задержки одного узла через Meow API |
| `test_group` | `{ group }` | Параллельный опрос узлов группы с **жёстким общим бюджетом < 12 с** (ранний возврат уже проверенных при зависании). Возвращает `message` со счётчиком отвечающих и `snapshot` |
| `update_settings` | `{ settings: PurrwallSettingsDto }` | Сохраняет настройки в **черновик** (`draft`) без немедленной смены работающей сети; возвращает `dirty: true` |
| `update_dns` | `{ dns: DnsSettingsDto }` | Сохраняет DNS-настройки в черновик с валидацией |
| `save_rule`, `delete_rule`, `move_rule` | DTO правила / `id` / `id, direction` | Изменение правил в черновике. Финальный `MATCH` защищён от удаления и перемещения |
| `save` | `{}` | Сохраняет черновик в стейдж без перезапуска службы |
| `apply` | `{}` | Транзакционное применение: валидация → `meow -t` → AWG sync → firewall → перезапуск → readiness check; при ошибке автоматический rollback к known-good |
| `revert` | `{}` | Отклоняет черновик, возвращая сохранённую конфигурацию |
| `validate` | `{}` | Внутренняя валидация схемы + реальный прогон `meow -t` на кандидате |
| `diagnostics` | `{}` | Проверка компонентов (`config`, `meow`, `api`, `dns`, `gateway`) с результатами в `snapshot.diagnostics` |
| `import_proxy` | `{ link }` | Импорт share-ссылки (`vless://`, `trojan://`, `ss://`, `vmess://`, `hy2://`) в черновик |
| `save_subscription`, `delete_subscription` | `{ name, url?, interval?, proxy? }` / `{ name }` | Управление подписками в черновике; URL не раскрываются в снапшоте |
| `import_amneziawg` | `{ content, format: "auto"\|"conf"\|"vpn", name? }` | Импорт `.conf` текста или `vpn://` ссылки в черновик; профиль материализуется как штатный UCI/netifd интерфейс с `proto amneziawg` (виден в LuCI → Сеть → Интерфейсы) и попадает в группу `VPN` |
| `delete_amneziawg` | `{ name }` | Удаление профиля AmneziaWG из черновика |
| `check_updates` | `{}` | Раздельная проверка релизов PurrWall и Meow через GitHub Releases API (независимые друг от друга статусы). Возвращает `{ message, updates, snapshot }`; ничего не устанавливает |
| `update_meow` | `{}` | Ручное обновление ядра Meow: скачивание в `/tmp`, проверка SHA-256 из `.sha256` релиза, распаковка `.tar.gz`/`.ipk`, `meow -t` до замены, бэкап `/usr/bin/meow.bak`, замена и проверка перезапуска. При ошибке — откат из `meow.bak` и RPC-ошибка `UPDATE_MEOW_FAILED` |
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

## Коды ошибок

Ответ JSON-RPC 2.0 при бизнес-ошибке: `{"jsonrpc":"2.0","id":...,"result":[0,{"error":{"code":"...","message":"..."}}]}` (контракт LuCI harness и `api.ts` обрабатывает поле `error` внутри result). Коды включают `INVALID_PARAMS`, `VALIDATION_ERROR`/`VALIDATION_FAILED` (из валидатора), `UPDATE_MEOW_FAILED`, `UPDATE_PURRWALL_FAILED`, `METHOD_NOT_FOUND` и коды стора/конфига. `message` очищается от секретов.
