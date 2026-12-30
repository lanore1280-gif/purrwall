# Пакет OpenWrt для PurrWall (`0.1.1`)

Архитектура бандла: **aarch64**. Поддерживаются **OpenWrt 23.05 и 24.10 (opkg)** и **OpenWrt 25.12+ (apk)**.

## Почему один пакет ставится и на opkg, и на apk

`meow.apk` из OpenWrt 25.12 имеет новый бинарный формат apk v3 (заголовок `ADBd`), который не распаковывается обычным `tar -xzf` на старых системах. Поэтому `build-bundle.sh` извлекает **чистый официальный статический musl-бинарник Meow** на этапе сборки архива на ПК из закреплённого релизного архива `meow-v0.33.3-aarch64-unknown-linux-musl.tar.gz` (проверка SHA-256 по файлу `.sha256` релиза + проверка ELF заголовка `EM_AARCH64` и отсутствия `PT_INTERP`).

В архив пакета кладётся:
- `meow` — чистый ELF бинарник Meow (0755);
- `install.sh`, `uninstall.sh`, `conffiles`, `MANIFEST.sha256`;
- `rootfs/` — дерево файлов для `/`.

## Что делает `install.sh`

1. Проверяет запуск от root, наличие `/etc/openwrt_release` и архитектуру `aarch64`/`arm64`. Пакетный менеджер (`apk` или `opkg`) **не требуется**.
2. Проверяет, что собранный под ARM64 бинарь `purrwall` запускается (`purrwall --version`) до изменения системных файлов.
3. Делает бэкап всех управляемых файлов (включая `/usr/bin/meow.bak`-непересекающиеся файлы, hotplug и `/etc/crontabs/root`) в `$WORK/backup`. При любой ошибке `trap cleanup` откатывает файлы и, если `install.sh` сам ставил `meow`, удаляет его.
4. Копирует бинарник `meow` в `/usr/bin/meow` с правами `0755` **только если `/usr/bin/meow` ещё не существует или не исполняемый**. Существующий системный Meow никогда не перезаписывается — обновления Meow выполняются отдельно.
5. Модули ядра в архив **не вшиваются**. Проверяет `kmod-nft-tproxy`, `kmod-nft-socket`, `kmod-amneziawg` и `amneziawg-tools` (через `/proc/modules`, `/lib/modules/*`, `modprobe` и статус в `apk`/`opkg`; для `awg` — также `command -v`). Недостающие пакеты автоматически ставит через системный менеджер (`apk update` + `apk add <pkg>` на OpenWrt 25.12+, `opkg update` + `opkg install <pkg>` на 23.05/24.10). Каждый пакет ставится по отдельности, чтобы отсутствие `kmod-amneziawg` в стандартном репозитории OpenWrt не мешало поставить TPROXY-модули. Если пакета нет в репозитории или установка пакета упала — выводится понятный WARNING на stderr, но `install.sh` **не прерывается**. Автоустановленные системные kmod-пакеты при откате не удаляются (это штатные зависимости ОС).
6. Нормализует и строго валидирует UCI `/etc/config/purrwall` (неизвестные опции отклоняются с откатом).
7. Копирует init-скрипты `purrwall` и `purrwall-firewall`, rpcd-плагин (40 методов), ACL, меню LuCI, `main.js` и ассеты (включая `logo.png` 16,3 КБ) и hotplug-скрипт `/etc/hotplug.d/iface/95-purrwall` (0755).
8. При первой установке создаёт `/etc/purrwall/config.json` (0600). При обновлении существующие `config.json` и UCI сохраняются.
9. Включает rc-симлинки (при чистой установке UCI `enabled=1` и служба сразу стартует в безопасном режиме `MATCH → DIRECT`), добавляет идемпотентную строку проверки обновлений в `/etc/crontabs/root` (`23 * * * * ... # purrwall-update-check` — почасовой лёгкий тик, проверка наличия не чаще 24 ч, а автоматическая установка выполняется только при включённых отдельных переключателях автообновления Meow и PurrWall) и перезапускает `rpcd` с ожиданием регистрации объекта `purrwall` в `ubus` (при неудаче — полный откат).

## Hotplug и восстановление маршрутов

`/etc/hotplug.d/iface/95-purrwall` срабатывает на `ACTION=ifup` для не-LAN интерфейсов (WAN, wwan и т.д., `lo`/`br-lan`/`lan` исключены). Защищается `mkdir`-блокировкой `/tmp/purrwall-hotplug.lock` от параллельных запусков и через 2 секунды в фоне запускает `purrwall gateway hotplug`.

Команда `purrwall gateway hotplug` (`SystemGateway::hotplug_repair`):
- повторяет `sysctl ip_forward` и создаёт/обновляет `ip rule fwmark ...` + `ip route replace local default dev lo table ...` (если прозрачный шлюз включён);
- заново резолвит адреса серверов прокси и **IP Endpoint AmneziaWG** и атомарно обновляет их в сетах `upstream4` и `upstream6` одной nft-транзакцией (`flush set` + `add element`, без `flush table` — активные соединения и счётчики не сбрасываются);
- если nft-таблица пропала — восстанавливает её без включения kill-switch drop на живой сети.

## Uninstall

- `./uninstall.sh` — останавливает сервис, снимает gateway-правила/маршруты/sysctls и AWG-интерфейсы, удаляет файлы PurrWall, hotplug и строку cron. Конфиги (`/etc/config/purrwall`, `/etc/purrwall`) и `/usr/bin/meow` сохраняются.
- `./uninstall.sh --purge` — дополнительно удаляет `/etc/config/purrwall`, `/etc/purrwall`, `/var/lib/purrwall`, `/usr/bin/meow`, `/usr/bin/meow.bak` и временные файлы Meow.

## Сборка и тесты

```sh
bash openwrt/build-bundle.sh            # собирает UI+lint, ARM64 musl purrwall, извлекает meow и пакует tar.gz
bash tests/package-lifecycle/run.sh     # в Docker (Alpine + реальный nftables): кейсы A–E + D2 (opkg-only)
```
Скрипт пакета тестируется на Linux x86_64 бинарях (в тестовом контейнере подменяются только исполняемые файлы архитектуры; все `install.sh`/`uninstall.sh`/init/rpcd/UCI/nft-операции исполняются настоящие). Реальный `procd`/`rpcd`/`netifd` на железе — отдельный on-device этап.


## Amnezia Premium keys and DoH service (package notes)

- `/usr/libexec/purrwall/curl` — bundled static aarch64-musl curl 8.24.0 (SHA-256 checked at build time). Used for Amnezia API gateway requests (`https://gw.amnezia.org/v1/...`): encrypted `key_payload`/`api_payload` envelope is piped via stdin (`--data-binary @-`), sent through Meow's local HTTP proxy (`general.mixed_port`, default `127.0.0.1:7890`) so it exits inside the VPN tunnel (direct WAN may be intercepted/reset by ISP), with one direct retry if the proxy port is unreachable. Decrypted `api_key` never appears in argv.
- `/etc/init.d/purrwall` also runs the `dns-priority-daemon` procd instance (`purrwall dns-priority-daemon`): every ~10s it probes `dns.nameserver` top-to-bottom and applies the first reachable server to Meow via `PATCH /configs` without restarting Meow.
- `/etc/purrwall/amnezia-premium.key` — stored subscription `vpn://` key (`0600`); removed manually on uninstall of config only if user deletes it. Public UCI/manager docs never print it.
- `/etc/init.d/purrwall-doh` — standalone procd `uhttpd` instance for DoH (HTTP 8053 / HTTPS 8443 by default). `doh-sync` opens TCP port in `wan` and redirects external TCP `443` to the DoH HTTPS port while DoH is enabled, and cleans both rules when disabled.
