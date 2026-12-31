# Пакет OpenWrt для PurrWall (`0.1.2`)

Эталонный бандл `build-bundle.sh`: **aarch64**. Мульти-арх бандлы `build-variant.sh`: **aarch64, armv7 (hf/a9/sf), riscv64, x86_64, mips, mipsel**. Поддерживаются **OpenWrt 23.05 и 24.10 (opkg)** и **OpenWrt 25.12+ (apk)**.

## Почему один пакет ставится и на opkg, и на apk

`meow.apk` из OpenWrt 25.12 имеет новый бинарный формат apk v3 (заголовок `ADBd`), который не распаковывается обычным `tar -xzf` на старых системах. Поэтому `build-bundle.sh` извлекает **чистый официальный статический musl-бинарник Meow** на этапе сборки архива на ПК из закреплённого релизного архива `meow-v0.33.3-aarch64-unknown-linux-musl.tar.gz` (проверка SHA-256 по файлу `.sha256` релиза + проверка ELF заголовка `EM_AARCH64` и отсутствия `PT_INTERP`).

В архив пакета кладётся:
- `meow` — чистый ELF бинарник Meow (0755);
- `install.sh`, `uninstall.sh`, `conffiles`, `MANIFEST.sha256`;
- `rootfs/` — дерево файлов для `/`.

## Что делает `install.sh`

1. Проверяет запуск от root и наличие `/etc/openwrt_release`, определяет семейство CPU (`aarch64`, `armv7` с учётом VFP, `riscv64`, `x86_64`, `mips`, `mipsel`) и проверяет, что собранный контроллер реально запускается на роутере. Пакетный менеджер (`apk` или `opkg`) **не требуется** для бинарей из архива.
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

- `/usr/libexec/purrwall/curl` — bundled static musl curl 8.24.0 (**только в Full**, SHA-256 проверяется на этапе сборки; в **Lite** файл не ставится — шлюз запрашивается встроенным чистым Rust HTTP/1.1 клиентом контроллера). Used for Amnezia API gateway requests (`https://gw.amnezia.org/v1/...`): encrypted `key_payload`/`api_payload` envelope is piped via stdin (`--data-binary @-`), sent through Meow's local HTTP proxy (`general.mixed_port`, default `127.0.0.1:7890`) so it exits inside the VPN tunnel (direct WAN may be intercepted/reset by ISP), with one direct retry if the proxy port is unreachable. Decrypted `api_key` never appears in argv.
- `/etc/init.d/purrwall` also runs the `dns-priority-daemon` procd instance (`purrwall dns-priority-daemon`): every ~10s it probes `dns.nameserver` top-to-bottom and applies the first reachable server to Meow via `PATCH /configs` without restarting Meow.
- `/etc/purrwall/amnezia-premium.key` — stored subscription `vpn://` key (`0600`); removed manually on uninstall of config only if user deletes it. Public UCI/manager docs never print it.
- `/etc/init.d/purrwall-doh` — standalone procd `uhttpd` instance for DoH (HTTP 8053 / HTTPS 8443 by default). `doh-sync` opens TCP port in `wan` and redirects external TCP `443` to the DoH HTTPS port while DoH is enabled, and cleans both rules when disabled.

## Multi-arch и Lite бандлы (`build-variant.sh` и новый `install.sh`)

> Полный план, матрица ядер и ограничения железа — в [../docs/EDITIONS_AND_PLAN.md](../docs/EDITIONS_AND_PLAN.md). Классический `build-bundle.sh` по-прежнему собирает только эталонный `Full aarch64` с вшитыми `meow` и `curl` (используется старым контейнерным runner-ом); для мульти-арх и Lite используется `openwrt/build-variant.sh`. Сборки публикуются в GitHub Releases только по явной команде владельца репозитория.

### Имена артефактов
- Full: `purrwall-<версия>-<arch>.tar.gz` (`arch` = `aarch64`, `armv7`, `riscv64`, `x86_64`, `mips`, `mipsel`) + `.sha256`.
- Lite: `purrwall-<версия>-<arch>-lite.tar.gz` + `.sha256`.
- Параметр `--no-kernel` не кладёт `meow` внутрь архива (архив ~1,4–2,5 МБ): `install.sh` ставит ядро из пакета, если оно там есть, иначе скачивает выбранный профиль на самом роутере во flash. С вшитым ядром `--kernel-profile tiny` Lite-комплект `aarch64` содержит **несжатый** `meow-tiny` (7 963 904 байта raw ELF, ~4,9 МБ в `.tar.gz`).

### Параметры `build-variant.sh`
`--arch <aarch64|armv7|riscv64|x86_64|mips|mipsel>`, `--lite`/`--full`, `--kernel-profile <tiny|meow|full|tiny-upx|upstream>` (по умолчанию `tiny` для Lite и `upstream` для Full), `--no-kernel`, `--kernel-binary <путь>`, `--controller-binary <путь>` (обязателен для локальной упаковки MIPS — собранного через CI), `--fork-suffix <armv7|armv7-a9|armv7-sf>` (для ARMv7 ядра точного float ABI), `--pkg-arch <OpenWrt pkg arch>` (для пакета `tiny-upx`), `--fork-tag <owrt-...>`, `--meow-version <0.33.3>` (для upstream), `--skip-frontend`.

Проверки на этапе сборки: ELF machine (`EM_AARCH64=183`, `EM_ARM=40`, `EM_RISCV=243`, `EM_X86_64=62`, `EM_MIPS=8`), статичность (нет `PT_INTERP`, проверяются и ELF32, и ELF64), отсутствие локальных путей/имён пользователя и UUID рабочих каталогов в контроллере, проверка SHA-256 ядер по `SHA256SUMS` форка или `.sha256` upstream. **UPX при сборке никогда не применяется** — профиль `tiny-upx` лишь извлекает уже сжатый upstream пакет (проверив SHA-256 самого `.ipk`/`.apk` по `SHA256SUMS`). В Lite: пустой маркер `LITE`, нет `curl` и `.woff2` шрифтов (добавляется системный шрифт в `app.css`), `MANIFEST.sha256` строится только по фактически лежащим файлам.

Подготовлен ручной GitHub Actions workflow `.github/workflows/multiarch.yml` (триггер **только** `workflow_dispatch`, сам по push не запускается): собирает Full и Lite бандлы для всех шести архитектур (MIPS/MIPSEL контроллеры через nightly `-Z build-std` + musl cross toolchain `musl.cc`), гоняет `tests/package-lifecycle` в Docker (Alpine + nftables) и прикладывает архивы к артефактам workflow. Запуск workflow и выкладка релиза — только после разрешения владельца.

### Флаги и неинтерактивный контракт `install.sh`
- **Неинтерактивность** наступает при `--non-interactive`, `PURRWALL_NONINTERACTIVE=1`, `PW_YES=1`, `CI=true` или если stdin/stdout не TTY. Меню запускается только при реальном TTY или явном `--interactive` на TTY. В неинтерактиве ввод с клавиатуры **никогда не читается**. `installer/purrwall-ssh.sh` запускает внутренний `install.sh` с `PURRWALL_NONINTERACTIVE=1 ./install.sh --non-interactive`.
- **Сохранение совместимости при апгрейде (неинтерактив, без флагов ядра и допов)**:
  - существующий `/usr/bin/meow` **не перезаписывается**; если его нет — копируется побайтно `$PKG_DIR/meow` (0755), либо скачивается дефолтный профиль, если пакет собран с `--no-kernel`;
  - в `Full` без явных флагов допов `/etc/purrwall/config.json` остаётся побайтно неизменным (проверяется lifecycle-кейсом B), `features.json` записывается с дефолтами Full (`lite=false`, все демоны `true`), watchdog и cron сохраняются;
  - строгий `uci-normalize`, бэкап всех управляемых файлов (включая `features.json`, маркер `lite` и `curl`), полный откат при ошибке `rpcd`/службы (включая восстановление прежнего `/usr/bin/meow` через атомарный `mv`).
- **Флаги выбора**: `--lite`/`--full`, `--kernel <tiny|meow|full|tiny-upx|upstream|keep|bundled>`, `--meow-version <tag>` (для форка тег `owrt-...` либо номер `0.33.3` — установщик сам найдёт подходящий `owrt-v0.33.3-*`; для upstream `0.33.3` или `v0.33.3`), `--purrwall-version <tag>` (скачать релиз PurrWall с GitHub под этот CPU и редакцию с проверкой `.sha256`, распаковать на flash и продолжить установку из него), `--with-adblock`/`--no-adblock`, `--with-adblock-stats`/`--no-adblock-stats`, `--with-doh`/`--no-doh` (включает и флаг допа, и `doh.enabled` в рантайме), `--with-dns-priority`/`--no-dns-priority`, `--with-watchdog`/`--no-watchdog` (также принимаются формы `--doh=on|off` и т.п.), `--no-meow` (не трогать ядро; при отсутствии `/usr/bin/meow` ставит UCI `enabled='0'`), `--dry-run` (показать детект и сводку меню без единого изменения в системе), `--repo owner/repo`, `--fork-repo owner/repo`, `--upstream-meow-repo owner/repo`, `PURRWALL_LANG=en` для английского меню (по умолчанию русский).
- **Дефолт Lite при отсутствии флагов допов**: вызывается `purrwall features --lite` — VPN (TPROXY, группы, AmneziaWG/`.conf`/`vpn://`, переключение стран Premium) работает сразу, а `adblock.enabled=false`, `doh.enabled=false`, `adblockStats=false`, `dnsPriorityDaemon=false`, `watchdog=false`. `curl` не копируется, а прежний `/usr/libexec/purrwall/curl` удаляется (есть в бэкапе для отката): клиент шлюза Amnezia переходит на встроенный чистый Rust HTTP/1.1 транспорт через локальный HTTP-прокси Meow. Если реклама включена отдельным флагом `--with-adblock`, статистика рекламы может быть включена или выключена независимо (`--with-adblock-stats` / `--no-adblock-stats`).
- **Ядро из меню или флагов**: скачивается в `$DL_DIR` на `/overlay` (не в RAM `/tmp`), SHA-256 сверяется по `SHA256SUMS` релиза форка или `.sha256` upstream, для `tiny-upx` из `.ipk`/`.apk` извлекается только `usr/bin/meow` (без `opkg`/`apk` установки, без конфликтов пакетов). Кандидат проверяется запуском `--version`/`-v`, живой `/usr/bin/meow` заменяется атомарно через `/usr/bin/.meow.new.$$` + `mv` (без `ETXTBSY`), прежний бинарник сохраняется в бэкапе на случай отката; дополнительно при старте службы `init.d` выполняет `meow -t` (при ошибке — rollback установки).
- **Особенности выбора CPU**: `arm_cortex-a9` без суффикса и без VFP в `/proc/cpuinfo` получает ядро `armv7-sf` (softfloat) и НЕ получает upstream `armv7` hardfloat (для softfloat upstream не предлагается). `riscv64` и `x86_64` сырого ядра форка не имеют — для них скачиваются ядра upstream `meow-rs` (`riscv64gc-unknown-linux-musl` / `x86_64-unknown-linux-musl`) или профиль ядра выбирается явно. На big-endian `mips_24kc` у ядер форка на rustls/quinn нет ECH/restls/JLS, TLS-отпечаток игнорируется с предупреждением. При `MemTotal < 32 МБ` меню честно предупреждает о риске OOM даже на Lite.

## Смена сборки ядра из панели LuCI («Ядро Meow»)

В карточке «Обновления PurrWall и Meow» → «Ядро Meow» отображается не только версия, но и **какая сборка сейчас стоит**: `meow-tiny`, `meow lightweight` (+SS/VMess/AnyTLS), `meow-full`, `meow-tiny-upx` или официальный `meow-rs`, а также размер файла и текущий `VmRSS` процесса ядра. Ниже — выпадающее меню смены сборки, где **каждый пункт содержит ожидаемый размер файла на flash в МиБ под архитектуру вашего CPU** (для `tiny-upx` также указан размер скачиваемого пакета; профили форка без raw-сборки для CPU вроде `riscv64`/`x86_64` отключены с пометкой «нет сборки для этого CPU») и кнопка «Сменить ядро» с окном подтверждения (с предупреждениями: сколько узлов SS/VMess/AnyTLS в текущем конфиге не заработает в `tiny`, и что `tiny-upx` распаковывается в ОЗУ).

Переключение выполняется существующим RPC `update_meow` с параметром `{ profile, tag? }` (число методов RPC не меняется — 40, отдельные разрешения ACL/rpcd не нужны). Вся логика скачивания, проверки SHA-256 и `meow -t` до замены, бэкапа `/usr/bin/meow.bak`, перезапуска службы и автоотката в `updates.rs` идентична штатному обновлению ядра и работает с прогресс-баром на этой же карточке. Обычное «Обновить Meow» и автообновление раз в сутки обновляют текущую сборку, не заменяя лёгкий `tiny` тяжёлым upstream.
