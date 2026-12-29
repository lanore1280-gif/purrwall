<div align="center">

<img src="app/public/assets/logo.png" alt="PurrWall" width="96" />

# PurrWall

**Маршрутизация трафика и VPN-шлюз для OpenWrt: Rust-контроллер, ядро Meow, нативный AmneziaWG через netifd/UCI и современный LuCI-интерфейс.**

[Русский](README.md) · [English](README.en.md)

![OpenWrt](https://img.shields.io/badge/OpenWrt-23.05%2B%20%7C%2025.12-00B5E2?logo=openwrt&logoColor=white)
![Rust](https://img.shields.io/badge/Rust-static%20musl-DEA584?logo=rust&logoColor=black)
![LuCI](https://img.shields.io/badge/LuCI-React%20UI-61DAFB?logo=react&logoColor=black)
![Arch](https://img.shields.io/badge/Release%20arch-aarch64-orange)
![License](https://img.shields.io/badge/License-MIT-green)

</div>

---

> **Статус:** `0.1.0-rc1` (Release Candidate 1) · архитектура **ARM64 (`aarch64`, musl)**  
> Пакет работает с обоими менеджерами пакетов OpenWrt — **`opkg`** (23.05 / 24.10) и **`apk`** (25.12+).

## Содержание

- [Возможности](#возможности)
- [Скриншоты](#скриншоты)
- [Установка из релиза](#установка-из-релиза)
- [Первоначальная настройка](#первоначальная-настройка)
- [Обновление и удаление](#обновление-и-удаление)
- [Сборка из исходников](#сборка-из-исходников)
- [Приватность и архитектура](#приватность-и-архитектура)

## Возможности

- **Нативный AmneziaWG в ядре Linux через netifd/UCI**
  - Профили создаются как штатные OpenWrt-интерфейсы `proto amneziawg` и видны в стандартном разделе **LuCI → Сеть → Интерфейсы**.
  - Импорт `.conf`-файлов, текста конфигурации и ссылок `vpn://`, поддержка параметров AmneziaWG 3.1.
  - Мгновенный выбор активного туннеля на главной странице через `select`-группу Meow — **без перезапуска службы и обрыва соединений**.
  - Точечные операции `network.interface.<if> up/down` вместо глобального `network reload` — netifd и Wi-Fi не перезагружаются при смене профиля.
- **Политика маршрутизации и шлюз `VPN-ROUTE`**
  - Два режима: **«Из списка маршрутизации»** (по спискам, остальной трафик напрямую) и **«Весь трафик»**.
  - Пользовательские списки с именами и своим маршрутом (`VPN`, `DIRECT`, `REJECT`), доменами, подсетями/IP и **списками сообщества** (формат `.mrs`).
  - Редактирование прямо на странице (inline), без всплывающих окон; исключения для отдельных доменов и загрузок.
  - Кнопка **«Отключить / Включить VPN»** переключает шлюз мгновенно; поведение при выключении зависит от **Kill Switch** (пропускать напрямую или ограничивать трафик списков).
- **Протоколы и подписки через Meow**
  - VLESS (TCP, WebSocket, XHTTP, TLS, REALITY), Trojan, Shadowsocks, VMess, Hysteria2.
  - Импорт share-ссылок (`vless://`, `ss://`, `trojan://`, `vmess://`, `hy2://`), подписки, группы `select` / `url-test` / `fallback`.
- **Сетевая совместимость и DNS** (каждая опция настраивается отдельно)
  - **Коррекция MTU / TCP MSS** (576–1500, по умолчанию 1280) в nftables и потолок MTU для интерфейсов AmneziaWG.
  - **DNS через VPN-туннель** с соблюдением правил маршрутизации (`respect-rules`).
  - **Контроль внешних DoH/DoT в LAN**, **профиль TLS-клиента uTLS** (`chrome` / `random`), перевод **QUIC на TCP**, ограничение транзитного IPv6 при IPv4-туннеле.
  - Режимы DNS: `fake-ip` или `redir-host`; автоматическое перенаправление DNS клиентов LAN.
- **Прозрачный шлюз и стабильность**
  - TPROXY (TCP/UDP) или REDIRECT; транзакционное применение с проверкой `meow -t` и автоматическим **откатом при ошибке**.
  - Совместимость с **Software/Hardware Flow Offloading** OpenWrt (VPN-интерфейсы получают `notrack`, прямой трафик продолжает ускоряться; `nft flush flowtable` не используется).
  - Восстановление маршрутов и адресов endpoints при переподключении WAN (`hotplug`) без сброса активных потоков.
- **Интерфейс LuCI (React)**
  - Светлая и тёмная темы, изоляция стилей от темы LuCI Bootstrap.
  - Интерактивный график скорости загрузки и отдачи: точки следуют за курсором, всплывающая подсказка со временем и скоростями.
  - Мониторинг роутера: загрузка CPU, температура, RAM, flash, задержка DNS и задержка туннелей.
  - Опрос состояния автоматически приостанавливается, когда вкладка браузера скрыта.
- **Обновления вручную с контролем целостности**
  - Независимые обновления **PurrWall** и **Meow** через официальный GitHub Releases API, со шкалой прогресса в фоне.
  - Проверка **SHA-256** по файлу `.sha256` релиза. По умолчанию установка только вручную; отдельные переключатели **«Автообновление Meow (раз в сутки)»** и **«Автообновление PurrWall (раз в сутки)»** включают независимую автоустановку новых версий (выключены по умолчанию).
  - Перед заменой Meow выполняется `meow -t`, сохраняется `/usr/bin/meow.bak` и предусмотрен автоматический откат. Обновление PurrWall сохраняет все пользовательские конфигурации и списки.

## Скриншоты

| Обзор сети — тёмная тема | Обзор сети — светлая тема |
| :---: | :---: |
| ![Обзор тёмная](docs/screenshots/overview-dark.png) | ![Обзор светлая](docs/screenshots/overview-light.png) |

| Маршрутизация и списки | Параметры сети и совместимости |
| :---: | :---: |
| ![Маршрутизация](docs/screenshots/routing-dark.png) | ![Настройки](docs/screenshots/settings-dark.png) |


![Автообновление Meow и PurrWall](docs/screenshots/updates-panel-dark.png)

## Установка из релиза

### Требования

- OpenWrt **23.05+** или **25.12+** на **aarch64** (например, устройства на MediaTek Filogic), свободное место во flash ~12–16 МБ и RAM ~50 МБ под процесс Meow.
- Для AmneziaWG нужны пакеты `kmod-amneziawg` и `amneziawg-tools` (установщик использует встроенные проверенные пакеты из комплекта для поддерживаемой версии OpenWrt или штатный менеджер пакетов).

### SSH-установщик прямо на роутере (меню 1–5 и y/n)

Скрипт `installer/purrwall-ssh.sh` работает **непосредственно на роутере** внутри SSH-сессии (BusyBox `ash`, без `scp`/`sftp`/`python` на роутере). Пакет и контрольную сумму **роутер скачивает сам напрямую с GitHub** через официальный Releases API, а вы только выбираете пункт меню (`1`–`5`, `0` — выход) и отвечаете `y` / `n` (`Enter` — дефолт):

- `1` — установить или обновить PurrWall (конфиги, списки и профили сохраняются; резервная копия в `/tmp` на роутере);
- `2` — диагностика состояния роутера, службы, интерфейсов и списков (ничего не меняет);
- `3` — скачать пакет на роутер в `/tmp` и проверить SHA-256 без установки;
- `4` — сохранить резервную копию конфигов на роутере (`/tmp`);
- `5` — удалить PurrWall (выбор `y/n`: с сохранением конфигов или полностью).

**Windows — одним кликом:** скачайте файл `Install-PurrWall-SSH.cmd` из [последнего релиза](https://github.com/lanore1280-gif/purrwall/releases/latest) и запустите двойным кликом (по умолчанию `192.168.1.1` и `root`, просто нажимайте Enter или введите свои значения). Либо выполните в PowerShell:

```powershell
irm https://github.com/lanore1280-gif/purrwall/releases/latest/download/Install-PurrWall-SSH.cmd -OutFile "$env:TEMP\Install-PurrWall-SSH.cmd"; & "$env:TEMP\Install-PurrWall-SSH.cmd"
```

**Linux / macOS — одна команда в терминале ПК:**

```sh
curl -fsSL https://raw.githubusercontent.com/lanore1280-gif/purrwall/main/installer/purrwall-ssh.sh -o /tmp/purrwall-ssh.sh && ssh root@192.168.1.1 'cat > /tmp/purrwall-ssh.sh' < /tmp/purrwall-ssh.sh && ssh -t root@192.168.1.1 'sh /tmp/purrwall-ssh.sh; rc=$?; rm -f /tmp/purrwall-ssh.sh; exit $rc'
```

**Если вы уже вошли на роутер по SSH** (`ssh root@192.168.1.1`), достаточно двух команд прямо на роутере:

```sh
uclient-fetch -q -O /tmp/purrwall-ssh.sh https://raw.githubusercontent.com/lanore1280-gif/purrwall/main/installer/purrwall-ssh.sh
sh /tmp/purrwall-ssh.sh
```

### Команды (на роутере по SSH)

Скачайте архив `purrwall-0.1.0-aarch64-rc1.tar.gz` и файл `purrwall-0.1.0-aarch64-rc1.tar.gz.sha256` со [страницы Releases](https://github.com/lanore1280-gif/purrwall/releases) на свой ПК и скопируйте на роутер в `/tmp` (или скачайте архив сразу на роутере через `uclient-fetch`).

```sh
cd /tmp
sha256sum -c purrwall-0.1.0-aarch64-rc1.tar.gz.sha256
tar -xzf purrwall-0.1.0-aarch64-rc1.tar.gz -C /tmp
cd /tmp/purrwall-0.1.0-aarch64-rc1
./install.sh
```

После установки откройте **LuCI → Службы → PurrWall**  
или адрес: `http://<IP-роутера>/cgi-bin/luci/admin/services/purrwall`.

> **Совет:** после установки нажмите в браузере **Ctrl+F5**, чтобы обновить кеш статики LuCI.

## Первоначальная настройка

При чистой установке PurrWall включается в автозагрузку и запускается в **безопасном режиме**:

- `MATCH → DIRECT` (**«Из списка маршрутизации»**) — весь обычный интернет идёт напрямую, пока вы не добавите маршруты;
- Control API Meow слушает только `127.0.0.1`, встроенный DNS — порт `1053`, `user_lists` пустые.

Дальше в интерфейсе PurrWall:

1. **Прокси** — добавьте узел по ссылке или импортируйте профиль AmneziaWG (`.conf` / `vpn://`) и выберите его в группе `VPN`.
2. **Маршрутизация** — укажите домены/подсети в главном списке (`VPN`) или добавьте списки сообщества, при необходимости добавьте дополнительные списки с маршрутом `DIRECT` (например, для загрузки игр) и нажмите **«Сохранить и применить сейчас»**.
3. **Обзор** — переключайте режим «Из списка маршрутизации» / «Весь трафик» и активный туннель без перезапуска службы.

## Обновление и удаление

- **Обновление:** кнопки «Обновить PurrWall» / «Обновить Meow» в панели обновлений (главная страница и настройки) либо повторный запуск `./install.sh` из нового архива. Репозиторий обновлений `https://github.com/lanore1280-gif/purrwall` задан по умолчанию (пустая строка в старом конфиге автоматически заменяется этим адресом). Есть **две независимые кнопки автообновления раз в сутки** — отдельно для Meow и отдельно для PurrWall (по умолчанию выключены). Конфиги `/etc/config/purrwall` и `/etc/purrwall/config.json` при обновлении сохраняются. Базовый пакет поставляется с официальным Meow `v0.33.3`, который штатно обновляется до актуальной версии (проверено на `v0.34.1`) прямо из интерфейса.
- **Удаление (конфиги сохраняются):**
  ```sh
  /tmp/purrwall-0.1.0-aarch64-rc1/uninstall.sh
  ```
- **Полное удаление (вместе с конфигами, Meow и профилями UCI, созданными PurrWall):**
  ```sh
  ./uninstall.sh --purge
  ```
  Профили AmneziaWG, добавленные вами вручную вне PurrWall, не затрагиваются.

## Сборка из исходников

Требования на ПК сборки: Rust `1.101.0` (GNU toolchain с `rust-lld` и target `aarch64-unknown-linux-musl`), Node.js + npm, Git Bash (на Windows).

```bash
cd purrwall
PATH="/c/Program Files/nodejs:$PATH" bash openwrt/build-bundle.sh
```

Готовый архив и SHA-256 появятся в `dist/`:

- `dist/purrwall-0.1.0-aarch64-rc1.tar.gz`
- `dist/purrwall-0.1.0-aarch64-rc1.tar.gz.sha256`

По умолчанию в сборке уже задан официальный репозиторий проекта для обновлений: `https://github.com/lanore1280-gif/purrwall` (меняется в настройках).

Скрипт сборки проверяет статичность ELF (`EM_AARCH64`, отсутствие `PT_INTERP`), проверяет SHA-256 официального архива Meow, нормализует окончания строк **LF** и пересчитывает `MANIFEST.sha256`.

Тесты и проверка фронтенда:

```bash
cd app && npm run lint && npx tsc -b
cd .. && cargo test --workspace
```

Документация для разработчиков: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), [`docs/RPC.md`](docs/RPC.md), [`docs/DESIGN.md`](docs/DESIGN.md), [`openwrt/README.md`](openwrt/README.md).

## Приватность и архитектура

- Архив **не содержит** личных VPN-ключей, конфигураций туннелей или пользовательских списков сайтов: `proxies`, `amneziawg` и `user_lists` в дефолтном пакете пустые. Все ваши профили и списки сохраняются только на вашем роутере.
- Скрипт `purrwall migrate-netshift` позволяет перенести настройки и списки из существующей установки NetShift на этом роутере.

```text
LuCI (React SPA)
   │  ubus / rpcd (ACL)
   ▼
purrwall-controller (Rust, статический musl бинарь)
   ├── purrwall-core   (модель, парсеры, рендер JSON Meow, валидация)
   ├── AwgManager      → netifd / UCI → kernel AmneziaWG interface
   ├── GatewayManager  → nftables TPROXY / REDIRECT / MSS / Kill Switch
   └── Meow API        → select_proxy, delay test, traffic / connections
```

---

## Лицензия

Проект распространяется по лицензии [MIT](LICENSE). Ядро **Meow** (`madeye/meow-rs`, автор Max Lv) также распространяется по лицензии MIT — см. [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
