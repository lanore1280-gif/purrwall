#!/bin/sh
# PurrWall interactive SSH installer - runs DIRECTLY on the OpenWrt router (BusyBox ash).
# Menu keys: 1-5 and y/n (Enter accepts the default). No scp/sftp/python needed on router.

REPO="https://github.com/lanore1280-gif/purrwall"
API_LATEST="https://api.github.com/repos/lanore1280-gif/purrwall/releases/latest"
WORK_DIR=$(mktemp -d /etc/.purrwall-ssh.XXXXXX 2>/dev/null || mktemp -d /tmp/purrwall-ssh.XXXXXX)
STAGE_DIR="/etc/.purrwall-ssh-stage"
mkdir -p "$STAGE_DIR" 2>/dev/null || STAGE_DIR="$WORK_DIR"

OW_ARCH=$(sed -n "s/^DISTRIB_ARCH=['\"]*\([^'\"]*\)['\"]*/\1/p" /etc/openwrt_release 2>/dev/null | head -n 1)
UNAME_M=$(uname -m)
case "$OW_ARCH $UNAME_M" in
    *aarch64*|*arm64*) PW_ARCH="aarch64" ;;
    *x86_64*|*amd64*) PW_ARCH="x86_64" ;;
    *riscv64*) PW_ARCH="riscv64" ;;
    *mipsel*) PW_ARCH="mipsel" ;;
    *mips*) PW_ARCH="mips" ;;
    *arm*) PW_ARCH="armv7" ;;
    *) PW_ARCH="$UNAME_M" ;;
esac
EDITION="full"
INSTALL_EXTRA_ARGS=""

FALLBACK_ASSET="purrwall-0.1.2-$PW_ARCH.tar.gz"
ASSET_NAME="$FALLBACK_ASSET"
SHA_ASSET="$ASSET_NAME.sha256"
PKG_PATH="$STAGE_DIR/$ASSET_NAME"
SHA_PATH="$STAGE_DIR/$SHA_ASSET"
REL_JSON="$WORK_DIR/rel.json"

cleanup_tmp() {
    rm -rf "$WORK_DIR"
    rm -f /tmp/pw-snap-$$.json /tmp/pw-wan-$$.json
}
trap cleanup_tmp 0 INT TERM

if [ "$(id -u)" != "0" ]; then
    echo "Запустите скрипт от root (на OpenWrt обычно root)."
    exit 1
fi

# Read answers from terminal (/dev/tty) when available so piping script via SSH works too.
read_answer() {
    if [ "${PW_YES:-0}" = "1" ]; then
        REPLY=""
        return 0
    fi
    if [ -c /dev/tty ] && ( : </dev/tty ) 2>/dev/null; then
        IFS= read -r REPLY </dev/tty || REPLY=""
    else
        IFS= read -r REPLY || REPLY=""
    fi
}

ask_yn() {
    # $1 = prompt, $2 = default (y or n)
    def="$2"
    while :; do
        if [ "${PW_YES:-0}" = "1" ]; then
            echo "$1 [$([ "$def" = "y" ] && echo Y/n || echo y/N)] -> автоответ"
            return 0
        fi
        if [ "$def" = "y" ]; then
            printf "%s [Y/n]: " "$1"
        else
            printf "%s [y/N]: " "$1"
        fi
        read_answer
        ans=$(printf "%s" "$REPLY" | tr '[:upper:]' '[:lower:]' | tr -d ' \t\r')
        [ -z "$ans" ] && ans="$def"
        case "$ans" in
            y|yes|д|да) return 0 ;;
            n|no|н|нет) return 1 ;;
            *) echo "Нажмите y (да) или n (нет), либо Enter." ;;
        esac
    done
}

uclient_get() {
    # $1 = url, $2 = output path, $3 = extra header (optional)
    if [ -n "${3:-}" ]; then
        uclient-fetch -q -T 60 --header="$3" -O "$2" "$1"
    else
        uclient-fetch -q -T 60 -O "$2" "$1"
    fi
}

fetch_json() {
    if [ ! -s "$REL_JSON" ]; then
        rm -f "$REL_JSON"
        echo "Запрашиваю список релизов на GitHub прямо с роутера..."
        uclient-fetch -q -T 30 -O "$REL_JSON" "$API_LATEST" || return 1
    fi
    return 0
}

find_asset_url() {
    # $1 = asset filename; prints API asset url (fallback: browser_download_url)
    # API asset URL + Accept: application/octet-stream works even when github.com web IP is unreachable.
    name="$1"
    i=0
    while [ "$i" -lt 40 ]; do
        an=$(jsonfilter -i "$REL_JSON" -e "@.assets[$i].name" 2>/dev/null || true)
        [ -z "$an" ] && break
        if [ "$an" = "$name" ]; then
            au=$(jsonfilter -i "$REL_JSON" -e "@.assets[$i].url" 2>/dev/null || true)
            [ -z "$au" ] && au=$(jsonfilter -i "$REL_JSON" -e "@.assets[$i].browser_download_url" 2>/dev/null || true)
            if [ -n "$au" ]; then
                printf "%s" "$au"
                return 0
            fi
        fi
        i=$((i + 1))
    done
    return 1
}

detect_asset_name() {
    # Exact arch/edition asset first; Lite falls back to Full for same arch if Lite asset is not published.
    want_suffix="-$PW_ARCH.tar.gz"
    [ "$EDITION" = "lite" ] && want_suffix="-$PW_ARCH-lite.tar.gz"
    i=0
    while [ "$i" -lt 60 ]; do
        an=$(jsonfilter -i "$REL_JSON" -e "@.assets[$i].name" 2>/dev/null || true)
        [ -z "$an" ] && break
        case "$an" in
            purrwall*"$want_suffix") ASSET_NAME="$an"; break ;;
        esac
        i=$((i + 1))
    done
    if [ "$i" -ge 60 ] || [ -z "${an:-}" ]; then
        # Second pass: any non-lite Full asset for this exact architecture.
        i=0
        found=""
        while [ "$i" -lt 60 ]; do
            an=$(jsonfilter -i "$REL_JSON" -e "@.assets[$i].name" 2>/dev/null || true)
            [ -z "$an" ] && break
            case "$an" in
                purrwall*"-$PW_ARCH.tar.gz") found="$an"; break ;;
            esac
            i=$((i + 1))
        done
        if [ -n "$found" ]; then
            [ "$EDITION" = "lite" ] && echo "Lite-архива для $PW_ARCH в этом релизе нет — беру Full (допы выключу флагами)."
            ASSET_NAME="$found"
        fi
    fi
    if [ "$EDITION" = "lite" ]; then
        # Ensure inner install.sh applies Lite defaults even when Full tarball was used.
        INSTALL_EXTRA_ARGS="--lite"
    else
        INSTALL_EXTRA_ARGS="--full"
    fi
    SHA_ASSET="$ASSET_NAME.sha256"
    PKG_PATH="$STAGE_DIR/$ASSET_NAME"
    SHA_PATH="$STAGE_DIR/$SHA_ASSET"
}

fetch_asset() {
    # $1 = asset name, $2 = destination path; downloads directly on the router
    url=""
    if [ -n "${REL_JSON:-}" ] && [ -s "$REL_JSON" ]; then
        url=$(find_asset_url "$1" || true)
    fi
    if [ -n "$url" ]; then
        case "$url" in
            https://api.github.com/*)
                uclient-fetch -q -T 120 --header="Accept: application/octet-stream" -O "$2" "$url" 2>/dev/null && [ -s "$2" ] && return 0
                ;;
            *)
                uclient-fetch -q -T 45 -O "$2" "$url" 2>/dev/null && [ -s "$2" ] && return 0
                ;;
        esac
        rm -f "$2"
    fi
    tag=$(jsonfilter -i "$REL_JSON" -e '@.tag_name' 2>/dev/null || true)
    [ -n "$tag" ] && uclient-fetch -q -T 60 -O "$2" "$REPO/releases/download/$tag/$1" 2>/dev/null && [ -s "$2" ] && return 0
    uclient-fetch -q -T 45 -O "$2" "$REPO/releases/latest/download/$1" 2>/dev/null && [ -s "$2" ]
}

download_pkg_and_sha() {
    expected=""
    rm -f "$PKG_PATH" "$SHA_PATH"
    if fetch_json; then
        detect_asset_name
        tag=$(jsonfilter -i "$REL_JSON" -e '@.tag_name' 2>/dev/null || true)
        echo "Последний релиз на GitHub: ${tag:-latest}, пакет: $ASSET_NAME"
        echo "Скачиваю пакет на роутер через GitHub API (без участия ПК)..."
        fetch_asset "$ASSET_NAME" "$PKG_PATH" || { echo "Не удалось скачать пакет напрямую на роутер. Проверьте интернет на роутере."; return 1; }
        fetch_asset "$SHA_ASSET" "$SHA_PATH" || true
    else
        echo "GitHub API недоступен, пробую прямую ссылку релиза..."
        uclient-fetch -q -T 60 -O "$PKG_PATH" "$REPO/releases/latest/download/$ASSET_NAME" || {
            echo "Не удалось скачать пакет напрямую на роутер. Проверьте интернет на роутере."
            return 1
        }
        uclient-fetch -q -T 20 -O "$SHA_PATH" "$REPO/releases/latest/download/$SHA_ASSET" 2>/dev/null || true
    fi

    if [ -f "$SHA_PATH" ]; then
        expected=$(awk '{print $1}' "$SHA_PATH" 2>/dev/null | tr 'A-F' 'a-f')
    fi

    # Fallback: direct release download URL (short timeout in case web IP is unreachable).
    if [ ! -s "$PKG_PATH" ]; then
        echo "Пробую прямую ссылку релиза GitHub..."
        rm -f "$PKG_PATH"
        uclient-fetch -q -T 45 -O "$PKG_PATH" "$REPO/releases/latest/download/$ASSET_NAME" || {
            echo "Не удалось скачать пакет напрямую на роутер. Проверьте интернет на роутере."
            return 1
        }
    fi

    if [ -z "$expected" ]; then
        # Fetch .sha256 via direct URL as fallback.
        if uclient-fetch -q -T 15 -O "$SHA_PATH" "$REPO/releases/latest/download/$SHA_ASSET" 2>/dev/null; then
            expected=$(awk '{print $1}' "$SHA_PATH" 2>/dev/null | tr 'A-F' 'a-f')
        fi
    fi

    if [ -z "$expected" ]; then
        echo "Не удалось получить файл .sha256 для проверки целостности. Установка остановлена."
        return 1
    fi
    actual=$(sha256sum "$PKG_PATH" | awk '{print $1}' | tr 'A-F' 'a-f')
    if [ "$actual" != "$expected" ]; then
        echo "Ошибка: SHA-256 пакета на роутере не совпал ($actual != $expected). Установка отменена."
        rm -f "$PKG_PATH"
        return 1
    fi
    echo "[OK] SHA-256 пакета проверен на роутере: $actual"
    return 0
}

router_preflight() {
    case "$PW_ARCH" in
        aarch64|armv7|x86_64|riscv64|mips|mipsel) ;;
        *) echo "Неподдерживаемая архитектура: $UNAME_M ($OW_ARCH). Ничего не менялось."; return 1 ;;
    esac
    mem_mb=$(( $(awk '/^MemTotal:/{print $2}' /proc/meminfo 2>/dev/null || echo 0) / 1024 ))
    ovl_kb=$( (df -Pk /overlay 2>/dev/null || df -Pk /) | awk 'NR==2{print $4}')
    ovl_mb=$(( ${ovl_kb:-0} / 1024 ))
    echo "Обнаружено: uname=$UNAME_M (пакет $PW_ARCH), ОЗУ всего ${mem_mb} МБ, свободно на flash ${ovl_mb} МБ."
    if [ "${ovl_mb}" -lt 12 ]; then
        echo "Свободно на flash только ${ovl_mb} МБ — для Lite рекомендуется >= 14 МБ, для Full >= 28 МБ (ядро скачивается отдельно и тоже занимает место)."
    fi
    # Large staging is on flash (overlay), NOT /tmp tmpfs, so low-RAM routers do not OOM.
    return 0
}

backup_on_router() {
    stamp=$(date +%Y%m%d-%H%M%S)
    bak="$STAGE_DIR/purrwall-config-backup-${stamp}.tar.gz"
    if tar -czf "$bak" -C / etc/purrwall /etc/config/purrwall 2>/dev/null; then
        echo "[OK] Копия конфигов сохранена на роутере (flash): $bak"
        echo "Забрать на ПК по SSH можно командой: ssh root@<IP> 'cat $bak' > purrwall-config-backup.tar.gz"
        echo "Внимание: в архиве личные ключи — не выкладывайте его в публичный доступ."
    else
        echo "[WARN] Не удалось создать бэкап (возможно, конфиги ещё не созданы)."
    fi
}

do_download() {
    echo "Скачиваю $ASSET_NAME на роутер во flash (служба и настройки не меняются)..."
    download_pkg_and_sha || return 1
    echo "[OK] Архив готов на роутере: $PKG_PATH (SHA-256 проверен)"
    return 0
}

do_diag() {
    echo ""
    echo "--- Диагностика роутера ---"
    echo "Архитектура: $(uname -m) · OpenWrt: $(sed -n 's/^DISTRIB_RELEASE=//p' /etc/openwrt_release 2>/dev/null | tr -d "'" | head -n 1)"
    echo "Свободно /tmp: $(( $(df -Pk /tmp | awk 'NR==2{print $4}') / 1024 )) МБ · flash: $(( $( (df -Pk /overlay 2>/dev/null || df -Pk /) | awk 'NR==2{print $4}' ) / 1024 )) МБ"
    echo "Процессы meow (PID): $(pidof meow || echo нет) · Служба: $(/etc/init.d/purrwall status 2>/dev/null || echo не установлена)"
    if [ -x /usr/libexec/rpcd/purrwall ]; then
        echo '{}' | /usr/libexec/rpcd/purrwall call snapshot > "/tmp/pw-snap-$$.json" 2>/dev/null || true
        sf="/tmp/pw-snap-$$.json"
        if [ -s "$sf" ]; then
            echo "Meow: $(jsonfilter -i "$sf" -e '@.service.version' 2>/dev/null) ($(jsonfilter -i "$sf" -e '@.service.state' 2>/dev/null))"
            echo "Репозиторий обновлений: $(jsonfilter -i "$sf" -e '@.settings.purrwallRepo' 2>/dev/null)"
            echo "VPN включён: $(jsonfilter -i "$sf" -e '@.settings.vpnEnabled' 2>/dev/null) · Kill Switch: $(jsonfilter -i "$sf" -e '@.settings.killSwitch' 2>/dev/null)"
            i=0
            ul=""
            while [ "$i" -lt 20 ]; do
                un=$(jsonfilter -i "$sf" -e "@.userLists[$i].name" 2>/dev/null || true)
                [ -z "$un" ] && break
                ut=$(jsonfilter -i "$sf" -e "@.userLists[$i].target" 2>/dev/null || true)
                ul="$ul $un→$ut"
                i=$((i + 1))
            done
            echo "Списки:${ul:- нет}"
        fi
    fi
    if ubus call network.interface.wan status /tmp/pw-wan-$$.json >/tmp/pw-wan-$$.json 2>/dev/null; then
        wanup=$(jsonfilter -i /tmp/pw-wan-$$.json -e '@.up' 2>/dev/null)
        echo "Интерфейс WAN: up=$wanup"
        rm -f /tmp/pw-wan-$$.json
    fi
    ping -c 1 -W 3 1.1.1.1 >/dev/null 2>&1 && echo "Пинг 1.1.1.1 с роутера: OK" || echo "Пинг 1.1.1.1 с роутера: нет ответа (проверьте WAN)"
    echo "[OK] Диагностика без изменений настроек."
}

do_install() {
    router_preflight || return 1
    ed_def="n"
    mem_now=$(( $(awk '/^MemTotal:/{print $2}' /proc/meminfo 2>/dev/null || echo 0) / 1024 ))
    [ "$mem_now" -gt 0 ] && [ "$mem_now" -lt 128 ] && ed_def="y"
    if [ "${PW_YES:-0}" = "1" ] || [ "${PW_EDITION:-}" = "lite" ]; then EDITION="lite"
    elif [ "${PW_EDITION:-}" = "full" ]; then EDITION="full"
    elif ask_yn "Поставить Lite-режим (VPN в ядре, допы по минимуму; для 8-16 МБ flash / 16-64 МБ ОЗУ)?" "$ed_def"; then EDITION="lite"
    else EDITION="full"; fi
    echo "Выбран режим: $EDITION"
    if ! ask_yn "Установить/обновить PurrWall ($EDITION) сейчас? Конфиги, списки и профили сохраняются." y; then
        echo "Отменено пользователем."
        return 0
    fi
    if ! do_download; then
        echo "Установка не началась (не скачался пакет). Роутер не менялся."
        return 1
    fi
    backup_on_router

    inst_dir="$STAGE_DIR/unpack"
    rm -rf "$inst_dir"
    mkdir -p "$inst_dir"
    tar -xzf "$PKG_PATH" -C "$inst_dir" || { echo "Ошибка распаковки архива"; return 1; }
    dir=$(ls -d "$inst_dir"/purrwall-* 2>/dev/null | head -n 1)
    if [ -z "$dir" ] || [ ! -f "$dir/install.sh" ]; then
        echo "В архиве не найден install.sh"
        return 1
    fi

    echo "Запускаю install.sh прямо на роутере (неинтерактивный режим, конфиги сохраняются)..."
    ( cd "$dir" && chmod 755 ./install.sh && PURRWALL_NONINTERACTIVE=1 ./install.sh --non-interactive $INSTALL_EXTRA_ARGS )
    rc=$?
    if [ "$rc" != "0" ]; then
        echo "[WARN] install.sh завершился с кодом $rc — проверяю состояние службы..."
    fi

    rm -rf "$inst_dir"
    rm -f "$PKG_PATH" "$SHA_PATH"

    echo ""
    echo "=== Проверка после установки ==="
    pids=$(pidof meow || true)
    echo "PID meow: ${pids:-нет} (должен быть ровно один PID)"
    do_diag
    echo ""
    echo "LuCI: http://192.168.1.1/cgi-bin/luci/admin/services/purrwall (при другом IP — подставьте ваш IP роутера). В браузере нажмите Ctrl+F5."
}

do_uninstall() {
    if ! ask_yn "Удалить PurrWall с роутера?" n; then
        echo "Отменено."
        return 0
    fi
    if ask_yn "Удалить ПОЛНОСТЬЮ с конфигами и списками (--purge)? [n — только удалить программу]" n; then
        arg="--purge"
    else
        arg=""
    fi
    EDITION="full"
    echo "Скачиваю пакет для получения штатного uninstall.sh..."
    download_pkg_and_sha || return 1
    udir="$STAGE_DIR/uninstall"
    rm -rf "$udir"
    mkdir -p "$udir"
    tar -xzf "$PKG_PATH" -C "$udir" || return 1
    u=$(ls -d "$udir"/purrwall-*/uninstall.sh 2>/dev/null | head -n 1)
    if [ -z "$u" ]; then
        echo "uninstall.sh в архиве не найден."
        return 1
    fi
    sh "$u" $arg
    rm -rf "$udir"
    rm -f "$PKG_PATH" "$SHA_PATH"
    echo "[OK] Удаление завершено. Интернет без VPN проверяется штатно (шлюз снят)."
}

show_menu() {
    echo ""
    echo "======== Установщик PurrWall прямо на роутере (SSH) ========"
    echo "  [1] Установить / обновить PurrWall (авто, конфиги и списки сохраняются)"
    echo "  [2] Проверить состояние роутера и сети (ничего не меняет)"
    echo "  [3] Скачать пакет на роутер во flash и проверить SHA-256 (без установки)"
    echo "  [4] Сделать резервную копию конфигов на роутере (на flash)"
    echo "  [5] Удалить PurrWall (y/n: сохранять конфиги или удалить полностью)"
    echo "  [0] Выход (или q)"
}

main() {
    if [ "${PW_MENU_AUTO:-0}" != "0" ]; then
        act="$PW_MENU_AUTO"
        case "$act" in
            1) do_install ;;
            2) do_diag ;;
            3) do_download ;;
            4) backup_on_router ;;
            5) do_uninstall ;;
        esac
        exit $?
    fi
    while :; do
        show_menu
        printf "Ваш выбор (1-5, 0): "
        read_answer
        ch=$(printf "%s" "$REPLY" | tr -d ' \t\r' | tr '[:upper:]' '[:lower:]')
        case "$ch" in
            1) do_install || true ;;
            2) do_diag || true ;;
            3) do_download || true ;;
            4) backup_on_router || true ;;
            5) do_uninstall || true ;;
            0|q|exit) echo "До свидания!"; exit 0 ;;
            *) echo "Нажмите 1, 2, 3, 4, 5 или 0 (выход)." ;;
        esac
    done
}

main "$@"
