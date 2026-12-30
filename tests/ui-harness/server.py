#!/usr/bin/env python3
"""Local LuCI production-bundle harness for PurrWall.

Executes the unmodified openwrt/.../view/purrwall/main.js inside a browser page
with mocked LuCI `L`, `E` and `view` globals, serves the built production app.js,
app.css and logo from the rc1 rootfs, and answers JSON-RPC on /ubus with a
stateful draft/staged/active model. Never connects to the real router.
"""
import copy
import json
import sys
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[2]
VIEW_DIR = ROOT / "dist" / "purrwall-0.1.1-aarch64" / "rootfs" / "www" / "luci-static" / "resources" / "view" / "purrwall"
SESSION = "HARNESS_SESSION_TOKEN_42"
SECRET_URL_TOKEN = "tok_secret_9f8e7d6c5b"


def now():
    return datetime.now(timezone.utc).isoformat()


history = [{"time": now(), "download": 1_200_000 + i * 5000, "upload": 200_000} for i in range(24)]
BASE_CONFIG = {
    "settings": {
        "enabled": True, "allowLan": True, "ipv6": False, "transparentProxy": True, "tcpMode": "tproxy", "udp": True,
        "dnsHijack": True, "killSwitch": False, "logLevel": "info", "mixedPort": 7890, "apiPort": 9090, "routingMark": 9527,
        "fixMtu": False, "mtu": 1280, "dnsTunnelIsolation": False, "blockLanDoh": False,
        "utlsFingerprint": False, "utlsProfile": "chrome", "tlsFragment": False,
        "blockQuic": False, "blockIpv6Leak": False,
        "autoCheckUpdates": True, "autoUpdateMeow": False, "autoUpdatePurrwall": False, "purrwallRepo": "https://github.com/lanore1280-gif/purrwall", "meowRepo": "https://github.com/madeye/meow-rs",
        "vpnEnabled": True, "autoReconnect": True,
    },
    "updates": {
        "lastCheckedAt": None, "lastCheckedEpoch": 0,
        "purrwall": {"current": "0.1.0", "latest": "0.1.0", "updateAvailable": False, "assetName": None, "error": None},
        "meow": {"current": "0.33.3", "latest": "0.33.3", "updateAvailable": False, "assetName": None, "error": None},
    },
    "router": {
        "model": "Cudy WR3000S", "cpuModel": "MediaTek MT7981B", "cpuCores": 4,
        "cpuUsagePercent": 18.4, "loadAverage": [0.42, 0.38, 0.31], "temperatureC": 49.2,
        "ramTotalMb": 512, "ramUsedMb": 236, "ramPercent": 46.1,
        "flashTotalMb": 29, "flashUsedMb": 11, "flashPercent": 37.9,
        "dnsServer": "8.8.8.8", "dnsPingMs": 19.8,
    },
    "doh": {"enabled": False, "clientIp": "", "lanIp": "192.168.1.1", "activity": {"queriesTotal": 0, "okQueries": 0, "lastQueryEpoch": 0, "secondsSinceLast": None, "lastClientIp": "", "lastDomain": "", "activeNow": False}, "httpPort": 8053, "httpsPort": 8443, "serverUrl": "https://192.168.1.1:8443/cgi-bin/dns-query", "httpServerUrl": "http://192.168.1.1:8053/cgi-bin/dns-query", "profileUrl": "http://192.168.1.1:8053/purrwall-doh.mobileconfig", "caUrl": "http://192.168.1.1:8053/purrwall-doh-ca.der", "running": False},
    "amneziaPremium": {"storedKey": False, "hasCatalog": False, "planName": "Amnezia Premium", "subscriptionEndDate": "2027-05-23T06:00:22Z", "activeDeviceCount": 5, "maxDeviceCount": 7, "countries": [{"code": "nl", "name": "Netherlands", "protocols": ["awg"]}, {"code": "de", "name": "Germany", "protocols": ["awg"]}], "issuedConfigs": [{"countryCode": "nl", "lastDownloaded": "2026-11-23", "portalUpdatedAt": "2026-04-08", "sourceType": "country_config"}], "managed": None, "mirrorUrl": "https://storage.googleapis.com/amnezia/cp", "updatedEpoch": 0},
    "dns": {"enabled": True, "mode": "fake-ip", "listen": "0.0.0.0:1053", "fakeIpRange": "198.18.0.0/16", "nameservers": ["1.1.1.1", "8.8.8.8"]},
    "adblock": {
        "enabled": False, "list": "pro", "extraLists": [], "autoUpdate": True,
        "allowDomainsText": "", "blockDomainsText": "", "applied": False, "count": 0, "allowCount": 15, "updatedAt": 0,
        "sources": [{"id": "pro", "label": "Pro", "count": 0, "version": "", "updatedAt": 0}],
        "presets": [
            {"id": "light", "label": "Light", "description": "Лёгкий базовый фильтр."},
            {"id": "multi", "label": "Multi", "description": "Сбалансированный список."},
            {"id": "pro", "label": "Pro", "description": "Рекомендуемый уровень."},
            {"id": "proplus", "label": "Pro++", "description": "Продвинутый уровень."},
            {"id": "ultimate", "label": "Ultimate", "description": "Максимальный уровень."},
        ],
        "extraCatalog": [
            {"id": "tif", "label": "Защита от фишинга (TIF mini)", "description": "Фишинговые домены."},
            {"id": "doh", "label": "Чужие DoH-серверы", "description": "Внешние DoH резолверы."},
            {"id": "android_ads", "label": "Реклама в Android-приложениях", "description": "Реклама в приложениях."},
            {"id": "mobile_telemetry", "label": "Телеметрия смартфонов", "description": "Мобильная аналитика."},
            {"id": "win_telemetry", "label": "Телеметрия Windows", "description": "Телеметрия ОС."},
            {"id": "smarttv_ads", "label": "Реклама Smart TV", "description": "Реклама телевизоров."},
            {"id": "gambling", "label": "Казино и азартные игры", "description": "Азартные сайты."},
        ],
        "availMemKb": 350000, "lastWarning": "", "job": None,
    },
    "rules": [
        {"id": "rule-1", "type": "DOMAIN-SUFFIX", "value": "example.ru", "target": "VPN", "noResolve": False, "listId": None},
        {"id": "rule-2", "type": "MATCH", "value": "", "target": "DIRECT", "noResolve": False, "listId": None},
    ],
    "userLists": [],
    "communityCatalog": [
        {"id": "youtube", "label": "YouTube"},
        {"id": "discord", "label": "Discord"},
        {"id": "telegram", "label": "Telegram"},
        {"id": "meta", "label": "Meta (Instagram / Facebook)"},
        {"id": "tiktok", "label": "TikTok"},
        {"id": "anime", "label": "Аниме (anime)"},
        {"id": "twitter", "label": "Twitter / X"},
        {"id": "russia_inside", "label": "Россия внутри (russia_inside)"},
    ],
    "proxies": [
        {"id": "hel-1", "name": "Helsinki-01", "protocol": "vless", "server": "hel01.example", "latency": 42, "healthy": True, "udp": True},
        {"id": "nl-awg", "name": "Netherlands-AWG", "protocol": "wireguard", "server": "nl.example:51820", "latency": 31, "healthy": True, "udp": True},
        {"id": "de-awg", "name": "Germany-AWG", "protocol": "wireguard", "server": "de.example:51820", "latency": 36, "healthy": True, "udp": True},
        {"id": "direct", "name": "DIRECT", "protocol": "direct", "server": "Локальный маршрут", "latency": 0, "healthy": True, "udp": True},
    ],
    "groups": [
        {"id": "group-vpn", "name": "VPN", "kind": "select", "active": "Netherlands-AWG", "proxies": ["Netherlands-AWG", "Germany-AWG", "DIRECT"]},
        {"id": "group-main", "name": "Proxy", "kind": "select", "active": "Helsinki-01", "proxies": ["Helsinki-01", "DIRECT"]},
        {"id": "group-global", "name": "GLOBAL", "kind": "select", "active": "Helsinki-01", "proxies": ["Helsinki-01", "DIRECT"]},
    ],
    "amneziawg": [
        {"id": "Netherlands-AWG", "name": "Netherlands-AWG", "interfaceName": "NL", "server": "nl.example", "port": 51820, "countryCode": "NL", "mtu": 1280, "hasObfuscation": True},
        {"id": "Germany-AWG", "name": "Germany-AWG", "interfaceName": "DE", "server": "de.example", "port": 51820, "countryCode": "DE", "mtu": 1280, "hasObfuscation": True},
    ],
    "subscriptions": [],
}

state = {"active": copy.deepcopy(BASE_CONFIG), "staged": None, "draft": None, "urls": {}, "revision": 3, "update_job": None}
calls = []


def effective():
    return state["draft"] or state["staged"] or state["active"]


def snapshot():
    cfg = effective()
    data = copy.deepcopy(cfg)
    data.update({
        "revision": state["revision"],
        "updatedAt": now(),
        "dirty": state["draft"] is not None,
        "applying": False,
        "service": {"state": "running", "backend": "Meow", "version": "0.34.1", "uptimeSeconds": 120},
        "updateJob": state.get("update_job"),
        "traffic": {"download": 54_000_000, "upload": 38_750_000, "connections": 12, "history": history},
        "clients": [],
        "diagnostics": [{"id": "config", "label": "Конфигурация", "status": "passed", "detail": "OK", "checkedAt": now()}],
        "events": [],
    })
    serialized = json.dumps(data)
    assert SECRET_URL_TOKEN not in serialized
    return data


def mutate(fn, message):
    draft = copy.deepcopy(effective())
    fn(draft)
    state["draft"] = draft
    state["revision"] += 1
    return {"message": message, "snapshot": snapshot()}


def handle_method(method, params):
    if method == "snapshot":
        return snapshot()
    if method == "dns_probe":
        lst = params.get("servers") or []
        arr = [{"server": srv, "ok": True, "pingMs": 14 + idx * 6} for idx, srv in enumerate(lst)]
        return {"message": f"Проверка DNS: отвечают {len(arr)} из {len(lst)}", "dnsProbe": arr, "snapshot": snapshot()}
    if method == "adblock_check":
        dom = str(params.get("domain", "")).strip().lower()
        cfg = effective()["adblock"]
        if " " in dom or "." not in dom or dom == "??":
            return {"domain": dom, "state": "invalid", "message": "Введите домен без путей, например doubleclick.net"}
        if not cfg["enabled"]:
            return {"domain": dom, "state": "off", "message": "Блокировщик рекламы выключен"}
        if dom.endswith("doubleclick.net"):
            return {"domain": dom, "state": "blocked", "source": "Pro", "by": "doubleclick.net", "message": "Блокируется · Pro (doubleclick.net)"}
        return {"domain": dom, "state": "clean", "message": "Домен не входит в активные списки блокировки"}
    if method == "update_adblock":
        incoming = params.get("adblock", {})
        for key, val in incoming.items():
            if key not in ("enabled", "list", "extraLists", "autoUpdate", "allowDomains", "blockDomains"):
                return {"error": {"code": "INVALID_PARAMS", "message": f"unknown adblock field {key}"}}
        def uab(c):
            ab = c["adblock"]
            for k, v in incoming.items():
                if k in ("allowDomains", "blockDomains"):
                    text = "\n".join(v) if isinstance(v, list) else str(v)
                    ab["allowDomainsText" if k == "allowDomains" else "blockDomainsText"] = text
                else:
                    ab[k] = v
        return mutate(uab, "Настройки блокировки рекламы сохранены в черновике")
    if method == "adblock_refresh":
        target = state["draft"] or state["active"]
        ab = target["adblock"]
        ab["updatedAt"] = int(time.time())
        ab["count"] = 241832 if ab["enabled"] else 0
        ab["applied"] = bool(ab["enabled"])
        ab["sources"] = [{"id": ab["list"], "label": ab["list"].upper(), "count": ab["count"], "version": "2026.1230", "updatedAt": ab["updatedAt"]}]
        state["active"] = copy.deepcopy(target)
        state["staged"] = None
        state["draft"] = None
        state["revision"] += 1
        return {"message": "Списки обновлены и применены", "snapshot": snapshot()}
    if method == "set_doh":
        incoming = params.get("doh") or params
        d = state["active"]["doh"]
        if "enabled" in incoming:
            d["enabled"] = bool(incoming["enabled"])
        if "httpPort" in incoming:
            d["httpPort"] = int(incoming["httpPort"])
        if "httpsPort" in incoming:
            d["httpsPort"] = int(incoming["httpsPort"])
        if "clientIp" in incoming:
            d["clientIp"] = str(incoming["clientIp"])
        if "serverUrl" in incoming:
            d["customServerUrl"] = str(incoming["serverUrl"])
        host = d.get("clientIp") or "192.168.1.1"
        d["serverUrl"] = d.get("customServerUrl") or f"https://{host}:{d['httpsPort']}/cgi-bin/dns-query"
        d["lanServerUrl"] = f"https://{d.get('lanIp') or '192.168.1.1'}:{d['httpsPort']}/cgi-bin/dns-query"
        d["running"] = d["enabled"]
        state["draft"] = None
        state["staged"] = None
        state["revision"] += 1
        return {"message": "DoH обновлён", "snapshot": snapshot()}
    if method == "update_settings":
        incoming = params.get("settings", {})
        if incoming.get("fixMtu") and not (576 <= int(incoming.get("mtu", 0)) <= 1500):
            return {"error": {"code": "VALIDATION_ERROR", "message": "general.mtu: MTU must be in 576..=1500 range"}}
        if incoming.get("tlsFragment"):
            return {"error": {"code": "VALIDATION_ERROR", "message": "network_compat.tls_fragment is not supported by Meow 0.33.3"}}

        def upd(c):
            c["settings"].update(incoming)
            if incoming.get("dnsTunnelIsolation"):
                c["dns"]["enabled"] = True
        return mutate(upd, "Настройки сохранены в черновике")
    if method == "import_amneziawg":
        content = params.get("content", "")
        if "[Interface]" not in content and not content.startswith("vpn://"):
            return {"error": {"code": "INVALID_AMNEZIAWG", "message": "Ожидается .conf или vpn:// ссылка"}}
        name = (params.get("name") or "AmneziaWG-Import").strip() or "AmneziaWG-Import"
        if any(p["name"] == name for p in effective()["proxies"]):
            name = f"{name}-2"

        iface_name = params.get("interfaceName") or "FI"
        def add_awg(c):
            c["amneziawg"].append({"id": name, "name": name, "interfaceName": iface_name, "server": "awg.example", "port": 51820, "countryCode": "FI", "mtu": 1280, "hasObfuscation": True})
            c["proxies"].append({"id": name, "name": name, "protocol": "wireguard", "server": "awg.example:51820", "latency": 39, "healthy": True, "udp": True})
            g = next((g for g in c["groups"] if g["name"] == "VPN"), None)
            if g is None:
                g = {"id": "group-vpn", "name": "VPN", "kind": "select", "active": name, "proxies": []}
                c["groups"].append(g)
            g["proxies"].append(name)
        return mutate(add_awg, f"AmneziaWG регион {name} добавлен в черновик")
    if method == "amnezia_premium_login":
        d = effective()["amneziaPremium"]
        d["storedKey"] = True
        d["hasCatalog"] = True
        d["activeDeviceCount"] = 6
        r = snapshot()
        return {"message": "Подписка активна", "snapshot": r}
    if method == "amnezia_premium_catalog":
        return {"message": "Данные подписки обновлены", "snapshot": snapshot()}
    if method == "amnezia_premium_import":
        code = str(params.get("countryCode", "nl")).upper()
        def add_p(c):
            c["amneziawg"].append({"id": f"{code}-P", "name": f"{code}-P", "interfaceName": code, "server": "awg.example", "port": 51820, "countryCode": code, "mtu": 1280, "hasObfuscation": True})
        return mutate(add_p, f"Регион {code} добавлен")
    if method == "amnezia_premium_clear":
        d = effective()["amneziaPremium"]
        d["storedKey"] = False
        d["hasCatalog"] = False
        d["countries"] = []
        d["issuedConfigs"] = []
        d["managed"] = None
        r = snapshot()
        return {"message": "Подписка удалена с роутера", "snapshot": r}
    if method == "amnezia_premium_switch":
        code_raw = str(params.get("countryCode", "in"))
        code = code_raw.lower()
        prev = effective()["amneziaPremium"].get("managed") or {}
        profile_name = prev.get("profileName") or f"Premium-{code[:2].upper()}"
        iface = prev.get("interfaceName") or code[:2].upper()

        def sw(c):
            c["amneziawg"] = [a for a in c["amneziawg"] if a["name"] != profile_name]
            c["amneziawg"].append({"id": profile_name, "name": profile_name, "interfaceName": iface, "server": "awg.example", "port": 51820, "countryCode": code.upper(), "mtu": 1280, "hasObfuscation": True})
            g = next((g for g in c["groups"] if g["name"] == "VPN"), None)
            if g is None:
                g = {"id": "group-vpn", "name": "VPN", "kind": "select", "active": profile_name, "proxies": []}
                c["groups"].append(g)
            if profile_name not in g["proxies"]:
                g["proxies"].append(profile_name)
            g["active"] = profile_name
        r = mutate(sw, f"Регион {code.upper()} переключён")
        snap = r["snapshot"]
        d = snap["amneziaPremium"]
        d["managed"] = {"countryCode": code, "profileName": profile_name, "interfaceName": iface, "lastDownloaded": "2026-12-30", "portalOwnedSlot": True}
        return {"message": "Регион переключён", "premiumSwitched": True, "profileName": profile_name, "snapshot": snap}
    if method == "amnezia_premium_revoke":
        return {"message": "Слот освобождён", "snapshot": snapshot()}
    if method == "delete_amneziawg":
        name = params.get("name", "")

        def del_awg(c):
            c["amneziawg"] = [a for a in c["amneziawg"] if a["name"] != name]
            c["proxies"] = [p for p in c["proxies"] if p["name"] != name]
            for g in c["groups"]:
                g["proxies"] = [x for x in g["proxies"] if x != name]
        return mutate(del_awg, f"AmneziaWG профиль {name} удалён")
    if method == "import_proxy":
        link = params.get("link", "")
        scheme, _, rest = link.partition("://")
        proto_map = {"vless": "vless", "ss": "shadowsocks", "trojan": "trojan", "vmess": "vmess", "hy2": "hysteria2", "hysteria2": "hysteria2"}
        if scheme not in proto_map:
            return {"error": {"code": "INVALID_LINK", "message": "Неподдерживаемая схема ссылки"}}
        name = f"Imported-{len(effective()['proxies'])}"
        def add(c):
            c["proxies"].append({"id": name, "name": name, "protocol": proto_map[scheme], "server": "imported.example", "latency": None, "healthy": None, "udp": True})
            for g in c["groups"]:
                if g["kind"] == "select":
                    g["proxies"].append(name)
                    break
        return mutate(add, f"Узел {name} добавлен в черновик")
    if method == "traffic":
        return {"traffic": snapshot()["traffic"], "router": {"dnsServer": "8.8.8.8", "dnsPingMs": 19.8}}
    if method == "set_service_flags":
        def ssf(c):
            if "vpnEnabled" in params:
                c["settings"]["vpnEnabled"] = bool(params["vpnEnabled"])
            if "autoReconnect" in params:
                c["settings"]["autoReconnect"] = bool(params["autoReconnect"])
        return mutate(ssf, "Флаги службы сохранены")
    if method == "delete_proxy":
        pname = params.get("name", "")
        if any(a["name"] == pname for a in effective().get("amneziawg", [])):
            def dp_awg(c):
                c["amneziawg"] = [a for a in c["amneziawg"] if a["name"] != pname]
                c["proxies"] = [x for x in c["proxies"] if x["name"] != pname]
                for g in c["groups"]:
                    g["proxies"] = [x for x in g["proxies"] if x != pname]
                    if g["active"] == pname:
                        g["active"] = g["proxies"][0] if g["proxies"] else "DIRECT"
                c["rules"] = [r for r in c["rules"] if not (r["target"] == pname and r["type"] != "MATCH")]
            return mutate(dp_awg, f"Профиль {pname} удалён")
        def dp(c):
            c["proxies"] = [x for x in c["proxies"] if x["name"] != pname]
            for g in c["groups"]:
                g["proxies"] = [x for x in g["proxies"] if x != pname]
                if g["active"] == pname:
                    g["active"] = "DIRECT"
            c["rules"] = [r for r in c["rules"] if not (r["target"] == pname and r["type"] != "MATCH")]
        return mutate(dp, f"Узел {pname} удалён")
    if method == "save_subscription":
        name = params["name"]
        url = params.get("url") or ""
        if url:
            state["urls"][name] = url
        elif name not in state["urls"]:
            return {"error": {"code": "URL_REQUIRED", "message": "URL обязателен для новой подписки"}}
        item = {"name": name, "interval": params.get("interval"), "proxy": params.get("proxy")}
        def save_sub(c):
            c["subscriptions"] = [s for s in c["subscriptions"] if s["name"] != name] + [item]
        return mutate(save_sub, f"Подписка {name} сохранена в черновике")
    if method == "delete_subscription":
        name = params["name"]
        def del_sub(c):
            c["subscriptions"] = [s for s in c["subscriptions"] if s["name"] != name]
        return mutate(del_sub, f"Подписка {name} удалена")
    if method == "save_rule":
        rule = params.get("rule", {})

        def sr(c):
            rules = c["rules"]
            rid = rule.get("id") or ""
            if rule.get("type") == "MATCH":
                match_idx = next((i for i, r in enumerate(rules) if r["type"] == "MATCH"), None)
                if match_idx is not None:
                    rules[match_idx]["target"] = rule.get("target") or "VPN"
                else:
                    rules.append({"id": "", "type": "MATCH", "value": "", "target": rule.get("target") or "VPN", "noResolve": False, "listId": None})
                # MATCH always last
                mi = next(i for i, r in enumerate(rules) if r["type"] == "MATCH")
                m = rules.pop(mi)
                rules.append(m)
            elif rid and rid.startswith("rule-"):
                idx = int(rid[5:]) - 1
                if 0 <= idx < len(rules):
                    rules[idx].update({"value": rule.get("value", ""), "target": rule.get("target", "DIRECT"), "noResolve": bool(rule.get("noResolve", False))})
            else:
                m = rules.pop() if rules and rules[-1]["type"] == "MATCH" else None
                rules.append({"id": "", "type": rule.get("type", "DOMAIN-SUFFIX"), "value": rule.get("value", ""), "target": rule.get("target", "DIRECT"), "noResolve": bool(rule.get("noResolve", False)), "listId": None})
                if m:
                    rules.append(m)
            for idx, r in enumerate(rules):
                r["id"] = f"rule-{idx + 1}"
        return mutate(sr, "Правило сохранено в черновике")
    if method == "save_user_list":
        item = params.get("list", {})
        name = (item.get("name") or "").strip()
        has_items = bool(
            item.get("communityLists")
            or (item.get("domainsText") or "").strip()
            or (item.get("subnetsText") or "").strip()
            or any((r or "").strip() for r in (item.get("domains") or []))
            or any((r or "").strip() for r in (item.get("subnets") or []))
        )
        if not name:
            return {"error": {"code": "VALIDATION_ERROR", "message": "Название списка обязательно"}}

        def save_ul(c):
            lists = c.setdefault("userLists", [])
            lid = (item.get("id") or "").strip()
            if not lid:
                n = 1
                used = {x["id"] for x in lists}
                while f"u{n}" in used:
                    n += 1
                lid = f"u{n}"
            entry = {
                "id": lid, "name": name, "enabled": bool(item.get("enabled", True)), "target": item.get("target") or "DIRECT",
                "communityLists": list(dict.fromkeys(item.get("communityLists") or [])),
                "domainListType": item.get("domainListType") or "text",
                "domains": list(item.get("domains") or []),
                "domainsText": item.get("domainsText") or "",
                "subnetListType": item.get("subnetListType") or "text",
                "subnets": list(item.get("subnets") or []),
                "subnetsText": item.get("subnetsText") or "",
                "noResolve": bool(item.get("noResolve", True)),
            }
            lists[:] = [x for x in lists if x["id"] != lid] + [entry]
            c["rules"] = [r for r in c["rules"] if not r.get("listId")]

            def clean_tokens(text):
                import re
                out = []
                for line in (text or "").split("\n"):
                    line = line.split("//")[0]
                    out.extend(t for t in re.split(r"[\s,;]+", line) if t)
                return out

            generated = []
            for ul in lists:
                if not ul["enabled"]:
                    continue
                for ck in ul["communityLists"]:
                    generated.append({"type": "RULE-SET", "value": f"ul-{ul['id']}-{ck}", "target": ul["target"], "noResolve": False, "listId": ul["id"]})
                dmode = ul.get("domainListType", "text")
                dtext = " ".join(ul.get("domains") or []) if dmode == "dynamic" else ul.get("domainsText", "")
                dtokens = [] if dmode == "disabled" else clean_tokens(dtext)
                for tok in dtokens:
                    if tok.startswith("full:"):
                        generated.append({"type": "DOMAIN", "value": tok[5:], "target": ul["target"], "noResolve": False, "listId": ul["id"]})
                    else:
                        generated.append({"type": "DOMAIN-SUFFIX", "value": tok.lstrip("*."), "target": ul["target"], "noResolve": False, "listId": ul["id"]})
                smode = ul.get("subnetListType", "text")
                stext = " ".join(ul.get("subnets") or []) if smode == "dynamic" else ul.get("subnetsText", "")
                stokens = [] if smode == "disabled" else clean_tokens(stext)
                for st in stokens:
                    cidr = st if "/" in st else f"{st}/32"
                    generated.append({"type": "IP-CIDR", "value": cidr, "target": ul["target"], "noResolve": ul["noResolve"], "listId": ul["id"]})
            manual = [r for r in c["rules"] if r["type"] != "MATCH"]
            match = next((r for r in c["rules"] if r["type"] == "MATCH"), {"id": "", "type": "MATCH", "value": "", "target": "VPN", "noResolve": False, "listId": None})
            c["rules"] = manual + generated + [match]
            for idx, r in enumerate(c["rules"]):
                r["id"] = f"rule-{idx + 1}"
        return mutate(save_ul, "Список маршрутизации сохранён в черновике")
    if method == "delete_user_list":
        lid = params.get("id", "")

        def del_ul(c):
            c["userLists"] = [x for x in c.get("userLists", []) if x["id"] != lid]
            c["rules"] = [r for r in c["rules"] if r.get("listId") != lid]
            for idx, r in enumerate(c["rules"]):
                r["id"] = f"rule-{idx + 1}"
        return mutate(del_ul, "Список удалён из черновика")
    if method == "move_user_list":
        lid = params.get("id", "")
        delta = -1 if params.get("direction") == "up" else 1

        def mv_ul(c):
            lists = c["userLists"]
            idx = next((i for i, x in enumerate(lists) if x["id"] == lid), -1)
            t = idx + delta
            if 0 <= idx and 0 <= t < len(lists):
                lists[idx], lists[t] = lists[t], lists[idx]
        return mutate(mv_ul, "Порядок списков изменён")
    if method == "save":
        state["staged"] = copy.deepcopy(effective())
        state["draft"] = None
        state["revision"] += 1
        return {"message": "Сохранено без применения", "snapshot": snapshot()}
    if method == "apply":
        state["active"] = copy.deepcopy(effective())
        ab = state["active"]["adblock"]
        ab["applied"] = bool(ab["enabled"])
        if ab["enabled"] and not ab["count"]:
            ab["count"] = 241832
            ab["sources"] = [{"id": ab["list"], "label": ab["list"].upper(), "count": ab["count"], "version": "2026.1230", "updatedAt": int(time.time())}]
        state["staged"] = None
        state["draft"] = None
        state["revision"] += 1
        return {"message": "Изменения применены", "snapshot": snapshot()}
    if method == "update_dns":
        inp = params.get("dns", {})
        def udns(c):
            for k, v in inp.items():
                if k in ("enabled", "mode", "listen", "fakeIpRange", "nameservers"):
                    c["dns"][k] = v
        return mutate(udns, "DNS сохранён")
    if method == "revert":
        had = state["draft"] is not None
        state["draft"] = None
        state["revision"] += 1
        return {"message": "Черновик отклонён" if had else "Нет изменений", "snapshot": snapshot()}
    if method == "select_proxy":
        group_name, proxy_name = params["group"], params["proxy"]
        def sel(c):
            for g in c["groups"]:
                if g["name"] == group_name:
                    g["active"] = proxy_name
        return mutate(sel, f"Для {group_name} выбран {proxy_name}")
    if method == "check_updates":
        def cu(c):
            c["updates"] = {
                "lastCheckedAt": now(), "lastCheckedEpoch": 1,
                "purrwall": {"current": "0.1.0", "latest": "0.1.0", "updateAvailable": False, "assetName": None, "error": "URL репозитория PurrWall не задан — укажите его в настройках обновлений"},
                "meow": {"current": "0.33.3", "latest": "0.34.1", "updateAvailable": True, "assetName": "meow-v0.34.1-aarch64-unknown-linux-musl.tar.gz", "error": None},
            }
        return mutate(cu, "Проверка обновлений завершена (установка выполняется только вручную)")
    if method in ("update_meow", "update_purrwall"):
        def uu(c):
            c["updates"]["meow" if method == "update_meow" else "purrwall"]["updateAvailable"] = False
            if method == "update_meow":
                c["updates"]["meow"]["current"] = "0.34.1"
            else:
                c["updates"]["purrwall"]["current"] = c["updates"]["purrwall"]["latest"]
        label = "Ядро Meow обновлено до версии 0.34.1" if method == "update_meow" else "PurrWall обновлён (конфигурация сохранена)"
        state["update_job"] = {"kind": method, "running": False, "done": True, "percent": 100, "stage": label, "bytesDone": 10626450, "bytesTotal": 10626450, "error": None, "updatedEpoch": 1}
        return mutate(uu, label)
    if method in ("test_proxy", "test_group", "validate", "diagnostics", "service"):
        return {"message": "OK (harness)", "snapshot": snapshot()}
    return {"error": {"code": "UNKNOWN_METHOD", "message": method}}


HTML = f"""<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>LuCI production harness</title>
<script>
window.__errors = [];
window.addEventListener('error', e => window.__errors.push(String(e.message || e)));
window.addEventListener('unhandledrejection', e => window.__errors.push(String(e.reason)));
window.__origConsoleError = console.error.bind(console);
console.error = (...args) => {{ window.__errors.push(args.map(String).join(' ')); window.__origConsoleError(...args); }};
window.L = {{
  env: {{ sessionid: {json.dumps(SESSION)} }},
  resource: (p) => '/luci-static/resources/' + p,
}};
window.E = function(tag, attrs, ...children) {{
  const el = document.createElement(tag);
  if (attrs) for (const [k, v] of Object.entries(attrs)) {{
    if (k === 'class') el.className = v; else el.setAttribute(k, v);
  }}
  for (const child of children.flat(Infinity)) if (child != null) el.append(child);
  return el;
}};
window.view = {{ extend: (obj) => obj }};
</script>
</head>
<body style="margin:0">
<div id="luci-view"></div>
<script>
fetch('/__luci-main.js').then(r => r.text()).then(code => {{
  const renderView = new Function('view', 'L', 'E', code);
  const v = renderView(window.view, window.L, window.E);
  const host = v.render();
  document.getElementById('luci-view').appendChild(host);
  window.__luciRendered = true;
}});
</script>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _send(self, status, body, ctype="application/json"):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/":
            return self._send(200, HTML, "text/html; charset=utf-8")
        if path == "/__shot":
            from urllib.parse import parse_qs
            qs = parse_qs(urlparse(self.path).query)
            theme = qs.get('theme', ['dark'])[0]
            target = qs.get('to', [''])[0]
            target_url = "/" + target if target else "/"
            page = f"<!doctype html><script>localStorage.setItem('purrwall-theme', {json.dumps(theme)}); location.replace({json.dumps(target_url)});</script>"
            return self._send(200, page, 'text/html; charset=utf-8')
        if path == "/__luci-main.js":
            code = (VIEW_DIR / "main.js").read_text(encoding="utf-8")
            return self._send(200, code, "text/javascript; charset=utf-8")
        if path == "/__state":
            return self._send(200, json.dumps({
                "calls": calls,
                "subscriptions": effective()["subscriptions"],
                "proxies": [p["name"] for p in effective()["proxies"]],
                "settings": effective()["settings"],
                "userLists": effective().get("userLists", []),
                "adblock": effective()["adblock"],
                "active_adblock": state["active"]["adblock"],
                "active_subscriptions": state["active"]["subscriptions"],
                "dirty": state["draft"] is not None,
            }, ensure_ascii=False))
        prefix = "/luci-static/resources/view/purrwall/"
        if path.startswith(prefix):
            rel = path[len(prefix):]
            target = (VIEW_DIR / rel).resolve()
            if target.is_file() and str(target).startswith(str(VIEW_DIR.resolve())):
                ctype = "text/css" if target.suffix == ".css" else ("font/woff2" if target.suffix == ".woff2" else ("image/png" if target.suffix == ".png" else "text/javascript"))
                return self._send(200, target.read_bytes(), ctype)
        self._send(404, '{"error":"not found"}')

    def do_POST(self):
        if urlparse(self.path).path != "/ubus":
            return self._send(404, "{}")
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length) or b"{}")
        req_id = body.get("id")
        params = body.get("params") or []
        session_ok = len(params) == 4 and params[0] == SESSION and params[1] == "purrwall"
        if not session_ok or body.get("method") != "call":
            return self._send(200, json.dumps({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32002, "message": "Access denied"}}))
        method, mparams = params[2], params[3]
        calls.append({"method": method, "params": mparams})
        payload = handle_method(method, mparams)
        return self._send(200, json.dumps({"jsonrpc": "2.0", "id": req_id, "result": [0, payload]}, ensure_ascii=False))


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 18765
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"HARNESS_READY http://127.0.0.1:{port}/", flush=True)
    server.serve_forever()
