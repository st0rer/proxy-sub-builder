#!/usr/bin/env python3
"""
scan_any.py — поиск РАБОЧИХ и БЫСТРЫХ бесплатных прокси без привязки к стране.

Отвечает на запрос «дай рабочие vless/hysteria2, плевать откуда» — то есть
фильтр по стране не нужен, нужны реально живые и быстрые из РФ.

Режимы:
  collect                         — скачать все источники, собрать уникальные ссылки
  latency [N]                     — url-test через mihomo, отобрать живые по TCP (N=сколько vless тестировать, деф. 1400)
  verify [N]                      — для N самых быстрых по задержке: реальный выход (ip-api) + скорость (Cloudflare 3 МБ)
  clean [--live]                  — проверить, что узлы ходят НАПРЯМУЮ (не через WG/PBR роутера)
  report                          — отсортировать verified.json, сохранить plain-список ссылок

Пример:
  python3 scan_any.py collect && python3 scan_any.py latency && python3 scan_any.py verify 45 && python3 scan_any.py report

Зависимости: ~/bin/mihomo (берётся из навыка find-free-vpn-configs, ffv.ensure_mihomo()).
"""
import collections, fcntl, json, os, random, re, ssl, subprocess, sys, time, urllib.parse, urllib.request
try:
    import resource as _resource
    _soft, _hard = _resource.getrlimit(_resource.RLIMIT_NOFILE)
    _target_fd = min(16384, _hard) if _hard > 0 else 16384
    if _soft < _target_fd:
        _resource.setrlimit(_resource.RLIMIT_NOFILE, (_target_fd, _hard))
except Exception:
    pass
import paths  # noqa: E402  (локальные пути проекта)

HOME = os.path.expanduser("~")
BIN = paths.binary("mihomo")
SB_BIN = paths.binary("sing-box")
SB_PROBE = paths.binary("sb-probe")
SCAN_ENGINE = os.environ.get("SCAN_ENGINE", "singbox").lower()
SCAN_USE_SB_PROBE = os.environ.get("SCAN_USE_SB_PROBE", "1")
SCAN_FRAGMENT = os.environ.get("SCAN_FRAGMENT", "0") == "1"
SCRATCH = paths.SCRATCH
CACHE = paths.CACHE
RAW = os.path.join(CACHE, "raw")
RESULTS = paths.OUT
LINKS_F = os.path.join(CACHE, "all_links.json")
TIER1_F = os.path.join(CACHE, "tier1_links.json")
LINK_SRC_F = os.path.join(CACHE, "link_sources.json")
SRC_STATS_F = os.path.join(CACHE, "source_stats.json")
ALIVE_F = os.path.join(CACHE, "alive.json")
TESTED_F = os.path.join(CACHE, "tested.json")
VERIFIED_F = os.path.join(CACHE, "verified.json")
HIST_F = os.path.join(CACHE, "history.json")   # link -> время последней успешной проверки

TIER1_SOURCES = {
    "au1rxx_v1", "au1rxx_v2", "au1rxx_v3", "au1rxx_hy2", "au1rxx_vless", "au1rxx_trojan", "au1rxx_all",
    "flat447_white", "kort_ss", "kort_vless", "kort_runsni", "kort_trojan",
    "kort_clean_hy2", "kort_clean_hy2_2", "kort_clean_tuic", "kort_ru_hy2",
    "igareck_ru", "igareck_ss", "igareck_mobile", "igareck_wl", "igareck_wl_all", "igareck_wl_chk",
    "zieng2_wl_uni", "zieng2_wl_lite", "radikal_top100", "nomorewalls",
    "flaafix_configs", "darkroyalt_17", "darkroyalt_19", "darkroyalt_4", "darkroyalt_15",
    "wlunlocker_wl", "wlunlocker_bl", "void_bypass", "darkroyalt_12", "kilib1k_sub", "v2hubir_sub",
    "fastnodes_verified", "fastnodes_top", "fastnodes_anytls",
    "barabara_merged", "barabara_clash", "barabara_freeclash", "nikita_1", "nikita_4",
    "tgparse", "web_scrape",
}
GOV_TRAP_SNIS = ("gosuslugi.ru", "nalog.ru")
TRAP_SNIS = (
    "gosuslugi.ru", "nalog.ru", "sberbank.ru", "online.sberbank.ru", "vtb.ru",
    "tbank.ru", "t-bank.ru", "tinkoff.ru", "vk.com", "ok.ru", "yandex.ru", "ya.ru",
    "mail.ru", "mts.ru", "megafon.ru", "beeline.ru", "tele2.ru", "rt.ru",
    "ozon.ru", "wildberries.ru", "avito.ru", "kinopoisk.ru", "rutube.ru",
)

GROUP = "SCAN"
TEST_URL = os.environ.get("TEST_URL", "https://www.gstatic.com/generate_204")
SPEED_URL = "https://speed.cloudflare.com/__down?bytes=3000000"
HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.\-]{0,251}[A-Za-z0-9])?$")
LINK_RE = re.compile(r'(?:vless|vmess|trojan|ssr|ss|hy2|hysteria2|hysteria|tuic|anytls|juicity)://[^\s"\'<>\\]+')

# Источники, проверенные 2026-11-15 (все отдают 200 и обновляются в тот же день).
# Формат: name -> repo/path (raw.githubusercontent.com)
SOURCES = {
    "radikal":      "0xRadikal/Free-v2ray-Configs/main/all/configs.txt",              # 15 мин, 11.7k строк
    "matin_hy2":    "MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/hysteria2.txt",  # b64
    "matin_vless":  "MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/vless.txt",      # b64
    "igareck_ru":   "igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS.txt",        # заточен под РФ
    "igareck_ss":   "igareck/vpn-configs-for-russia/main/BLACK_SS+All_RUS.txt",
    "argh94_hy2":   "Argh94/V2RayAutoConfig/main/configs/Hysteria2.txt",             # только hy2
    "kwinshadow_v": "Kwinshadow/TelegramV2rayCollector/main/sublinks/vless.txt",
    "kwinshadow_m": "Kwinshadow/TelegramV2rayCollector/main/sublinks/mix.txt",
    "aliasghar":    "ALIILAPRO/v2rayNG-Config/main/server.txt",
    # SS-специфичные пулы: на них сейчас самый высокий выход живых нод
    # (проверка трафиком: ss 14/17 против trojan 0/78 и vmess 0/525)
    "mhd_ss_etern": "mahdibland/ShadowsocksAggregator/master/Eternity.txt",
    "mhd_taheri":   "MhdiTaheri/V2rayCollector/main/sub/mix",
    "roosterkid":   "roosterkid/openproxylist/main/V2RAY_RAW.txt",
    "tssf_fly":     "ts-sf/fly/main/v2",
    # Проверено 15.11.2026: все живы и обновлены в этот день.
    # barry_all — крупнейший SS-пул (8753 ss из 9614 строк), kort_* — заточен под РФ
    # (в т.ч. vless с RU-SNI), lagzian обновляется каждые 2 часа.
    "barry_all":    "barry-far/V2ray-Config/main/All_Configs_Sub.txt",
    "barry_ss":     "barry-far/V2ray-Config/main/Splitted-By-Protocol/ss.txt",
    "aliilapro":    "ALIILAPRO/v2rayNG-Config/main/sub.txt",
    "kort_ss":      "kort0881/vpn-vless-configs-russia/main/data/githubmirror/clean/ss.txt",
    "kort_vless":   "kort0881/vpn-vless-configs-russia/main/data/githubmirror/clean/vless.txt",
    "kort_runsni":  "kort0881/vpn-vless-configs-russia/main/data/githubmirror/ru-sni/vless.txt",
    "lagzian_mix":  "lagzian/SS-Collector/main/configs/psg/mix.txt",
    "lagzian_vless":"lagzian/SS-Collector/main/configs/mixed/vless.txt",
    # Au1rxx: единственный источник, который ПРОВЕРЯЕТ ноды реальным HTTP перед публикацией
    "au1rxx_v1":    "Au1rxx/free-vpn-subscriptions/main/output/all-verified/v2ray-base64-0001.txt",
    "au1rxx_v2":    "Au1rxx/free-vpn-subscriptions/main/output/all-verified/v2ray-base64-0002.txt",
    "au1rxx_v3":    "Au1rxx/free-vpn-subscriptions/main/output/all-verified/v2ray-base64-0003.txt",
    "au1rxx_hy2":   "Au1rxx/free-vpn-subscriptions/main/output/protocol/hysteria2/v2ray-base64-0001.txt",
    "au1rxx_vless": "Au1rxx/free-vpn-subscriptions/main/output/protocol/vless/v2ray-base64-0001.txt",
    # Найдено 16.11.2026 поиском по GitHub: здесь есть hysteria v1 (старый протокол,
    # которого нет в крупных списках) и смесь с socks-прокси.
    "wlget64":      "WLget/V2Ray_configs_64/HEAD/ConfigSub_list.txt",
    "solispirit":   "SoliSpirit/v2ray-configs/HEAD/all_configs.txt",
    # Barabama/FreeNodes — агрегатор китайских каталогов (cfmem/clashnode/yudou…),
    # единственный найденный источник с anytls и hysteria v1 в живом виде.
    # Найдено 16.11.2026: единственные живые источники с anytls/hysteria v1/ssr
    # (cbusifabcap обновляется ежедневно, TGParse парсит 100+ телеграм-каналов)
    "daily_free_vpn": "cbusifabcap/daily_free_vpn/HEAD/Z.txt",
    "tgparse":        "Surfboardv2ray/TGParse/HEAD/configtg.txt",
    "barabara_merged": "Barabama/FreeNodes/HEAD/nodes/merged.txt",
    "barabara_cfmem":  "Barabama/FreeNodes/HEAD/nodes/cfmem.txt",
    "barabara_yudou":  "Barabama/FreeNodes/HEAD/nodes/yudou.txt",
    "au1rxx_trojan":"Au1rxx/free-vpn-subscriptions/main/output/protocol/trojan/v2ray-base64-0001.txt",
    # Свежие активные репозитории-коллекторы (проверено 2026-11)
    "tahmaseb_hy2":    "tahmaseb73/configs-collector-v2ray/main/data/sub/protocols/hysteria2.txt",
    "tahmaseb_vless":  "tahmaseb73/configs-collector-v2ray/main/data/sub/protocols/vless.txt",
    "tahmaseb_reality":"tahmaseb73/configs-collector-v2ray/main/data/sub/networks/reality.txt",
    "tahmaseb_tuic":   "tahmaseb73/configs-collector-v2ray/main/data/sub/protocols/tuic.txt",
    "mohamadfg_vless": "mohamadfg-dev/telegram-v2ray-configs-collector/main/category/vless.txt",
    # Специализированные источники под мобильный интернет РФ (Yota/МегаФон) и обход ТСПУ
    "igareck_mobile":   "igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS_mobile.txt",
    "igareck_wl":       "igareck/vpn-configs-for-russia/main/Vless-Reality-White-Lists-Rus-Mobile.txt",
    "kort_clean_hy2":   "kort0881/vpn-vless-configs-russia/main/data/githubmirror/clean/hy2.txt",
    "kort_ru_hy2":      "kort0881/vpn-vless-configs-russia/main/data/githubmirror/ru-sni/hy2.txt",
    "vlesscollector":   "vlesscollector/vlesscollector/main/vless_configs.txt",
    "mehrtat_vless":    "mehrtat/vless-collector/main/vless.txt",
    "barry_vless":      "barry-far/V2ray-Config/main/Splitted-By-Protocol/vless.txt",
    "barry_trojan":     "barry-far/V2ray-Config/main/Splitted-By-Protocol/trojan.txt",
    "mineral_nodes":    "https://raw.githubusercontent.com/LalatinaHub/Mineral/master/result/nodes",
    # Новые проверенные источники 2026-11 (33k+ нод, 8.7k Reality, 4.7k SS, 790 Hy2)
    # nikita29a: автообновление каждые 10 мин; ByeWhiteLists: чистый Reality под РФ/ТСПУ
    "nikita_1":         "nikita29a/FreeProxyList/main/mirror/1.txt",
    "nikita_4":         "nikita29a/FreeProxyList/main/mirror/4.txt",
    "nomorewalls":      "peasoft/NoMoreWalls/master/list.txt",
    "flat447_white":    "FLAT447/v2ray-lists/main/WHITE_FULL.txt",
    "acymz":            "acymz/AutoVPN/main/data/V2.txt",
    "cidvpn":           "CidVpn/cid-vpn-config/main/general.txt",
    "mahdi0024":        "Mahdi0024/ProxyCollector/master/sub/proxies.txt",
    "coldwater_ss":     "coldwater-10/V2ray-Config-Lite/main/Splitted-By-Protocol/ss.txt",
    "coldwater_vl":     "coldwater-10/V2ray-Config-Lite/main/Splitted-By-Protocol/vless.txt",
    "kort_clean_hy2_2": "kort0881/vpn-vless-configs-russia/main/data/githubmirror/clean/hysteria2.txt",
    "kort_clean_tuic":  "kort0881/vpn-vless-configs-russia/main/data/githubmirror/clean/tuic.txt",
    "kort_trojan":      "kort0881/vpn-vless-configs-russia/main/data/githubmirror/clean/trojan.txt",
    "nyeinkoko_all":    "nyeinkokoaung404/V2ray-Configs/main/All_Configs_Sub.txt",
    "nyeinkoko_vl":     "nyeinkokoaung404/V2ray-Configs/main/Splitted-By-Protocol/vless.txt",
    "ermaozi_v2":       "ermaozi/get_subscribe/main/subscribe/v2ray.txt",
    "ermaozi_clash":    "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/clash.yml",
    # Clash-подписки (YAML), найдены/проверены 17.12.2026: anaer — 2446 ссылок (2264 новых хоста),
    # chengaopan — 230, ripaojiedian — 19 (anytls); остальные «clash»-репо оказались битыми/не-YAML.
    "anaer_clash":      "https://raw.githubusercontent.com/anaer/Sub/main/clash.yaml",
    "chengaopan_clash": "https://raw.githubusercontent.com/chengaopan/AutoMergePublicNodes/master/list.yml",
    "ripaojiedian_clash":"https://raw.githubusercontent.com/ripaojiedian/freenode/main/clash",
    # Свежие проверенные компактные фиды (декабрь 2026: AnyTLS, RU mobile WL, pre-verified)
    "radikal_top100":     "0xRadikal/Free-v2ray-Configs/main/top100.txt",
    "fastnodes_verified": "rtwo2/FastNodes/outputs/sub/verified.txt",
    "fastnodes_top":      "rtwo2/FastNodes/outputs/sub/top.txt",
    "fastnodes_anytls":   "rtwo2/FastNodes/outputs/sub/protocols/anytls.txt",
    "au1rxx_all":         "Au1rxx/free-vpn-subscriptions/main/output/v2ray-base64.txt",
    "barabara_clash":     "Barabama/FreeNodes/HEAD/nodes/clashmeta.txt",
    "barabara_freeclash": "Barabama/FreeNodes/HEAD/nodes/freeclashnode.txt",
    "igareck_wl_all":     "igareck/vpn-configs-for-russia/main/WHITE-CIDR-RU-all.txt",
    "igareck_wl_chk":     "igareck/vpn-configs-for-russia/main/WHITE-CIDR-RU-checked.txt",
    "zieng2_wl_uni":      "zieng2/wl/main/vless_universal.txt",
    "zieng2_wl_lite":     "zieng2/wl/main/vless_lite.txt",
    # Свежие источники (декабрь 2026, проверены живьём через sb-probe: 12-25% HTTPS-выход + RU-WL)
    "flaafix_configs":    "flaafix/AetrisVPN-black-list/main/configs.txt",
    "darkroyalt_17":      "DarkRoyalty/shnajder-vpn-configs/main/githubmirror/17.txt",
    "darkroyalt_19":      "DarkRoyalty/shnajder-vpn-configs/main/githubmirror/19.txt",
    "darkroyalt_15":      "DarkRoyalty/shnajder-vpn-configs/main/githubmirror/15.txt",
    "darkroyalt_4":       "DarkRoyalty/shnajder-vpn-configs/main/githubmirror/4.txt",
    "darkroyalt_12":      "DarkRoyalty/shnajder-vpn-configs/main/githubmirror/12.txt",
    "wlunlocker_wl":      "wlunlocker/vpn-configs/main/whitelist_all.txt",
    "wlunlocker_bl":      "wlunlocker/vpn-configs/main/blacklist_all.txt",
    "void_bypass":        "VOID-Anonymity/V.O.I.D-VPN_Bypass/main/url_work.txt",
    "kilib1k_sub":        "kilib1k/Sabkivpnfree/main/subscription.txt",
    "v2hubir_sub":        "V2HUBIR/V2HUBIR-Free-V2Ray-Configs-free-Sub/main/sub.txt",
    # Найдено через GitHub API (search repositories, pushed>2026-12-10) 15.12.2026.
    # Самая крупная находка: mirror_vless — 14.7k ссылок / 11.2k хостов, из них 6.0k хостов
    # не встречались в пуле (пул на тот момент 14.2k хостов).
    "mirror_vless":       "mirrorrepomagic/free-v2ray-public-list/main/vless_configs.txt",
    "daily_free_vpn_z":   "cbusifabcap/daily_free_vpn/main/Z.txt",
    "grisha_keys":        "grisha-seleznev/free-vless-keys-russia/main/keys.txt",
    "penij_ru":           "penij/v2ray/main/PenVPNRussia.txt",
    "penij_all":          "penij/v2ray/main/PenVPNAll.txt",
    "amir_mix":           "amirkma/proxykma/main/mix.txt",
    "namira_res":         "NamiraNet/V2Configs/main/results.txt",
    "andrejewild_sub":    "Andrejewild/hiddify-singbox-configs-ru/main/sub.txt",
    # topic-находки (github.com/topics/v2ray-config, /vless, /clash-subscription) 15.12
    "bahemmat_all":       "MohammadBahemmat/V2ray-Collector/main/all_servers.txt",   # 1019 ссылок
    "pawdroid_sub":       "Pawdroid/Free-servers/main/sub",                          # base64, 14 ссылок
    # Найдено GitHub API 16.12.2026 (pushed в тот же день), проверено живьём curl:
    #   pattn_all   — 65 561 ссылок, 3 772 xhttp (огромный агрегатор, обновляется 2×/день)
    #   ariyan_all  — 8 578 ссылок, 588 xhttp
    #   kofuku_*    — уже провалидированные рабочие (ALIVE/*, 2 583 ссылки, 173 xhttp)
    #   terik_white*— RU-whitelist vless-ключи (316 ссылок, 83 xhttp; второй — 455/16)
    #   trojankill  — RU whitelist-bypass (610 ссылок, 57 xhttp)
    #   vestranet_* — 1 045 vless / 8 785 mix (16 xhttp)
    #   yawstar_*   — 204 протестированных (4 xhttp)
    "pattn_all":          "mani-moh/pattn/master/subs/all.txt",
    "ariyan_all":         "AriyanMLZM/github-v2ray-configs/main/All/All_Configs_Sub.txt",
    "kofuku_working":     "kofukuDESU/cautious-memory/main/ALIVE/working.txt",
    "kofuku_vless":       "kofukuDESU/cautious-memory/main/ALIVE/enriched_vless.txt",
    "terik_white":        "terik21/HiddifySubs-VlessKeys/main/WhiteKeys",
    "terik_white2":       "terik21/HiddifySubs-VlessKeys/main/WhiteKeys2",
    "trojankill_all":     "Trojankill/Safe-server-lists-for-bypassing-whitelists/main/githubmirror/ALL.txt",
    "vestranet_vless":    "MustafaBaqer/VestraNet-Nodes/main/protocols/vless.txt",
    "yawstar_tested":     "YawStar/Proxy-Hunter/main/configs/proxy_configs_tested.txt",
    # Внешние агрегаторы (добавлены 2026-12-29 после ревью: свежие фиды, дают новые хосты)
    "iboxz_mix":          "iboxz/free-v2ray-collector/main/main/mix.txt",
    "v2go_all":           "Danialsamadi/v2go/main/AllConfigsSub.txt",
    "mhd_sub_merge":      "mahdibland/V2RayAggregator/master/sub/sub_merge.txt",
    "pulse30_whitelist":  "pie-with-jam/PulseProxy/main/githubmirror/30.txt",
    "pulse1_all":        "pie-with-jam/PulseProxy/main/githubmirror/1.txt",
    "aviamasters_verified": "aviamastersgh/vpn-free-russia/main/verified_configs.txt",
}
# Крупным источникам — свой кап вместо общего bloater_cap (350), иначе от 14.7k ссылок
# берётся 350 случайных и весь смысл источника теряется.
BIG_SOURCE_CAPS = {"mirror_vless": 5000, "daily_free_vpn_z": 1500,
                   "pattn_all": 12000, "ariyan_all": 4000,
                   "kofuku_working": 2000, "kofuku_vless": 1200,
                   "terik_white": 500, "terik_white2": 600,
                   "trojankill_all": 800, "vestranet_vless": 1500, "yawstar_tested": 300,
                   "v2go_all": 1200, "mhd_sub_merge": 1500,
                   "pulse30_whitelist": 800, "pulse1_all": 1500,
                   "aviamasters_verified": 500}
def daily_sources():
    """Свежие файлы каталогов-зеркал: node.<домен>/uploads/YYYY/MM/YYYYMMDD.txt.

    Проверено 16.11.2026: все три зеркала отдают один и тот же список (155 ссылок),
    oss.oneclash.cc на такой шаблон отвечает пустотой. Берём сегодня и вчера:
    до 8 утра по UTC свежего файла может ещё не быть.
    """
    import datetime
    out = {}
    now = datetime.datetime.now(datetime.timezone.utc)
    for delta in (0, 1):
        d = now - datetime.timedelta(days=delta)
        tag = d.strftime("%Y%m%d")
        out[f"daily_{tag}_clashnode"] = f"https://node.clashnode.cc/uploads/{d:%Y}/{d:%m}/{tag}.txt"
    return out


def discovered_sources():
    """Найденные discover_sources.py GitHub/GitLab фиды (только проверенные)."""
    out = {}
    p = os.path.join(CACHE, "discovered_sources.json")
    try:
        d = json.load(open(p, encoding="utf-8"))
    except Exception:
        return out
    srcs = d.get("sources") if isinstance(d, dict) else {}
    if not isinstance(srcs, dict):
        return out
    for name, meta in srcs.items():
        if not isinstance(meta, dict):
            continue
        url = meta.get("url")
        if not url or not str(url).startswith(("https://raw.githubusercontent.com/",
                                                "https://gitlab.com/")):
            continue
        if not meta.get("ok", True) or int(meta.get("fail_count") or 0) >= 2:
            continue
        nm = str(name)[:64]
        if nm and nm not in SOURCES:
            out[nm] = str(url)
    return out


def dynamic_community_sources():
    """Динамические источники подписок из проверенных репозиториев сообщества."""
    out = {}
    try:
        url = "https://raw.githubusercontent.com/tahmaseb73/configs-collector-v2ray/main/data/sub_link.json"
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=10) as r:
            links = json.loads(r.read().decode("utf-8", "ignore"))
            known_urls = {v if str(v).startswith("http") else RAW_BASE + v for v in SOURCES.values()}
            for i, l in enumerate(links[:30]):
                if isinstance(l, str) and l.startswith("http") and l not in known_urls:
                    out[f"dyn_tahmaseb_{i:02d}"] = l
                    known_urls.add(l)
    except Exception:
        pass
    for nm, u in discovered_sources().items():
        out.setdefault(nm, u)
    return out


RAW_BASE = "https://raw.githubusercontent.com/"

sys.path.insert(0, paths.SCRIPT_DIR)
import find_free_vpn as ffv  # переиспользуем парсеры vless/hy2 и yaml-рендер
try:
    import cache_db as cdb
except Exception:
    cdb = None
try:
    import collector_policy as cpolicy
except Exception:
    cpolicy = None
try:
    import fast_dns
except Exception:
    fast_dns = None

# Один SSLContext на процесс: urlopen() по умолчанию пересоздаёт HTTPSHandler
# и грузит CA-сертификаты на каждый источник; в профиле collect это была
# заметная доля потокового CPU при 100+ источниках.
try:
    _URL_SSL_CTX = ssl.create_default_context()
except Exception:
    _URL_SSL_CTX = None


def _urlopen_cached(req, timeout):
    if _URL_SSL_CTX is None:
        return urllib.request.urlopen(req, timeout=timeout)
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=_URL_SSL_CTX))
    return opener.open(req, timeout=timeout)


_LOCK_FDS = {}


def _single_instance(name: str):
    """Не дать двум collect/verify одновременно писать одни и те же файлы."""
    lock_path = f"/tmp/{name}.lock"
    f = open(lock_path, "w", encoding="utf-8")
    try:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print(f"=== {name}: уже идёт другой прогон — пропускаю ===", flush=True)
        f.close()
        return None
    _LOCK_FDS[name] = f
    return f


# ------------------------------------------------------------------ утилиты
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
PBK_RE = re.compile(r"^[A-Za-z0-9_\-]{42,44}=?$")   # REALITY public key: base64url, 43 символа


def sane(s, fallback=""):
    """ASCII-only, без '#'-хвостов. Иначе mihomo падает на '\\ud83c' в YAML."""
    s = str(s).split("#")[0]
    s = re.sub(r"[^\x20-\x7e]", "", s).strip().strip("/")
    return s or fallback


def yaml_str(s):
    return ffv.yaml_str(sane(s))


UNSUPPORTED_TYPES = {"juicity"}   # mihomo 1.19.29 не умеет juicity — держим парсер на будущее


def sanitize_proxy(p):
    if p and p.get("type") in UNSUPPORTED_TYPES:
        return None
    host = sane(p.get("server", ""))
    if not HOST_RE.match(host):
        return None
    p["server"] = host
    p["port"] = int(p.get("port") or 0)
    if not 0 < p["port"] < 65536:
        return None
    for k in ("sni", "servername"):
        if k in p:
            v = sane(p.get(k), host)
            p[k] = v if HOST_RE.match(v) else host
    for k in ("password", "uuid"):
        if k in p:
            v = sane(p.get(k))
            if not v:
                # В TUIC v5 пароль может быть пустым при наличии UUID
                if k == "password" and p.get("type") == "tuic" and p.get("uuid"):
                    p[k] = ""
                    continue
                return None
            p[k] = v
    if p.get("type") in ("vless", "vmess", "tuic") and p.get("uuid"):
        u = p["uuid"]
        if not UUID_RE.match(u):
            return None            # sing-box / mihomo: invalid UUID -> падает весь конфиг
    if p.get("type") == "vless" and isinstance(p.get("reality-opts"), dict):
        pbk = p["reality-opts"].get("public-key", "")
        if not PBK_RE.match(pbk or ""):
            return None            # invalid REALITY public key -> падает весь конфиг
    if p.get("type") == "vmess":
        try:
            aid = int(p.get("alterId") or 0)
        except Exception:
            return None
        if not 0 <= aid <= 65535:
            return None
        p["alterId"] = aid
    if p.get("type") == "ss":
        cipher = p.get("cipher") or ""
        if cipher not in ffv.SS_CIPHERS or not p.get("password"):
            return None            # неизвестный шифр mihomo не примет
        # SS-2022: пароль — base64-ключ строго заданной длины. В бесплатных списках
        # ключи массово обрезаны, и mihomo падает на всём конфиге, не только на ноде.
        if cipher.startswith("2022-"):
            import base64 as _b64
            need = 16 if "128" in cipher else 32
            want_len = 24 if need == 16 else 44
            keys = []
            for part in str(p["password"]).split(":"):
                raw = part.strip()
                padded = raw + "=" * (-len(raw) % 4)
                if len(padded) != want_len:
                    return None
                try:
                    dec = _b64.b64decode(padded, validate=True)
                except Exception:
                    return None
                if len(dec) != need:
                    return None
                keys.append(padded)
            p["password"] = ":".join(keys)
    if p.get("client-fingerprint"):
        fp = str(p["client-fingerprint"]).strip().lower()
        if fp not in {"chrome", "firefox", "edge", "safari", "360", "qq", "ios", "android", "random", "randomized"}:
            p["client-fingerprint"] = "chrome"
        else:
            p["client-fingerprint"] = fp
    if isinstance(p.get("ws-opts"), dict):
        ws_path = sane(p["ws-opts"].get("path") or "/", "/")
        ws_path = re.sub(r"%(?![0-9a-fA-F]{2})", "%25", ws_path)
        p["ws-opts"]["path"] = ws_path if ws_path.startswith("/") else "/" + ws_path
        h = p["ws-opts"].get("headers")
        if isinstance(h, dict):
            p["ws-opts"]["headers"] = {kk: sane(vv) for kk, vv in h.items() if sane(vv)}
            if not p["ws-opts"]["headers"]:
                p.pop("ws-opts")
    return p


def gen_yaml(proxies, mixed, api_port):
    out = [f"mixed-port: {mixed}", "allow-lan: false", "mode: rule", "log-level: silent",
           "ipv6: false", f"external-controller: 127.0.0.1:{api_port}", "", "proxies:"]
    for pr in proxies:
        out.append("  - name: " + yaml_str(pr["name"]))
        for k, v in pr.items():
            if k == "name":
                continue
            if isinstance(v, (dict, list)):
                out += [f"    {k}:", ffv.dump_yaml_value(v, 6)]
            elif isinstance(v, bool):
                out.append(f"    {k}: {'true' if v else 'false'}")
            else:
                out.append(f"    {k}: {yaml_str(v)}")
    # ВАЖНО: тип группы в mihomo — `select`, не `selector` («unsupported type: selector»)
    out += ["", "proxy-groups:", f"  - name: {GROUP}", "    type: select", "    proxies:"]
    out += ["      - " + yaml_str(p["name"]) for p in proxies]
    out += ["", "rules:", f"  - MATCH,{GROUP}"]
    return "\n".join(out)


def api(port, path):
    with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=20) as r:
        body = r.read()
        return json.loads(body) if body else {}


def probe_delay(port, name, timeout=4000, tries=2):
    """Задержка через прокси, до `tries` попыток.

    Одна попытка ошибается в обе стороны: свободные ноды часто отдают первый
    запрос с задержкой в секунды (прогрев TLS/очередь), а перегруженная нода
    случайно успевает ответить. Берём минимум из двух — нода с реальным
    соединением подтвердится, случайный отклик не спасёт мёртвую.
    Двухступенчатая проверка: если TEST_URL заблокирован хостингом, пробуем
    cp.cloudflare.com, чтобы не терять живые европейские ноды (до 27% ложных отсевов).
    """
    q = urllib.parse.quote(name, safe="")
    best = 0
    urls = [TEST_URL]
    fb = os.environ.get("FALLBACK_TEST_URL", "http://cp.cloudflare.com/generate_204")
    if fb and fb != TEST_URL:
        urls.append(fb)

    for test_u in urls:
        for _ in range(max(1, tries)):
            u = f"/proxies/{q}/delay?timeout={timeout}&url={urllib.parse.quote(test_u, safe='')}"
            try:
                d = int(api(port, u).get("delay") or 0)
            except Exception:
                d = 0
            if d:
                best = d if not best else min(best, d)
                break
        if best:
            break
    return best


B64_BLOCK_RE = re.compile(r"[A-Za-z0-9+/=]{40,}")


def extract_raw_links(raw_bytes):
    """Универсальное извлечение ссылок из сырых байтов источника:
    1. safe_url_unescape для очистки XML-сущностей без искажения `&note=` в `¬e=`.
    2. Прямой поиск протоколов через LINK_RE.
    3. URL-декодирование (для ссылок вида vless%3A%2F%2F).
    4. Base64 декодирование всего текста с добивкой паддинга.
    5. Поиск встроенных Base64-блоков (для файлов с шапками/комментариями).
    6. Извлечение нод из Clash YAML (clash_to_links) и sing-box JSON (singbox_to_links).
    """
    import base64
    links = set()
    text = raw_bytes.decode("utf-8", "replace")

    def clean(l):
        return ffv.safe_url_unescape(l).rstrip(".,:;()[]{}&?'\"`")

    # 1. Прямой поиск
    for l in LINK_RE.findall(text):
        links.add(clean(l))

    # 2. Поиск URL-закодированных ссылок
    if "%3A%2F%2F" in text or "%3a%2f%2f" in text:
        try:
            unquoted = urllib.parse.unquote(text)
            for l in LINK_RE.findall(unquoted):
                links.add(clean(l))
        except Exception:
            pass

    # 3. Декодирование всего файла как Base64
    stripped = "".join(text.split())
    if len(stripped) >= 16:
        pad = "=" * (-len(stripped) % 4)
        try:
            dec = base64.b64decode(stripped + pad).decode("utf-8", "replace")
            for l in LINK_RE.findall(dec):
                links.add(clean(l))
            if "proxies:" in dec or "proxy-groups:" in dec:
                for l in ffv.clash_to_links(dec):
                    links.add(clean(l))
            if '"outbounds"' in dec:
                for l in ffv.singbox_to_links(dec):
                    links.add(clean(l))
        except Exception:
            pass

    # 4. Поиск встроенных base64-блоков (для файлов с комментариями/шапками)
    for block in B64_BLOCK_RE.findall(text):
        pad = "=" * (-len(block) % 4)
        try:
            dec = base64.b64decode(block + pad).decode("utf-8", "replace")
            for l in LINK_RE.findall(dec):
                links.add(clean(l))
            if "proxies:" in dec or "proxy-groups:" in dec:
                for l in ffv.clash_to_links(dec):
                    links.add(clean(l))
            if '"outbounds"' in dec:
                for l in ffv.singbox_to_links(dec):
                    links.add(clean(l))
        except Exception:
            pass

    # 5. Clash YAML / sing-box JSON в исходном тексте
    if "proxies:" in text or "proxy-groups:" in text:
        for l in ffv.clash_to_links(text):
            links.add(clean(l))
    if '"outbounds"' in text:
        for l in ffv.singbox_to_links(text):
            links.add(clean(l))

    return links


# ------------------------------------------------------------------ режимы
def source_learned_good(name, src_stats, ucb_weights):
    """Доверять ли источнику без cap: только по свежему окну, не по старому кэшу."""
    u = (ucb_weights or {}).get(name)
    if u:
        # DB знает источник: даже нулевой свежий tested — не повод верить
        # устаревшему source_stats.json (именно так pattn_all обходил cap).
        if u.get("bloater") or float(u.get("tested") or 0) < 30:
            return False
        v = float(u.get("verified") or 0)
        return v >= 3 and (v / max(1.0, float(u.get("tested") or 0))) >= 0.02
    st = (src_stats or {}).get(name) or {}
    t = float(st.get("tested") or 0)
    v = float(st.get("verified") or 0)
    return t >= 30 and v >= 3 and (v / max(1.0, t)) >= 0.02


def collect():
    import concurrent.futures as cf
    import html
    if _single_instance("scan_collect") is None:
        return
    t_collect = time.time()
    os.makedirs(RAW, exist_ok=True)
    os.makedirs(CACHE, exist_ok=True)
    db = cdb.CollectorDB() if cdb is not None else None
    links = set()
    all_src = list(SOURCES.items()) + list(daily_sources().items()) + list(dynamic_community_sources().items())

    if db is not None:
        filtered_src = []
        skipped_dead = 0
        for name, path in all_src:
            if db.is_dead_source(name):
                skipped_dead += 1
                continue
            filtered_src.append((name, path))
        if skipped_dead:
            print(f"карантин мёртвых источников: пропущено {skipped_dead} (404/таймауты за прошлые прогоны)")
        all_src = filtered_src

    import hashlib
    def fetch_source(item):
        name, path = item
        url = path if str(path).startswith("http") else RAW_BASE + path
        try:
            if cpolicy is not None:
                base_limit = cpolicy.env_float("SCAN_SOURCE_TIMEOUT", "sources.timeout_s", 20.0)
                big_limit = cpolicy.env_float("SCAN_SOURCE_BIG_TIMEOUT", "sources.big_timeout_s", 60.0)
            else:
                base_limit = float(os.environ.get("SCAN_SOURCE_TIMEOUT", "20"))
                big_limit = float(os.environ.get("SCAN_SOURCE_BIG_TIMEOUT", "60"))
            if name in BIG_SOURCE_CAPS or name == "pattn_all":
                base_limit = big_limit
            deadline = time.monotonic() + base_limit
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            chunks = []
            with _urlopen_cached(req, timeout=min(12.0, base_limit)) as r:
                while True:
                    remain = deadline - time.monotonic()
                    if remain <= 0:
                        raise TimeoutError(f"total timeout {base_limit:.0f}s")
                    chunk = r.read(256 * 1024)
                    if not chunk:
                        break
                    chunks.append(chunk)
                    if time.monotonic() > deadline:
                        raise TimeoutError(f"total timeout {base_limit:.0f}s")
            return name, b"".join(chunks), None
        except Exception as e:
            # При таймауте/обрыве не теряем уже скачанный фид: используем его
            # кэш (если он есть), а источник не отправляем в долгий карантин.
            raw_path = os.path.join(RAW, name + ".txt")
            if os.path.exists(raw_path) and os.path.getsize(raw_path) > 0 and (
                    isinstance(e, TimeoutError) or "timed out" in str(e).lower()
                    or "reset" in str(e).lower()):
                try:
                    age_h = (time.time() - os.path.getmtime(raw_path)) / 3600.0
                    _cache_age = (cpolicy.env_float("SCAN_SOURCE_CACHE_MAX_AGE_H", "sources.cache_max_age_h", 24.0)
                                  if cpolicy is not None else float(os.environ.get("SCAN_SOURCE_CACHE_MAX_AGE_H", "24")))
                    if age_h <= _cache_age:
                        print(f"{name:14} fallback cached ({age_h:.1f}ч): {str(e)[:60]}", flush=True)
                        return name, open(raw_path, "rb").read(), None
                except OSError:
                    pass
            return name, b"", str(e)

    try:
        with open(SRC_STATS_F, encoding="utf-8") as f:
            src_stats = json.load(f)
    except Exception:
        src_stats = {}
    ucb_weights = db.get_ucb_source_weights("home", [n for n, _ in all_src]) if db is not None else {}
    # «Обученный хороший» источник — только по свежему окну collector.db, а не по
    # устаревшему source_stats.json. Иначе один гигантский фид (pattn_all: 2555
    # тестов / 8 verified в свежем окне, но старый файл показывал 137/598) получал
    # is_t1 и обходил cap, заливая 85% all_links мусором.
    good_learned_sources = {
        k for k in set(src_stats) | set(ucb_weights)
        if source_learned_good(k, src_stats, ucb_weights)
    }
    bloater_cap = int(os.environ.get("SCAN_BLOATER_CAP", "350"))
    tier1_raw = set()
    link_sources = {}
    # Известные живые (свежий verified/alive) сохраняем даже при cap источника:
    # иначе случайная выборка из огромного фида может выкинуть уже проверенную ноду.
    protected = set()
    for fn in ("verified.json", "alive.json"):
        try:
            raw_p = os.path.join(CACHE, fn)
            if not os.path.exists(raw_p):
                continue
            data = json.load(open(raw_p, encoding="utf-8"))
            if fn == "verified.json":
                raws = [r.get("link") for r in data if isinstance(r, dict)]
            else:
                raws = list(data.keys()) if isinstance(data, dict) else []
            for raw_l in raws:
                if isinstance(raw_l, str) and "://" in raw_l:
                    protected.add(ffv.normalize_link(ffv.safe_url_unescape(re.split(r"#", raw_l)[0])))
        except Exception:
            pass
    capped_any = False
    seen_hashes = set()
    _src_workers = (cpolicy.env_int("SCAN_SOURCE_WORKERS", "sources.workers", 32)
                    if cpolicy is not None else int(os.environ.get("SCAN_SOURCE_WORKERS", "32")))
    with cf.ThreadPoolExecutor(max_workers=max(4, _src_workers)) as ex:
        for name, raw, err in ex.map(fetch_source, all_src):
            if err:
                print(f"{name:14} ERR {err[:60]}", flush=True)
                if db is not None and ("404" in err or "timed out" in err.lower() or "timeout" in err.lower()):
                    db.mark_source_status(name, False, err)
                continue
            if db is not None:
                db.mark_source_status(name, True)
            h = hashlib.sha256(raw).hexdigest()
            if h in seen_hashes:
                print(f"{name:14} {len(raw):>9}B (duplicate mirror skipped)")
                continue
            seen_hashes.add(h)
            with open(os.path.join(RAW, name + ".txt"), "wb") as rf:
                rf.write(raw)
            found = extract_raw_links(raw)
            is_t1 = name in TIER1_SOURCES or name in good_learned_sources
            # Ограничиваем "шумные" не-Tier1 фиды, но никогда не теряем редкие схемы (anytls/tuic/hy2)
            src_cap = BIG_SOURCE_CAPS.get(name, bloater_cap)
            if (not is_t1) and (ucb_weights.get(name, {}).get("bloater") or len(found) > 2500) and len(found) > src_cap:
                capped_any = True
                rare_keep = [x for x in found if x.startswith(("anytls://", "tuic://", "hy2://", "hysteria2://", "hysteria://"))]
                other_list = sorted(x for x in found if x not in set(rare_keep))
                rnd_b = random.Random(int(time.time() // 3600))
                rnd_b.shuffle(other_list)
                found = set(rare_keep) | set(other_list[:src_cap])
            for fl in found:
                norm_fl = ffv.normalize_link(ffv.safe_url_unescape(re.split(r"#", fl)[0]))
                link_sources.setdefault(norm_fl, name)
                if is_t1:
                    tier1_raw.add(norm_fl)
            links |= found
            print(f"{name:14} {len(raw):>9}B links={len(found)}", flush=True)

    # ссылки со сайтов-каталогов и tg_scrape (хвост web_links.txt — самые свежие посты)
    print(f"[collect] источники+парсинг: {time.time()-t_collect:.1f}s", flush=True)
    WEB_F = os.path.join(paths.CACHE, "web_links.txt")
    if os.path.exists(WEB_F):
        with open(WEB_F, encoding="utf-8", errors="ignore") as wf:
            web_lines = [ffv.safe_url_unescape(l.strip()) for l in wf if l.strip()]
        print(f"{'web_scrape':14} {'':>9} links={len(set(web_lines))}")
        links |= set(web_lines)
        for wl in web_lines[-3000:]:
            norm_wl = ffv.normalize_link(re.split(r"#", wl)[0])
            link_sources.setdefault(norm_wl, "web_scrape")
            tier1_raw.add(norm_wl)
    # хвосты после '#' — это чужие ссылки/эмодзи, они ломают YAML: отрезаем
    links = {re.split(r"#", l)[0] for l in links}
    links = {ffv.normalize_link(ffv.safe_url_unescape(l)) for l in links}   # чиним перепутанные схемы
    links |= protected
    ALLOWED = ("vless", "vmess", "hy2", "hysteria2", "hysteria",
               "trojan", "ss", "ssr", "tuic", "anytls", "juicity")
    links = [l for l in sorted(links) if l.split("://")[0] in ALLOWED]
    before = len(links)
    t_dedupe = time.time()
    links = dedupe_connections(links, drop_unparseable=True)
    print(f"дедуп и валидация: {before} -> {len(links)} ({time.time()-t_dedupe:.1f}s)")
    link_set = set(links)
    tier1_links = sorted(tier1_raw & link_set)
    link_sources = {k: v for k, v in link_sources.items() if k in link_set}
    if db is not None:
        db_rows = []
        for u in links:
            hp = _host_of(u)
            h_val, p_val = (hp[0], int(hp[1])) if hp else ("", 0)
            db_rows.append((u, u.split("://", 1)[0], h_val, p_val, cdb.net24_of(h_val),
                            link_sources.get(u, ""), u in tier1_raw))
        db.upsert_links(db_rows)
        db.close()
    # Защита от перезаписи all_links.json огрызком при кратковременном обрыве GitHub
    prev_links = []
    if os.path.exists(LINKS_F) and os.environ.get("COLLECT_ALLOW_SHRINK") != "1":
        try:
            prev_links = json.load(open(LINKS_F, encoding="utf-8"))
        except Exception:
            prev_links = []
    protected_ok = protected.issubset(set(links))
    intentional_shrink = (capped_any and protected_ok and len(links) >= 5000
                          and len(prev_links) >= 5000
                          and len(links) < int(len(prev_links) * 0.30))
    if len(prev_links) >= 5000 and len(links) < int(len(prev_links) * 0.30) and not intentional_shrink:
        print(f"!! collect: скачано слишком мало ({len(links)} < 30% от {len(prev_links)}) — сохраняю прежний all_links.json с подмешиванием новых", flush=True)
        merged_links = sorted(set(prev_links) | set(links))
        with open(LINKS_F, "w", encoding="utf-8") as f:
            json.dump(merged_links, f)
        if os.path.exists(TIER1_F):
            try:
                prev_t1 = json.load(open(TIER1_F, encoding="utf-8"))
                tier1_links = sorted(set(prev_t1) | set(tier1_links))
            except Exception:
                pass
        with open(TIER1_F, "w", encoding="utf-8") as f:
            json.dump(tier1_links, f)
        if os.path.exists(LINK_SRC_F):
            try:
                prev_ls = json.load(open(LINK_SRC_F, encoding="utf-8"))
                prev_ls.update(link_sources)
                link_sources = prev_ls
            except Exception:
                pass
        with open(LINK_SRC_F, "w", encoding="utf-8") as f:
            json.dump(link_sources, f)
    else:
        if intentional_shrink:
            print(f"collect: пул уменьшен source-cap ({len(prev_links)} -> {len(links)}), все известные живые сохранены", flush=True)
        with open(LINKS_F, "w", encoding="utf-8") as f:
            json.dump(sorted(links), f)
        with open(TIER1_F, "w", encoding="utf-8") as f:
            json.dump(tier1_links, f)
        with open(LINK_SRC_F, "w", encoding="utf-8") as f:
            json.dump(link_sources, f)
    print("unique:", len(links), f"(tier1={len(tier1_links)})", dict(collections.Counter(l.split('://')[0] for l in links)),
          f"total={time.time()-t_collect:.1f}s", flush=True)


def _host_of(link):
    """host:port из любой ссылки — для дедупликации по реальной конечной точке.

    Разбираем строку, а не через link_to_proxy: у hy2/ss пароль бывает с '@' или ':',
    и полноценный парсер на таких ссылках возвращает None — тогда ноды молча
    выпадали из пула (hy2 терялся целиком).
    """
    if link.startswith("ss://"):
        p = ffv.parse_ss(link)          # legacy-форма: ss://b64(method:pass@host:port)
        return (p["host"], p["port"]) if p else None
    if link.startswith("vmess://"):
        # vmess — base64-JSON, в строке нет ни '@', ни ':порт'
        p = ffv.parse_vmess(link)
        return (p["host"], p["port"]) if p else None
    try:
        body = link.split("://", 1)[1].split("#", 1)[0].split("?", 1)[0]
        if "@" in body:
            body = body.rsplit("@", 1)[1]
        if body.startswith("["):                     # [IPv6]:port
            host, _, port = body.partition("]:")
            host = host.lstrip("[")
        else:
            host, _, port = body.rpartition(":")
        port = port.strip("/")
        if host and port.isdigit():
            return host, int(port)
    except Exception:
        pass
    # ssr:// — base64, у tuic/anytls/juicity/hysteria своя authority-форма:
    # разбор через общий конвертер, иначе такие ссылки молча выпадают из пула
    try:
        p = ffv.link_to_proxy(link, "x")
        if p and p.get("server") and p.get("port"):
            return p["server"], int(p["port"])
    except Exception:
        return None
    return None




def _canon_host(h):
    """Каноническое имя/IP для ключа подключения: регистр, точка, [IPv6]."""
    h = str(h or "").strip().strip("[]").rstrip(".").lower()
    if not h:
        return ""
    # Частый случай IPv4 — без исключений ipaddress (382k вызовов в collect).
    if re.fullmatch(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", h):
        return h
    if ":" in h:
        try:
            import ipaddress
            return str(ipaddress.ip_address(h))
        except Exception:
            return h
    return h


def _scheme_family(link):
    """Семейство протокола для дедупа: hy2/hysteria2 — одно, hysteria v1 — другое."""
    sc = str(link).split("://", 1)[0].lower()
    if sc in ("hy2", "hysteria2"):
        return "hysteria2"
    if sc == "ss":
        return "ss"
    return sc


def _proxy_json(v):
    """Стабильная сериализация вложенных opts (порядок ключей не должен плодить дубли)."""
    try:
        return json.dumps(v, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    except Exception:
        return str(v)


def _norm_link_scheme(link):
    """Схема в нижнем регистре: VLESS:// и vless:// — одна и та же ссылка."""
    s = str(link).strip()
    if "://" not in s:
        return s
    head, rest = s.split("://", 1)
    hl = head.lower()
    if hl in ("vless", "vmess", "trojan", "ss", "ssr", "hy2", "hysteria2",
              "hysteria", "tuic", "anytls", "juicity"):
        return hl + "://" + rest
    return s


def proxy_identity(p, server_override=None):
    """Умный ключ одного прокси: одинаковые подключения в разной записи = один ключ.

    В ключ входят протокол, канонический server/port, credentials, TLS/Reality,
    транспорт (ws/grpc/xhttp/h2/httpupgrade), path/Host/SNI, flow, plugin/obfs,
    Reality public-key/short-id. Косметика (name, udp, early-data, порядок query,
    регистр имени хоста, hy2/hysteria2 alias) не влияет. Разные протоколы и
    разные ключи/пароли/пути не схлопываются.
    """
    if not isinstance(p, dict):
        return None
    typ = str(p.get("type") or "").lower()
    if typ in ("hy2", "hysteria2"):
        typ = "hysteria2"
    elif typ == "hysteria":
        typ = "hysteria"
    elif typ == "shadowsocks":
        typ = "ss"
    server = _canon_host(server_override if server_override is not None else p.get("server"))
    try:
        port = int(p.get("port") or 0)
    except Exception:
        port = 0
    uuid = str(p.get("uuid") or "").strip()
    if typ in ("vless", "vmess", "tuic"):
        uuid = uuid.lower()
    # Пароли/секреты регистрозависимы; не lower-им их.
    password = str(p.get("password") or "")
    auth = str(p.get("auth") or "")
    auth_str = str(p.get("auth-str") or "")
    cipher = str(p.get("cipher") or "").lower()
    net = str(p.get("network") or p.get("net") or "tcp").lower()
    if net in ("raw", "tcp"):
        net = "tcp"
    elif net in ("http", "h2"):
        net = "h2"
    elif net in ("splithttp",):
        net = "xhttp"
    tls = bool(p.get("tls"))
    flow = str(p.get("flow") or "").lower()
    sni = _canon_host(p.get("sni") or p.get("servername") or "")
    # alpn/packet-encoding не входят в идентичность: одна нода часто приходит
    # без них и с ними (косметика клиента), это плодило дубли.
    ws = p.get("ws-opts") if isinstance(p.get("ws-opts"), dict) else {}
    grpc = p.get("grpc-opts") if isinstance(p.get("grpc-opts"), dict) else {}
    h2 = p.get("h2-opts") if isinstance(p.get("h2-opts"), dict) else {}
    xh = p.get("xhttp-opts") if isinstance(p.get("xhttp-opts"), dict) else {}
    hu = p.get("httpupgrade-opts") if isinstance(p.get("httpupgrade-opts"), dict) else {}
    ro = p.get("reality-opts") if isinstance(p.get("reality-opts"), dict) else {}

    headers = ws.get("headers") if isinstance(ws.get("headers"), dict) else {}
    host_hdr = ""
    for k, v in headers.items():
        if str(k).lower() == "host" and v is not None:
            host_hdr = str(v)
            break
    if not host_hdr:
        host_hdr = str(hu.get("host") or xh.get("host") or "")
    if not host_hdr and h2.get("host"):
        hv = h2["host"]
        host_hdr = ",".join(str(x) for x in hv) if isinstance(hv, list) else str(hv)
    host_hdr = host_hdr.strip().lower().rstrip(".")

    path = ""
    if net == "ws":
        path = str(ws.get("path") or "/")
    elif net == "grpc":
        path = str(grpc.get("grpc-service-name") or "")
    elif net == "h2":
        path = str(h2.get("path") or "/")
    elif net == "xhttp":
        path = str(xh.get("path") or "/")
    elif net == "httpupgrade":
        path = str(hu.get("path") or "/")
    if net in ("ws", "h2", "xhttp", "httpupgrade") and not path:
        path = "/"

    pbk = str(ro.get("public-key") or "").strip()
    sid = str(ro.get("short-id") or "").lower()
    plugin = p.get("plugin")
    plugin_opts = _proxy_json(p.get("plugin-opts")) if p.get("plugin-opts") else ""
    xhttp_mode = str(xh.get("mode") or "").lower() if net == "xhttp" else ""
    obfs = str(p.get("obfs") or "").lower()
    obfs_pass = str(p.get("obfs-password") or "")
    ports = str(p.get("ports") or "")
    hproto = str(p.get("protocol") or "").lower() if typ in ("hysteria", "ssr") else ""
    obfs_param = str(p.get("obfs-param") or "") if typ == "ssr" else ""
    proto_param = str(p.get("protocol-param") or "") if typ == "ssr" else ""
    alter = str(p.get("alterId") if p.get("alterId") is not None else "")

    return (
        typ, server, port,
        uuid, password, auth, auth_str,
        cipher, net, tls, flow, sni,
        path, host_hdr,
        pbk, sid,
        str(plugin or ""), plugin_opts, xhttp_mode,
        obfs, obfs_pass, ports, hproto, obfs_param, proto_param, alter,
    )


def connection_key(link, resolve=False, hostmap=None):
    """Ключ подключения из ссылки. resolve=True/с hostmap — слить домен и его IP."""
    link = _norm_link_scheme(link)
    p = None
    try:
        p = ffv.link_to_proxy(link, "x")
    except Exception:
        p = None
    if p:
        srv = p.get("server")
        if resolve and hostmap:
            srv = hostmap.get(_canon_host(srv), hostmap.get(str(srv), srv))
        return proxy_identity(p, srv)
    # fallback для непарсимых ссылок: протокол + IP/хост + порт + тело без имени
    hp = _host_of(link)
    if not hp:
        return None
    return (_scheme_family(link), _canon_host(hp[0]), int(hp[1] or 0), "raw",
            str(link).split("#", 1)[0].strip())


def dedupe_connections(links, drop_unparseable=False):
    """Дедуп по идентичности подключения, а не по адресу или строке.

    Ссылки на одну ноду бывают в разной записи: другое имя/эмодзи, другой
    порядок query-параметров, hy2:// vs hysteria2://, SIP002 vs legacy ss://,
    vmess base64 с разным JSON-порядком, домен vs IP. Ключ собирается из
    разобранного прокси (proxy_identity), поэтому косметика схлопывается, а
    разные протоколы/ключи/SNI/пути/Reality-ключи остаются раздельными.
    """
    if not links:
        return []
    parsed = []
    hosts = set()
    for l in links:
        p = None
        try:
            p = ffv.link_to_proxy(_norm_link_scheme(l), "x")
        except Exception:
            p = None
        if drop_unparseable:
            p = sanitize_proxy(p) if p else None
            if not p:
                continue
        if p:
            h = _canon_host(p.get("server"))
            if h and not re.match(r"^\d+\.\d+\.\d+\.\d+$", h) and ":" not in h:
                hosts.add(h)
        parsed.append((l, p))

    hostmap = {}
    if hosts and fast_dns is not None:
        try:
            hostmap = fast_dns.resolve_hosts(hosts)
        except Exception:
            hostmap = {}
    elif hosts:
        import concurrent.futures as cf
        import socket
        def resolve(h):
            try:
                return h, socket.getaddrinfo(h, None, socket.AF_INET)[0][4][0]
            except Exception:
                return h, h
        with cf.ThreadPoolExecutor(max_workers=32) as ex:
            for h, ip in ex.map(resolve, hosts):
                hostmap[h] = ip

    seen, out = set(), []
    for l, p in parsed:
        if p:
            srv = _canon_host(p.get("server"))
            srv = hostmap.get(srv, srv)
            cid = proxy_identity(p, srv)
        else:
            cid = connection_key(l, resolve=False, hostmap=hostmap)
        if cid is None or cid in seen:
            continue
        seen.add(cid)
        out.append(l)
    return out


def dedupe_endpoints(links):
    """Один тест на сервер, а не на каждую копию.

    Бесплатные списки перепечатывают одни и те же серверы десятками копий с разными
    именами и ключами. Считаем уникальной пару (семейство протокола, IP, порт):
    домены резолвим, чтобы `node1.example.com` и `1.2.3.4` не дублировались.
    """
    import concurrent.futures as cf
    import socket

    def fam(link):
        return _scheme_family(link)

    hosts = {hp[0] for hp in (_host_of(l) for l in links) if hp and hp[0] and ":" not in hp[0]}
    ips = {h for h in hosts if re.match(r"^\d+\.\d+\.\d+\.\d+$", h)}
    domains = hosts - ips
    if fast_dns is not None and domains:
        hostmap = dict(fast_dns.resolve_hosts(domains))
        for h in ips:
            hostmap[h] = h
    else:
        def resolve(h):
            try:
                return h, socket.getaddrinfo(h, None, socket.AF_INET)[0][4][0]
            except Exception:
                return h, h
        hostmap = {h: h for h in ips}
        with cf.ThreadPoolExecutor(max_workers=40) as ex:
            for h, ip in ex.map(resolve, domains):
                hostmap[h] = ip

    seen, out = set(), []
    for l in links:
        hp = _host_of(l)
        if not hp:
            continue
        host, port = hp
        ip = hostmap.get(host, host)
        key = (fam(l), ip, port)
        if key in seen:
            continue
        seen.add(key)
        out.append(l)
    return out

def _config_ok(proxies):
    """Проверка конфига mihomo -t. Одна нода с битым pbk/uuid/cipher валит старт
    целиком, и без этой проверки весь чанк молча считался мёртвым."""
    cfg = os.path.join(SCRATCH, "_probe.yaml")
    open(cfg, "w").write(gen_yaml(proxies, 7893, 9096))
    try:
        r = subprocess.run([BIN, "-t", "-d", SCRATCH, "-f", cfg],
                           capture_output=True, text=True, timeout=90)
    except Exception:
        return True, ""
    if r.returncode == 0:
        return True, ""
    msg = (r.stdout or "") + (r.stderr or "")
    bad = [l for l in msg.splitlines() if "level=error" in l or "failed" in l]
    return False, (bad[0] if bad else msg[-160:])


def filter_valid(proxies, depth=0):
    """Бисекция: возвращает только ноды, с которыми mihomo стартует."""
    ok, err = _config_ok(proxies)
    if ok:
        return proxies
    if len(proxies) <= 1:
        print(f"  !! отбрасываю ноду {proxies[0].get('name')}: {err.strip()[:110]}", flush=True)
        return []
    mid = len(proxies) // 2
    return filter_valid(proxies[:mid], depth + 1) + filter_valid(proxies[mid:], depth + 1)


def kill_stale_mihomo():
    """Добить осиротевшие mihomo или sing-box этого движка: после падения прогона они держат
    порты 7891/9098 и память, а новый запуск молча получает чужие результаты."""
    killed = 0
    if not os.path.exists("/proc"):
        if os.name == "nt":
            for im in ("mihomo.exe", "sing-box.exe"):
                try:
                    subprocess.run(["taskkill", "/f", "/im", im],
                                   capture_output=True, check=False)
                except Exception:
                    pass
        return 0
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            cmd = open(f"/proc/{pid}/cmdline", "rb").read().decode("utf-8", "ignore")
        except Exception:
            continue
        if any(eng in cmd for eng in ("mihomo", "sing-box")) and SCRATCH in cmd:
            try:
                os.kill(int(pid), 9)
                killed += 1
            except Exception:
                pass
    return killed


def run_chunk(links, idx, mixed=7891, api_port=9098):
    proxies, mapping, seen = [], {}, set()
    for i, l in enumerate(links):
        name = f"p{idx}_{i}"
        p = ffv.link_to_proxy(l, name)
        p = sanitize_proxy(p) if p else None
        if not p:
            continue
        key = (p["type"], p["server"], p["port"], p.get("uuid") or p.get("password"))
        if key in seen:
            continue
        seen.add(key)
        proxies.append(p)
        mapping[name] = l
    if not proxies:
        return {}
    proxies = filter_valid(proxies)
    kept = {p["name"] for p in proxies}
    mapping = {k: v for k, v in mapping.items() if k in kept}   # отбракованные не пингуем
    if not proxies:
        return {}
    cfg = os.path.join(SCRATCH, f"scan_{idx}.yaml")
    open(cfg, "w").write(gen_yaml(proxies, mixed, api_port))
    log = open(os.path.join(SCRATCH, f"scan_{idx}.log"), "w")
    proc = subprocess.Popen([BIN, "-d", SCRATCH, "-f", cfg], stdout=log, stderr=log)
    time.sleep(5)
    if proc.poll() is not None:
        log.close()
        print("  !! mihomo died: " + open(os.path.join(SCRATCH, f"scan_{idx}.log")).read()[:160])
        return {}
    res = {}
    import concurrent.futures as cf
    with cf.ThreadPoolExecutor(max_workers=50) as ex:
        futs = {ex.submit(probe_delay, api_port, n): n for n in mapping}
        try:
            for fu in cf.as_completed(futs, timeout=240):
                n = futs[fu]
                try:
                    d = fu.result()
                except Exception:
                    d = 0
                if d:
                    res[mapping[n]] = d
        except Exception as e:
            # один зависший чанк не должен убивать весь прогон: забираем что успело
            print(f"  !! чанк {idx} не уложился в таймаут ({type(e).__name__}), беру {len(res)} результатов", flush=True)
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except Exception:
        proc.kill()
    log.close()
    return res


def run_chunk_sb(links, idx, mixed=7891, api_port=9098):
    """url-test через sing-box с experimental.clash_api (нативный, быстрый, без segfault на ARM)."""
    import sb_verify as sbv
    outbounds, mapping, seen = [], {}, set()
    for i, l in enumerate(links):
        name = f"p{idx}_{i}"
        p = ffv.link_to_proxy(l, name)
        p = sanitize_proxy(p) if p else None
        if not p or not _sb_supported(p):
            continue
        key = (p["type"], p["server"], p["port"], p.get("uuid") or p.get("password"))
        if key in seen:
            continue
        seen.add(key)
        ob = sbv.to_singbox(p, name, enable_fragment=SCAN_FRAGMENT)
        if not ob:
            continue
        flow = str(ob.get("flow") or "")
        if flow and flow != "xtls-rprx-vision":
            continue
        outbounds.append(ob)
        mapping[name] = l
    if not outbounds:
        return {}

    valid_obs = _sb_filter_valid(outbounds)
    if not valid_obs:
        return {}
    valid_tags = {ob["tag"] for ob in valid_obs}
    mapping = {tag: lk for tag, lk in mapping.items() if tag in valid_tags}
    outbounds = valid_obs + [{"type": "direct", "tag": "direct"}]
    cfg = {
        "log": {"level": "warn"},
        "experimental": {
            "clash_api": {
                "external_controller": f"127.0.0.1:{api_port}"
            }
        },
        "inbounds": [
            {"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": mixed}
        ],
        "outbounds": outbounds
    }
    cfg_f = os.path.join(SCRATCH, f"scan_sb_{idx}.json")
    with open(cfg_f, "w", encoding="utf-8") as f:
        json.dump(cfg, f)

    SB = paths.binary("sing-box")

    log = open(os.path.join(SCRATCH, f"scan_sb_{idx}.log"), "w")
    proc = subprocess.Popen([SB, "run", "-c", cfg_f], stdout=log, stderr=log)
    time.sleep(1.2)
    if proc.poll() is not None:
        log.close()
        print("  !! sing-box died: " + open(os.path.join(SCRATCH, f"scan_sb_{idx}.log")).read()[:160])
        return {}

    res = {}
    import concurrent.futures as cf
    with cf.ThreadPoolExecutor(max_workers=50) as ex:
        futs = {ex.submit(probe_delay, api_port, n): n for n in mapping}
        try:
            for fu in cf.as_completed(futs, timeout=240):
                n = futs[fu]
                try:
                    d = fu.result()
                except Exception:
                    d = 0
                if d:
                    res[mapping[n]] = d
        except Exception as e:
            print(f"  !! чанк {idx} не уложился в таймаут ({type(e).__name__}), беру {len(res)} результатов", flush=True)
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except Exception:
        proc.kill()
    log.close()
    return res


def is_useless_candidate(link, for_singbox=True):
    """Быстрый отсев заведомо нерабочих/неподдерживаемых кандидатов и CDN-витрин до сокетов."""
    low = link.lower()
    if link.startswith("vless://"):
        if "security=none" in low:
            return True
        if not ("pbk=" in low or "security=reality" in low or "security=tls" in low or "tls" in low):
            return True
        if for_singbox and any(x in low for x in ("type=xhttp", "type=splithttp", "type=kcp", "type=quic")):
            return True
    is_reality = ("security=reality" in low or "pbk=" in low)
    if any(f"sni={b}" in low or f"host={b}" in low for b in GOV_TRAP_SNIS):
        return True
    # Для обычных (не-Reality) TLS/WS ссылок RU-домены в SNI/Host — мусор/ловушка,
    # но для VLESS+Reality коммерческие RU-домены (vk/yandex/ozon/mts...) — рабочий обход мобильного ТСПУ!
    if not is_reality and any(f"sni={b}" in low or f"host={b}" in low for b in TRAP_SNIS):
        return True
    if cdb is not None:
        hp = _host_of(link)
        if hp and cdb.is_trap_host(hp[0]):
            return True
    return False


def diverse_cap(links, per_addr=2, per_net=4):
    """Ограничивает число кандидатов с одного ip:port и одной /24 подсети."""
    addr_cnt, net_cnt, out = {}, {}, []
    for l in links:
        hp = _host_of(l)
        if not hp:
            continue
        if addr_cnt.get(hp, 0) >= per_addr:
            continue
        h = hp[0]
        parts = h.split(".")
        net = ".".join(parts[:3]) if len(parts) == 4 and all(x.isdigit() for x in parts) else h
        if net_cnt.get(net, 0) >= per_net:
            continue
        addr_cnt[hp] = addr_cnt.get(hp, 0) + 1
        net_cnt[net] = net_cnt.get(net, 0) + 1
        out.append(l)
    return out


def tls_handshake_ok(link, timeout=1.5):
    """Лёгкий TLS-хендшейк для обычных TLS-протоколов (без reality и ss), отсекает фейковые/мертвые порты."""
    import socket, ssl
    low = link.lower()
    if not link.startswith(("trojan://", "anytls://", "vless://")):
        return True
    if link.startswith("vless://") and ("security=reality" in low or "pbk=" in low or "security=tls" not in low):
        return True
    hp = _host_of(link)
    if not hp or not hp[0] or not hp[1]:
        return False
    p = ffv.link_to_proxy(link, "x") or {}
    sni = p.get("servername") or p.get("sni") or hp[0]
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((hp[0], int(hp[1])), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=sni):
                return True
    except Exception:
        return False


def batch_dns_alive(links, ttl_sec=3600, max_workers=96):
    """Быстрый DNS-предфильтр с кэшем на диске: отсекает мёртвые NXDOMAIN-домены (~10% пула) до сканера."""
    import concurrent.futures as cf
    import socket
    if not links or os.environ.get("SKIP_DNS_PRECHECK") == "1":
        return list(links)
    cache_p = os.path.join(CACHE, "dns_cache.json")
    now = time.time()
    dcache = {}
    if os.path.exists(cache_p):
        try:
            raw_dc = json.load(open(cache_p, encoding="utf-8"))
            if isinstance(raw_dc, dict):
                dcache = {k: v for k, v in raw_dc.items() if isinstance(v, dict) and now - float(v.get("ts", 0)) < ttl_sec}
        except Exception:
            pass
    to_resolve = set()
    for l in links:
        hp = _host_of(l)
        if not hp or not hp[0]:
            continue
        h = hp[0]
        if re.match(r"^\d+\.\d+\.\d+\.\d+$", h) or ":" in h:
            continue
        if h not in dcache:
            to_resolve.add(h)
    if to_resolve:
        if fast_dns is not None:
            # "" = подтверждённый NXDOMAIN; None (таймаут/ошибка) и IP — домен живой/неизвестный.
            rd = fast_dns.resolve_many(sorted(to_resolve), cache=True)
            for h in sorted(to_resolve):
                dcache[h] = {"ok": (rd.get(h) != ""), "ts": int(now)}
        else:
            def _res(h):
                try:
                    socket.getaddrinfo(h, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
                    return h, True
                except Exception:
                    return h, False
            with cf.ThreadPoolExecutor(max_workers=max_workers) as ex:
                for h, ok in ex.map(_res, sorted(to_resolve)):
                    dcache[h] = {"ok": ok, "ts": int(now)}
        try:
            os.makedirs(CACHE, exist_ok=True)
            with open(cache_p + ".tmp", "w", encoding="utf-8") as df:
                json.dump(dcache, df)
            os.replace(cache_p + ".tmp", cache_p)
        except Exception:
            pass
    kept = []
    for l in links:
        hp = _host_of(l)
        if not hp or not hp[0]:
            continue
        h = hp[0]
        if re.match(r"^\d+\.\d+\.\d+\.\d+$", h) or ":" in h or dcache.get(h, {}).get("ok", True):
            kept.append(l)
    return kept


def _live_sibling_boost(links, recently_tested, limit=250):
    """Находит в пуле ещё не проверенные узлы, разделяющие сильный UUID/пароль со свежими живыми нодами (<24ч)."""
    now = time.time()
    live_creds = set()
    live_urls = set()
    for path in (VERIFIED_F, os.path.join(paths.OUT, "mobile_results.json")):
        if os.path.exists(path):
            try:
                if now - os.path.getmtime(path) < 86400:
                    for row in json.load(open(path, encoding="utf-8")):
                        if isinstance(row, dict) and row.get("link") and (row.get("delay") or row.get("speed_MBps")):
                            live_urls.add(row["link"].split("#", 1)[0])
            except Exception:
                pass
    if os.path.exists(ALIVE_F) and now - os.path.getmtime(ALIVE_F) < 86400:
        try:
            for lk in json.load(open(ALIVE_F, encoding="utf-8")):
                live_urls.add(lk.split("#", 1)[0])
        except Exception:
            pass
    # Yota-live узлы из mobile_history (проверенные на мобильной сети) — их панели
    # часто работают и на домашнем N100; это лучший источник новых verified.
    _mh_p = os.path.join(getattr(paths, "CACHE", ""), "mobile_history.json")
    if os.path.exists(_mh_p) and now - os.path.getmtime(_mh_p) < 86400:
        try:
            _mh = json.load(open(_mh_p, encoding="utf-8"))
            if isinstance(_mh, dict):
                for _lk, _hv in _mh.items():
                    if (isinstance(_hv, dict) and int(_hv.get("runs_ok") or 0) > 0
                            and int(_hv.get("consecutive_fails") or 0) == 0):
                        live_urls.add(_lk.split("#", 1)[0])
        except Exception:
            pass
    for lk in live_urls:
        pr = ffv.link_to_proxy(lk, "x")
        if not pr:
            continue
        cred = str(pr.get("uuid") or pr.get("password") or "")
        if len(cred) >= 12:
            live_creds.add((pr.get("type"), cred))
    if not live_creds:
        return []
    sibs = []
    for l in links:
        b = l.split("#", 1)[0]
        if l in recently_tested or b in live_urls:
            continue
        pr = ffv.link_to_proxy(l, "x")
        if not pr:
            continue
        cred = str(pr.get("uuid") or pr.get("password") or "")
        if len(cred) >= 12 and (pr.get("type"), cred) in live_creds:
            sibs.append(l)
            if len(sibs) >= limit:
                break
    return sibs


def merge_cumulative_alive(alive_path, new_alive, tested_urls=None, ttl_sec=None, now=None):
    """Накопительный alive.json (TTL 14ч): сохраняет свежие живые ноды прошлых прогонов,
    если они НЕ были перепроверены и признаны мёртвыми в текущем прогоне."""
    ttl_sec = int(os.environ.get("ALIVE_TTL_SEC", str(14 * 3600))) if ttl_sec is None else int(ttl_sec)
    now = time.time() if now is None else float(now)
    tested_urls = set(tested_urls or ())
    meta_path = os.path.join(os.path.dirname(alive_path), "alive_meta.json")
    prev_alive, prev_meta = {}, {}
    if os.path.exists(alive_path):
        try:
            d = json.load(open(alive_path, encoding="utf-8"))
            if isinstance(d, dict):
                prev_alive = d
        except Exception:
            pass
    if os.path.exists(meta_path):
        try:
            m = json.load(open(meta_path, encoding="utf-8"))
            if isinstance(m, dict):
                prev_meta = m
        except Exception:
            pass
    elif os.path.exists(alive_path):
        mtime = os.path.getmtime(alive_path)
        prev_meta = {k: mtime for k in prev_alive}

    merged, new_meta = {}, {}
    for lk, dly in prev_alive.items():
        if lk in tested_urls:
            continue  # перепроверено в этом прогоне: если живо — войдёт из new_alive ниже
        ts = float(prev_meta.get(lk, 0.0) or 0.0)
        if now - ts < ttl_sec:
            merged[lk] = dly
            new_meta[lk] = ts
    for lk, dly in (new_alive or {}).items():
        merged[lk] = dly
        new_meta[lk] = now
    try:
        os.makedirs(os.path.dirname(meta_path), exist_ok=True)
        with open(meta_path, "w", encoding="utf-8") as mf:
            json.dump(new_meta, mf)
    except Exception:
        pass
    if len(merged) > len(new_alive or {}):
        print(f"  накопительный alive.json: {len(new_alive or {})} новых + {len(merged) - len(new_alive or {})} свежих (<{ttl_sec // 3600}ч) = {len(merged)}", flush=True)
    return merged


def latency(n_vless=1400):
    links = [re.split(r"#", l)[0] for l in json.load(open(LINKS_F))]
    # SCAN_ONLY=hy2 — весь бюджет теста уходит на один протокол.
    # Нужно там, где оператор режет VLESS по отпечатку (Yota/МегаФон): тогда
    # собирать vless бессмысленно, а hy2 живёт.
    only = os.environ.get("SCAN_ONLY", "").strip().lower()
    if only:
        pref = (("hy2://", "hysteria2://", "hysteria://")
                if only in ("hy2", "hysteria2", "hysteria") else (only + "://",))
        links = [l for l in links if l.startswith(pref)]
        print(f"SCAN_ONLY={only}: осталось {len(links)} ссылок")
    runner = run_chunk_sb if (SCAN_ENGINE == "singbox" and os.path.exists(SB_BIN)) else run_chunk
    use_sb = (runner == run_chunk_sb)
    before_junk = len(links)
    links = [l for l in links if not is_useless_candidate(l, for_singbox=use_sb)]
    if before_junk > len(links):
        print(f"отсев мусора/ловушек до скана: -{before_junk - len(links)} -> {len(links)}", flush=True)
    before_dns = len(links)
    links = batch_dns_alive(links)
    if before_dns > len(links):
        print(f"DNS NXDOMAIN предфильтр: -{before_dns - len(links)} -> {len(links)}", flush=True)

    hy2 = [l for l in links if l.startswith(("hy2://", "hysteria2://", "hysteria://"))]
    rare = [l for l in links if l.startswith(("anytls://", "tuic://", "juicity://"))]
    vless = [l for l in links if l.startswith("vless://")]

    # Ротация + приоритет источников: Tier 1 (проверенные/свежие TG) непроверенные первыми
    db = cdb.CollectorDB() if cdb is not None else None
    retest_h = int(os.environ.get("SCAN_RETEST_H", "5"))
    recently_tested = db.recent_tested("home", retest_h * 3600) if (db is not None and retest_h > 0) else set()
    if retest_h > 0 and os.path.exists(TESTED_F):
        try:
            if time.time() - os.path.getmtime(TESTED_F) <= retest_h * 3600:
                with open(TESTED_F, encoding="utf-8") as tf:
                    recently_tested |= set(json.load(tf))
        except Exception:
            pass
    tier1_set = set()
    if os.path.exists(TIER1_F):
        try:
            with open(TIER1_F, encoding="utf-8") as t1f:
                tier1_set = set(json.load(t1f))
        except Exception:
            pass
    link_src_map = {}
    if os.path.exists(LINK_SRC_F):
        try:
            with open(LINK_SRC_F, encoding="utf-8") as lsf:
                link_src_map = json.load(lsf)
        except Exception:
            pass
    ucb_weights = db.get_ucb_source_weights("home", set(link_src_map.values())) if db is not None else {}

    rnd = random.Random(int(time.time() // 3600))
    def sort_untested_first(lst):
        """60/40 баланс разведки (новые) и эксплуатации (топ-UCB / Tier-1), чтобы повторные прогоны
        не вытесняли лучшие источники за пределы батча мусорными хвостами."""
        def quality_key(x):
            base = x.split("#", 1)[0]
            src = link_src_map.get(base) or link_src_map.get(x) or ""
            info_u = ucb_weights.get(src, {}) if src else {}
            ucb = float(info_u.get("score", 0.2))
            not_bloater = 0 if info_u.get("bloater") else 1
            is_t1 = 1 if x in tier1_set else 0
            return (not_bloater, round(ucb, 2), is_t1, rnd.random())

        untested = sorted([x for x in lst if x not in recently_tested], key=quality_key, reverse=True)
        retest = sorted([x for x in lst if x in recently_tested], key=quality_key, reverse=True)
        out_mix, iu, ir = [], 0, 0
        # Гибкий баланс разведки/эксплуатации: по умолчанию 60/40 (3 новых + 2 проверенных).
        if cpolicy is not None:
            _share = cpolicy.env_float("SCAN_EXPLORE_SHARE", "selection.explore_share", 0.60)
        else:
            _share = float(os.environ.get("SCAN_EXPLORE_SHARE", "0.6"))
        _share = max(0.1, min(0.9, _share))
        exp_n = max(1, min(4, int(round(_share * 5))))
        exr_n = max(1, 5 - exp_n)
        while iu < len(untested) or ir < len(retest):
            for _ in range(exp_n):
                if iu < len(untested):
                    out_mix.append(untested[iu]); iu += 1
            for _ in range(exr_n):
                if ir < len(retest):
                    out_mix.append(retest[ir]); ir += 1
        return out_mix

    use_native_probe = (runner == run_chunk_sb and SCAN_USE_SB_PROBE != "0" and os.path.exists(SB_PROBE))
    # На домашнем канале ISP дропает ~99% QUIC/hy2 (0/80), поэтому без SCAN_ONLY=hy2
    # не тратим 450 слотов на hy2: отдаём 90 слотов non-443/obfs hy2 и +360 слотов TCP/TLS
    def _hy2_sort_key(l):
        hp = _host_of(l)
        non_443 = 1 if (hp and hp[1] != 443) else 0
        has_obfs = 1 if ("obfs=" in l or "salamander" in l) else 0
        return (non_443, has_obfs)
    default_hy2_cap = "450" if only else ("60" if use_native_probe else "120")
    max_hy2 = int(os.environ.get("SCAN_MAX_HY2", default_hy2_cap))
    fam_addr = int(os.environ.get("SCAN_FAM_ADDR", "2"))
    fam_net = int(os.environ.get("SCAN_FAM_NET", "6"))
    hy2 = diverse_cap(sorted(sort_untested_first(hy2), key=_hy2_sort_key, reverse=True), per_addr=1, per_net=4)[:max_hy2]
    rare = diverse_cap(sort_untested_first(rare), per_addr=fam_addr, per_net=fam_net)
    vless = sort_untested_first(vless)
    def has(l, *needles):
        return any(n in l for n in needles)
    bx = [l for l in vless if has(l, "type=xhttp")]
    bg = diverse_cap([l for l in vless if has(l, "type=grpc")], per_addr=fam_addr, per_net=fam_net)
    bw = diverse_cap([l for l in vless if has(l, "type=ws", "type=httpupgrade")], per_addr=fam_addr, per_net=fam_net)
    br = diverse_cap([l for l in vless if ("security=reality" in l and has(l, "type=tcp", "type=raw")) or
                      ("security=reality" in l and "type=" not in l)], per_addr=fam_addr, per_net=fam_net)
    bx_set, bg_set, bw_set, br_set = set(bx), set(bg), set(bw), set(br)
    bo = diverse_cap([l for l in vless if l not in bx_set and l not in bg_set
                      and l not in bw_set and l not in br_set], per_addr=fam_addr, per_net=fam_net)
    per = max(150, n_vless // 5)
    t_ss = diverse_cap(sort_untested_first([l for l in links if l.startswith("ss://")]), per_addr=fam_addr, per_net=fam_net)
    t_tr = diverse_cap(sort_untested_first([l for l in links if l.startswith("trojan://")]), per_addr=fam_addr, per_net=fam_net)
    t_vm = diverse_cap(sort_untested_first([l for l in links if l.startswith("vmess://")]), per_addr=fam_addr, per_net=fam_net)
    per2 = max(80, n_vless // 8)
    tjs = t_ss[:per2] + t_tr[:per2] + t_vm[:max(40, per2 // 2)]

    # Квотируем известные RU-хосты до скана, чтобы не забить 90% бюджета, но сохранить RU для countries/RU.txt
    if cdb is not None:
        max_ru_host = int(os.environ.get("SCAN_MAX_RU_HOST", "80"))
        def _cap_ru(seq):
            kept_r, ru_n = [], 0
            for x in seq:
                hp = _host_of(x)
                g = cdb.geoip_lookup(hp[0]) if hp and re.match(r"^\d+\.\d+\.\d+\.\d+$", hp[0]) else {}
                if g.get("cc") == "RU":
                    if ru_n >= max_ru_host // 4:
                        continue
                    ru_n += 1
                kept_r.append(x)
            return kept_r
        br = _cap_ru(br)
        bw = _cap_ru(bw)
        t_ss = _cap_ru(t_ss)

    def _sni_of(l):
        p = ffv.link_to_proxy(l, "x") or {}
        return p.get("servername") or p.get("sni") or ""

    def _fast_precheck(tcp_links):
        if not tcp_links or os.environ.get("SKIP_TCP_PRECHECK") == "1":
            return tcp_links
        t_pre = time.time()
        do_tls = os.environ.get("SKIP_TLS_PRECHECK") != "1"
        if cdb is not None and os.environ.get("SCAN_ASYNC_PREFILTER", "1") == "1":
            kept = cdb.async_tcp_tls_prefilter(
                tcp_links, _host_of, sni_of_fn=_sni_of,
                check_tls=do_tls,
                tcp_timeout=float(os.environ.get("SCAN_PRE_TCP_TIMEOUT", "2.1")),
                tls_timeout=float(os.environ.get("SCAN_PRE_TLS_TIMEOUT", "2.8")),
                concurrency=int(os.environ.get("SCAN_PRE_CONC", "176")),
            )
            print(f"Async TCP+TLS предфильтр: {len(kept)}/{len(tcp_links)} за {time.time()-t_pre:.1f}s", flush=True)
            return kept
        import socket, concurrent.futures as cf
        def _ok(l):
            hp = _host_of(l)
            if not hp or not hp[0] or not hp[1]:
                return None
            try:
                socket.create_connection(hp, timeout=1.2).close()
                return l
            except Exception:
                return None
        with cf.ThreadPoolExecutor(max_workers=150) as ex:
            kept = [r for r in ex.map(_ok, tcp_links) if r]
        print(f"TCP-предфильтр: {len(kept)}/{len(tcp_links)} за {time.time()-t_pre:.1f}s", flush=True)
        return kept

    precheck_pool = []
    if only:
        cand = links
    elif runner == run_chunk_sb:
        eff_vless = max(n_vless * 4, 8000) if use_native_probe else n_vless
        # Замер 14.12: при per_tcp=3600 срезы давали 9.8k из 11.7k доступных по IP,
        # т.е. четверть пула не тестировали.
        per_tcp = max(8000 if use_native_probe else 800, int(eff_vless * (1.0 if use_native_probe else 0.45)))
        per_tcp = int(os.environ.get("SCAN_PER_TCP", str(per_tcp)))
        sibs = _live_sibling_boost(links, recently_tested,
                                   limit=int(os.environ.get("SCAN_SIB_LIMIT", "300")))
        if sibs:
            print(f"усиление пула: +{len(sibs)} непроверенных родственников живых панелей (<24ч)", flush=True)
        # Чередуем семейства round-robin, чтобы WS не вытеснял Reality/SS/Trojan при обрезке пула
        buckets = [t_ss[:per_tcp], br[:per_tcp], t_tr[:per_tcp], bw[:max(1200, int(per_tcp * 0.6))], bo[:max(900, per_tcp // 2)], bg[:per_tcp // 3], t_vm[:min(300, max(120, per_tcp // 6))]]
        tcp_raw = list(sibs)
        sib_set = set(sibs)
        max_b = max((len(b) for b in buckets), default=0)
        for idx_b in range(max_b):
            for b in buckets:
                if idx_b < len(b) and b[idx_b] not in sib_set:
                    tcp_raw.append(b[idx_b])
        # Не рубим /24 жёстко до TCP+TLS, чтобы мёртвые конфиги не вытесняли живые из той же подсети
        raw_addr = int(os.environ.get("SCAN_RAW_ADDR", "1"))
        raw_net = int(os.environ.get("SCAN_RAW_NET", "12"))
        raw_cap = int(os.environ.get("SCAN_RAW_CAP", str(max(14000, eff_vless * 2) if use_native_probe else 3500)))
        tcp_raw = diverse_cap(tcp_raw, per_addr=raw_addr, per_net=raw_net)[:raw_cap]
        precheck_pool = list(tcp_raw)
        tls_live = _fast_precheck(tcp_raw)
        cand = diverse_cap(hy2 + rare + tls_live, per_addr=1, per_net=int(os.environ.get("SCAN_FINAL_NET", "4")))[:max(eff_vless, 6000 if use_native_probe else 1400)]
    else:
        cand = hy2 + rare + bx[:per] + bg[:per] + bw[:per] + br[:per] + bo[:per] + tjs
    print(f"RAM {RAM_MB} МБ -> чанк {CHUNK}, верификация {VERIFY_BATCH} нод "
          f"(ip {VERIFY_IP_PAR} пар, скорость {VERIFY_SPEED_PAR} пар)")
    print(f"hy2={len(hy2)} rare={len(rare)} xhttp={len(bx)} grpc={len(bg)} ws={len(bw)} reality_tcp={len(br)} "
          f"прочее={len(bo)} trojan/vmess/ss={len(tjs)} -> тестирую {len(cand)}")
    k = kill_stale_mihomo()
    if k:
        print(f"  (убито осиротевших движков: {k})")
    print(f"движок сканирования задержки: {'sb-probe' if (runner == run_chunk_sb and SCAN_USE_SB_PROBE != '0' and os.path.exists(SB_PROBE)) else ('sing-box' if runner == run_chunk_sb else 'mihomo')}")
    alive = {}
    used_native = False
    if runner == run_chunk_sb and SCAN_USE_SB_PROBE != "0" and os.path.exists(SB_PROBE):
        t0 = time.time()
        try:
            import sb_verify as sbv
            nodes = sbv.build_probe_nodes(cand, prefix="p", enable_fragment=SCAN_FRAGMENT, filter_fn=_sb_supported, dedupe=True)
            scan_workers = int(os.environ.get("SCAN_WORKERS", str(min(4, os.cpu_count() or 2) if RAM_MB > 1500 else 1)))
            rows = sbv.run_sb_probe_sharded(
                nodes,
                workers=scan_workers,
                probe_bin=SB_PROBE,
                mode="latency",
                par=int(os.environ.get("SCAN_PROBE_PAR", "56" if scan_workers > 1 else "80")),
                timeout=int(os.environ.get("SCAN_PROBE_TIMEOUT", "7")),
                tries=int(os.environ.get("SCAN_PROBE_TRIES", "1")),
                check_16k=False,
                ip=False,
                speed_top=0,
            )
            if rows is not None:
                alive = {r["link"]: int(r["delay"]) for r in rows if r.get("alive") and int(r.get("delay") or 0) > 0}
                used_native = True
                print(f"sb-probe latency: {len(alive)} alive из {len(nodes)} за {time.time() - t0:.1f}s", flush=True)
        except Exception as e:
            print(f"  !! sb-probe latency упал ({type(e).__name__}: {str(e)[:60]}) — откат на sing-box", flush=True)
    if not used_native:
        CH = CHUNK
        for i in range(0, len(cand), CH):
            t0 = time.time()
            try:
                r = runner(cand[i:i + CH], i // CH)
            except Exception as e:
                print(f"  !! чанк {i // CH} упал ({type(e).__name__}: {str(e)[:60]}) — иду дальше", flush=True)
                r = {}
            alive.update(r)
            print(f"chunk {i // CH}: {len(r)} alive за {time.time() - t0:.0f}s", flush=True)
    alive = merge_cumulative_alive(ALIVE_F, alive, tested_urls=set(cand))
    with open(ALIVE_F, "w", encoding="utf-8") as af:
        json.dump(alive, af, indent=1)
    # Ограничиваем размер TESTED_F актуальным окном, чтобы не пух до сотен тысяч строк
    tested_now = sorted(set(cand) | set(precheck_pool))
    with open(TESTED_F, "w", encoding="utf-8") as tf_out:
        json.dump(tested_now, tf_out)
    if db is not None:
        db.mark_tested("home", tested_now, ok_urls=alive.keys())
        # В UCB1 source_roi учитываем реально прогнанные через движок ноды (cand),
        # а не ложные таймауты 1.8s TCP-предфильтра — иначе хорошие фиды помечаются bloater
        db.record_source_outcomes(link_src_map, list(cand), alive_urls=alive.keys(), scope="home")
        db.close()
    print("ALIVE:", len(alive))


def verify_one(link, port=7891, api_port=9098):
    p = ffv.link_to_proxy(link, "V")
    p = sanitize_proxy(p) if p else None
    if not p:
        return None
    cfg = os.path.join(SCRATCH, "verify.yaml")
    open(cfg, "w").write(gen_yaml([p], port, api_port))
    lg = open(os.path.join(SCRATCH, "verify.log"), "w")
    proc = subprocess.Popen([BIN, "-d", SCRATCH, "-f", cfg], stdout=lg, stderr=lg)
    try:
        time.sleep(3)
        info = None
        # ip-api.com по HTTP отваливается: лимит 45 запросов/мин на IP и часто
        # режет plain-HTTP через прокси — часть живых нод помечалась мёртвыми.
        # Поэтому несколько HTTPS-эндпоинтов, по два подхода на каждый.
        for attempt in range(2):
            for url, pick in (
                ("https://ipinfo.io/json", lambda j: {"ip": j.get("ip"), "cc": j.get("country"),
                                                      "city": j.get("city"), "isp": j.get("org")}),
                ("https://api.ipify.org?format=json", lambda j: {"ip": j.get("ip")}),
                ("https://ifconfig.me/all.json", lambda j: {"ip": j.get("ip_addr")}),
            ):
                r = subprocess.run(["curl", "-s", "--connect-timeout", "6", "--max-time", "10",
                                    "-x", f"http://127.0.0.1:{port}", url],
                                   capture_output=True, text=True)
                try:
                    j = json.loads(r.stdout)
                except Exception:
                    continue
                got = pick(j)
                if got.get("ip"):
                    info = got
                    break
            if info:
                break
        if not info:
            return None
        if not info.get("cc"):
            # гео добираем отдельно, отсутствие страны не повод выбрасывать ноду
            rg = subprocess.run(["curl", "-s", "--connect-timeout", "5", "--max-time", "8",
                                 "-x", f"http://127.0.0.1:{port}",
                                 f"https://ipinfo.io/{info['ip']}/json"],
                                capture_output=True, text=True)
            try:
                j = json.loads(rg.stdout)
                info.update({"cc": j.get("country"), "city": j.get("city"), "isp": j.get("org")})
            except Exception:
                pass
        sp = subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", "%{speed_download}",
                             "--max-time", "12", "-x", f"http://127.0.0.1:{port}", SPEED_URL],
                            capture_output=True, text=True)
        speed = float(sp.stdout.strip() or 0) / 1e6
        return {"link": link, "proto": link.split("://")[0], "ip": info["ip"],
                "cc": info.get("cc") or "??", "city": info.get("city") or "",
                "isp": info.get("isp") or "", "speed_MBps": round(speed, 2)}
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=4)
        except Exception:
            proc.kill()
        lg.close()


# ---------------------------------------------------------------- быстрая проверка пачкой
# Последовательный verify_one поднимает mihomo на каждую ноду: 3 с старта + curl,
# ~12-15 с на ноду. На 80 нод это 15-20 минут. Вместо этого один mihomo на пачку,
# по слушателю на ноду (mihomo `listeners` с полем `proxy`), и параллельные curl'ы.
#
# Параллельность считается от двух пределов:
#   1) канал: 500 Мбит. Замер скорости искажается, если параллельных потоков больше,
#      чем канал/(ожидаемый потолок одной ноды). При потолке ~60-80 Мбит это 6-8.
#      Для фазы «выходной IP» трафик копеечный (единицы КБ), там можно 48.
#   2) железо: N100, 4 ядра, 7 ГБ. mihomo в userspace тянет TLS на ~150-250 Мбит
#      на ядро; 48 параллельных рукопожатий дают короткий пик, но длинных потоков
#      в фазе IP нет. В фазе скорости держим 6 потоков -> ~360-480 Мбит, CPU < 3 ядер.
def _mem_avail_mb():
    try:
        for line in open("/proc/meminfo"):
            if line.startswith("MemAvailable"):
                return int(line.split()[1]) // 1024
    except Exception:
        pass
    return 4096


# Параллельность ограничена не только каналом, но и памятью: у N100 её 7 ГБ, из них
# под кэш/систему уходит половина. При нехватке RAM mihomo с сотней слушателей
# начинает свопиться и весь прогон идёт в таймауты — поэтому урезаем заранее.
RAM_MB = _mem_avail_mb()
VERIFY_IP_PAR = int(os.environ.get("VERIFY_IP_PAR", "48" if RAM_MB > 1500 else "24" if RAM_MB > 900 else "12"))
VERIFY_SPEED_PAR = int(os.environ.get("VERIFY_SPEED_PAR", "24" if RAM_MB > 1500 else "4" if RAM_MB > 900 else "2"))
VERIFY_BATCH = int(os.environ.get("VERIFY_BATCH", "400" if RAM_MB > 1500 else "80" if RAM_MB > 900 else "40"))
CHUNK = 350 if RAM_MB > 1500 else 200 if RAM_MB > 900 else 120


def _batch_yaml(proxies, base_port, api_port, mixed):
    out = [f"mixed-port: {mixed}", "allow-lan: false", "mode: rule", "log-level: silent",
           "ipv6: false", f"external-controller: 127.0.0.1:{api_port}", "", "proxies:"]
    for pr in proxies:
        out.append("  - name: " + yaml_str(pr["name"]))
        for k, v in pr.items():
            if k == "name":
                continue
            if isinstance(v, (dict, list)):
                out += [f"    {k}:", ffv.dump_yaml_value(v, 6)]
            elif isinstance(v, bool):
                out.append(f"    {k}: {'true' if v else 'false'}")
            else:
                out.append(f"    {k}: {yaml_str(v)}")
    out += ["", "listeners:"]
    for i, pr in enumerate(proxies):
        out += [f"  - name: L{i}", "    type: http", "    listen: 127.0.0.1",
                f"    port: {base_port + i}", "    proxy: " + yaml_str(pr["name"])]
    out += ["", "rules:", "  - MATCH,DIRECT"]
    return "\n".join(out)


def _curl(args, timeout):
    try:
        r = subprocess.run(["curl"] + args, capture_output=True, text=True, timeout=timeout)
        return r.stdout.strip()
    except Exception:
        return ""


def _exit_ip(port):
    for url in ("https://api.ipify.org?format=json", "https://ifconfig.me/all.json",
                "https://ipinfo.io/json"):
        out = _curl(["-s", "--connect-timeout", "4", "--max-time", "6",
                     "-x", f"http://127.0.0.1:{port}", url], 9)
        if not out:
            continue
        try:
            j = json.loads(out)
        except Exception:
            continue
        ip = j.get("ip") or j.get("ip_addr")
        if ip:
            return ip
    return None


GEO_CACHE_F = os.path.join(CACHE, "ip_geo.json")
GEO_TTL = 7 * 86400


def _load_geo_cache():
    try:
        data = json.load(open(GEO_CACHE_F, encoding="utf-8"))
        if isinstance(data, dict):
            now = time.time()
            return {k: v for k, v in data.items() if isinstance(v, dict) and now - v.get("ts", 0) < GEO_TTL}
    except Exception:
        pass
    return {}


def _save_geo_cache(cache):
    try:
        os.makedirs(CACHE, exist_ok=True)
        tmp = GEO_CACHE_F + ".tmp"
        json.dump(cache, open(tmp, "w", encoding="utf-8"))
        os.replace(tmp, GEO_CACHE_F)
    except Exception:
        pass


def _geo(ip, cache=None):
    if cache is not None and ip in cache:
        e = cache[ip]
        if e.get("cc") and e["cc"] != "??":
            return {"cc": e["cc"], "city": e.get("city", ""), "isp": e.get("isp", "")}
    mmdb_res = cdb.geoip_lookup(ip) if cdb is not None else {}
    if mmdb_res.get("cc"):
        res = {"cc": mmdb_res["cc"], "city": mmdb_res.get("city", ""), "isp": mmdb_res.get("isp", "")}
        if cache is not None:
            cache[ip] = {**res, "ts": int(time.time())}
        return res
    for url, parse in (
        (f"https://ipinfo.io/{ip}/json", lambda j: {"cc": j.get("country") or "??", "city": j.get("city") or "", "isp": j.get("org") or ""}),
        (f"https://api.ip.sb/geoip/{ip}", lambda j: {"cc": j.get("country_code") or "??", "city": j.get("city") or "", "isp": j.get("organization") or ""}),
        (f"http://ip-api.com/json/{ip}?fields=status,countryCode,city,isp", lambda j: {"cc": j.get("countryCode") or "??", "city": j.get("city") or "", "isp": j.get("isp") or ""} if j.get("status") == "success" else None),
    ):
        out = _curl(["-s", "--max-time", "5", url], 7)
        if not out:
            continue
        try:
            j = json.loads(out)
            res = parse(j)
            if res and res.get("cc") and res["cc"] != "??":
                res["cc"] = str(res["cc"]).strip().upper()
                if cache is not None:
                    cache[ip] = {**res, "ts": int(time.time())}
                return res
        except Exception:
            continue
    return {"cc": "??", "city": "", "isp": ""}


def _speed(port):
    out = _curl(["-s", "-o", "/dev/null", "-w", "%{speed_download}", "--max-time", "8",
                 "-x", f"http://127.0.0.1:{port}", SPEED_URL], 12)
    try:
        return float(out or 0) / 1e6
    except Exception:
        return 0.0


def verify_batch_mihomo(top, base_port=20000, api_port=9097):
    """top: [(link, delay)] -> список проверенных. Один mihomo на пачку."""
    import concurrent.futures as cf
    results = []
    geo_cache = _load_geo_cache()
    skip_ccs = {c.strip().upper() for c in os.environ.get("SKIP_EXIT_CC", "").split(",") if c.strip()}
    max_per_exit = int(os.environ.get("MAX_PER_EXIT_IP", "2"))
    kill_stale_mihomo()
    for start in range(0, len(top), VERIFY_BATCH):
        chunk = top[start:start + VERIFY_BATCH]
        proxies, ports = [], {}
        for i, (link, delay) in enumerate(chunk):
            p = ffv.link_to_proxy(link, f"b{start + i}")
            p = sanitize_proxy(p) if p else None
            if not p:
                continue
            p["port"] = int(p["port"])
            proxies.append(p)
            ports[p["name"]] = (link, delay)
        if not proxies:
            continue
        proxies = filter_valid(proxies)
        cfg = os.path.join(SCRATCH, f"batch_{start}.yaml")
        open(cfg, "w").write(_batch_yaml(proxies, base_port, api_port, base_port - 11000))
        lg = open(os.path.join(SCRATCH, f"batch_{start}.log"), "w")
        proc = subprocess.Popen([BIN, "-d", SCRATCH, "-f", cfg], stdout=lg, stderr=lg)
        try:
            time.sleep(4)
            # фаза 1: выходной IP, широко и параллельно
            with cf.ThreadPoolExecutor(max_workers=VERIFY_IP_PAR) as ex:
                futs = {ex.submit(_exit_ip, base_port + i): p
                        for i, p in enumerate(proxies)}
                for fu in cf.as_completed(futs):
                    p = futs[fu]
                    try:
                        ip = fu.result()
                    except Exception:
                        ip = None
                    if ip:
                        ports[p["name"]] = ports[p["name"]] + (ip,)
            live = [(n, v) for n, v in ports.items() if len(v) == 3]
            print(f"  фаза IP: {len(live)}/{len(proxies)} живы", flush=True)

            # фаза 1.5: гео по кэшу/параллельно ДО замера скорости -> сразу отсеиваем RU и дубли по выходному IP
            unique_ips = {v[2] for _, v in live}
            missing_ips = [ip for ip in unique_ips if ip not in geo_cache]
            if missing_ips:
                with cf.ThreadPoolExecutor(max_workers=12) as ex:
                    for ip, g in zip(missing_ips, ex.map(lambda x: _geo(x), missing_ips)):
                        if g.get("cc") and g["cc"] != "??":
                            geo_cache[ip] = {**g, "ts": int(time.time())}

            filtered_live, skipped_ru, skipped_dup = [], 0, 0
            exit_ip_cnt = {}
            for n, v in live:
                link, delay, ip = v
                g = _geo(ip, geo_cache)
                cc = g["cc"]
                if cc in skip_ccs:
                    skipped_ru += 1
                    continue
                if max_per_exit > 0 and exit_ip_cnt.get(ip, 0) >= max_per_exit:
                    skipped_dup += 1
                    continue
                exit_ip_cnt[ip] = exit_ip_cnt.get(ip, 0) + 1
                filtered_live.append((n, link, delay, ip, g))
            if skipped_ru or skipped_dup:
                print(f"  фильтр до замера скорости: -RU/skip={skipped_ru}, -дубли_IP={skipped_dup}, в замер={len(filtered_live)}", flush=True)

            # фаза 2: скорость, узко — иначе потоки делят 500 Мбит и замер врёт
            def worker(idx_name):
                idx, name = idx_name
                return name, _speed(base_port + idx)

            idx_map = {p["name"]: i for i, p in enumerate(proxies)}
            meta_map = {n: (link, delay, ip, g) for n, link, delay, ip, g in filtered_live}
            with cf.ThreadPoolExecutor(max_workers=VERIFY_SPEED_PAR) as ex:
                futs = {ex.submit(worker, (idx_map[n], n)): n for n, _, _, _, _ in filtered_live}
                for fu in cf.as_completed(futs):
                    name, sp = fu.result()
                    link, delay, ip, g = meta_map[name]
                    results.append({"link": link, "proto": link.split("://")[0], "ip": ip,
                                    "cc": g["cc"], "city": g["city"], "isp": g["isp"],
                                    "delay": delay, "speed_MBps": round(sp, 2)})
                    print(f"   {g['cc']} {g['city'][:14]:<14} {delay:>5}ms {sp:>6.2f} MB/s "
                          f"{ip:<15} {link[:44]}", flush=True)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
            lg.close()
    _save_geo_cache(geo_cache)
    return results

def _sb_supported(p):
    """sing-box 1.14 не умеет xhttp/splithttp/kcp/quic: оставляем ws, grpc, h2 и httpupgrade."""
    return (p.get("network") or "tcp") not in ("xhttp", "splithttp", "kcp", "quic")


def _sb_filter_valid(outbounds):
    """Убираем ноды, на которых sing-box check падает (один битый outbound валит весь конфиг)."""
    import sb_verify as sbv
    chk = os.path.join(SCRATCH, "sb_verify_check.json")

    def ok(obs):
        cfg = {"log": {"level": "error"}, "outbounds": obs + [{"type": "direct", "tag": "direct"}]}
        good, err = sbv.check_cfg(cfg, chk)
        return good, err

    def bisect(obs):
        good, _ = ok(obs)
        if good:
            return obs
        if len(obs) <= 1:
            return []
        mid = len(obs) // 2
        return bisect(obs[:mid]) + bisect(obs[mid:])

    obs = list(outbounds)
    for _ in range(60):
        good, err = ok(obs)
        if good:
            return obs
        m = re.search(r"outbound\[(\d+)\]", err or "")
        if not m or int(m.group(1)) >= len(obs):
            break
        obs.pop(int(m.group(1)))
    return bisect(obs)


def _ip_net_prefix(ip):
    parts = ip.split(".")
    if len(parts) == 4 and all(x.isdigit() for x in parts):
        return ".".join(parts[:3])
    if ":" in ip:
        return ":".join(ip.split(":")[:4])
    return ip


def _dead_zero_nets_from_history(hist_path):
    """Возвращает /24 (и /64) подсети, давшие >=2 замера с speed=0.00 без быстрых живых нод."""
    try:
        hist = json.load(open(hist_path, encoding="utf-8"))
    except Exception:
        return set()
    zero_cnt, ok_cnt = {}, {}
    for _lk, v in hist.items():
        if not isinstance(v, dict):
            continue
        ip = str(v.get("ip") or "")
        if not ip:
            continue
        net = _ip_net_prefix(ip)
        sp = float(v.get("speed") or 0.0)
        if sp >= 0.03:
            ok_cnt[net] = ok_cnt.get(net, 0) + 1
        elif "speed" in v:
            zero_cnt[net] = zero_cnt.get(net, 0) + 1
    return {n for n, c in zero_cnt.items() if c >= 2 and ok_cnt.get(n, 0) == 0}


def _resolve_and_filter_ips(ips, geo_cache, skip_ccs, max_per_exit, bad_nets=None):
    """Обогащает exit IP через maxmind/ipinfo и отфильтровывает RU/skip и дубли IP."""
    import concurrent.futures as cf
    missing = [ip for ip in set(ips.values()) if ip not in geo_cache]
    if missing:
        with cf.ThreadPoolExecutor(max_workers=12) as ex:
            for ip, g in zip(missing, ex.map(lambda x: _geo(x), missing)):
                if g.get("cc") and g["cc"] != "??":
                    geo_cache[ip] = {**g, "ts": int(time.time())}
    max_per_net24 = int(os.environ.get("MAX_PER_EXIT_NET24", "5"))
    bad_nets = bad_nets or set()
    live, skipped_ru, skipped_dup, cnt, net_cnt = [], 0, 0, {}, {}
    for t, ip in ips.items():
        g = _geo(ip, geo_cache)
        if g["cc"] in skip_ccs:
            skipped_ru += 1
            continue
        net24 = _ip_net_prefix(ip)
        net_limit = 1 if net24 in bad_nets else max_per_net24
        if (max_per_exit > 0 and cnt.get(ip, 0) >= max_per_exit) or (
            net_limit > 0 and net_cnt.get(net24, 0) >= net_limit
        ):
            skipped_dup += 1
            continue
        cnt[ip] = cnt.get(ip, 0) + 1
        net_cnt[net24] = net_cnt.get(net24, 0) + 1
        live.append((t, ip, g))
    if skipped_ru or skipped_dup:
        print(f"  фильтр до замера скорости: -RU/skip={skipped_ru}, -дубли_IP={skipped_dup}, в замер={len(live)}", flush=True)
    return live


def _verify_batch_sb_probe(top, geo_cache, skip_ccs, max_per_exit, sbv):
    """Быстрая двухфазная верификация через нативный sb-probe (IP+16K -> фильтр -> скорость)."""
    t0 = time.time()
    nodes = sbv.build_probe_nodes([l for l, _ in top], prefix="v", enable_fragment=SCAN_FRAGMENT, filter_fn=_sb_supported, dedupe=False)
    if not nodes:
        return []
    delay_hint = {f"v{i}": d for i, (_, d) in enumerate(top)}
    node_by_tag = {n["tag"]: n for n in nodes}
    verify_workers = int(os.environ.get("SCAN_WORKERS", str(min(4, os.cpu_count() or 2) if RAM_MB > 1500 else 1)))
    rows = sbv.run_sb_probe_sharded(
        nodes,
        workers=verify_workers,
        probe_bin=SB_PROBE,
        mode="verify",
        par=int(os.environ.get("VERIFY_PROBE_PAR", "48")),
        timeout=int(os.environ.get("VERIFY_PROBE_TIMEOUT", "9")),
        tries=int(os.environ.get("VERIFY_PROBE_TRIES", "1")),
        check_16k=True,
        ip=True,
        gemini=(os.environ.get("VERIFY_GEMINI_CHECK", "1") == "1"),
        tls_check=(os.environ.get("VERIFY_TLS_CHECK", "1") == "1"),
        speed_top=0,
    )
    if rows is None:
        return None
    got_tags = {r.get("tag") for r in rows if r.get("tag")}
    if len(got_tags) < len(nodes):
        # Частичный ответ одного шарда нельзя трактовать как «остальные мертвы»:
        # иначе verify запишет живым нодам +1 fail и выкинет их из history.
        print(f"  !! sb-probe вернул {len(got_tags)}/{len(nodes)} результатов — откат на sing-box+curl", flush=True)
        return None
    mitm_tags = {r["tag"] for r in rows if r.get("tls_mitm")}
    if mitm_tags:
        print(f"  отсеяно по TLS MITM/CN-mismatch: {len(mitm_tags)}", flush=True)
    row_by_tag = {r["tag"]: r for r in rows}
    ips = {r["tag"]: r["ip"] for r in rows if r.get("alive") and r.get("ip") and not r.get("tls_mitm")}
    probe_delay = {r["tag"]: int(r.get("delay") or 0) for r in rows if r.get("alive")}
    print(f"  фаза IP (sb-probe): {len(ips)}/{len(nodes)} живы за {time.time() - t0:.1f}s "
          f"(пропущено неподдерживаемых: {len(top) - len(nodes)})", flush=True)
    bad_nets = _dead_zero_nets_from_history(HIST_F)
    live = _resolve_and_filter_ips(ips, geo_cache, skip_ccs, max_per_exit, bad_nets=bad_nets)
    if not live:
        return []
    speed_nodes = [node_by_tag[t] for t, _, _ in live]
    sp_rows = sbv.run_sb_probe(
        speed_nodes,
        probe_bin=SB_PROBE,
        mode="speed",
        par=max(VERIFY_SPEED_PAR, 8),
        timeout=7,
        tries=1,
        check_16k=False,
        ip=False,
        speed_top=len(speed_nodes),
        speed_par=VERIFY_SPEED_PAR,
        speed_bytes=int(os.environ.get("VERIFY_SPEED_BYTES", "2000000")),
        speed_timeout=int(os.environ.get("VERIFY_SPEED_TIMEOUT", "12")),
    )
    sp_map = {r["tag"]: (float(r.get("speed_MBps") or 0.0), bool(r.get("speed_measured", False))) for r in (sp_rows or [])}
    out = []
    for t, ip, g in live:
        link = node_by_tag[t]["link"]
        delay = probe_delay.get(t) or delay_hint.get(t, 0)
        sp_val, sp_ok = sp_map.get(t, (0.0, False))
        sp = round(sp_val, 2)
        rr = row_by_tag.get(t, {})
        out.append({"link": link, "proto": link.split("://")[0], "ip": ip,
                    "cc": g["cc"], "city": g["city"], "isp": g["isp"],
                    "delay": delay, "speed_MBps": sp, "speed": sp,
                    "speed_measured": sp_ok,
                    "gemini": rr.get("gemini") or "", "ag": str(rr.get("ag") or ""),
                    "stage": rr.get("stage") or "",
                    "yt_media_ok": rr.get("yt_media_ok"),
                    "udp_ok": rr.get("udp_ok"),
                    "yt_ms": int(rr.get("yt_ms") or 0), "high_port": bool(rr.get("high_port")),
                    "tg_ok": bool(rr.get("tg_ok")), "rt_ok": bool(rr.get("rt_ok"))})
        print(f"   {g['cc']} {g['city'][:14]:<14} {delay:>5}ms {sp:>6.2f} MB/s "
              f"{ip:<15} {link[:44]}", flush=True)
    return out


def verify_batch_sb(top, base_port=20000):
    """top: [(link, delay)] -> список проверенных. Один sing-box на пачку: по mixed-inbound на ноду."""
    import concurrent.futures as cf
    import socket
    import sb_verify as sbv
    results = []
    geo_cache = _load_geo_cache()
    skip_ccs = {c.strip().upper() for c in os.environ.get("SKIP_EXIT_CC", "").split(",") if c.strip()}
    max_per_exit = int(os.environ.get("MAX_PER_EXIT_IP", "2"))
    kill_stale_mihomo()
    if SCAN_USE_SB_PROBE != "0" and os.path.exists(SB_PROBE):
        try:
            native_res = _verify_batch_sb_probe(top, geo_cache, skip_ccs, max_per_exit, sbv)
            if native_res is not None:
                _save_geo_cache(geo_cache)
                return native_res
        except Exception as e:
            print(f"  !! sb-probe verify упал ({type(e).__name__}: {str(e)[:60]}) — откат на sing-box", flush=True)
    for start in range(0, len(top), VERIFY_BATCH):
        chunk = top[start:start + VERIFY_BATCH]
        outbounds, meta, skipped = [], {}, 0
        for i, (link, delay) in enumerate(chunk):
            name = f"b{start + i}"
            p = ffv.link_to_proxy(link, name)
            p = sanitize_proxy(p) if p else None
            if not p or not _sb_supported(p):
                skipped += 1
                continue
            ob = sbv.to_singbox(p, name, enable_fragment=SCAN_FRAGMENT)
            if not ob:
                skipped += 1
                continue
            flow = str(ob.get("flow") or "")
            if flow and flow != "xtls-rprx-vision":
                skipped += 1
                continue
            outbounds.append(ob)
            meta[name] = (link, delay)
        if not outbounds:
            continue
        outbounds = _sb_filter_valid(outbounds)
        if not outbounds:
            continue
        port_of = {ob["tag"]: base_port + i for i, ob in enumerate(outbounds)}
        cfg = {"log": {"level": "error"},
               "inbounds": [{"type": "mixed", "tag": "in-" + t, "listen": "127.0.0.1", "listen_port": pt}
                            for t, pt in port_of.items()],
               "outbounds": outbounds + [{"type": "direct", "tag": "direct"}],
               "route": {"rules": [{"inbound": ["in-" + t], "outbound": t} for t in port_of],
                         "final": "direct"}}
        cfg_f = os.path.join(SCRATCH, f"batch_sb_{start}.json")
        json.dump(cfg, open(cfg_f, "w"))
        lg = open(os.path.join(SCRATCH, f"batch_sb_{start}.log"), "w")
        proc = subprocess.Popen([SB_BIN, "run", "-c", cfg_f], stdout=lg, stderr=lg)
        try:
            last_port = max(port_of.values())
            for _ in range(40):
                if proc.poll() is not None:
                    break
                try:
                    socket.create_connection(("127.0.0.1", last_port), 0.3).close()
                    break
                except OSError:
                    time.sleep(0.25)
            if proc.poll() is not None:
                print("  !! sing-box died: " + open(os.path.join(SCRATCH, f"batch_sb_{start}.log")).read()[:160], flush=True)
                continue
            ips = {}
            with cf.ThreadPoolExecutor(max_workers=VERIFY_IP_PAR) as ex:
                futs = {ex.submit(_exit_ip, port_of[t]): t for t in port_of}
                for fu in cf.as_completed(futs):
                    t = futs[fu]
                    try:
                        ip = fu.result()
                    except Exception:
                        ip = None
                    if ip:
                        ips[t] = ip
            print(f"  фаза IP (sing-box): {len(ips)}/{len(port_of)} живы (пропущено неподдерживаемых: {skipped})", flush=True)

            live = _resolve_and_filter_ips(ips, geo_cache, skip_ccs, max_per_exit)

            with cf.ThreadPoolExecutor(max_workers=VERIFY_SPEED_PAR) as ex:
                futs = {ex.submit(_speed, port_of[t]): (t, ip, g) for t, ip, g in live}
                for fu in cf.as_completed(futs):
                    t, ip, g = futs[fu]
                    try:
                        sp = fu.result()
                    except Exception:
                        sp = 0.0
                    link, delay = meta[t]
                    results.append({"link": link, "proto": link.split("://")[0], "ip": ip,
                                    "cc": g["cc"], "city": g["city"], "isp": g["isp"],
                                    "delay": delay, "speed_MBps": round(sp, 2)})
                    print(f"   {g['cc']} {g['city'][:14]:<14} {delay:>5}ms {sp:>6.2f} MB/s "
                          f"{ip:<15} {link[:44]}", flush=True)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
            lg.close()
    _save_geo_cache(geo_cache)
    return results


def verify_batch(top, base_port=20000, api_port=9097):
    """Движок проверки: sing-box по умолчанию (как и замер задержки), mihomo — запасной."""
    engine = os.environ.get("VERIFY_ENGINE", "singbox").lower()
    if engine == "singbox" and os.path.exists(SB_BIN):
        return verify_batch_sb(top, base_port)
    return verify_batch_mihomo(top, base_port, api_port)


def verify(n=45):
    if _single_instance("scan_verify") is None:
        return
    alive = json.load(open(ALIVE_F))
    try:
        hist = json.load(open(HIST_F))
    except Exception:
        hist = {}
    now = time.time()

    def _hist_ts(v):
        if isinstance(v, dict):
            return float(v.get("ts", 0) or 0)
        try:
            return float(v or 0)
        except Exception:
            return 0.0

    # Кулдаун: порции verify идут каждые 2 ч; только что проверенные не гоняем
    # повторно, бюджет уходит на ещё не проверенные/просроченные ноды (ротация).
    _cool_h = float(os.environ.get("VERIFY_COOLDOWN_H", "2"))
    recently = {l for l, v in hist.items() if now - _hist_ts(v) < _cool_h * 3600}
    # квота по протоколам: балансируем hy2 и TCP-протоколы (vless/ss/trojan/anytls/tuic)
    is_h2 = lambda l: l.startswith(("hy2://", "hysteria2://", "hysteria://"))
    h2 = sorted([kv for kv in alive.items() if is_h2(kv[0]) and kv[0] not in recently], key=lambda kv: kv[1])
    rest = sorted([kv for kv in alive.items() if not is_h2(kv[0]) and kv[0] not in recently], key=lambda kv: kv[1])
    if not h2 and not rest:
        # всё в кулдауне (ручной повторный запуск) — работаем без фильтра
        h2 = sorted([kv for kv in alive.items() if is_h2(kv[0])], key=lambda kv: kv[1])
        rest = sorted([kv for kv in alive.items() if not is_h2(kv[0])], key=lambda kv: kv[1])
    quota = n if not rest else max(n // 2, int(n * 0.5))

    def _net_of(link):
        a = _host_of(link)
        if not a:
            return None
        h = a[0]
        parts = h.split(".")
        if len(parts) == 4 and all(x.isdigit() for x in parts):
            return ".".join(parts[:3])
        return ":".join(h.split(":")[:4]) if ":" in h else h

    def pick(cands, budget, per_addr=1, per_net=2):
        # Балансируем /24 подсети: фермы из одной подсети не выедают слоты верификации
        out, seen, seen_net, spare = [], {}, {}, []
        for link, d in cands:
            a = _host_of(link)
            if not a:
                continue
            n24 = _net_of(link)
            if seen.get(a, 0) < per_addr and seen_net.get(n24, 0) < per_net:
                seen[a] = seen.get(a, 0) + 1
                seen_net[n24] = seen_net.get(n24, 0) + 1
                out.append((link, d))
                if len(out) >= budget:
                    return out
            else:
                spare.append((link, d))
        for link, d in spare:
            if len(out) >= budget:
                break
            n24 = _net_of(link)
            if seen_net.get(n24, 0) < per_net * 2:
                seen_net[n24] = seen_net.get(n24, 0) + 1
                out.append((link, d))
        return out

    top_h2 = pick(h2, quota)
    top_rest = pick(rest, max(0, n - len(top_h2)))
    top = top_h2 + top_rest

    # Ротация: часть бюджета уходит на перепроверку уже опубликованных нод,
    # иначе однажды проверенная нода висит в подписке вечно, даже если умерла.
    # Берём самые «просроченные» по времени последней успешной проверки.
    STALE_H = float(os.environ.get("VERIFY_STALE_H", "4"))
    chosen = {l for l, _ in top}

    # В первую очередь перепроверяем быстрые ноды; фермы с speed=0.00 больше не крутим по кругу
    stale = sorted(
        (
            (-(float(v.get("speed") or 0.0) if isinstance(v, dict) else 0.0), _hist_ts(v), l)
            for l, v in hist.items()
            if now - _hist_ts(v) > STALE_H * 3600
            and l not in chosen
            and (not isinstance(v, dict) or float(v.get("speed") or 0.0) >= 0.03 or int(v.get("runs_ok") or 0) == 0)
        ),
        key=lambda x: (x[0], x[1]),
    )
    # Золотой пул: всегда перепроверяем топ-30 быстрых нод (>=0.5 МБ/с) из history, чтобы они не вымывались
    golden = sorted(
        (
            (-float(v.get("speed") or 0.0), _hist_ts(v), l)
            for l, v in hist.items()
            if isinstance(v, dict)
            and l not in chosen
            and l not in recently
            and int(v.get("consecutive_fails") or 0) == 0
            and float(v.get("speed") or 0.0) >= 0.5
        ),
        key=lambda x: (x[0], x[1]),
    )
    golden_picked = [l for _sp, _ts, l in golden[:min(30, max(6, n // 10))]]
    for l in golden_picked:
        top.append((l, 0))
        chosen.add(l)
    budget_stale = max(12, min(160, int(n * 0.30)))
    stale_picked = [l for _sp, _ts, l in stale if l not in chosen][:budget_stale]
    for l in stale_picked:
        top.append((l, 0))
    if os.environ.get("VERIFY_SEQ", "") == "1":
        out = []
        for i, (link, delay) in enumerate(top):
            v = verify_one(link)
            if v:
                v["delay"] = delay
                out.append(v)
                print(f"{i:3} {v['cc']} {v['city'][:14]:<14} {v['isp'][:26]:<26} {delay:>5}ms {v['speed_MBps']:>6} MB/s  {link[:50]}", flush=True)
            else:
                print(f"{i:3} dead {link[:55]}", flush=True)
    else:
        out = verify_batch(top)
    ok_by_link = {v["link"]: v for v in out}
    tested_links = {l for l, _ in top}
    pruned = 0
    for l in tested_links:
        prev = hist.get(l)
        prev_d = prev if isinstance(prev, dict) else ({"ts": prev, "runs_ok": 1, "runs_total": 1, "consecutive_fails": 0} if prev else {})
        v = ok_by_link.get(l)
        if v and (not v.get("speed_measured", True) or float(v.get("speed_MBps") or 0.0) >= 0.03):
            hist[l] = {
                "ts": now,
                "cc": v.get("cc") or "??",
                "city": v.get("city") or "",
                "isp": v.get("isp") or "",
                "ip": v.get("ip") or "",
                "speed": v.get("speed_MBps", 0.0),
                "delay": v.get("delay", 0),
                "gemini": v.get("gemini") or prev_d.get("gemini") or "",
                "ag": str(v.get("ag") or prev_d.get("ag") or ""),
                "stage": v.get("stage") or prev_d.get("stage") or "",
                "yt_media_ok": v.get("yt_media_ok") if "yt_media_ok" in v else prev_d.get("yt_media_ok"),
                "udp_ok": v.get("udp_ok") if "udp_ok" in v else prev_d.get("udp_ok"),
                "yt_ms": int(v.get("yt_ms") or prev_d.get("yt_ms") or 0),
                "high_port": bool(v.get("high_port")) if "high_port" in v else bool(prev_d.get("high_port")),
                "tg_ok": bool(v.get("tg_ok")),
                "rt_ok": bool(v.get("rt_ok")),
                "runs_ok": int(prev_d.get("runs_ok", 0)) + 1,
                "runs_total": int(prev_d.get("runs_total", 0)) + 1,
                "consecutive_fails": 0,
            }
        elif l in hist:
            fails = int(prev_d.get("consecutive_fails", 0)) + 1
            if fails >= 2:
                hist.pop(l, None)
                pruned += 1
            else:
                hist[l] = {
                    **prev_d,
                    "ts": prev_d.get("ts", now),
                    "runs_total": int(prev_d.get("runs_total", 0)) + 1,
                    "consecutive_fails": fails,
                }
    # Удаляем старые RU записи из history.json если остались
    skip_ccs = {c.strip().upper() for c in os.environ.get("SKIP_EXIT_CC", "").split(",") if c.strip()}
    for l in list(hist):
        v = hist[l]
        if isinstance(v, dict) and str(v.get("cc", "")).upper() in skip_ccs:
            hist.pop(l, None)
            pruned += 1
    # Приводим старые float-записи history.json к единой dict-схеме
    for lk in list(hist):
        if not isinstance(hist[lk], dict):
            hist[lk] = cdb.normalize_history_entry(hist[lk]) if cdb is not None else {
                "ts": float(hist[lk] or 0), "runs_ok": 1, "runs_total": 1, "consecutive_fails": 0
            }
    with open(HIST_F, "w", encoding="utf-8") as hf:
        json.dump(hist, hf, ensure_ascii=False)
    try:
        lsrc = json.load(open(LINK_SRC_F, encoding="utf-8")) if os.path.exists(LINK_SRC_F) else {}
        sstats = json.load(open(SRC_STATS_F, encoding="utf-8")) if os.path.exists(SRC_STATS_F) else {}
        for l in tested_links:
            sname = lsrc.get(l) or lsrc.get(l.split("#", 1)[0])
            if not sname:
                continue
            st = sstats.setdefault(sname, {"tested": 0, "verified": 0})
            st["tested"] = int(st.get("tested", 0)) + 1
            if l in ok_by_link:
                st["verified"] = int(st.get("verified", 0)) + 1
        with open(SRC_STATS_F, "w", encoding="utf-8") as sf:
            json.dump(sstats, sf, ensure_ascii=False, indent=1)
        if cdb is not None:
            db = cdb.CollectorDB()
            db.sync_history("home", hist)
            db.record_source_outcomes(lsrc, tested_links, verified_urls=ok_by_link.keys(), scope="home")
            db.close()
    except Exception:
        pass
    # Сохраняем в verified.json текущие + свежие (<8ч) проверенные ноды из history без сбоев
    fresh_pool_h = float(os.environ.get("VERIFIED_POOL_MAX_AGE_H", "8"))
    merged_verif = list(out)
    seen_verif_links = {v["link"] for v in merged_verif}
    for lk, hv in sorted(hist.items(), key=lambda kv: -(float(kv[1].get("speed") or 0.0) if isinstance(kv[1], dict) else 0.0)):
        if lk in seen_verif_links or lk in tested_links or not isinstance(hv, dict):
            continue
        if int(hv.get("consecutive_fails") or 0) > 0:
            continue
        sp = float(hv.get("speed") or 0.0)
        ts_h = float(hv.get("ts") or 0.0)
        cc_h = str(hv.get("cc") or "").upper()
        if sp < 0.03 or now - ts_h > fresh_pool_h * 3600 or cc_h in skip_ccs:
            continue
        merged_verif.append({
            "link": lk,
            "proto": lk.split("://")[0],
            "ip": hv.get("ip") or "",
            "cc": cc_h or "??",
            "city": hv.get("city") or "",
            "isp": hv.get("isp") or "",
            "delay": int(hv.get("delay") or 200),
            "speed_MBps": round(sp, 2),
            "speed": round(sp, 2),
            "speed_measured": bool(hv.get("speed_measured", True)),
            "gemini": hv.get("gemini") or "",
            "ag": str(hv.get("ag") or ""),
            "stage": hv.get("stage") or "",
            "yt_media_ok": hv.get("yt_media_ok"),
            "udp_ok": hv.get("udp_ok"),
            "yt_ms": int(hv.get("yt_ms") or 0),
            "high_port": bool(hv.get("high_port")),
            "tg_ok": bool(hv.get("tg_ok")),
            "rt_ok": bool(hv.get("rt_ok")),
        })
        seen_verif_links.add(lk)
        if len(merged_verif) >= 150:
            break
    merged_verif.sort(key=lambda x: (-float(x.get("speed_MBps") or 0.0), int(x.get("delay") or 9999)))
    json.dump(merged_verif, open(VERIFIED_F, "w", encoding="utf-8"), indent=1, ensure_ascii=False)
    print(f"verified: {len(out)} новых (всего в свежем пуле verified.json: {len(merged_verif)}, перепроверено из старых: {len(stale_picked)}, удалено мёртвых/RU из history: {pruned})")


def report():
    d = json.load(open(VERIFIED_F))
    d.sort(key=lambda x: -x["speed_MBps"])
    os.makedirs(RESULTS, exist_ok=True)
    out = os.path.join(RESULTS, "free_any_%s.txt" % time.strftime("%Y-%m-%d"))
    open(out, "w").write("\n".join(x["link"] for x in d) + "\n")
    print("saved:", out, "| by proto:", dict(collections.Counter(x["proto"] for x in d)))
    for x in d[:12]:
        print(f"{x['cc']} {x['city'][:14]:<14} {x['speed_MBps']:>6} MB/s {x['delay']:>5} ms {x['proto']:<10} {x['ip']}")



# ------------------------------------------------------------------ чистота измерений
# Скан обязан идти напрямую: если роутер заворачивает часть IP в WireGuard (PBR/ТСПУ-обход),
# нода «работает» только через туннель — на телефоне без VPN она мертва. Это ложный плюс.
ROUTER = os.environ.get("SCAN_ROUTER", "")
ROUTER_PASS = os.environ.get("SCAN_ROUTER_PASS", "")


def _ssh(cmd, timeout=30):
    base = ["ssh", "-o", "StrictHostKeyChecking=no", "-o", "ConnectTimeout=10", ROUTER, cmd]
    if ROUTER_PASS:
        base = ["sshpass", "-p", ROUTER_PASS] + base
    r = subprocess.run(base, capture_output=True, text=True, timeout=timeout)
    return r.stdout


def _router_policy():
    """Возвращает (сети из статических политик PBR, множество IP динамического nftset)."""
    import ipaddress
    nets, dyn = [], set()
    try:
        out = _ssh("grep 'list dest_addr' /etc/config/pbr")
        for m in re.finditer(r"list dest_addr '([^']+)'", out):
            try:
                nets.append(ipaddress.ip_network(m.group(1).strip(), strict=False))
            except Exception:
                pass  # домены в политике не проверяем офлайн
        out = _ssh("for s in $(nft -t list sets inet fw4 2>/dev/null | grep -o 'pbr_[^ ]*_4_dst_ip_blocked'); do nft list set inet fw4 $s 2>/dev/null; done")
        dyn = set(re.findall(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", out))
    except Exception as e:
        print(f"  !! роутер недоступен ({str(e)[:40]}) — проверка чистоты пропущена")
    return nets, dyn


def _resolve(host):
    import socket
    if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host):
        return [host]
    try:
        return sorted({ai[4][0] for ai in socket.getaddrinfo(host, None, socket.AF_INET)})
    except Exception:
        return []


def node_host(link):
    """Хост ноды для проверки PBR. Через общий разбор: regex ломался на IPv6,
    на hy2 со слешем и на legacy-ss (там host вообще в base64)."""
    hp = _host_of(link)
    return hp[0] if hp else ""


def _live_route(link, port=7895, api_port=9099):
    """Ground truth: поднять ноду, покачать через неё и спросить роутер, куда ушёл поток."""
    p = ffv.link_to_proxy(link, "V")
    p = sanitize_proxy(p) if p else None
    if not p:
        return "no-parse"
    cfg = os.path.join(SCRATCH, "livechk.yaml")
    open(cfg, "w").write(gen_yaml([p], port, api_port))
    lg = open(os.path.join(SCRATCH, "livechk.log"), "w")
    proc = subprocess.Popen([BIN, "-d", SCRATCH, "-f", cfg], stdout=lg, stderr=lg)
    try:
        import threading
        time.sleep(3)
        t = threading.Thread(target=lambda: subprocess.run(
            ["curl", "-s", "-o", "/dev/null", "--max-time", "12",
             "-x", f"http://127.0.0.1:{port}", SPEED_URL], capture_output=True))
        t.start()
        time.sleep(4)
        dst = []
        for ip in (_resolve(p["server"]) or [p["server"]]):
            try:
                dst += re.findall(r"dst=(\S+)", _ssh(f"grep {ip} /proc/net/nf_conntrack | head -4", timeout=20))
            except Exception:
                pass
        t.join(timeout=20)
        if any(d.startswith("10.66.66.") for d in dst):
            return "via-WG(conntrack)"
        return "direct" if dst else "unverified(no-conntrack)"
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=4)
        except Exception:
            proc.kill()
        lg.close()


def clean(live=False, src="final.json"):
    """Проверить, что найденные ноды ходят НАПРЯМУЮ, а не через WG/PBR роутера."""
    import ipaddress
    # приоритет: явно указанный файл -> свежий verified.json -> final.json
    path = os.path.join(CACHE, src) if src != "final.json" else os.path.join(CACHE, "verified.json")
    if not os.path.exists(path):
        path = os.path.join(CACHE, "final.json")
    data = json.load(open(path))
    nets, dyn = _router_policy()
    good, bad = [], []
    for v in data:
        host = node_host(v["link"])
        ips = _resolve(host)
        verdict = "direct"
        for ip in ips:
            try:
                a = ipaddress.ip_address(ip)
            except Exception:
                continue
            if ip in dyn or any(a in n for n in nets):
                verdict = f"via-WG(policy {ip})"
                break
        if verdict == "direct" and live:
            verdict = _live_route(v["link"])
        (bad if verdict.startswith("via-WG") else good).append(dict(v, route=verdict))
    os.makedirs(RESULTS, exist_ok=True)
    out = os.path.join(RESULTS, "clean_%s.txt" % time.strftime("%Y-%m-%d"))
    open(out, "w").write("\n".join(x["link"] for x in good) + "\n")
    unver = [x for x in good if x["route"].startswith("unverified")]
    print(f"clean: {len(good) - len(unver)} подтверждено напрямую, {len(unver)} без подтверждения, "
          f"{len(bad)} через туннель -> {out}")
    for x in unver:
        print(f"  ? {x.get('cc')} {x['route']:<24} {x['link'][:60]}")
    for x in bad:
        print(f"  X {x.get('cc')} {x['route']:<24} {x['link'][:60]}")
    return good


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "report"
    arg = int(sys.argv[2]) if len(sys.argv) > 2 and sys.argv[2].isdigit() else None
    {"collect": collect, "latency": lambda: latency(arg or 1400), "verify": lambda: verify(arg or 45),
     "clean": lambda: clean(live="--live" in sys.argv), "report": report}[mode]()
