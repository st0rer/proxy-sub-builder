#!/bin/sh
# lx_wd.sh — watchdog sing-box-lx (Keenetic, приоритет play2go -> vdsina)
# Приоритет proxy: my-naive-play2go -> my-naive -> storervpn-xhttp -> auto/fast/auto-all.
# Приоритет media: свои naive -> fast -> auto-all (xhttp в media не ставится).
# Свободный пул контролируется и тогда, когда активен не own-узел.
PATH=/opt/bin:/opt/sbin:/sbin:/bin:/usr/sbin:/usr/bin
INIT=/opt/etc/init.d/S99sing-box
LOG=/tmp/lx_wd.log
API=http://127.0.0.1:9090
P1_TAG="my-naive-play2go"
P1_PORT=10812
P2_TAG="my-naive"
P2_PORT=10811
X_TAG="storervpn-xhttp"
X_PORT=10810
check() { /opt/bin/curl -s -m 8 -o /dev/null -w '%{http_code}' --socks5-hostname 192.168.1.1:10808 https://www.gstatic.com/generate_204; }
c1() { /opt/bin/curl -s -m 4 -o /dev/null -w '%{http_code}' --socks5-hostname 127.0.0.1:$P1_PORT https://www.gstatic.com/generate_204; }
c2() { /opt/bin/curl -s -m 4 -o /dev/null -w '%{http_code}' --socks5-hostname 127.0.0.1:$P2_PORT https://www.gstatic.com/generate_204; }
cx() { /opt/bin/curl -s -m 5 -o /dev/null -w '%{http_code}' --socks5-hostname 127.0.0.1:$X_PORT https://www.gstatic.com/generate_204; }
now() { /opt/bin/curl -s -m 5 "$API/proxies/proxy" | sed -n 's/.*"now": *"\([^"]*\)".*/\1/p'; }
mnow() { /opt/bin/curl -s -m 5 "$API/proxies/media" | sed -n 's/.*"now": *"\([^"]*\)".*/\1/p'; }
setproxy() { /opt/bin/curl -s -m 5 -X PUT -H 'Content-Type: application/json' -d "{\"name\":\"$1\"}" "$API/proxies/proxy" >/dev/null 2>&1; }
setmedia() { /opt/bin/curl -s -m 5 -X PUT -H 'Content-Type: application/json' -d "{\"name\":\"$1\"}" "$API/proxies/media" >/dev/null 2>&1; }
media_ok() { /opt/bin/curl -s -m 8 -o /dev/null -w '%{http_code}' --socks5-hostname 192.168.1.1:10808 https://www.youtube.com/generate_204; }
retest() { /opt/bin/curl -s -m 12 "$API/proxies/auto/delay?timeout=5000&url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204" >/dev/null 2>&1; }
log() { echo "$(date '+%F %T') $*" >> $LOG; }
cnt=0; cand=""; tick=0; freefail=0
log "lx_wd start ($P1_TAG -> $P2_TAG -> $X_TAG -> auto/fast) now=$(now)/media=$(mnow)"
sleep 5
while :; do
  tick=$((tick + 1))
  # Ленивые пробы: при живом P1 не трогаем P2/P3 — меньше CPU и быстрее цикл.
  c1c=$(c1); c2c="-"; xc="-"
  if [ "$c1c" != "204" ]; then
    c2c=$(c2)
    if [ "$c2c" != "204" ]; then xc=$(cx); fi
  fi
  pn=$(now); mn=$(mnow)
  target=""
  if [ "$c1c" = "204" ]; then target="$P1_TAG"
  elif [ "$c2c" = "204" ]; then target="$P2_TAG"
  elif [ "$xc" = "204" ]; then target="$X_TAG"
  fi
  if [ -n "$target" ]; then
    # media: свои naive первыми; при xhttp (не-naive) — свободный fast/auto-all.
    mtarget="$target"
    case "$target" in "$P1_TAG"|"$P2_TAG") ;; *) mtarget="fast" ;; esac
    if [ "$pn" != "$target" ] || [ "$mn" != "$mtarget" ]; then
      if [ "$target" = "$cand" ]; then cnt=$((cnt + 1)); else cand="$target"; cnt=1; fi
      cur_dead=0
      case "$pn" in
        "$P1_TAG") [ "$c1c" != "204" ] && cur_dead=1 ;;
        "$P2_TAG") [ "$c2c" != "204" ] && cur_dead=1 ;;
        "$X_TAG") [ "$xc" != "204" ] && cur_dead=1 ;;
      esac
      if [ "$cur_dead" = "1" ] || [ "$cnt" -ge 2 ]; then
        setproxy "$target"; setmedia "$mtarget"; sleep 2
        if [ "$(media_ok)" != "204" ]; then setmedia auto-all; fi
        log "own $target healthy (P1=$c1c P2=$c2c X=$xc) -> proxy=$target media=$mtarget"
        cnt=0
      fi
    else
      cand="$target"; cnt=0
    fi
  else
    cand=""; cnt=0
    if [ "$pn" != "auto" ] && [ "$pn" != "auto-all" ] && [ "$pn" != "fast" ]; then
      setproxy auto; setmedia fast; sleep 2
      [ "$(media_ok)" = "204" ] || setmedia auto-all
      log "own dead (P1=$c1c P2=$c2c X=$xc) -> auto/$(now), media=$(mnow)"
    elif [ "$mn" != "fast" ] && [ "$mn" != "auto-all" ]; then
      # Прокси уже auto, но media после рестарта мог остаться на дефолтном мёртвом naive.
      setmedia fast; sleep 2
      [ "$(media_ok)" = "204" ] || setmedia auto-all
      log "own dead, media была $mn -> media=$(mnow)"
    fi
  fi
  pn=$(now); mn=$(mnow)
  case "$pn" in "$P1_TAG"|"$P2_TAG"|"$X_TAG") : ;; *)
    cfree=$(check)
    if [ "$cfree" != "204" ]; then
      retest; sleep 4; cfree=$(check)
      if [ "$cfree" != "204" ]; then
        if [ "$pn" != "auto-all" ]; then setproxy auto-all; sleep 2; cfree=$(check); fi
        if [ "$cfree" != "204" ]; then
          setmedia auto-all; freefail=$((freefail + 1))
          log "free proxy dead (code=$cfree, fail=$freefail) -> auto-all/$(now), media=$(mnow)"
          sleep 2; cfree=$(check)
          if [ "$cfree" != "204" ] && [ "$freefail" -ge 3 ]; then
            log "auto-all dead (code=$cfree) -> restart core"
            freefail=0; $INIT restart >/dev/null 2>&1; sleep 20
          fi
        else log "free proxy dead -> auto-all (now=$(now))"; fi
      fi
    else freefail=0; fi
    if [ "$(now)" = "auto-all" ] && [ $((tick % 5)) -eq 2 ]; then
      retest; sleep 2; setproxy auto; sleep 2
      if [ "$(check)" = "204" ]; then log "auto recovered -> auto"; else setproxy auto-all; fi
    fi
    if [ "$mn" = "fast" ] && [ $((tick % 5)) -eq 0 ]; then
      [ "$(media_ok)" != "204" ] && { log "media fast dead -> auto-all"; setmedia auto-all; }
    fi
    if [ "$mn" = "auto-all" ] && [ $((tick % 5)) -eq 3 ]; then
      setmedia fast; sleep 2
      if [ "$(media_ok)" = "204" ]; then log "media fast recovered -> fast"; else setmedia auto-all; fi
    fi
  ;; esac
  case "$pn" in "$P1_TAG"|"$P2_TAG"|"$X_TAG") sleep 10 ;; *) sleep 25 ;; esac
done
