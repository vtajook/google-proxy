#!/bin/bash
# پروکسی گوگل: فقط ترافیک رو به گوگل کاربران VPN را از یک آدرس IPv6 سرور بیرون می‌برد.
#   منو:          bash install.sh                      (حالت را می‌پرسد)
#   WARP همین سرور:            bash install.sh warp
#   WARP یک سرور دیگر (SSH):   bash install.sh remote root@1.2.3.4[:22] [6|s]   (6 = WARP آن سرور از IPv6، s = خود آن سرور بدون WARP)
#   IPv6 همین سرور:            bash install.sh ipv6
#   یک آدرس IPv6 دیگر:         bash install.sh ipv6 2001:db8::5
#   آی‌پی جدید WARP:  bash install.sh --new-ip
#   وضعیت:        bash install.sh --check
#   پاک کردن کامل: bash install.sh --remove
# توضیح کامل در README.md
# gemini-v6 — send Gemini, Flow, YouTube Music, Spotify (and the Google names Gemini needs) over IPv6/WARP.
#
#   bash install.sh              install and start (needs working IPv6 to Gemini)
#   bash install.sh --check      status
#   bash install.sh --remove     undo everything (traffic is never left redirected to a dead proxy)
#
# How: TCP/443 that VPN clients (vl*, ppp*, vc* interfaces) send to Google's address ranges is REDIRECTed
# to a small local proxy. The proxy reads the TLS server name (nothing is decrypted): Gemini names are
# dialed over IPv6, every other name goes to its original IPv4 destination untouched. Google QUIC (UDP 443)
# from VPN clients is rejected so apps fall back to TCP, which the proxy can steer. If the proxy stops,
# the nft table is removed with it (ExecStopPost), so Google keeps working for everybody.
set -u

DIR="${GV6_DIR:-/opt/gemini-v6}"
UNITDIR="${GV6_UNITDIR:-/etc/systemd/system}"
PORT=8443
WARP_PORT=40000
REMOTE_PORT=40001
SELF_URL=https://raw.githubusercontent.com/vtajook/google-proxy/main/install.sh
KEY=/root/.ssh/gv6

wcli() { warp-cli --accept-tos "$@"; }

# Cloudflare WARP in proxy mode (SOCKS5 on 127.0.0.1:$WARP_PORT). Only the proxy uses it; routing of the server is untouched.
setup_warp() {
    if ! command -v warp-cli >/dev/null; then
        say "installing Cloudflare WARP (one time)..."
        command -v gpg >/dev/null || apt-get install -y gpg >/dev/null 2>&1
        . /etc/os-release
        curl -fsSL https://pkg.cloudflareclient.com/pubkey.gpg | gpg --yes --dearmor -o /usr/share/keyrings/cloudflare-warp-archive-keyring.gpg 2>/dev/null &&
        echo "deb [signed-by=/usr/share/keyrings/cloudflare-warp-archive-keyring.gpg] https://pkg.cloudflareclient.com/ ${VERSION_CODENAME} main" > /etc/apt/sources.list.d/cloudflare-client.list &&
        apt-get update >/dev/null 2>&1 && apt-get install -y cloudflare-warp >/dev/null 2>&1 || return 1
    fi
    systemctl enable --now warp-svc >/dev/null 2>&1; sleep 3
    wcli registration show >/dev/null 2>&1 || wcli registration new >/dev/null 2>&1 || wcli register >/dev/null 2>&1
    wcli mode proxy >/dev/null 2>&1 || wcli set-mode proxy >/dev/null 2>&1
    wcli proxy port $WARP_PORT >/dev/null 2>&1 || wcli set-proxy-port $WARP_PORT >/dev/null 2>&1
    wcli connect >/dev/null 2>&1
    for i in 1 2 3 4 5 6 7 8 9 10; do
        ss -ltn | grep -q "127.0.0.1:$WARP_PORT " && return 0
        sleep 2
    done
    return 1
}

say() { printf '%s\n' "$*"; }
ask() { local a; printf '%s' "$1" >&2; { read -r a </dev/tty; } 2>/dev/null || read -r a; printf '%s' "$a"; }

# WARP of another server, reached through a permanent SSH tunnel: that server's 127.0.0.1:40000 becomes
# 127.0.0.1:$REMOTE_PORT here. Only the proxy's Google connections use it.
setup_remote() {
    local t="$1" rt="$1" rp=22 kind="${2:-warp}"
    case "$t" in *@*:*) rp="${t##*:}"; rt="${t%:*}";; esac
    [ -f "$KEY" ] || { mkdir -p /root/.ssh; ssh-keygen -t ed25519 -N "" -q -f "$KEY"; }
    local o="-i $KEY -p $rp -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10"
    if ! ssh $o -o BatchMode=yes "$rt" true 2>/dev/null; then
        say "copying the key to $rt (its password is asked once)..."
        ssh-copy-id -o StrictHostKeyChecking=accept-new -p "$rp" -i "$KEY.pub" "$rt" </dev/tty || return 1
    fi
    local fwd="-L 127.0.0.1:$REMOTE_PORT:127.0.0.1:$WARP_PORT" desc="WARP of $rt"
    # "self": the other server opens the connections itself (its own IPv6, else IPv4): an SSH SOCKS tunnel
    [ "$kind" = self ] && { fwd="-D 127.0.0.1:$REMOTE_PORT"; desc="own internet of $rt"; }
    if [ "$kind" != self ] && ! ssh $o -o BatchMode=yes "$rt" "ss -ltn | grep -q '127.0.0.1:$WARP_PORT '"; then
        say "starting WARP on $rt ..."
        ssh $o -o BatchMode=yes "$rt" "bash -c 'bash <(curl -Ls $SELF_URL) --warp-only'" || return 1
    fi
    cat > "$UNITDIR/gv6-remote-warp.service" <<EOF
[Unit]
Description=$desc for gemini-v6 (SSH tunnel)
After=network-online.target

[Service]
ExecStart=/usr/bin/ssh -N $o -o BatchMode=yes -o ServerAliveInterval=15 -o ServerAliveCountMax=3 -o ExitOnForwardFailure=yes $fwd $rt
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable gv6-remote-warp >/dev/null 2>&1; systemctl restart gv6-remote-warp
    for i in 1 2 3 4 5 6 7 8 9 10; do
        ss -ltn | grep -q "127.0.0.1:$REMOTE_PORT " && return 0
        sleep 2
    done
    return 1
}

warp_good() {
    local P S t o="-4" x=socks5
    [ "${2:-}" = 6 ] && { o=""; x=socks5h; }
    for t in 1 2 3; do
        P=$(curl $o -sL -m 25 -x "$x://127.0.0.1:$1" -A "Mozilla/5.0 (Linux; Android 14) Chrome/131.0 Mobile" -w '\n%{http_code}' "https://gemini.google.com/?hl=en")
        if [ "$(printf %s "$P" | tail -n1)" = 200 ] && ! printf %s "$P" | LC_ALL=C grep -a -qi "supported in your country"; then
            S=$(curl $o -s -m 20 -x "$x://127.0.0.1:$1" -A "Mozilla/5.0 (Linux; Android 14) Chrome/131.0 Mobile" -o /dev/null -w '%{http_code} %{redirect_url}' "https://www.google.com/search?q=weather&hl=en")
            case "$S" in 429*|*/sorry/*) ;; *) return 0;; esac
        fi
        sleep 3
    done
    return 1
}

remove_remote() {
    systemctl disable --now gv6-remote-warp >/dev/null 2>&1
    rm -f "$UNITDIR/gv6-remote-warp.service"
}

# Gemini reachable through a SOCKS port (IPv4, a few tries: WARP now and then drops a single connect)
socks_ok() {
    local v t
    for t in 1 2 3 4; do
        v=$(curl -4 -s -m 15 -x "socks5://127.0.0.1:$1" -o /dev/null -w '%{http_code}' https://gemini.google.com/app)
        case "$v" in 200|302|301) return 0;; esac
        sleep 2
    done
    say "code: $v"
    return 1
}

remove_all() {
    systemctl disable --now gemini-v6-refresh.timer >/dev/null 2>&1
    systemctl disable --now gemini-v6-warpcheck.timer >/dev/null 2>&1
    systemctl disable --now gemini-v6.service >/dev/null 2>&1
    nft delete table ip gv6 >/dev/null 2>&1
    nft delete table ip6 gv6 >/dev/null 2>&1
    rm -f "$UNITDIR/gemini-v6.service" "$UNITDIR/gemini-v6-refresh.service" "$UNITDIR/gemini-v6-refresh.timer" "$UNITDIR/gemini-v6-warpcheck.service" "$UNITDIR/gemini-v6-warpcheck.timer"
    # the extra address (if we added one) goes away with the rest
    if [ -f "$DIR/src" ] && [ -f "$DIR/added" ]; then ip -6 addr del "$(cat "$DIR/src")/128" dev "$(cat "$DIR/added")" >/dev/null 2>&1; fi
    rm -rf "$DIR"
    rm -f "$UNITDIR/gemini-v6.service.d/remote.conf"
    systemctl daemon-reload >/dev/null 2>&1
}

# ---- no arguments: menu ----
DIRECT="${GV6_DIRECT:-}"
if [ $# -eq 0 ] && [ -z "${GV6_SRC:-}" ]; then
    say "google-proxy: Gemini, Flow, YouTube Music and Spotify leave through:"
    say "  1) Cloudflare WARP of this server (IPv4)"
    say "  2) WARP of another server (through SSH)"
    say "  3) IPv6 of this server"
    say "  4) another IPv6 address"
    say "  5) new WARP IP now"
    say "  6) status"
    say "  7) remove everything (proxy, WARP, tunnel)"
    say "  8) Cloudflare WARP of this server (IPv6)"
    say "  9) test: which route does Google accept? (server IPv4/IPv6, WARP IPv4/IPv6)"
    case "$(ask 'choose [1-9]: ')" in
        1) set -- warp ;;
        2) RT_=$(ask 'other server (root@IP or root@IP:port): '); RF_=$(ask "on that server use: 4 = its WARP IPv4, 6 = its WARP IPv6, s = the server itself (its own IPv6/IPv4) [4/6/s] (Enter = 4): "); set -- remote "$RT_" "${RF_:-4}" ;;
        3) set -- ipv6 ;;
        4) set -- ipv6 "$(ask 'IPv6 address: ')" ;;
        5) set -- --new-ip ;;
        6) set -- --check ;;
        7) set -- --remove ;;
        8) set -- warp6 ;;
        9) set -- --test ;;
        *) say "nothing was changed."; exit 1 ;;
    esac
    case "$1" in warp|warp6|remote|ipv6) [ -z "$DIRECT" ] && DIRECT=$(ask "extra names that always go direct, comma separated (Enter = none): ") ;; esac
fi

if [ "${1:-}" = "--remove" ]; then
    remove_all
    remove_remote
    rm -rf "$UNITDIR/gemini-v6.service.d"
    # WARP itself (package, settings) and the warp-plus test, if present
    command -v warp-cli >/dev/null && wcli disconnect >/dev/null 2>&1
    apt-get purge -y cloudflare-warp >/dev/null 2>&1
    rm -rf /etc/systemd/system/warp-svc.service.d /etc/apt/sources.list.d/cloudflare-client.list /usr/share/keyrings/cloudflare-warp-archive-keyring.gpg
    systemctl disable --now warp-plus >/dev/null 2>&1; rm -rf /etc/systemd/system/warp-plus.service /opt/warp-plus
    rm -f "$KEY" "$KEY.pub"
    systemctl daemon-reload >/dev/null 2>&1
    say "removed completely (proxy, WARP, SSH tunnel): Google goes out exactly like before"
    exit 0
fi

# --test: every route this server has, against Gemini and Google search
verdict() { # "CODE REDIRECT [UNSUPPORTED]" of gemini, of search -> words
    local g="$1" q="$2" a b
    case "$g" in 000*) a="no connection";; *UNSUPPORTED*) a="NOT SUPPORTED";; 200*) a="OK";; 429*|*/sorry/*) a="BLOCKED (unusual traffic)";; 403*) a="BLOCKED (403)";; *) a="code ${g%% *}";; esac
    case "$q" in 000*) b="no connection";; 429*|*/sorry/*) b="BLOCKED (unusual traffic)";; 200*) b="OK";; 403*) b="BLOCKED (403)";; *) b="code ${q%% *}";; esac
    printf '%-26s %-26s' "$a" "$b"
}
cprobe() { # curl version of probe: $1 = curl options, $2 = url
    local f c
    f=$(mktemp); c=$(curl $1 -s -m 20 -A "Mozilla/5.0 (Linux; Android 14) Chrome/131.0 Mobile" -o "$f" -w '%{http_code} %{redirect_url}' "$2")
    [ -z "${c#* }" ] && c="${c% *} -"
    LC_ALL=C grep -a -qi "supported in your country" "$f" && c="$c UNSUPPORTED"
    rm -f "$f"; printf '%s' "$c"
}
if [ "${1:-}" = "--test" ]; then
    GU="https://gemini.google.com/?hl=en"; SU="https://www.google.com/search?q=weather&hl=en"
    say "testing (about a minute)..."
    printf '%-14s %-40s %-26s %-26s\n' "route" "address" "gemini" "google search"
    for fam in 4 6; do
        ip=$(curl -$fam -s -m 8 https://api64.ipify.org)
        if [ -z "$ip" ]; then printf '%-14s %-40s %s\n' "server IPv$fam" "-" "no IPv$fam internet"; continue; fi
        if [ -x "$DIR/gemini-v6" ]; then g=$("$DIR/gemini-v6" probe $fam "$GU"); q=$("$DIR/gemini-v6" probe $fam "$SU")
        else g=$(cprobe "-$fam" "$GU"); q=$(cprobe "-$fam" "$SU"); fi
        printf '%-14s %-40s %s\n' "server IPv$fam" "$ip" "$(verdict "$g" "$q")"
    done
    if ss -ltn | grep -q "127.0.0.1:$WARP_PORT "; then
        T=$(curl -4 -s -m 10 -x socks5://127.0.0.1:$WARP_PORT https://www.cloudflare.com/cdn-cgi/trace | grep -E '^(colo|loc)=' | cut -d= -f2 | tr '\n' '/' | sed 's#/$##')
        ip=$(curl -4 -s -m 10 -x socks5://127.0.0.1:$WARP_PORT https://api.ipify.org)
        printf '%-14s %-40s %s\n' "WARP IPv4" "${ip:-?} ($T)" "$(verdict "$(cprobe "-4 -x socks5://127.0.0.1:$WARP_PORT" "$GU")" "$(cprobe "-4 -x socks5://127.0.0.1:$WARP_PORT" "$SU")")"
        ip=$(curl -s -m 10 -x socks5h://127.0.0.1:$WARP_PORT https://api6.ipify.org)
        if [ -n "$ip" ]; then
            printf '%-14s %-40s %s\n' "WARP IPv6" "$ip" "$(verdict "$(cprobe "-x socks5h://127.0.0.1:$WARP_PORT" "$GU")" "$(cprobe "-x socks5h://127.0.0.1:$WARP_PORT" "$SU")")"
        else printf '%-14s %-40s %s\n' "WARP IPv6" "-" "WARP gives no IPv6 here"; fi
    else
        printf '%-14s %-40s %s\n' "WARP" "-" "WARP is not running on this server (option 1 or 8 installs it)"
    fi
    if [ -f "$DIR/remote" ] && ss -ltn | grep -q "127.0.0.1:$REMOTE_PORT "; then
        ip=$(curl -4 -s -m 10 -x socks5://127.0.0.1:$REMOTE_PORT https://api.ipify.org)
        printf '%-14s %-40s %s\n' "remote WARP" "${ip:-?} ($(cat "$DIR/remote"))" "$(verdict "$(cprobe "-4 -x socks5://127.0.0.1:$REMOTE_PORT" "$GU")" "$(cprobe "-4 -x socks5://127.0.0.1:$REMOTE_PORT" "$SU")")"
    fi
    say "OK on both = Gemini works through that route. 'NOT SUPPORTED' = Google puts that address in a country without Gemini."
    exit 0
fi

# a fresh WARP address, now. With "remote", the WARP of the other server is the one that changes.
if [ "${1:-}" = "--new-ip" ]; then
    [ "$(id -u)" = 0 ] || { say "run as root"; exit 1; }
    [ -f "$DIR/remote-self" ] && { say "this server uses the other server's own internet, not WARP: there is no WARP address to change"; exit 1; }
    if [ -f "$DIR/remote" ]; then
        t=$(cat "$DIR/remote"); rt="$t"; rp=22
        case "$t" in *@*:*) rp="${t##*:}"; rt="${t%:*}";; esac
        say "getting a new WARP address on $rt ..."
        f6=""; [ -f "$DIR/warp6" ] && f6=" 6"
        ssh -i "$KEY" -p "$rp" -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 "$rt" "bash -c 'bash <(curl -Ls $SELF_URL) --new-ip$f6'"
        exit $?
    fi
    command -v warp-cli >/dev/null || { say "WARP is not installed on this server"; exit 1; }
    # which WARP address is in use: IPv6 (option 8) or IPv4 (option 1)
    if [ -f "$DIR/warp6" ] || [ "${2:-}" = 6 ]; then F=6; IPQ="-x socks5h://127.0.0.1:$WARP_PORT https://api6.ipify.org"; FAM=IPv6
    else F=4; IPQ="-4 -x socks5://127.0.0.1:$WARP_PORT https://api.ipify.org"; FAM=IPv4; fi
    old=$(curl -s -m 10 $IPQ)
    for try in 1 2 3 4 5; do
        wcli disconnect >/dev/null 2>&1; wcli registration delete >/dev/null 2>&1; sleep 2
        wcli registration new >/dev/null 2>&1 || wcli register >/dev/null 2>&1
        wcli mode proxy >/dev/null 2>&1 || wcli set-mode proxy >/dev/null 2>&1
        wcli proxy port $WARP_PORT >/dev/null 2>&1 || wcli set-proxy-port $WARP_PORT >/dev/null 2>&1
        wcli connect >/dev/null 2>&1; sleep 8
        ip=$(curl -s -m 10 $IPQ)
        if [ -n "$ip" ] && [ "$ip" = "$old" ] && [ $try -lt 5 ]; then say "try $try: WARP gave the same $FAM address again, trying again..."; continue; fi
        if [ -n "$ip" ] && warp_good $WARP_PORT $F; then
            say "new WARP $FAM address: $ip (was ${old:-?}) - Google accepts it"
            exit 0
        fi
        if [ -z "$ip" ]; then say "try $try: WARP got no $FAM address this time, trying again..."
        else say "try $try: Google does not accept $ip, trying another..."; fi
    done
    say "no better WARP $FAM address after 5 tries; WARP now: ${ip:-?} (was ${old:-?})"
    exit 1
fi

# used by "remote" on the other server: start WARP there and nothing else
if [ "${1:-}" = "--warp-only" ]; then
    [ "$(id -u)" = 0 ] || { say "run as root"; exit 1; }
    setup_warp || { say "could not start Cloudflare WARP"; exit 1; }
    mkdir -p /etc/systemd/system/warp-svc.service.d
    printf '[Service]\nLimitNOFILE=1048576\n' > /etc/systemd/system/warp-svc.service.d/gv6-limits.conf
    systemctl daemon-reload; systemctl restart warp-svc; sleep 4; wcli connect >/dev/null 2>&1; sleep 4
    socks_ok $WARP_PORT || { say "WARP does not reach Gemini"; exit 1; }
    say "WARP ready: $(curl -4 -s -m 15 -x socks5://127.0.0.1:$WARP_PORT https://api.ipify.org)"
    exit 0
fi

if [ "${1:-}" = "--check" ]; then
    systemctl is-active gemini-v6.service | sed 's/^/proxy: /'
    nft list table ip gv6 >/dev/null 2>&1 && say "nft rules: present" || say "nft rules: absent"
    if [ -f "$DIR/remote-self" ]; then say "route: $(cat "$DIR/remote") itself, its own internet (tunnel: $(systemctl is-active gv6-remote-warp))"
    elif [ -f "$DIR/remote" ]; then say "route: WARP of $(cat "$DIR/remote")$([ -f "$DIR/warp6" ] && echo ', over its IPv6') (tunnel: $(systemctl is-active gv6-remote-warp))"
    elif [ -f "$DIR/warp" ]; then say "route: Cloudflare WARP of this server (checked daily; last: $(journalctl -u gemini-v6-warpcheck -n 1 -o cat --no-pager 2>/dev/null))"
    else say "route: IPv6 $(cat "$DIR/src" 2>/dev/null || echo 'of the server')"; fi
    [ -f "$DIR/direct" ] && say "always direct: $(cat "$DIR/direct")"
    say "gemini connections handled (last hour): $(journalctl -u gemini-v6 --since '-1h' --no-pager 2>/dev/null | grep -c -E ' via (v6|warp)')"
    say "failures (last hour):                    $(journalctl -u gemini-v6 --since '-1h' --no-pager 2>/dev/null | grep -c -E '(ipv6|warp) failed')"
    say "from the server itself:  v4=$(curl -4 -s -m 8 -o /dev/null -w '%{http_code}' https://gemini.google.com/app)  v6=$(curl -6 -s -m 8 -o /dev/null -w '%{http_code}' https://gemini.google.com/app)"
    exit 0
fi

[ "${GV6_TEST:-}" = 1 ] || [ "$(id -u)" = 0 ] || { say "run as root"; exit 1; }
command -v nft >/dev/null || { say "nft is missing"; exit 1; }
command -v python3 >/dev/null || { say "python3 is missing"; exit 1; }

# ---- which route: menu, or arguments ----
MODE=""; SRC="${GV6_SRC:-}"; TARGET=""; REMOTE_V6=""; REMOTE_KIND=warp
case "${1:-}" in
    warp|WARP) MODE=warp ;;
    warp6|WARP6) MODE=warp6 ;;
    remote) MODE=remote; TARGET="${2:-}"; REMOTE_KIND=warp; [ "${3:-}" = 6 ] && REMOTE_V6=1; case "${3:-}" in s|S|self) REMOTE_KIND=self;; esac ;;
    ipv6) MODE=ipv6; SRC="${2:-$SRC}" ;;
    *:*) MODE=ipv6; SRC="$1" ;;          # an IPv6 address on its own (older usage)
    "") MODE=ipv6 ;;
    *) say "unknown option: $1"; exit 1 ;;
esac
DIRECT=$(printf %s "$DIRECT" | tr -d ' \r\n')
# IPv6 route: YouTube treats a server's own IPv6 as a bot ("this action is not allowed" on search), and the YouTube
# app shares its API host with YouTube Music, so the YouTube API stays on the server's IPv4 in this mode
[ "$MODE" = ipv6 ] && DIRECT="${DIRECT:+$DIRECT,}youtubei.googleapis.com,youtube.googleapis.com"
SRC=$(printf %s "$SRC" | tr -d ' \r\n' | sed 's#/[0-9]*$##')
ADDED=""; IFACE=""; WARP=""; SRCOPT=""; SOCKS_ADDR=""
WARP_V6=""
if [ "$MODE" = warp ] || [ "$MODE" = warp6 ]; then
    WARP=1; SRC=""; SOCKS_ADDR="127.0.0.1:$WARP_PORT"
    setup_warp || { say "could not start Cloudflare WARP. Nothing was changed."; exit 1; }
    if [ "$MODE" = warp6 ]; then
        WARP_V6=1
        W6=$(curl -s -m 15 -x socks5h://127.0.0.1:$WARP_PORT https://api6.ipify.org)
        [ -n "$W6" ] || { say "WARP gives no IPv6 on this server. Use option 1. Nothing was changed."; exit 1; }
        say "WARP IPv6: $W6"
    else
        socks_ok $WARP_PORT || { say "WARP does not reach Gemini. Nothing was changed."; exit 1; }
    fi
elif [ "$MODE" = remote ]; then
    SRC=""; TARGET=$(printf %s "$TARGET" | tr -d ' \r\n')
    [[ "$TARGET" == *@* ]] || { say "give the other server as root@IP (or root@IP:port). Nothing was changed."; exit 1; }
    SOCKS_ADDR="127.0.0.1:$REMOTE_PORT"
    setup_remote "$TARGET" "$REMOTE_KIND" || { say "could not reach $TARGET. Nothing was changed."; [ -f "$DIR/remote" ] || remove_remote; exit 1; }
    if [ "$REMOTE_KIND" = self ]; then
        # names go to the other server, which connects the way it would itself (its IPv6 first)
        WARP_V6=1
        RIP=$(curl -s -m 15 -x socks5h://127.0.0.1:$REMOTE_PORT https://api64.ipify.org)
        [ -n "$RIP" ] || { say "the tunnel to $TARGET does not work (is TCP forwarding allowed in its sshd?). Nothing was changed."; [ -f "$DIR/remote" ] || remove_remote; exit 1; }
        say "Google traffic leaves from $TARGET as: $RIP"
    elif [ -n "$REMOTE_V6" ]; then
        WARP_V6=1
        W6=$(curl -s -m 15 -x socks5h://127.0.0.1:$REMOTE_PORT https://api6.ipify.org)
        [ -n "$W6" ] || { say "WARP of $TARGET gives no IPv6. Use IPv4 (4). Nothing was changed."; [ -f "$DIR/remote" ] || remove_remote; exit 1; }
        say "WARP IPv6 of $TARGET: $W6"
    else
        socks_ok $REMOTE_PORT || { say "WARP of $TARGET does not reach Gemini. Nothing was changed."; [ -f "$DIR/remote" ] || remove_remote; exit 1; }
    fi
elif [ -n "$SRC" ]; then
    [[ "$SRC" =~ ^[0-9a-fA-F:]+$ && "$SRC" == *:* ]] || { say "that is not an IPv6 address. Nothing was changed."; exit 1; }
    IFACE=$(ip -6 route get 2606:4700:4700::1111 2>/dev/null | grep -o 'dev [^ ]*' | head -1 | cut -d" " -f2)
    [ -n "$IFACE" ] || { say "no IPv6 route on this server. Nothing was changed."; exit 1; }
    PREV=""; [ -f "$DIR/added" ] && [ "$(cat "$DIR/src" 2>/dev/null)" = "$SRC" ] && PREV="$(cat "$DIR/added")"
    if ! ip -6 -o addr show | grep -qi "inet6 $SRC/"; then
        ip -6 addr add "$SRC/128" dev "$IFACE" 2>/dev/null || { say "could not add $SRC to $IFACE. Nothing was changed."; exit 1; }
        ADDED="$IFACE"; sleep 2
    fi
    [ -z "$ADDED" ] && ADDED="$PREV"   # we added it on an earlier run: keep it re-added at boot
    SRCOPT="--interface $SRC"
fi
# the whole idea only works if IPv6 really reaches Gemini (from that address)
if [ "$MODE" = ipv6 ]; then
# an earlier WARP install on this server blocks IPv6 to Google (table ip6 gv6): lift it for the test
HAD6=""; nft list table ip6 gv6 >/dev/null 2>&1 && { HAD6=1; nft delete table ip6 gv6; }
V6=$(curl -6 $SRCOPT -s -m 10 -o /dev/null -w '%{http_code}' https://gemini.google.com/app)
case "$V6" in 200|302|301) ;; *)
    [ -n "$HAD6" ] && [ -f "$DIR/rules.nft" ] && nft -f "$DIR/rules.nft" 2>/dev/null
    [ -n "$ADDED" ] && ip -6 addr del "$SRC/128" dev "$ADDED" >/dev/null 2>&1
    if [ "$V6" = 000 ]; then
        say "this server has no working IPv6 internet (no IPv6 connection to Google at all)."
        ip -6 route show default 2>/dev/null | grep -q . || say "there is no IPv6 default route: the provider's IPv6 gateway is not set up on this server."
        say "use option 1 (WARP) instead. Nothing was changed."; exit 1
    fi
    say "IPv6 ${SRC:-of this server} does not reach Gemini (code: $V6). Nothing was changed."; exit 1;; esac
fi

if ! command -v go >/dev/null; then
    say "installing the Go compiler (one time)..."
    apt-get install -y golang-go >/dev/null 2>&1 || { say "could not install golang-go. Nothing was changed."; exit 1; }
fi

remove_all
mkdir -p "$DIR"
# the proxy port: 8443 unless something else (a panel, an xray inbound) already listens there; GV6_PORT forces one
if [ -n "${GV6_PORT:-}" ]; then PORT="$GV6_PORT"; else
    for p in 8443 18443 28443 38443 48443 58443; do
        ss -ltnH "( sport = :$p )" 2>/dev/null | grep -q . || { PORT=$p; break; }
    done
fi
if ss -ltnH "( sport = :$PORT )" 2>/dev/null | grep -q .; then say "port $PORT is busy; set GV6_PORT to a free port. Nothing was changed."; remove_all; exit 1; fi
[ -n "$SRC" ] && echo "$SRC" > "$DIR/src"
[ -n "$ADDED" ] && echo "$ADDED" > "$DIR/added"
[ -n "$WARP" ] && echo 1 > "$DIR/warp"
[ -n "$WARP_V6" ] && echo 1 > "$DIR/warp6"
[ "$MODE" = remote ] && echo "$TARGET" > "$DIR/remote"
[ "$REMOTE_KIND" = self ] && [ "$MODE" = remote ] && echo 1 > "$DIR/remote-self"
[ -n "$DIRECT" ] && echo "$DIRECT" > "$DIR/direct"
# switching away from "remote": the tunnel goes
[ "$MODE" = remote ] || remove_remote

cat > "$DIR/go.mod" <<'GOMODEOF'
module gv6

go 1.22
GOMODEOF

cat > "$DIR/main.go" <<'GOEOF'
// gemini-v6: a tiny transparent TLS proxy. Connections that nft REDIRECTed here are looked at by their SNI:
// Gemini host names are dialed over IPv6, everything else is relayed untouched to the original IPv4
// destination. Nothing is decrypted. If IPv6 fails, Gemini falls back to the original IPv4 destination.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
)

// srcV6: the IPv6 address Google-bound connections leave from (empty = the server's default)
var srcV6 = net.ParseIP(os.Getenv("GV6_SRC"))

// socksAddr: when set (Cloudflare WARP in proxy mode, e.g. 127.0.0.1:40000), Google names go out through
// this SOCKS5 proxy instead of IPv6. Used when Google blocks both the IPv4 and the IPv6 of the server.
var socksAddr = os.Getenv("GV6_SOCKS")

// warpV6: WARP leaves over its IPv6 (names are handed to WARP) instead of IPv4
var warpV6 = os.Getenv("GV6_WARP_V6") == "1"

// every connection the proxy itself opens carries this mark, so the nft rules for traffic that starts on this
// server (v2ray, SSH users) never redirect the proxy's own connections back into the proxy
func markSocket(network, address string, c syscall.RawConn) error {
	var serr error
	if err := c.Control(func(fd uintptr) {
		serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, 0x6767)
	}); err != nil {
		return err
	}
	return serr
}

// Gemini's page and chat talk to many hosts under google.com / googleapis.com (push, attestation, account,
// logging); when some of them leave from a blocked address Gemini shows "offline" or "something went wrong", so
// the whole of these names goes through IPv6/WARP. Heavy or test traffic that never needs it stays direct (below).
var domains = []string{
	"gemini.google.com", "bard.google.com", "aistudio.google.com", "generativelanguage.googleapis.com", "ai.google.dev",
	"flow.google.com", "labs.google", "aisandbox-pa.googleapis.com",
	"music.youtube.com", "youtubei.googleapis.com",
	"spotify.com", "spotifycdn.com",
	"google.com", "googleapis.com", "googleusercontent.com", "gstatic.com"}

// Names that always go direct: none by default. Browsers reuse one HTTPS connection for every Google name its
// certificate covers (connection coalescing): a direct connection to e.g. www.gstatic.com was reused for
// gemini.google.com, so Gemini left from the server's own (blocked) address and showed "not supported in your
// country" although every gemini.google.com connection went through WARP. GV6_DIRECT adds names per server.
var direct = []string{}

func under(host string, list []string) bool {
	for _, d := range list {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

func matches(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	return !under(host, direct) && under(host, domains)
}

// sniOf returns the server_name of a TLS ClientHello record (header included), or "".
func sniOf(rec []byte) string {
	if len(rec) < 9 || rec[0] != 22 || rec[5] != 1 {
		return ""
	}
	p := 9 + 2 + 32 // record hdr(5) + handshake hdr(4) + version(2) + random(32)
	if len(rec) < p+1 {
		return ""
	}
	p += 1 + int(rec[p]) // session id
	if len(rec) < p+2 {
		return ""
	}
	p += 2 + (int(rec[p])<<8 | int(rec[p+1])) // cipher suites
	if len(rec) < p+1 {
		return ""
	}
	p += 1 + int(rec[p]) // compression
	if len(rec) < p+2 {
		return ""
	}
	end := p + 2 + (int(rec[p])<<8 | int(rec[p+1]))
	p += 2
	if end > len(rec) {
		end = len(rec)
	}
	for p+4 <= end {
		typ := int(rec[p])<<8 | int(rec[p+1])
		l := int(rec[p+2])<<8 | int(rec[p+3])
		p += 4
		if p+l > end {
			return ""
		}
		if typ == 0 && l >= 5 { // server_name: list len(2) type(1) name len(2) name
			q := p + 2
			if rec[q] == 0 {
				n := int(rec[q+1])<<8 | int(rec[q+2])
				if q+3+n <= p+l {
					return string(rec[q+3 : q+3+n])
				}
			}
			return ""
		}
		p += l
	}
	return ""
}

func origDst(c *net.TCPConn) (string, error) {
	rc, err := c.SyscallConn()
	if err != nil {
		return "", err
	}
	var addr string
	var serr error
	if err := rc.Control(func(fd uintptr) {
		m, e := syscall.GetsockoptIPv6Mreq(int(fd), syscall.IPPROTO_IP, 80) // SO_ORIGINAL_DST
		if e != nil {
			serr = e
			return
		}
		b := m.Multiaddr
		addr = fmt.Sprintf("%d.%d.%d.%d:%d", b[4], b[5], b[6], b[7], int(b[2])<<8|int(b[3]))
	}); err != nil {
		return "", err
	}
	return addr, serr
}

func dial6(host string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	var last error = errors.New("no AAAA record")
	for _, ip := range ips {
		if ip.IP.To4() != nil {
			continue
		}
		d := net.Dialer{Timeout: 5 * time.Second, Control: markSocket}
		if srcV6 != nil {
			d.LocalAddr = &net.TCPAddr{IP: srcV6}
		}
		c, e := d.Dial("tcp6", net.JoinHostPort(ip.IP.String(), "443"))
		if e == nil {
			return c, nil
		}
		last = e
	}
	return nil, last
}

// dialWarp4 reaches host over WARP's IPv4: first the address the client was going to, then the host's other IPv4
// addresses; every address gets a second try, since WARP now and then drops a single connect.
func dialWarp4(host, dst string) (net.Conn, error) {
	first, _, _ := net.SplitHostPort(dst)
	cands := []string{first}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	if ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", host); err == nil {
		for _, ip := range ips {
			if s := ip.String(); s != first && len(cands) < 4 {
				cands = append(cands, s)
			}
		}
	}
	cancel()
	var last error = errors.New("no IPv4 address")
	for _, ip := range cands {
		for try := 0; try < 2; try++ {
			c, err := dialSocks(ip)
			if err == nil {
				rememberFront(host, ip)
				return c, nil
			}
			last = fmt.Errorf("%s: %v", ip, err)
		}
	}
	// Google's front ends answer every Google name on every address, and WARP cannot reach some address blocks at
	// all: try front-end addresses that already worked through WARP.
	if isGoogleFront(host) {
		for _, ip := range goodFronts() {
			if c, err := dialSocks(ip); err == nil {
				return c, nil
			}
		}
	}
	return nil, last
}

var (
	frontMu sync.Mutex
	fronts  []string // IPv4 front-end addresses that worked through WARP, newest first
)

func isGoogleFront(host string) bool {
	return under(strings.ToLower(host), []string{"google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "youtube.com", "labs.google", "ai.google.dev"})
}

func rememberFront(host, ip string) {
	if !isGoogleFront(host) {
		return
	}
	frontMu.Lock()
	defer frontMu.Unlock()
	for _, f := range fronts {
		if f == ip {
			return
		}
	}
	fronts = append([]string{ip}, fronts...)
	if len(fronts) > 8 {
		fronts = fronts[:8]
	}
}

func goodFronts() []string {
	frontMu.Lock()
	defer frontMu.Unlock()
	n := len(fronts)
	if n > 3 {
		n = 3
	}
	return append([]string{}, fronts[:n]...)
}

// dialSocks opens host:443 through the SOCKS5 proxy at socksAddr. An IPv4 address is passed as such, so WARP
// leaves over IPv4: when given a name, WARP resolves it itself and usually leaves over IPv6, and Google places many
// WARP IPv6 addresses in countries where Gemini is "not supported".
func dialSocks(host string) (net.Conn, error) {
	if len(host) > 255 {
		return nil, errors.New("name too long")
	}
	d := net.Dialer{Timeout: 5 * time.Second, Control: markSocket}
	c, err := d.Dial("tcp", socksAddr)
	if err != nil {
		return nil, err
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	fail := func(e error) (net.Conn, error) { c.Close(); return nil, e }
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		return fail(err)
	}
	b := make([]byte, 4)
	if _, err := io.ReadFull(c, b[:2]); err != nil {
		return fail(err)
	}
	if b[0] != 5 || b[1] != 0 {
		return fail(errors.New("socks: no-auth refused"))
	}
	var req []byte
	if ip := net.ParseIP(host).To4(); ip != nil {
		req = append([]byte{5, 1, 0, 1}, ip...)
	} else {
		req = append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
	}
	req = append(req, 1, 187) // port 443
	if _, err := c.Write(req); err != nil {
		return fail(err)
	}
	if _, err := io.ReadFull(c, b); err != nil {
		return fail(err)
	}
	if b[1] != 0 {
		return fail(fmt.Errorf("socks: connect failed (code %d)", b[1]))
	}
	skip := 0
	switch b[3] {
	case 1:
		skip = 4 + 2
	case 4:
		skip = 16 + 2
	case 3:
		l := make([]byte, 1)
		if _, err := io.ReadFull(c, l); err != nil {
			return fail(err)
		}
		skip = int(l[0]) + 2
	default:
		return fail(errors.New("socks: bad reply"))
	}
	if _, err := io.ReadFull(c, make([]byte, skip)); err != nil {
		return fail(err)
	}
	c.SetDeadline(time.Time{})
	return c, nil
}

// pipe relays both ways. Once one side has finished, the other gets at most 30s more, so half-closed or dead
// connections never pile up (with thousands of users they would exhaust the open-file limit).
func pipe(a, b *net.TCPConn) {
	done := make(chan struct{}, 2)
	go func() { io.Copy(a, b); a.CloseWrite(); done <- struct{}{} }()
	go func() { io.Copy(b, a); b.CloseWrite(); done <- struct{}{} }()
	<-done
	t := time.Now().Add(30 * time.Second)
	a.SetDeadline(t)
	b.SetDeadline(t)
	<-done
}

func handle(c *net.TCPConn) {
	defer c.Close()
	dst, err := origDst(c)
	if err != nil {
		return
	}
	c.SetReadDeadline(time.Now().Add(8 * time.Second))
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return
	}
	n := int(hdr[3])<<8 | int(hdr[4])
	if hdr[0] != 22 || n < 4 || n > 16384 {
		n = 0
	}
	rec := append([]byte{}, hdr...)
	if n > 0 {
		body := make([]byte, n)
		if _, err := io.ReadFull(c, body); err != nil {
			return
		}
		rec = append(rec, body...)
	}
	c.SetReadDeadline(time.Time{})
	host := sniOf(rec)

	var up net.Conn
	via := "v4"
	if host != "" && matches(host) {
		if socksAddr != "" && warpV6 {
			// WARP IPv6 route: give WARP the name, it leaves over its IPv6; IPv4 only if that fails
			if u, e := dialSocks(host); e == nil {
				up, via = u, "warp"
			} else if u, e2 := dialWarp4(host, dst); e2 == nil {
				up, via = u, "warp(v4)"
				log.Printf("gemini %s: warp ipv6 failed (%v)", host, e)
			} else {
				log.Printf("gemini %s: warp failed (%v; %v), using the original destination", host, e, e2)
			}
		} else if socksAddr != "" {
			// first over IPv4 (the address the client itself was going to); if WARP cannot reach that, let WARP
			// resolve the name and pick the route itself; only if both fail, the original destination
			if u, e := dialWarp4(host, dst); e == nil {
				up, via = u, "warp"
			} else if u, e2 := dialSocks(host); e2 == nil {
				up, via = u, "warp(name)"
				log.Printf("gemini %s: warp ipv4 failed (%v)", host, e)
			} else {
				log.Printf("gemini %s: warp failed (%v; %v), using the original destination", host, e, e2)
			}
		} else if u, e := dial6(host); e == nil {
			up, via = u, "v6"
		} else {
			log.Printf("gemini %s: ipv6 failed (%v), using the original destination", host, e)
		}
	}
	if up == nil {
		u, e := (&net.Dialer{Timeout: 8 * time.Second, Control: markSocket}).Dial("tcp", dst)
		if e != nil {
			return
		}
		up = u
	}
	defer up.Close()
	if host != "" && matches(host) {
		log.Printf("gemini %s via %s", host, via)
	}
	if _, err := up.Write(rec); err != nil {
		return
	}
	ut, ok := up.(*net.TCPConn)
	if !ok {
		return
	}
	c.SetKeepAlive(true)
	ut.SetKeepAlive(true)
	pipe(c, ut)
}

// old Go releases (Ubuntu 22.04 ships 1.18) keep the soft open-file limit at 1024; take the hard limit
func raiseFileLimit() {
	var r syscall.Rlimit
	if syscall.Getrlimit(syscall.RLIMIT_NOFILE, &r) == nil && r.Cur < r.Max {
		r.Cur = r.Max
		syscall.Setrlimit(syscall.RLIMIT_NOFILE, &r)
	}
}

// probe: "gemini-v6 probe 4|6 URL" fetches URL straight from this server over IPv4 or IPv6, past the proxy's own
// redirect rules (its sockets carry the proxy mark), and prints "CODE REDIRECT-TARGET [UNSUPPORTED]".
func probe(fam, url string) {
	d := &net.Dialer{Timeout: 10 * time.Second, Control: markSocket}
	tr := &http.Transport{DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
		return d.DialContext(ctx, "tcp"+fam, addr)
	}, TLSHandshakeTimeout: 10 * time.Second}
	cl := &http.Client{Transport: tr, Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/131.0 Mobile Safari/537.36")
	resp, err := cl.Do(req)
	if err != nil {
		fmt.Println("000 -")
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	loc := resp.Header.Get("Location")
	if loc == "" {
		loc = "-"
	}
	flag := ""
	if strings.Contains(strings.ToLower(string(body)), "supported in your country") {
		flag = " UNSUPPORTED"
	}
	fmt.Printf("%d %s%s\n", resp.StatusCode, loc, flag)
}

func main() {
	if len(os.Args) == 4 && os.Args[1] == "probe" {
		probe(os.Args[2], os.Args[3])
		return
	}
	addr := os.Getenv("GV6_LISTEN")
	if addr == "" {
		addr = "0.0.0.0:8443"
	}
	if v := os.Getenv("GV6_DOMAINS"); v != "" {
		domains = strings.Split(v, ",")
	}
	// extra names that always go direct on this server (e.g. the ping-test host of a VPN app)
	if v := os.Getenv("GV6_DIRECT"); v != "" {
		direct = append(direct, strings.Split(v, ",")...)
	}
	raiseFileLimit()
	l, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("gemini-v6 listening on %s for %v", addr, domains)
	for {
		c, err := l.Accept()
		if err != nil {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go handle(c.(*net.TCPConn))
	}
}
GOEOF

( cd "$DIR" && go build -o gemini-v6 . ) || { say "build failed. Removing; nothing was changed."; remove_all; exit 1; }

# Google's own IPv4 ranges (official list); a short built-in fallback keeps the script working offline
# Google's own address ranges (goog.json, Google Cloud included). Non-TLS or other connections there are relayed
# untouched to their original destination.
cat > "$DIR/ranges.py" <<'PYEOF'
import ipaddress, json, sys, urllib.request
fam = sys.argv[1]
key = "ipv4Prefix" if fam == "4" else "ipv6Prefix"
def get(name):
    with urllib.request.urlopen("https://www.gstatic.com/ipranges/" + name, timeout=20) as r:
        return [ipaddress.ip_network(p[key]) for p in json.load(r)["prefixes"] if key in p]
try:
    goog = get("goog.json")
except Exception:
    sys.exit(0)
# Google Cloud customer ranges are NOT left out: Spotify and other region-locked services run on Google Cloud.
cloud = []
out = []
for n in goog:
    parts = [n]
    for c in cloud:
        nxt = []
        for x in parts:
            if c.subnet_of(x) and c != x:
                nxt.extend(x.address_exclude(c))
            elif x.subnet_of(c):
                pass
            else:
                nxt.append(x)
        parts = nxt
    out.extend(parts)
print(", ".join(str(n) for n in ipaddress.collapse_addresses(out)))
PYEOF
RANGES=$(python3 "$DIR/ranges.py" 4 2>/dev/null)
[ -n "$RANGES" ] || RANGES="142.250.0.0/15, 172.217.0.0/16, 216.58.192.0/19, 74.125.0.0/16, 173.194.0.0/16, 209.85.128.0/17, 64.233.160.0/19"
RANGES6=$(python3 "$DIR/ranges.py" 6 2>/dev/null)
[ -n "$RANGES6" ] || RANGES6="2001:4860::/32, 2404:6800::/32, 2607:f8b0::/32, 2800:3f0::/32, 2a00:1450::/32, 2c0f:fb50::/32"

IFS_LIST='"vl*" "ppp*" "vc*" "tun*" "wg*"'
{
    echo "table ip gv6"
    echo "delete table ip gv6"
    echo "table ip gv6 {"
    echo "    set g { type ipv4_addr; flags interval; elements = { $RANGES } }"
    # x: addresses of non-Google names (Spotify), filled from DNS by the refresh job; entries expire by themselves
    echo "    set x { type ipv4_addr; flags timeout; timeout 2d; }"
    echo "    chain pre { type nat hook prerouting priority dstnat; policy accept;"
    for i in $IFS_LIST; do echo "        iifname $i ip daddr @g tcp dport 443 redirect to :$PORT"; done
    for i in $IFS_LIST; do echo "        iifname $i ip daddr @x tcp dport 443 redirect to :$PORT"; done
    echo "    }"
    # traffic that starts ON this server (v2ray/xray outbounds, SSH users): same steering, except the proxy's own marked sockets
    echo "    chain out { type nat hook output priority -100; policy accept;"
    echo "        meta mark != 0x6767 ip daddr @g tcp dport 443 redirect to :$PORT"
    echo "        meta mark != 0x6767 ip daddr @x tcp dport 443 redirect to :$PORT"
    echo "    }"
    echo "    chain quicout { type filter hook output priority filter; policy accept;"
    echo "        ip daddr @g udp dport 443 reject"
    echo "    }"
    echo "    chain quic { type filter hook forward priority filter; policy accept;"
    for i in $IFS_LIST; do echo "        iifname $i ip daddr @g udp dport 443 reject"; done
    echo "    }"
    echo "    chain in { type filter hook input priority filter; policy accept;"
    echo "        tcp dport $PORT iifname != \"lo\" iifname != \"vl*\" iifname != \"ppp*\" iifname != \"vc*\" iifname != \"tun*\" iifname != \"wg*\" drop"
    echo "    }"
    echo "}"
    # WARP mode: the IPv6 of this server is blocked by Google too, and the proxy only sees IPv4. Connections that would go
    # to Google over IPv6 directly (SSH tunnels and xray resolve names themselves and may pick IPv6) are refused, so they
    # retry over IPv4, which the proxy sends through WARP.
    if [ -n "$SOCKS_ADDR" ]; then
        echo "table ip6 gv6"
        echo "delete table ip6 gv6"
        echo "table ip6 gv6 {"
        echo "    set g6 { type ipv6_addr; flags interval; elements = { $RANGES6 } }"
        echo "    chain out { type filter hook output priority filter; policy accept;"
        echo "        meta mark != 0x6767 ip6 daddr @g6 tcp dport 443 reject with tcp reset"
        echo "        ip6 daddr @g6 udp dport 443 reject"
        echo "    }"
        echo "    chain fwd6 { type filter hook forward priority filter; policy accept;"
        echo "        meta mark != 0x6767 ip6 daddr @g6 tcp dport 443 reject with tcp reset"
        echo "        ip6 daddr @g6 udp dport 443 reject"
        echo "    }"
        echo "}"
    fi
} > "$DIR/rules.nft"

cat > "$DIR/refresh.sh" <<'RFEOF'
#!/bin/bash
# resolve the Spotify names a few times (DNS answers rotate) and put their IPv4s into the redirect set
NAMES="open.spotify.com apresolve.spotify.com api.spotify.com spclient.wg.spotify.com login5.spotify.com dealer.spotify.com guc3-spclient.spotify.com gew1-spclient.spotify.com gue1-spclient.spotify.com"
for round in 1 2 3; do
    for n in $NAMES; do
        for ip in $(getent ahostsv4 "$n" 2>/dev/null | awk '{print $1}' | sort -u); do
            nft add element ip gv6 x "{ $ip }" 2>/dev/null
        done
    done
    sleep 2
done
exit 0
RFEOF
chmod 755 "$DIR/refresh.sh"

nft -c -f "$DIR/rules.nft" || { say "the nft rules did not validate. Everything was removed; Google goes out directly as before."; remove_all; exit 1; }

cat > "$UNITDIR/gemini-v6.service" <<EOF
[Unit]
Description=Gemini over IPv6 (transparent TLS proxy)
After=network-online.target${WARP:+ warp-svc.service}${TARGET:+ gv6-remote-warp.service}
${WARP:+Wants=warp-svc.service
}${TARGET:+Wants=gv6-remote-warp.service
}
[Service]
${ADDED:+ExecStartPre=-/sbin/ip -6 addr add $SRC/128 dev $ADDED
}ExecStart=$DIR/gemini-v6
# rules exist only while the proxy runs: a dead proxy never swallows Google traffic
ExecStartPost=/bin/sh -c 'sleep 1; nft -f $DIR/rules.nft; $DIR/refresh.sh'
ExecStopPost=/bin/sh -c 'nft delete table ip gv6 2>/dev/null; nft delete table ip6 gv6 2>/dev/null; true'
Restart=always
LimitNOFILE=1048576
RestartSec=1
Environment=GV6_LISTEN=0.0.0.0:$PORT
Environment=GV6_SRC=$SRC
Environment=GV6_SOCKS=$SOCKS_ADDR
Environment=GV6_WARP_V6=$WARP_V6
Environment=GV6_DIRECT=$DIRECT

[Install]
WantedBy=multi-user.target
EOF

cat > "$UNITDIR/gemini-v6-refresh.service" <<EOF
[Unit]
Description=refresh the Spotify address set of gemini-v6

[Service]
Type=oneshot
ExecStart=$DIR/refresh.sh
EOF
cat > "$UNITDIR/gemini-v6-refresh.timer" <<EOF
[Unit]
Description=refresh the Spotify address set every 5 minutes

[Timer]
OnBootSec=1min
OnUnitActiveSec=5min

[Install]
WantedBy=timers.target
EOF

systemctl daemon-reload
systemctl enable --now gemini-v6.service >/dev/null 2>&1
systemctl enable --now gemini-v6-refresh.timer >/dev/null 2>&1

# WARP mode: once a day check that Google still accepts the WARP address; if not, re-register WARP for a new one
if [ -n "$WARP" ]; then
# many users at once: WARP keeps one socket per relayed connection, so lift its open-file limit too
mkdir -p /etc/systemd/system/warp-svc.service.d
LIM=/etc/systemd/system/warp-svc.service.d/gv6-limits.conf
if [ "$(cat "$LIM" 2>/dev/null)" != "$(printf '[Service]\nLimitNOFILE=1048576')" ]; then
    printf '[Service]\nLimitNOFILE=1048576\n' > "$LIM"
    systemctl daemon-reload; systemctl restart warp-svc; sleep 4; wcli connect >/dev/null 2>&1; sleep 4
fi
if [ -n "$WARP_V6" ]; then CK=""; CX=socks5h; else CK="-4"; CX=socks5; fi
cat > "$DIR/warpcheck.sh" <<WCEOF
#!/bin/bash
w() { warp-cli --accept-tos "\$@"; }
ok() { for t in 1 2 3; do ok1 && return 0; sleep 3; done; return 1; }
ok1() {
    P=\$(curl $CK -sL -m 25 -x $CX://127.0.0.1:$WARP_PORT -A "Mozilla/5.0 (Linux; Android 14) Chrome/131.0 Mobile" -w '\\n%{http_code}' https://gemini.google.com/?hl=en)
    case "\$(printf %s "\$P" | tail -n1)" in 200) ;; *) return 1;; esac
    printf %s "\$P" | LC_ALL=C grep -a -qi "supported in your country" && return 1
    # Google's "unusual traffic" block (/sorry page, HTTP 429) shows on www.google.com before anywhere else
    S=\$(curl $CK -s -m 20 -x $CX://127.0.0.1:$WARP_PORT -A "Mozilla/5.0 (Linux; Android 14) Chrome/131.0 Mobile" -o /dev/null -w '%{http_code} %{redirect_url}' "https://www.google.com/search?q=weather&hl=en")
    case "\$S" in 429*|*/sorry/*) echo "google shows its unusual-traffic page to this WARP address"; return 1;; esac
    return 0
}
ss -ltn | grep -q "127.0.0.1:$WARP_PORT " || { w connect >/dev/null 2>&1; sleep 8; }
if ok; then echo "warp ok: \$(curl -4 -s -m 15 -x socks5://127.0.0.1:$WARP_PORT https://api.ipify.org)"; exit 0; fi
for try in 1 2 3 4 5; do
    echo "google refuses the WARP address, getting a new one (try \$try)"
    w disconnect >/dev/null 2>&1; w registration delete >/dev/null 2>&1; sleep 2
    w registration new >/dev/null 2>&1 || w register >/dev/null 2>&1
    w mode proxy >/dev/null 2>&1 || w set-mode proxy >/dev/null 2>&1
    w proxy port $WARP_PORT >/dev/null 2>&1 || w set-proxy-port $WARP_PORT >/dev/null 2>&1
    w connect >/dev/null 2>&1; sleep 8
    if ok; then echo "warp ok with new address: \$(curl -4 -s -m 15 -x socks5://127.0.0.1:$WARP_PORT https://api.ipify.org)"; exit 0; fi
done
echo "WARP still refused by Google after 5 new addresses"
exit 1
WCEOF
chmod 755 "$DIR/warpcheck.sh"
cat > "$UNITDIR/gemini-v6-warpcheck.service" <<EOF
[Unit]
Description=check once a day that Google accepts the WARP address of gemini-v6
After=warp-svc.service

[Service]
Type=oneshot
ExecStart=$DIR/warpcheck.sh
EOF
cat > "$UNITDIR/gemini-v6-warpcheck.timer" <<EOF
[Unit]
Description=daily WARP address check for gemini-v6

[Timer]
# first check 15 minutes after install/boot, then every day (a missed day is caught up after boot)
OnActiveSec=15min
OnCalendar=*-*-* 04:00:00
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable --now gemini-v6-warpcheck.timer >/dev/null 2>&1
fi
sleep 3

if systemctl is-active --quiet gemini-v6.service && nft list table ip gv6 >/dev/null 2>&1; then
    case "$MODE" in warp) ROUTE="Cloudflare WARP of this server";; warp6) ROUTE="Cloudflare WARP of this server, over its IPv6";; remote) if [ "$REMOTE_KIND" = self ]; then ROUTE="$TARGET itself (its own internet)"; else ROUTE="WARP of $TARGET${REMOTE_V6:+, over its IPv6}"; fi;; *) ROUTE="IPv6 ${SRC:-of the server}";; esac
    say "OK: proxy running on :$PORT, rules active. Google goes out through: $ROUTE"
    say "now try Gemini from a phone connected through this server."
    say "menu / status / remove:  bash <(curl -Ls $SELF_URL)"
else
    say "FAILED to start. Undoing; Google keeps working as before."
    journalctl -u gemini-v6 -n 8 --no-pager 2>/dev/null
    remove_all
    exit 1
fi
