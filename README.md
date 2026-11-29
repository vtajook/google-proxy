# google-proxy

Google blocks many datacenter **IPv4** addresses for Gemini, Flow and some other services, while the same
server's **IPv6** is usually open. This tool sends only Google-bound traffic of your VPN users out over an
IPv6 address of the server. Everything else is left exactly as it is.

Works for traffic that comes in through OpenVPN / L2TP / Cisco (`vl* ppp* vc* tun*`), WireGuard (`wg*`) and
for traffic that starts on the server itself (v2ray/xray outbounds, SSH users).

## Install (run as root, Ubuntu/Debian with nft)

    bash <(curl -Ls https://raw.githubusercontent.com/vtajook/google-proxy/main/install.sh)

It asks for the IPv6 address to use (Enter = the server's own IPv6). You can also pass it:

    bash <(curl -Ls https://raw.githubusercontent.com/vtajook/google-proxy/main/install.sh) 2001:db8::5
    GV6_SRC=2001:db8::5 bash <(curl -Ls .../install.sh)

An address that is not on the NIC yet is added (and re-added after a reboot). Before anything is changed the
script checks that Google answers from that address; if not, nothing is touched.

    ... install.sh --check     status + recent counters
    ... install.sh --remove    undo everything

## How it works

TCP/443 to Google's ranges (and to a small DNS-refreshed set for Spotify) is redirected by nft to a tiny local
proxy (`src/main.go`). It reads the TLS server name (nothing is decrypted). Names under `google.com`,
`googleapis.com`, `googleusercontent.com`, plus Gemini/Flow/YouTube Music/`spotify.com`, are dialed over IPv6 from the chosen
address; every other name goes to its original IPv4 destination. Google QUIC (UDP 443) is rejected so apps fall
back to TCP. If the proxy stops, its nft table is removed with it, so nobody loses Google access.

Limits: this fixes IP-based blocks only. Account-based checks (e.g. Flow's "not available in your country")
depend on the Google account, not on the server.

---

## فارسی

گوگل خیلی از آی‌پی‌های IPv4 دیتاسنتر را برای جمینای و فلو می‌بندد، ولی IPv6 همان سرور معمولاً باز است.
این ابزار فقط ترافیک رو به گوگل کاربران (OpenVPN، L2TP، Cisco، وایرگارد، v2ray، SSH) را از IPv6 سرور خارج
می‌کند و بقیه‌ی ترافیک دست‌نخورده می‌ماند. نصب: دستور بالا را روی سرور بزن، آدرس IPv6 را بپرس‌شده وارد کن
(Enter = IPv6 خود سرور). برگشت با `--remove`.
