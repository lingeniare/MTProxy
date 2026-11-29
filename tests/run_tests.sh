#!/usr/bin/env bash
# Автотесты installer'а: статические проверки + пользовательские сценарии wrapper'ов.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALLER="$ROOT/install_mtproxy.sh"
UNINSTALLER="$ROOT/uninstall_mtproxy.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
PASS=0
FAIL=0

pass() { echo "[PASS] $*"; PASS=$((PASS+1)); }
fail() { echo "[FAIL] $*" >&2; FAIL=$((FAIL+1)); }
check_grep() { # pattern file description
    if grep -qE -e "$1" "$2"; then pass "$3"; else fail "$3"; fi
}

extract_block() { # marker output
    awk -v marker="$1" '
        $0 ~ "<<\x27" marker "\x27" {inside=1; next}
        inside && $0 == marker {exit}
        inside {print}
    ' "$INSTALLER" > "$2"
    [[ -s "$2" ]]
}

transform_paths() { # input output root
    sed \
        -e "s|/etc/mtproxy|$3/etc/mtproxy|g" \
        -e "s|/etc/telemt|$3/etc/telemt|g" \
        -e "s|/var/lib/telemt|$3/var/lib/telemt|g" \
        -e "s|/usr/local/bin/telemt|$3/bin/telemt|g" -e "s|if \[\[ \$EUID -ne 0 \]\]; then|if false; then|" \
        "$1" > "$2"
    chmod +x "$2"
}

write_env() { # root engine domains extra...
    local root="$1" engine="$2" domains="$3"; shift 3
    mkdir -p "$root/etc/mtproxy/secrets.d" "$root/bin" "$root/opt/MTProxy/objs/bin"
    cat > "$root/etc/mtproxy/env" <<EOF_ENV
INSTALL_DIR=$root/opt/MTProxy
CONFIG_DIR=$root/etc/mtproxy
STATS_PORT=2398
PROXY_PORT=443
WORKERS=1
FAKE_TLS_DOMAIN=${domains%%,*}
FAKE_TLS_DOMAINS=$domains
ENGINE=$engine
DEPLOYMENT_MODE=standard
RATE_PROFILE=normal
RATE_LIMIT=30/min
RATE_BURST=30
SCANNER_SHIELD=0
LETSENCRYPT_EMAIL=
USER_MAX_UNIQUE_IPS=0
PROXY_TAG=
NAT_INFO=
EXEC_PREFIX=
IPV6_ARGS=
IPV6_ADDR=
EOF_ENV
    while [[ $# -gt 0 ]]; do echo "$1" >> "$root/etc/mtproxy/env"; shift; done
    printf '%s\n' '11111111111111111111111111111111' > "$root/etc/mtproxy/secrets.d/default.secret"
    printf '%s\n' '22222222222222222222222222222222' > "$root/etc/mtproxy/secrets.d/alice.secret"
}

section() { echo; echo "== $* =="; }

section "Статические проверки"
if command -v shellcheck >/dev/null 2>&1; then
    shellcheck -x -S warning "$INSTALLER" "$UNINSTALLER" && pass "shellcheck: основные scripts clean" || fail "shellcheck: основные scripts clean"
else
    echo "[SKIP] shellcheck не найден"
fi

check_grep '^PORT_MODE="auto"' "$INSTALLER" "auto port mode присутствует"
check_grep 'port_in_use 443' "$INSTALLER" "auto предпочитает порт 443"
check_grep '^[[:space:]]*random\)' "$INSTALLER" "сохранён explicit random port mode"
check_grep 'domain-pool\)' "$INSTALLER" "CLI --domain-pool реализован"
check_grep 'ARGS\+=\(--domain' "$INSTALLER" "upstream получает несколько --domain"
check_grep 'tls_domains = \[' "$INSTALLER" "telemt получает tls_domains"
check_grep 'user_max_unique_ips_global_each' "$INSTALLER" "telemt anti-sharing limit реализован"
check_grep 'mask_host = "127\.0\.0\.1"' "$INSTALLER" "own-domain mask_host реализован"
check_grep 'sha256sum -c' "$INSTALLER" "telemt release проверяется по SHA256"
check_grep '/v1/health' "$INSTALLER" "telemt watchdog использует health endpoint"
check_grep 'mtproxy-doctor\.sh' "$INSTALLER" "doctor utility создаётся"
check_grep 'mtproxy-lockdown\.sh' "$INSTALLER" "lockdown utility создаётся"
check_grep 'update_scanner_shield' "$INSTALLER" "scanner-shield update реализован"
check_grep 'ip6tables' "$INSTALLER" "IPv6 firewall parity присутствует"
check_grep 'не видны через systemctl cat' "$INSTALLER" "документация не переутверждает скрытие argv"
if grep -q 'ps never expose' "$ROOT/SECURITY.md"; then fail "SECURITY.md содержит устаревшее утверждение про ps"; else pass "SECURITY.md не утверждает полное сокрытие argv"; fi

# Документация релиза должна оставаться доступной обычному пользователю.
[[ -f "$ROOT/RELEASE.md" && -f "$ROOT/RELEASE.en.md" ]] && pass "release notes существуют на русском и английском" || fail "release notes существуют на русском и английском"
check_grep 'mtproxy-doctor\.sh' "$ROOT/README.md" "README документирует doctor"
check_grep --domain-pool "$ROOT/README.md" "README документирует domain-pool"
check_grep 'own-domain' "$ROOT/README.en.md" "English README документирует own-domain"
if grep -q $'\xEF\xBF\xBD' "$ROOT/README.md" "$ROOT/README.en.md" "$ROOT/CHANGELOG.md" "$ROOT/RELEASE.md" "$ROOT/RELEASE.en.md"; then
    fail "документация не содержит повреждённых символов"
else
    pass "документация не содержит повреждённых символов"
fi
if grep -qE 'JA4|ECH|TCP splitting|shape hardening|hashlimit' "$ROOT/README.md" "$ROOT/README.en.md" "$ROOT/RELEASE.md" "$ROOT/RELEASE.en.md"; then
    fail "пользовательская документация избегает лишнего технического жаргона"
else
    pass "пользовательская документация избегает лишнего технического жаргона"
fi

section "Проверка generated scripts"
for marker in RUNSCRIPT USERSCRIPT DOCTORSCRIPT LOCKDOWNSCRIPT EXPORTSCRIPT IMPORTSCRIPT WATCHDOGSCRIPT UPDATESCRIPT BINSCRIPT SCANNERSCRIPT INITIPSETSCRIPT; do
    out="$TMP/$marker.sh"
    if extract_block "$marker" "$out"; then
        pass "heredoc $marker извлекается полностью"
        if command -v shellcheck >/dev/null 2>&1; then
            shellcheck -x -S warning "$out" >/dev/null && pass "shellcheck generated $marker clean" || fail "shellcheck generated $marker clean"
        fi
    else
        fail "heredoc $marker извлекается полностью"
    fi
done

section "Сценарий 1: upstream + multi-domain + multi-user"
S1="$TMP/scenario-upstream"; mkdir -p "$S1"
extract_block RUNSCRIPT "$TMP/run.orig"
transform_paths "$TMP/run.orig" "$S1/run.sh" "$S1"
write_env "$S1" upstream 'one.example,two.example'
cat > "$S1/opt/MTProxy/objs/bin/mtproto-proxy" <<EOF_MOCK
#!/usr/bin/env bash
printf '%s\n' "\$@" > "$S1/upstream.args"
EOF_MOCK
chmod +x "$S1/opt/MTProxy/objs/bin/mtproto-proxy"
"$S1/run.sh"
[[ $(grep -c '^--domain$' "$S1/upstream.args") -eq 2 ]] && pass "upstream: переданы два домена" || fail "upstream: переданы два домена"
[[ $(grep -c '^-S$' "$S1/upstream.args") -eq 2 ]] && pass "upstream: переданы два user secret" || fail "upstream: переданы два user secret"
grep -qx 'one.example' "$S1/upstream.args" && grep -qx 'two.example' "$S1/upstream.args" && pass "upstream: домены в правильном порядке присутствуют" || fail "upstream: домены в правильном порядке присутствуют"

section "Сценарий 2: telemt standard + domain pool + anti-sharing"
S2="$TMP/scenario-telemt"; mkdir -p "$S2"
transform_paths "$TMP/run.orig" "$S2/run.sh" "$S2"
write_env "$S2" telemt 'one.example,two.example' 'USER_MAX_UNIQUE_IPS=7'
cat > "$S2/bin/telemt" <<EOF_MOCK
#!/usr/bin/env bash
printf '%s\n' "\$@" > "$S2/telemt.args"
EOF_MOCK
chmod +x "$S2/bin/telemt"
mkdir -p "$S2/mockbin"; printf '#!/usr/bin/env bash\nexit 0\n' > "$S2/mockbin/chown"; chmod +x "$S2/mockbin/chown"; PATH="$S2/mockbin:$PATH" "$S2/run.sh"
CFG="$S2/etc/telemt/telemt.toml"
[[ -f "$CFG" ]] && pass "telemt: TOML создан" || fail "telemt: TOML создан"
check_grep '^tls_domain = "one\.example"$' "$CFG" "telemt: primary tls_domain"
check_grep '^tls_domains = \["two\.example"\]$' "$CFG" "telemt: reserve tls_domains без дубля primary"
check_grep '^user_max_unique_ips_global_each = 7$' "$CFG" "telemt: anti-sharing limit записан"
check_grep '^"alice" = "22222222222222222222222222222222"$' "$CFG" "telemt: пользователь alice записан в access.users"
check_grep '^unknown_sni_action = "drop"$' "$CFG" "telemt standard: unknown SNI drop"
grep -qx -- '--run-as-user' "$S2/telemt.args" && pass "telemt: privilege drop CLI передан" || fail "telemt: privilege drop CLI передан"

section "Сценарий 3: telemt own-domain + IPv6 + ad_tag"
S3="$TMP/scenario-own"; mkdir -p "$S3"
transform_paths "$TMP/run.orig" "$S3/run.sh" "$S3"
write_env "$S3" telemt 'own.example' 'DEPLOYMENT_MODE=own-domain' 'IPV6_ARGS=-6' 'PROXY_TAG=00112233445566778899aabbccddeeff'
cat > "$S3/bin/telemt" <<EOF_MOCK
#!/usr/bin/env bash
printf '%s\n' "\$@" > "$S3/telemt.args"
EOF_MOCK
chmod +x "$S3/bin/telemt"
mkdir -p "$S3/mockbin"; printf '#!/usr/bin/env bash\nexit 0\n' > "$S3/mockbin/chown"; chmod +x "$S3/mockbin/chown"; PATH="$S3/mockbin:$PATH" "$S3/run.sh"
CFG3="$S3/etc/telemt/telemt.toml"
check_grep '^unknown_sni_action = "mask"$' "$CFG3" "own-domain: unknown SNI mask"
check_grep '^mask_host = "127\.0\.0\.1"$' "$CFG3" "own-domain: mask_host localhost"
check_grep '^mask_port = 8443$' "$CFG3" "own-domain: mask_port 8443"
check_grep '^ipv6 = true$' "$CFG3" "own-domain: IPv6 network enabled"
check_grep '^ip = "::"$' "$CFG3" "own-domain: IPv6 listener enabled"
check_grep '^ad_tag = "00112233445566778899aabbccddeeff"$' "$CFG3" "telemt: ad_tag записан"

section "Сценарий 4: ссылки пользователя с reserve domain"
extract_block USERSCRIPT "$TMP/user.orig"
S4="$TMP/scenario-user"; mkdir -p "$S4"
transform_paths "$TMP/user.orig" "$S4/mtproxy-user.sh" "$S4"
write_env "$S4" upstream 'one.example,two.example'
mkdir -p "$S4/mockbin"
cat > "$S4/mockbin/curl" <<'EOF_CURL'
#!/usr/bin/env bash
echo 203.0.113.10
EOF_CURL
chmod +x "$S4/mockbin/curl"
LINKS=$(PATH="$S4/mockbin:$PATH" "$S4/mtproxy-user.sh" link alice)
[[ $(printf '%s\n' "$LINKS" | grep -c '^tg://proxy?') -eq 1 ]] && pass "user link: primary tg link создан" || fail "user link: primary tg link создан"
printf '%s\n' "$LINKS" | grep -q 'reserve(two.example):' && pass "user link: reserve domain link создан" || fail "user link: reserve domain link создан"
printf '%s\n' "$LINKS" | grep -q 'server=203.0.113.10&port=443' && pass "user link: IP и port корректны" || fail "user link: IP и port корректны"

section "Итог"
echo "PASS=$PASS FAIL=$FAIL"
[[ "$FAIL" -eq 0 ]]
