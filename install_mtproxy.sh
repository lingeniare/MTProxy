#!/bin/bash
# ============================================================
#  Автоматизация развертывания и конфигурации MTProxy
#  Целевая платформа: Ubuntu 22.04 LTS / 24.04 LTS
#  Исходный код: https://github.com/TelegramMessenger/MTProxy
#
#  Версия: 1.4.0 (2026-08-30)
#  Архитектура безопасности:
#    - Fake TLS, multi-domain pool и HTTPS-like порт 443 по умолчанию
#    - Официальный upstream engine или опциональный telemt engine
#    - Own-domain decoy: реальный HTTPS-сайт + telemt TLS fronting/TCP splitting
#    - Изоляция привилегий + hardening systemd
#    - Изоляция учетных данных (/etc/mtproxy/secrets.d, по секрету на пользователя)
#    - IPv4/IPv6 rate-limiting, опциональный scanner-shield
#    - Doctor/lockdown/export-import, watchdog и автоматические обновления
#    - Синхронизация времени (NTP), опциональный сетевой тюнинг (BBR)
#
#  Использование:
#    sudo bash install_mtproxy.sh
#    sudo bash install_mtproxy.sh --domain-pool example.com,example.net
#    sudo bash install_mtproxy.sh --engine telemt --domain example.com
#    sudo bash install_mtproxy.sh --engine telemt --mode own-domain --domain example.com --email admin@example.com
# ============================================================
set -euo pipefail

# --- Конфигурация окружения ---
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

# --- Настройки по умолчанию (рассчитаны на ~5 активных пользователей) ---
PROXY_PORT=0
PORT_MODE="auto"            # auto (443 first) | random | 443 | <номер порта>
STATS_PORT=2398             # Локальный порт статистики (только localhost)
WORKERS=1                   # Количество воркеров
INSTALL_DIR="/opt/MTProxy"  # Директория установки
CONFIG_DIR="/etc/mtproxy"   # Директория конфигов и секретов
SECRETS_DIR="$CONFIG_DIR/secrets.d"  # Секреты по пользователям
PROXY_TAG=""
FAKE_TLS_DOMAIN=""          # Пусто = автовыбор из TLS_DOMAINS
FAKE_TLS_DOMAINS=""         # CSV доменов для передачи в mtproto-proxy (primary + reserve)
DOMAIN_POOL_SET=0
ENGINE="upstream"           # upstream | telemt
DEPLOYMENT_MODE="standard"  # standard | own-domain
SCANNER_SHIELD=0            # 1 = ipset shield: FireHOL abuse list + атакующие адреса NetAPI
LETSENCRYPT_EMAIL=""        # Email для certbot в own-domain режиме
USER_MAX_UNIQUE_IPS=0       # telemt: глобальный лимит уникальных IP на пользователя, 0=off
RATE_PROFILE="normal"       # normal | strict | off
CLI_RATE_LIMIT_SET=0
CLI_RATE_BURST_SET=0
CLI_RATE_PROFILE_SET=0
CLI_ENGINE_SET=0
CLI_MODE_SET=0
CLI_SCANNER_SET=0
CLI_IPV6_SET=0
CLI_TUNE_NET_SET=0
CLI_TAG_SET=0
CLI_EMAIL_SET=0
CLI_MAX_UNIQUE_IPS_SET=0
# Правдоподобные домены для Fake TLS (реально обслуживают TLS 1.3).
# НЕ используйте домены вроде google.com: DPI выявляет подмену по несовпадению
# SNI и владельца IP-адреса сервера, что ведёт к активному зондированию и блоку.
# Это compatibility fallback, а не замена own-domain режима: даже «нейтральный»
# чужой домен обычно не совпадает по IP/ASN с VPS. Все домены должны отдавать TLS 1.3.
TLS_DOMAINS=(
    "www.microsoft.com"
    "cdn.discordapp.com"
    "ajax.googleapis.com"
    "www.cloudflare.com"
    "github.githubassets.com"
    "www.bing.com"
    "outlook.live.com"
    "cdnjs.cloudflare.com"
    "www.adobe.com"
    "www.spotify.com"
    "www.dropbox.com"
)
RATE_LIMIT="30/min"         # Лимит новых подключений на IP (profile=normal)
RATE_BURST=30               # Всплеск для rate-limit (profile=normal)
TUNE_NET=0                  # 1 = сетевой тюнинг sysctl (BBR, буферы)
ENABLE_IPV6=0               # 1 = анонсировать IPv6 в ссылке
FORCE_UNSHARE="${FORCE_UNSHARE:-auto}"  # 1=всегда, 0=никогда, auto=по pid_max/ns_last_pid
CLI_DOMAIN_SET=0
CLI_PORT_SET=0

# --- Служебные функции ---
info()  { echo -e "${CYAN}[INFO]${NC}  $*"; }
ok()    { echo -e "${GREEN}[OK]${NC}    $*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC}  $*"; }
fail()  { echo -e "${RED}[FAIL]${NC}  $*"; exit 1; }

# --- Генерация случайного свободного порта ---
generate_port() {
    local port
    while true; do
        port=$(shuf -i 20000-60999 -n 1)
        if ! ss -lnt | awk '{print $4}' | grep -qE ":${port}$"; then
            echo "$port"
            return
        fi
    done
}

# --- Каскадное определение внешнего IP-адреса ---
detect_external_ip() {
    local ip=""
    local services=(
        "https://api.ipify.org"
        "https://ifconfig.me"
        "https://icanhazip.com"
        "https://ipecho.net/plain"
        "https://checkip.amazonaws.com"
        "https://ipinfo.io/ip"
        "https://ident.me"
        "https://api.my-ip.io/v2/ip.txt"
    )

    for svc in "${services[@]}"; do
        ip=$(curl -s -4 --max-time 5 "$svc" 2>/dev/null | tr -d '[:space:]')
        if [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
            echo "$ip"
            return
        fi
    done

    # Финальный fallback: через таблицу маршрутизации
    ip=$(ip route get 1.1.1.1 2>/dev/null | grep -oP 'src \K\S+' || true)
    if [[ -n "$ip" ]]; then
        echo "$ip"
        return
    fi

    echo "YOUR_SERVER_IP"
}

# --- Определение внутреннего IP (для NAT-окружений) ---
detect_internal_ip() {
    ip route get 1.1.1.1 2>/dev/null | grep -oP 'src \K\S+' || hostname -I 2>/dev/null | awk '{print $1}' || echo ""
}

# --- Проверка занятости TCP-порта ---
port_in_use() {
    ss -lnt | awk '{print $4}' | grep -qE ":${1}$"
}

# --- Валидация Fake-TLS домена: DNS + реальный TLS 1.3 + валидный сертификат ---
# Это необходимый минимум, а не доказательство JA3/JA4/ECH-неотличимости.
# Фактическое качество fallback/профиля дополнительно проверяет mtproxy-doctor.sh.
validate_domain() {
    local d="$1"
    getent hosts "$d" >/dev/null 2>&1 || return 1
    # Строгая проверка: TLS 1.3 только, валидный сертификат (--fail), SNI совпадает
    curl -s --tlsv1.3 --tls-max 1.3 --max-time 6 --fail -o /dev/null "https://${d}/" 2>/dev/null && return 0
    # Fallback: некоторые CDN отдают 403 на "/", но TLS рукопожатие валидно — проверяем HEAD
    curl -s --tlsv1.3 --tls-max 1.3 --max-time 6 -I -o /dev/null "https://${d}/" 2>/dev/null
}

# --- Автовыбор домена: случайный порядок, первый прошедший валидацию ---
select_fake_tls_domain() {
    local d
    while IFS= read -r d; do
        if validate_domain "$d"; then
            echo "$d"
            return 0
        fi
        warn "Домен $d не прошёл проверку (DNS/TLS 1.3) — пропускаю"
    done < <(printf '%s\n' "${TLS_DOMAINS[@]}" | shuf)
    return 1
}

# --- Разбор аргументов командной строки ---
while [[ $# -gt 0 ]]; do
    case "$1" in
        --tag|-P)
            PROXY_TAG="${2:-}"
            [[ -n "$PROXY_TAG" ]] || fail "Не указан тег после $1"
            CLI_TAG_SET=1
            shift 2
            ;;
        --domain|-D)
            FAKE_TLS_DOMAIN="${2:-}"
            [[ -n "$FAKE_TLS_DOMAIN" ]] || fail "Не указан домен после $1"
            CLI_DOMAIN_SET=1
            shift 2
            ;;
        --domain-list)
            [[ -n "${2:-}" ]] || fail "Не указан список доменов после $1"
            IFS=',' read -ra TLS_DOMAINS <<< "$2"
            shift 2
            ;;
        --domain-pool)
            [[ -n "${2:-}" ]] || fail "Не указан пул доменов после $1"
            FAKE_TLS_DOMAINS="$2"
            DOMAIN_POOL_SET=1
            shift 2
            ;;
        --engine)
            ENGINE="${2:-}"
            [[ "$ENGINE" == "upstream" || "$ENGINE" == "telemt" ]] || fail "--engine должен быть upstream или telemt"
            CLI_ENGINE_SET=1
            shift 2
            ;;
        --mode)
            DEPLOYMENT_MODE="${2:-}"
            [[ "$DEPLOYMENT_MODE" == "standard" || "$DEPLOYMENT_MODE" == "own-domain" ]] || fail "--mode должен быть standard или own-domain"
            CLI_MODE_SET=1
            shift 2
            ;;
        --scanner-shield)
            SCANNER_SHIELD=1
            CLI_SCANNER_SET=1
            shift
            ;;
        --email)
            LETSENCRYPT_EMAIL="${2:-}"
            [[ -n "$LETSENCRYPT_EMAIL" ]] || fail "Не указан email после $1"
            CLI_EMAIL_SET=1
            shift 2
            ;;
        --rate-profile)
            RATE_PROFILE="${2:-}"
            [[ "$RATE_PROFILE" == "normal" || "$RATE_PROFILE" == "strict" || "$RATE_PROFILE" == "off" ]] || fail "--rate-profile должен быть normal, strict или off"
            CLI_RATE_PROFILE_SET=1
            shift 2
            ;;
        --port)
            PORT_MODE="${2:-}"
            [[ -n "$PORT_MODE" ]] || fail "Не указан порт после $1"
            CLI_PORT_SET=1
            shift 2
            ;;
        --tune-net)
            TUNE_NET=1
            CLI_TUNE_NET_SET=1
            shift
            ;;
        --ipv6)
            ENABLE_IPV6=1
            CLI_IPV6_SET=1
            shift
            ;;
        --rate-limit)
            RATE_LIMIT="${2:-}"
            [[ -n "$RATE_LIMIT" ]] || fail "Не указан лимит после $1"
            CLI_RATE_LIMIT_SET=1
            shift 2
            ;;
        --rate-burst)
            RATE_BURST="${2:-}"
            [[ -n "$RATE_BURST" ]] || fail "Не указан burst после $1"
            CLI_RATE_BURST_SET=1
            shift 2
            ;;
        --max-unique-ips)
            USER_MAX_UNIQUE_IPS="${2:-}"
            [[ "$USER_MAX_UNIQUE_IPS" =~ ^[0-9]+$ ]] || fail "--max-unique-ips должен быть неотрицательным числом"
            CLI_MAX_UNIQUE_IPS_SET=1
            shift 2
            ;;
        *)
            fail "Неизвестный аргумент: $1"
            ;;
    esac
done

# --- Проверка режимов запуска ---
if [[ "$FORCE_UNSHARE" != "0" && "$FORCE_UNSHARE" != "1" && "$FORCE_UNSHARE" != "auto" ]]; then
    fail "FORCE_UNSHARE должен быть 0, 1 или auto (текущее значение: $FORCE_UNSHARE)"
fi


# --- Проверка прав root ---
if [[ $EUID -ne 0 ]]; then
    fail "Запустите скрипт от root:  sudo bash $0"
fi

echo ""
echo -e "${BOLD}>> MTProxy — установка и настройка${NC}"
echo ""

# ─── 1. Установка зависимостей ─────────────────────────────
info "Устанавливаю зависимости..."
apt-get update -qq

# xxd может быть в пакете xxd (Ubuntu 23.10+) или vim-common (Ubuntu 22.04)
apt-get install -y -qq \
    git curl build-essential libssl-dev zlib1g-dev \
    iproute2 coreutils cron util-linux \
    > /dev/null 2>&1

# Установка xxd: пробуем отдельный пакет, затем vim-common
if ! command -v xxd &>/dev/null; then
    apt-get install -y -qq xxd > /dev/null 2>&1 || \
    apt-get install -y -qq vim-common > /dev/null 2>&1 || \
    fail "Не удалось установить xxd. Установите вручную: apt install xxd"
fi

# Убедимся, что cron запущен
if ! systemctl is-active --quiet cron 2>/dev/null; then
    systemctl enable --now cron > /dev/null 2>&1 || true
fi

# qrencode — опционально, для QR-кода ссылки подключения
if ! command -v qrencode &>/dev/null; then
    apt-get install -y -qq qrencode > /dev/null 2>&1 || true
fi

ok "Зависимости установлены"

# ─── 1a. Синхронизация времени (критично для MTProto/TLS) ──
info "Настраиваю синхронизацию времени..."
if command -v timedatectl &>/dev/null; then
    timedatectl set-ntp true > /dev/null 2>&1 || true
fi
if ! timedatectl show -p NTP --value 2>/dev/null | grep -qi '^yes$'; then
    apt-get install -y -qq chrony > /dev/null 2>&1 && \
        systemctl enable --now chrony > /dev/null 2>&1 && \
        ok "Установлен и запущен chrony" || \
        warn "Не удалось настроить NTP — проверьте синхронизацию времени вручную"
else
    ok "NTP уже активен"
fi

# ─── 2. Создание изолированного системного пользователя ────
if ! id mtproxy &>/dev/null; then
    useradd --system --no-create-home --shell /usr/sbin/nologin mtproxy
    ok "Создан системный пользователь mtproxy"
else
    ok "Пользователь mtproxy уже существует"
fi

# ─── 3. Миграция настроек при повторной установке ──────────
SERVICE_FILE="/etc/systemd/system/MTProxy.service"

# Приоритет 1: env-файл текущей установки (новый формат)
if [[ -f "$CONFIG_DIR/env" ]]; then
    CLI_DOMAIN_VALUE="$FAKE_TLS_DOMAIN"
    CLI_DOMAIN_POOL_VALUE="$FAKE_TLS_DOMAINS"
    CLI_ENGINE_VALUE="$ENGINE"
    CLI_MODE_VALUE="$DEPLOYMENT_MODE"
    CLI_SCANNER_VALUE="$SCANNER_SHIELD"
    CLI_RATE_PROFILE_VALUE="$RATE_PROFILE"
    CLI_RATE_LIMIT_VALUE="$RATE_LIMIT"
    CLI_RATE_BURST_VALUE="$RATE_BURST"
    CLI_IPV6_VALUE="$ENABLE_IPV6"
    CLI_TUNE_NET_VALUE="$TUNE_NET"
    CLI_TAG_VALUE="$PROXY_TAG"
    CLI_EMAIL_VALUE="$LETSENCRYPT_EMAIL"
    CLI_MAX_UNIQUE_IPS_VALUE="$USER_MAX_UNIQUE_IPS"
    # shellcheck disable=SC1091
    source "$CONFIG_DIR/env"
    MIGRATED_PROXY_PORT="${PROXY_PORT:-}"
    # CLI-аргументы важнее сохранённых значений
    [[ "$CLI_DOMAIN_SET" == "1" ]] && FAKE_TLS_DOMAIN="$CLI_DOMAIN_VALUE"
    [[ "$DOMAIN_POOL_SET" == "1" ]] && FAKE_TLS_DOMAINS="$CLI_DOMAIN_POOL_VALUE"
    [[ "$CLI_ENGINE_SET" == "1" ]] && ENGINE="$CLI_ENGINE_VALUE"
    [[ "$CLI_MODE_SET" == "1" ]] && DEPLOYMENT_MODE="$CLI_MODE_VALUE"
    [[ "$CLI_SCANNER_SET" == "1" ]] && SCANNER_SHIELD="$CLI_SCANNER_VALUE"
    [[ "$CLI_RATE_PROFILE_SET" == "1" ]] && RATE_PROFILE="$CLI_RATE_PROFILE_VALUE"
    [[ "$CLI_RATE_LIMIT_SET" == "1" ]] && RATE_LIMIT="$CLI_RATE_LIMIT_VALUE"
    [[ "$CLI_RATE_BURST_SET" == "1" ]] && RATE_BURST="$CLI_RATE_BURST_VALUE"
    [[ "$CLI_IPV6_SET" == "1" ]] && ENABLE_IPV6="$CLI_IPV6_VALUE"
    [[ "$CLI_TUNE_NET_SET" == "1" ]] && TUNE_NET="$CLI_TUNE_NET_VALUE"
    [[ "$CLI_TAG_SET" == "1" ]] && PROXY_TAG="$CLI_TAG_VALUE"
    [[ "$CLI_EMAIL_SET" == "1" ]] && LETSENCRYPT_EMAIL="$CLI_EMAIL_VALUE"
    [[ "$CLI_MAX_UNIQUE_IPS_SET" == "1" ]] && USER_MAX_UNIQUE_IPS="$CLI_MAX_UNIQUE_IPS_VALUE"
    ok "Переиспользую настройки из $CONFIG_DIR/env"
fi

# Приоритет 2: разбор старого unit-файла (формат <= 1.2.x)
if [[ -f "$SERVICE_FILE" && ! -f "$CONFIG_DIR/env" ]]; then
    EXISTING_PORT=$(awk '/-H/ {for(i=1;i<=NF;i++) if($i=="-H") {print $(i+1); exit}}' "$SERVICE_FILE")
    EXISTING_PORT="${EXISTING_PORT%%\\}"
    EXISTING_SECRET=""
    # Приоритет: файловое хранилище секрета
    if [[ -f "$CONFIG_DIR/secret" ]]; then
        EXISTING_SECRET=$(cat "$CONFIG_DIR/secret" 2>/dev/null || true)
    fi
    # Fallback: извлечение из конфигурации systemd (устаревший формат)
    if [[ -z "$EXISTING_SECRET" ]]; then
        EXISTING_SECRET=$(awk '/-S/ {for(i=1;i<=NF;i++) if($i=="-S") {print $(i+1); exit}}' "$SERVICE_FILE")
        EXISTING_SECRET="${EXISTING_SECRET%%\\}"
    fi
    # Сохранение домена Fake TLS
    EXISTING_DOMAIN=$(awk '/--domain/ {for(i=1;i<=NF;i++) if($i=="--domain") {print $(i+1); exit}}' "$SERVICE_FILE")
    EXISTING_DOMAIN="${EXISTING_DOMAIN%%\\}"
    if [[ -n "$EXISTING_DOMAIN" && "$CLI_DOMAIN_SET" == "0" ]]; then
        FAKE_TLS_DOMAIN="$EXISTING_DOMAIN"
    fi

    if [[ -n "$EXISTING_PORT" && -n "$EXISTING_SECRET" ]]; then
        PROXY_PORT="$EXISTING_PORT"
        SECRET="$EXISTING_SECRET"
        ok "Переиспользую порт и секрет из текущего сервиса"
    fi
fi

# CLI-аргументы имеют приоритет над сохранёнными настройками
if [[ "$CLI_PORT_SET" == "1" ]]; then
    PROXY_PORT=0
fi

# ─── 3a0. Применение rate-профиля после миграции настроек ──
if [[ "$CLI_RATE_LIMIT_SET" == "0" ]]; then
    case "$RATE_PROFILE" in
        normal) RATE_LIMIT="30/min" ;;
        strict) RATE_LIMIT="5/min" ;;
        off)    RATE_LIMIT="off" ;;
    esac
fi
if [[ "$CLI_RATE_BURST_SET" == "0" ]]; then
    case "$RATE_PROFILE" in
        normal) RATE_BURST=30 ;;
        strict) RATE_BURST=10 ;;
        off)    RATE_BURST=0 ;;
    esac
fi

# Проверка own-domain после миграции: повторный запуск может использовать
# настройки из /etc/mtproxy/env без повторного указания всех флагов.
if [[ "$DEPLOYMENT_MODE" == "own-domain" ]]; then
    [[ "$ENGINE" == "telemt" ]] || fail "Режим own-domain требует --engine telemt (official upstream не поддерживает mask_host:mask_port)"
    [[ -n "$FAKE_TLS_DOMAIN" ]] || fail "Режим own-domain требует явного --domain example.com, указывающего на этот сервер"
fi

# ─── 3a. Выбор порта ───────────────────────────────────────
if [[ -z "${PROXY_PORT:-}" || "$PROXY_PORT" == "0" ]]; then
    case "$PORT_MODE" in
        auto)
            if port_in_use 443; then
                PROXY_PORT=$(generate_port)
                warn "Порт 443 занят — выбран случайный порт $PROXY_PORT (менее правдоподобно для TLS)"
            else
                PROXY_PORT=443
                ok "Выбран порт 443 (маскировка под обычный HTTPS)"
            fi
            ;;
        random)
            PROXY_PORT=$(generate_port)
            ok "Выбран случайный порт: $PROXY_PORT"
            ;;
        443)
            if port_in_use 443; then
                warn "Порт 443 занят — использую случайный порт"
                PROXY_PORT=$(generate_port)
            else
                PROXY_PORT=443
            fi
            ok "Выбран порт 443 (маскировка под HTTPS)"
            ;;
        *)
            if ! [[ "$PORT_MODE" =~ ^[0-9]+$ ]] || [[ "$PORT_MODE" -lt 1 || "$PORT_MODE" -gt 65535 ]]; then
                fail "Некорректный порт: $PORT_MODE (ожидается auto, random, 443 или 1-65535)"
            fi
            if port_in_use "$PORT_MODE"; then
                fail "Порт $PORT_MODE уже занят другим процессом"
            fi
            PROXY_PORT="$PORT_MODE"
            ok "Выбран порт: $PROXY_PORT"
            ;;
    esac
fi

if [[ "$DEPLOYMENT_MODE" == "own-domain" && "$PROXY_PORT" != "443" ]]; then
    fail "Режим own-domain требует порт 443. Освободите порт или используйте --mode standard"
fi

# ─── 3b. Выбор Fake-TLS домена ─────────────────────────────
if [[ -z "${FAKE_TLS_DOMAIN:-}" && "$DOMAIN_POOL_SET" == "1" ]]; then
    IFS=',' read -ra CLI_DOMAIN_POOL_PREVIEW <<< "$FAKE_TLS_DOMAINS"
    FAKE_TLS_DOMAIN="${CLI_DOMAIN_POOL_PREVIEW[0]//[[:space:]]/}"
fi
if [[ -z "${FAKE_TLS_DOMAIN:-}" ]]; then
    info "Подбираю домен для Fake TLS (проверка DNS + TLS 1.3)..."
    FAKE_TLS_DOMAIN=$(select_fake_tls_domain) \
        || fail "Ни один домен из списка не прошёл валидацию. Укажите вручную: --domain example.com"
    ok "Выбран домен Fake TLS: $FAKE_TLS_DOMAIN"
else
    if ! validate_domain "$FAKE_TLS_DOMAIN"; then
        warn "Домен $FAKE_TLS_DOMAIN не прошёл проверку DNS/TLS 1.3 — использую как указано"
    fi
fi

# ─── 3c. Формирование пула Fake-TLS доменов ───────────────
# upstream mtproto-proxy поддерживает повторяющиеся --domain. Primary domain
# используется в основной ссылке, резервные дают запасные ссылки на случай
# блокировки/недоступности конкретного SNI.
valid_domain_name() { [[ "$1" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ && ${#1} -le 216 ]]; }

declare -a DOMAIN_POOL=()
if [[ "$DOMAIN_POOL_SET" == "1" ]]; then
    IFS=',' read -ra DOMAIN_POOL <<< "$FAKE_TLS_DOMAINS"
    [[ ${#DOMAIN_POOL[@]} -gt 0 && -n "${DOMAIN_POOL[0]// }" ]] || fail "--domain-pool не должен быть пустым"
    if [[ "$CLI_DOMAIN_SET" == "0" ]]; then
        FAKE_TLS_DOMAIN="${DOMAIN_POOL[0]}"
    fi
else
    DOMAIN_POOL=("$FAKE_TLS_DOMAIN")
fi

# Primary всегда первым; удаляем дубликаты и ограничиваем пул, чтобы startup probe
# официального mtproto-proxy не превращался в десятки параллельных TLS-проверок.
declare -A DOMAIN_SEEN=()
declare -a DOMAIN_POOL_NORMALIZED=()
if [[ -n "$FAKE_TLS_DOMAIN" ]]; then
    DOMAIN_POOL_NORMALIZED+=("$FAKE_TLS_DOMAIN")
    DOMAIN_SEEN["$FAKE_TLS_DOMAIN"]=1
fi
for d in "${DOMAIN_POOL[@]}"; do
    d="${d//[[:space:]]/}"
    [[ -n "$d" ]] || continue
    valid_domain_name "$d" || fail "Некорректное имя домена в пуле: $d"
    [[ -n "${DOMAIN_SEEN[$d]:-}" ]] && continue
    DOMAIN_POOL_NORMALIZED+=("$d")
    DOMAIN_SEEN["$d"]=1
    [[ ${#DOMAIN_POOL_NORMALIZED[@]} -ge 5 ]] && break
done

FAKE_TLS_DOMAIN="${DOMAIN_POOL_NORMALIZED[0]}"
FAKE_TLS_DOMAINS=$(IFS=,; echo "${DOMAIN_POOL_NORMALIZED[*]}")
if [[ ${#DOMAIN_POOL_NORMALIZED[@]} -gt 1 ]]; then
    ok "Пул Fake-TLS доменов: $FAKE_TLS_DOMAINS"
    for d in "${DOMAIN_POOL_NORMALIZED[@]:1}"; do
        validate_domain "$d" || warn "Резервный домен $d не прошёл проверку DNS/TLS 1.3"
    done
fi

# ─── 4. Сборка MTProxy из исходного кода ──────────────────
if [[ "$ENGINE" == "upstream" ]]; then
    if [[ -d "$INSTALL_DIR" ]]; then
        warn "Директория $INSTALL_DIR уже существует — обновляю..."
        cd "$INSTALL_DIR"
        if ! git config --global --get safe.directory 2>/dev/null | grep -qxF "$INSTALL_DIR"; then
            git config --global --add safe.directory "$INSTALL_DIR"
        fi
        git pull --quiet
        make clean > /dev/null 2>&1 || true
    else
        info "Клонирую MTProxy..."
        git clone --quiet https://github.com/TelegramMessenger/MTProxy "$INSTALL_DIR"
        cd "$INSTALL_DIR"
    fi

    info "Собираю MTProxy (это займёт ~1 мин)..."
    if ! make -j"$(nproc)" > /tmp/mtproxy-build.log 2>&1; then
        cat /tmp/mtproxy-build.log
        fail "Сборка MTProxy не удалась — лог выше"
    fi
    ok "MTProxy собран"
else
    # Альтернативный engine: telemt. Используется release binary upstream-проекта;
    # версия зафиксирована для воспроизводимости, при необходимости её можно
    # переопределить переменной окружения TELEMT_VERSION.
    TELEMT_VERSION="${TELEMT_VERSION:-3.5.7}"
    TELEMT_VERSION="${TELEMT_VERSION#v}"
    info "Устанавливаю telemt engine v$TELEMT_VERSION..."
    case "$(uname -m)" in
        x86_64|amd64) TELEMT_ARCH="x86_64" ;;
        aarch64|arm64) TELEMT_ARCH="aarch64" ;;
        *) fail "telemt: неподдерживаемая архитектура $(uname -m)" ;;
    esac
    TELEMT_LIBC="gnu"
    if ldd --version 2>&1 | grep -iq musl; then TELEMT_LIBC="musl"; fi
    TELEMT_ARCHIVE="telemt-${TELEMT_ARCH}-linux-${TELEMT_LIBC}.tar.gz"
    TELEMT_URL="https://github.com/telemt/telemt/releases/download/${TELEMT_VERSION}/${TELEMT_ARCHIVE}"
    TMP_TELEMT=$(mktemp -d)
    if ! curl -fsSL --max-time 120 "$TELEMT_URL" -o "$TMP_TELEMT/$TELEMT_ARCHIVE"; then
        rm -rf "$TMP_TELEMT"
        fail "Не удалось скачать $TELEMT_URL. Проверьте TELEMT_VERSION или используйте --engine upstream"
    fi
    if ! curl -fsSL --max-time 30 "${TELEMT_URL}.sha256" -o "$TMP_TELEMT/${TELEMT_ARCHIVE}.sha256"; then
        rm -rf "$TMP_TELEMT"
        fail "Не удалось скачать checksum telemt. Установка прервана, чтобы не использовать непроверенный binary"
    fi
    if ! (cd "$TMP_TELEMT" && sha256sum -c "${TELEMT_ARCHIVE}.sha256" >/dev/null 2>&1); then
        rm -rf "$TMP_TELEMT"
        fail "SHA256 checksum telemt не совпал. Установка прервана"
    fi
    if ! tar -xzf "$TMP_TELEMT/$TELEMT_ARCHIVE" -C "$TMP_TELEMT" 2>/dev/null; then
        rm -rf "$TMP_TELEMT"
        fail "Не удалось распаковать архив telemt"
    fi
    install -m 0755 "$TMP_TELEMT/telemt" /usr/local/bin/telemt
    rm -rf "$TMP_TELEMT"
    mkdir -p /etc/telemt /var/lib/telemt/tlsfront
    if ! id telemt &>/dev/null; then
        useradd --system --no-create-home --shell /usr/sbin/nologin telemt
    fi
    chown -R telemt:telemt /var/lib/telemt
    chown root:telemt /etc/telemt
    chmod 750 /etc/telemt
    ok "telemt установлен: $(/usr/local/bin/telemt --version 2>/dev/null | head -n1 || echo v$TELEMT_VERSION)"
fi

# ─── 5. Загрузка конфигурации Telegram (только upstream engine) ──────
if [[ "$ENGINE" == "upstream" ]]; then
    info "Загружаю конфигурацию Telegram..."
    TMP_SECRET=$(mktemp)
    TMP_CONFIG=$(mktemp)

    curl -sSf https://core.telegram.org/getProxySecret -o "$TMP_SECRET" \
        || fail "Не удалось скачать proxy-secret"
    curl -sSf https://core.telegram.org/getProxyConfig -o "$TMP_CONFIG" \
        || fail "Не удалось скачать proxy-multi.conf"

    # Валидация: proxy-secret — бинарный файл (~248 байт), проверяем только непустоту
    if [[ ! -s "$TMP_SECRET" ]]; then
        rm -f "$TMP_SECRET" "$TMP_CONFIG"
        fail "Скачанный proxy-secret пуст (0 байт)"
    fi

    # Валидация: proxy-multi.conf — конфигурация (~500-900 байт), порог 64 байта
    CONFIG_SIZE=$(stat -c%s "$TMP_CONFIG" 2>/dev/null || echo 0)
    if [[ ! -s "$TMP_CONFIG" ]] || [[ "$CONFIG_SIZE" -lt 64 ]]; then
        rm -f "$TMP_SECRET" "$TMP_CONFIG"
        fail "Скачанный proxy-multi.conf повреждён (размер: ${CONFIG_SIZE} байт, ожидается >= 64)"
    fi

    mv "$TMP_SECRET" "$INSTALL_DIR/proxy-secret"
    mv "$TMP_CONFIG" "$INSTALL_DIR/proxy-multi.conf"
    ok "Конфигурация загружена и проверена (proxy-multi.conf: ${CONFIG_SIZE} байт)"
else
    ok "telemt engine: proxy-secret/proxy-multi.conf не требуются (middle-proxy конфигурация управляется engine)"
fi

# ─── 6. Генерация криптографических секретов (по пользователям) ──
mkdir -p "$SECRETS_DIR"

# Если пользовательских секретов ещё нет — создаём default из старого секрета
# либо генерируем новый
if ! compgen -G "$SECRETS_DIR/*.secret" > /dev/null; then
    if [[ -z "${SECRET:-}" ]]; then
        SECRET=$(head -c 16 /dev/urandom | xxd -ps)
        ok "Секрет сгенерирован"
    else
        ok "Секрет сохранён из предыдущей установки"
    fi
    echo "$SECRET" > "$SECRETS_DIR/default.secret"
fi

# Основной секрет для ссылки (default, либо первый доступный)
if [[ -f "$SECRETS_DIR/default.secret" ]]; then
    SECRET=$(cat "$SECRETS_DIR/default.secret")
else
    SECRET=$(cat "$(ls "$SECRETS_DIR"/*.secret | head -n1)")
fi

USER_COUNT=$(ls "$SECRETS_DIR"/*.secret 2>/dev/null | wc -l)
ok "Секретов в хранилище: $USER_COUNT (управление: mtproxy-user.sh)"

# ─── 7. Сохранение секретов в защищённое хранилище ─────────
echo "$SECRET" > "$CONFIG_DIR/secret"   # совместимость со старыми скриптами
echo "$FAKE_TLS_DOMAIN" > "$CONFIG_DIR/domain"
chmod 700 "$CONFIG_DIR"
chmod 700 "$SECRETS_DIR"
chmod 600 "$CONFIG_DIR/secret" "$CONFIG_DIR/domain" "$SECRETS_DIR"/*.secret
chown root:root "$CONFIG_DIR" "$CONFIG_DIR/secret" "$CONFIG_DIR/domain"
chown root:root "$SECRETS_DIR" "$SECRETS_DIR"/*.secret

# Формирование ee-секрета для клиентского подключения (Fake TLS)
DOMAIN_HEX=$(echo -n "$FAKE_TLS_DOMAIN" | xxd -ps -c 200)
EE_SECRET="ee${SECRET}${DOMAIN_HEX}"

ok "Секрет сохранён в $SECRETS_DIR (0600, владелец root; не попадает в unit-файл)"

# ─── 8. Скрипт автоматического обновления конфигурации ─────
cat > "$CONFIG_DIR/update_config.sh" <<'UPDATESCRIPT'
#!/bin/bash
# Автоматическое обновление конфигурации Telegram для MTProxy
# Вызывается через cron ежедневно в 04:00
set -euo pipefail

# Защита от параллельных запусков (принцип telemt: flock + atomic)
exec 9>/run/mtproxy-update.lock 2>/dev/null || exec 9>/tmp/mtproxy-update.lock
flock -n 9 || exit 0

INSTALL_DIR="/opt/MTProxy"
LOG_TAG="mtproxy-update"

# telemt engine получает конфигурацию Telegram самостоятельно
if grep -q '^ENGINE=telemt' /etc/mtproxy/env 2>/dev/null; then
    exit 0
fi

TMP=$(mktemp)
trap 'rm -f "$TMP"' EXIT

# Загрузка нового конфига
if ! curl -sSf --max-time 30 https://core.telegram.org/getProxyConfig -o "$TMP" 2>/dev/null; then
    logger -t "$LOG_TAG" "Ошибка: не удалось скачать конфигурацию"
    exit 1
fi

# Валидация: файл не пустой и имеет ожидаемый размер (>= 64 байт)
CONFIG_SIZE=$(stat -c%s "$TMP" 2>/dev/null || echo 0)
if [[ ! -s "$TMP" ]] || [[ "$CONFIG_SIZE" -lt 64 ]]; then
    logger -t "$LOG_TAG" "Ошибка: скачанный конфиг повреждён (${CONFIG_SIZE} байт)"
    exit 1
fi

# Бэкап текущей конфигурации
if [[ -f "$INSTALL_DIR/proxy-multi.conf" ]]; then
    cp "$INSTALL_DIR/proxy-multi.conf" "$INSTALL_DIR/proxy-multi.conf.bak"
fi

# Применение нового конфига и перезапуск
mv "$TMP" "$INSTALL_DIR/proxy-multi.conf"
chown mtproxy:mtproxy "$INSTALL_DIR/proxy-multi.conf"

if ! systemctl restart MTProxy.service 2>/dev/null; then
    # Откат к бэкапу при ошибке перезапуска
    if [[ -f "$INSTALL_DIR/proxy-multi.conf.bak" ]]; then
        mv "$INSTALL_DIR/proxy-multi.conf.bak" "$INSTALL_DIR/proxy-multi.conf"
        chown mtproxy:mtproxy "$INSTALL_DIR/proxy-multi.conf"
        systemctl restart MTProxy.service 2>/dev/null || true
        logger -t "$LOG_TAG" "Ошибка: рестарт не удался, конфигурация восстановлена из бэкапа"
    fi
    exit 1
fi

logger -t "$LOG_TAG" "Конфигурация обновлена успешно (${CONFIG_SIZE} байт)"
UPDATESCRIPT

chmod 700 "$CONFIG_DIR/update_config.sh"
chown root:root "$CONFIG_DIR/update_config.sh"
ok "Скрипт автоматического обновления создан"

# ─── 8a. Утилита управления пользователями (мультисекреты) ──
cat > /usr/local/bin/mtproxy-user.sh <<'USERSCRIPT'
#!/bin/bash
# Управление пользователями MTProxy: add/del/list/link
set -euo pipefail

CONFIG_DIR="/etc/mtproxy"
SECRETS_DIR="$CONFIG_DIR/secrets.d"

if [[ $EUID -ne 0 ]]; then
    echo "Запустите от root: sudo mtproxy-user.sh ..." >&2
    exit 1
fi

# shellcheck disable=SC1091
source "$CONFIG_DIR/env"

usage() {
    echo "Использование:"
    echo "  mtproxy-user.sh add <имя>   — создать пользователя и вывести ссылку"
    echo "  mtproxy-user.sh del <имя>   — отозвать доступ"
    echo "  mtproxy-user.sh list        — список пользователей"
    echo "  mtproxy-user.sh link <имя>  — показать ссылку подключения"
    exit 1
}

valid_name() { [[ "$1" =~ ^[a-zA-Z0-9_-]+$ ]]; }

make_link() {
    local name="$1" secret domain_hex ip d first=1
    secret=$(cat "$SECRETS_DIR/$name.secret")
    ip=$(curl -s -4 --max-time 5 https://api.ipify.org 2>/dev/null || echo "YOUR_SERVER_IP")
    IFS=',' read -ra DOMAIN_ARRAY <<< "${FAKE_TLS_DOMAINS:-$FAKE_TLS_DOMAIN}"
    for d in "${DOMAIN_ARRAY[@]}"; do
        domain_hex=$(echo -n "$d" | xxd -ps -c 200)
        if [[ "$first" == "1" ]]; then
            echo "tg://proxy?server=${ip}&port=${PROXY_PORT}&secret=ee${secret}${domain_hex}"
            first=0
        else
            echo "reserve($d): tg://proxy?server=${ip}&port=${PROXY_PORT}&secret=ee${secret}${domain_hex}"
        fi
    done
}

# Применить изменения: wrapper читает secrets.d динамически — достаточно перезапуска
apply_secrets() {
    if ! compgen -G "$SECRETS_DIR/*.secret" > /dev/null; then
        echo "Нет ни одного секрета — операция отменена" >&2
        exit 1
    fi
    # flock на secrets.d, чтобы параллельные add/del не гонялись
    exec 9>"$SECRETS_DIR/.lock" 2>/dev/null || true
    flock -n 9 2>/dev/null || true
    systemctl restart MTProxy.service
    systemctl is-active --quiet MTProxy.service || {
        echo "Сервис не поднялся после изменения секретов — смотрите journalctl -u MTProxy" >&2
        exit 1
    }
}

cmd="${1:-}"
name="${2:-}"
case "$cmd" in
    add)
        [[ -n "$name" ]] || usage
        valid_name "$name" || { echo "Имя: только латиница, цифры, - и _" >&2; exit 1; }
        [[ -f "$SECRETS_DIR/$name.secret" ]] && { echo "Пользователь $name уже существует" >&2; exit 1; }
        head -c 16 /dev/urandom | xxd -ps > "$SECRETS_DIR/$name.secret"
        chmod 600 "$SECRETS_DIR/$name.secret"
        chown root:root "$SECRETS_DIR/$name.secret"
        apply_secrets
        echo "Пользователь $name создан. Ссылка:"
        make_link "$name"
        ;;
    del)
        [[ -n "$name" ]] || usage
        [[ -f "$SECRETS_DIR/$name.secret" ]] || { echo "Пользователь $name не найден" >&2; exit 1; }
        rm -f "$SECRETS_DIR/$name.secret"
        apply_secrets
        echo "Доступ для $name отозван"
        ;;
    list)
        { ls -1 "$SECRETS_DIR"/*.secret 2>/dev/null || true; } | xargs -r -n1 basename | sed 's/\.secret$//'
        ;;
    link)
        [[ -n "$name" ]] || usage
        [[ -f "$SECRETS_DIR/$name.secret" ]] || { echo "Пользователь $name не найден" >&2; exit 1; }
        make_link "$name"
        ;;
    *)
        usage
        ;;
esac
USERSCRIPT

chmod 700 /usr/local/bin/mtproxy-user.sh
chown root:root /usr/local/bin/mtproxy-user.sh
ok "Утилита mtproxy-user.sh установлена в /usr/local/bin"

# ─── 8b. Диагностика маскировки и эксплуатационной готовности ──
cat > /usr/local/bin/mtproxy-doctor.sh <<'DOCTORSCRIPT'
#!/bin/bash
# PASS/WARN/FAIL диагностика MTProxy. Не выдаёт фиктивный "score": проверяет
# конкретные эксплуатационные инварианты маскировки.
set -uo pipefail

GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; NC='\033[0m'
pass() { echo -e "${GREEN}[PASS]${NC} $*"; }
warn() { echo -e "${YELLOW}[WARN]${NC} $*"; }
fail() { echo -e "${RED}[FAIL]${NC} $*"; FAILURES=$((FAILURES+1)); }
FAILURES=0

[[ $EUID -eq 0 ]] || { echo "Запустите от root: sudo mtproxy-doctor.sh" >&2; exit 2; }
[[ -f /etc/mtproxy/env ]] || { echo "Не найден /etc/mtproxy/env" >&2; exit 2; }
# shellcheck disable=SC1091
source /etc/mtproxy/env

ENGINE="${ENGINE:-upstream}"
DOMAIN="${FAKE_TLS_DOMAIN:-}"
PORT="${PROXY_PORT:-}"
STATS_PORT="${STATS_PORT:-2398}"

echo "MTProxy doctor: engine=$ENGINE domain=$DOMAIN port=$PORT"

if systemctl is-active --quiet MTProxy.service; then
    pass "systemd service активен"
else
    fail "systemd service не активен"
fi

if [[ -n "$PORT" ]] && ss -lnt 2>/dev/null | awk '{print $4}' | grep -qE "[:.]${PORT}$"; then
    pass "порт $PORT/tcp слушается"
else
    fail "порт $PORT/tcp не слушается"
fi

if [[ "$ENGINE" == "telemt" ]]; then
    if curl -fsS --max-time 5 http://127.0.0.1:9091/v1/health >/dev/null 2>&1; then
        pass "telemt health API доступен только локально и отвечает"
    else
        fail "telemt health API не отвечает на 127.0.0.1:9091"
    fi
else
    if curl -fsS --max-time 5 "http://127.0.0.1:${STATS_PORT}/stats" >/dev/null 2>&1; then
        pass "stats endpoint доступен локально"
    else
        warn "stats endpoint не отвечает локально"
    fi
    if ss -lnt 2>/dev/null | awk '{print $4}' | grep -qE "(^|[^.])0\.0\.0\.0:${STATS_PORT}$|\*:${STATS_PORT}$"; then
        fail "stats endpoint может быть exposed не только на localhost"
    else
        pass "stats endpoint не обнаружен на внешнем интерфейсе"
    fi
    if journalctl -u MTProxy.service -b --no-pager 2>/dev/null | grep -q "Successfully checked domain"; then
        pass "official engine успешно профилировал TLS-ответ домена"
    else
        warn "не найдено 'Successfully checked domain': engine мог перейти в degraded synthetic mode"
    fi
fi

# Проверка fallback: обычный TLS-клиент без валидного MTProxy secret должен
# получить TLS-сессию реального mask/origin, а не молчание или ошибку прокси.
if command -v openssl >/dev/null 2>&1 && [[ -n "$DOMAIN" && -n "$PORT" ]]; then
    proxy_cert=$(echo | timeout 8 openssl s_client -connect "127.0.0.1:${PORT}" -servername "$DOMAIN" -tls1_3 2>/dev/null | openssl x509 -noout -subject -issuer 2>/dev/null)
    direct_cert=$(echo | timeout 8 openssl s_client -connect "${DOMAIN}:443" -servername "$DOMAIN" -tls1_3 2>/dev/null | openssl x509 -noout -subject -issuer 2>/dev/null)
    if [[ -z "$proxy_cert" ]]; then
        fail "fallback probe не вернул TLS-сертификат через прокси"
    elif [[ -z "$direct_cert" ]]; then
        warn "не удалось получить direct certificate для сравнения; fallback сертификат через прокси присутствует"
    else
        proxy_subject=$(printf '%s\n' "$proxy_cert" | sed -n 's/^subject=//p')
        direct_subject=$(printf '%s\n' "$direct_cert" | sed -n 's/^subject=//p')
        proxy_issuer=$(printf '%s\n' "$proxy_cert" | sed -n 's/^issuer=//p')
        direct_issuer=$(printf '%s\n' "$direct_cert" | sed -n 's/^issuer=//p')
        if [[ -n "$proxy_subject" && "$proxy_subject" == "$direct_subject" ]]; then
            pass "fallback certificate subject совпадает с direct origin"
        elif [[ -n "$proxy_issuer" && "$proxy_issuer" == "$direct_issuer" ]]; then
            pass "fallback certificate issuer совпадает с direct origin (CDN может варьировать leaf)"
        else
            warn "fallback certificate отличается от direct origin; проверьте mask/fallback вручную"
        fi
    fi
else
    warn "openssl или параметры домена недоступны — fallback TLS probe пропущен"
fi

# SNI/IP consistency: для high-profile CDN домена mismatch ожидаем, поэтому WARN,
# а не FAIL. Для own-domain это должно быть PASS.
server_ip=$(curl -fsS -4 --max-time 5 https://api.ipify.org 2>/dev/null | tr -d '[:space:]' || true)
domain_ip=$(getent ahostsv4 "$DOMAIN" 2>/dev/null | awk 'NR==1{print $1}' || true)
if [[ -n "$server_ip" && -n "$domain_ip" ]]; then
    if [[ "$server_ip" == "$domain_ip" ]]; then
        pass "DNS A записи домена совпадает с IP сервера (own-domain consistency)"
    else
        warn "SNI/IP mismatch: $DOMAIN резолвится в $domain_ip, сервер имеет $server_ip. Современный DPI может использовать это как fingerprint"
    fi
else
    warn "не удалось сравнить DNS/IP consistency"
fi

if iptables -L MTPROXY_LIMIT -n >/dev/null 2>&1; then
    pass "IPv4 firewall chain MTPROXY_LIMIT существует"
else
    warn "IPv4 firewall chain MTPROXY_LIMIT не найден"
fi
if [[ "${IPV6_ARGS:-}" == "-6" ]]; then
    if ip6tables -L MTPROXY_LIMIT -n >/dev/null 2>&1; then
        pass "IPv6 firewall chain MTPROXY_LIMIT существует"
    else
        warn "IPv6 включён, но IPv6 firewall chain не найден"
    fi
fi

if [[ -n "${PROXY_TAG:-}" ]]; then
    warn "установлен публичный proxy tag; публичные proxy обычно обнаруживаются быстрее"
else
    pass "публичный proxy tag не установлен (private mode)"
fi

echo ""
if [[ "$FAILURES" -eq 0 ]]; then
    echo "Doctor завершён: критических FAIL нет. WARN означают компромиссы маскировки, а не неисправность."
    exit 0
else
    echo "Doctor завершён: FAIL=$FAILURES"
    exit 1
fi
DOCTORSCRIPT
chmod 700 /usr/local/bin/mtproxy-doctor.sh
chown root:root /usr/local/bin/mtproxy-doctor.sh
ok "Утилита mtproxy-doctor.sh установлена"

# ─── 8c. Lockdown и backup/restore утилиты ─────────────────
cat > /usr/local/bin/mtproxy-lockdown.sh <<'LOCKDOWNSCRIPT'
#!/bin/bash
# Временный runtime lockdown: ужесточает SYN rate-limit до strict профиля.
# Не меняет env и не сохраняется как постоянная политика — после переустановки/перезагрузки
# применяются обычные правила installer'а.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Запустите от root" >&2; exit 1; }
# shellcheck disable=SC1091
source /etc/mtproxy/env
cmd="${1:-}"
apply_rules() {
    local tool="$1" limit="$2" burst="$3"
    "$tool" -L MTPROXY_LIMIT -n >/dev/null 2>&1 || return 0
    "$tool" -F MTPROXY_LIMIT
    if [[ "$limit" != "off" ]]; then
        "$tool" -A MTPROXY_LIMIT -m hashlimit --hashlimit-above "$limit" --hashlimit-burst "$burst" \
            --hashlimit-mode srcip --hashlimit-name "mtproxy_lockdown_$tool" -j DROP
    fi
    "$tool" -A MTPROXY_LIMIT -j ACCEPT
}
case "$cmd" in
    on)
        apply_rules iptables "5/min" 10
        [[ "${IPV6_ARGS:-}" == "-6" ]] && apply_rules ip6tables "5/min" 10 || true
        echo on > /run/mtproxy-lockdown
        echo "Lockdown включён: strict 5/min burst 10 (runtime)"
        ;;
    off)
        apply_rules iptables "${RATE_LIMIT:-30/min}" "${RATE_BURST:-30}"
        [[ "${IPV6_ARGS:-}" == "-6" ]] && apply_rules ip6tables "${RATE_LIMIT:-30/min}" "${RATE_BURST:-30}" || true
        rm -f /run/mtproxy-lockdown
        echo "Lockdown выключен: восстановлен профиль ${RATE_LIMIT:-30/min} burst ${RATE_BURST:-30}"
        ;;
    status)
        [[ -f /run/mtproxy-lockdown ]] && echo "on" || echo "off"
        ;;
    *)
        echo "Использование: mtproxy-lockdown.sh on|off|status" >&2
        exit 2
        ;;
esac
LOCKDOWNSCRIPT
chmod 700 /usr/local/bin/mtproxy-lockdown.sh
chown root:root /usr/local/bin/mtproxy-lockdown.sh

cat > /usr/local/bin/mtproxy-export.sh <<'EXPORTSCRIPT'
#!/bin/bash
# Экспорт конфигурации и пользовательских секретов для быстрой эвакуации на новый VPS.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Запустите от root" >&2; exit 1; }
out="${1:-/root/mtproxy-backup-$(date +%Y%m%d-%H%M%S).tar.gz}"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/backup"
cp -a /etc/mtproxy "$tmp/backup/mtproxy"
[[ -f /etc/systemd/system/MTProxy.service ]] && cp -a /etc/systemd/system/MTProxy.service "$tmp/backup/"
{
    echo "created_at=$(date -Is)"
    echo "engine=$(grep -oP '^ENGINE=\K.*' /etc/mtproxy/env 2>/dev/null || echo upstream)"
    echo "warning=contains plaintext proxy secrets; store encrypted"
} > "$tmp/backup/MANIFEST"
tar -C "$tmp/backup" -czf "$out" .
chmod 600 "$out"
echo "Backup создан: $out"
echo "ВНИМАНИЕ: архив содержит секреты пользователей. Храните его зашифрованным."
EXPORTSCRIPT
chmod 700 /usr/local/bin/mtproxy-export.sh
chown root:root /usr/local/bin/mtproxy-export.sh

cat > /usr/local/bin/mtproxy-import.sh <<'IMPORTSCRIPT'
#!/bin/bash
# Импорт backup, созданного mtproxy-export.sh. Требует уже установленный совместимый engine.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Запустите от root" >&2; exit 1; }
archive="${1:-}"
[[ -n "$archive" && -f "$archive" ]] || { echo "Использование: mtproxy-import.sh backup.tar.gz" >&2; exit 2; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
tar -xzf "$archive" -C "$tmp"
[[ -d "$tmp/mtproxy" ]] || { echo "В архиве нет каталога mtproxy" >&2; exit 1; }
systemctl stop MTProxy.service 2>/dev/null || true
mkdir -p /etc/mtproxy
cp -a "$tmp/mtproxy/." /etc/mtproxy/
chmod 700 /etc/mtproxy /etc/mtproxy/secrets.d 2>/dev/null || true
chmod 600 /etc/mtproxy/env /etc/mtproxy/secrets.d/*.secret 2>/dev/null || true
if [[ -f "$tmp/MTProxy.service" ]]; then
    cp -a "$tmp/MTProxy.service" /etc/systemd/system/MTProxy.service
fi
systemctl daemon-reload
systemctl restart MTProxy.service
echo "Backup импортирован, сервис перезапущен. Выполните: sudo mtproxy-doctor.sh"
IMPORTSCRIPT
chmod 700 /usr/local/bin/mtproxy-import.sh
chown root:root /usr/local/bin/mtproxy-import.sh
ok "Утилиты lockdown/export/import установлены"

# ─── 8d. Own-domain decoy: реальный HTTPS сайт за telemt mask ──
if [[ "$DEPLOYMENT_MODE" == "own-domain" ]]; then
    info "Настраиваю own-domain decoy для $FAKE_TLS_DOMAIN..."

    PUBLIC_IP_CHECK=$(detect_external_ip)
    [[ "$PUBLIC_IP_CHECK" != "YOUR_SERVER_IP" ]] || fail "Не удалось определить публичный IP для проверки DNS own-domain"
    DNS_MATCH=0
    while read -r resolved_ip _; do
        [[ "$resolved_ip" == "$PUBLIC_IP_CHECK" ]] && DNS_MATCH=1 && break
    done < <(getent ahostsv4 "$FAKE_TLS_DOMAIN" 2>/dev/null)
    if [[ "$DNS_MATCH" != "1" ]]; then
        fail "Домен $FAKE_TLS_DOMAIN не указывает на публичный IP сервера $PUBLIC_IP_CHECK. Настройте A-запись и повторите."
    fi
    ok "DNS consistency: $FAKE_TLS_DOMAIN указывает на $PUBLIC_IP_CHECK"

    if port_in_use 80 && ! systemctl is-active --quiet nginx 2>/dev/null; then
        fail "Порт 80 занят не nginx. Он нужен для Let's Encrypt HTTP-01 в own-domain режиме"
    fi

    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nginx certbot > /dev/null 2>&1 \
        || fail "Не удалось установить nginx/certbot"

    mkdir -p /var/www/mtproxy-decoy
    cat > /var/www/mtproxy-decoy/index.html <<'DECOYHTML'
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Welcome</title>
  <style>
    body{margin:0;font-family:system-ui,-apple-system,Segoe UI,sans-serif;background:#f6f8fb;color:#1f2937}
    main{max-width:760px;margin:12vh auto;padding:40px;background:white;border-radius:18px;box-shadow:0 18px 50px #1f293722}
    h1{margin-top:0;font-size:32px} p{line-height:1.65;color:#4b5563}
    .tag{display:inline-block;padding:6px 12px;border-radius:999px;background:#eef2ff;color:#3730a3;font-size:13px}
  </style>
</head>
<body><main><span class="tag">Service online</span><h1>Welcome</h1><p>This website is operational. Please use your personalized access details or contact the site administrator if you expected different content.</p></main></body>
</html>
DECOYHTML
    chown -R www-data:www-data /var/www/mtproxy-decoy 2>/dev/null || true

    rm -f /etc/nginx/sites-enabled/default
    cat > /etc/nginx/sites-available/mtproxy-decoy <<EOF
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name $FAKE_TLS_DOMAIN;
    root /var/www/mtproxy-decoy;
    index index.html;

    location /.well-known/acme-challenge/ {
        try_files \$uri =404;
    }

    location / {
        return 301 https://\$host\$request_uri;
    }
}
EOF
    ln -sf /etc/nginx/sites-available/mtproxy-decoy /etc/nginx/sites-enabled/mtproxy-decoy
    nginx -t > /dev/null 2>&1 || fail "Некорректная начальная конфигурация nginx"
    systemctl enable --now nginx > /dev/null 2>&1 || fail "Не удалось запустить nginx"

    # Открываем HTTP-01 заранее, если UFW уже используется.
    if command -v ufw &>/dev/null; then
        ufw allow 80/tcp > /dev/null 2>&1 || true
    fi

    CERTBOT_ARGS=(certonly --webroot -w /var/www/mtproxy-decoy -d "$FAKE_TLS_DOMAIN" --non-interactive --agree-tos)
    if [[ -n "$LETSENCRYPT_EMAIL" ]]; then
        CERTBOT_ARGS+=(--email "$LETSENCRYPT_EMAIL")
    else
        CERTBOT_ARGS+=(--register-unsafely-without-email)
        warn "Email для Let's Encrypt не указан; используется --register-unsafely-without-email"
    fi
    if [[ ! -s "/etc/letsencrypt/live/$FAKE_TLS_DOMAIN/fullchain.pem" ]]; then
        certbot "${CERTBOT_ARGS[@]}" || fail "Let's Encrypt не выдал сертификат. Проверьте DNS, доступность порта 80 снаружи и повторите установку"
    fi

    cat > /etc/nginx/sites-available/mtproxy-decoy <<EOF
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name $FAKE_TLS_DOMAIN;
    root /var/www/mtproxy-decoy;
    index index.html;

    location /.well-known/acme-challenge/ {
        try_files \$uri =404;
    }

    location / {
        return 301 https://\$host\$request_uri;
    }
}

server {
    listen 127.0.0.1:8443 ssl;
    server_name $FAKE_TLS_DOMAIN;
    root /var/www/mtproxy-decoy;
    index index.html;

    ssl_certificate     /etc/letsencrypt/live/$FAKE_TLS_DOMAIN/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/$FAKE_TLS_DOMAIN/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_cache shared:MTProxyDecoySSL:10m;
    ssl_session_timeout 1d;

    add_header X-Content-Type-Options nosniff always;
    add_header Referrer-Policy strict-origin-when-cross-origin always;

    location / {
        try_files \$uri \$uri/ =404;
    }
}
EOF
    nginx -t > /dev/null 2>&1 || fail "Некорректная HTTPS конфигурация nginx"
    systemctl reload nginx

    mkdir -p /etc/letsencrypt/renewal-hooks/deploy
    cat > /etc/letsencrypt/renewal-hooks/deploy/mtproxy-decoy-reload.sh <<'RELOADHOOK'
#!/bin/sh
systemctl reload nginx 2>/dev/null || true
RELOADHOOK
    chmod 700 /etc/letsencrypt/renewal-hooks/deploy/mtproxy-decoy-reload.sh
    systemctl enable certbot.timer > /dev/null 2>&1 || true

    ok "Own-domain decoy готов: реальный HTTPS сайт доступен telemt как 127.0.0.1:8443"
fi

# ─── 9. Конфигурация systemd-сервиса ──────────────────────
info "Создаю systemd-сервис..."

# Права на директорию engine
if [[ "$ENGINE" == "upstream" ]]; then
    chown -R mtproxy:mtproxy "$INSTALL_DIR"
else
    chown -R telemt:telemt /var/lib/telemt
fi

# Определение NAT-конфигурации (для облачных VPS)
INTERNAL_IP=$(detect_internal_ip)
SERVER_IP_TMP=$(detect_external_ip)
NAT_INFO=""
# Фильтруем приватные IP в SERVER_IP_TMP — fallback ip route не должен попасть в ссылку
is_private_ip() { [[ "$1" =~ ^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|127\.) ]]; }
if [[ -n "$INTERNAL_IP" && "$INTERNAL_IP" != "$SERVER_IP_TMP" && "$SERVER_IP_TMP" != "YOUR_SERVER_IP" ]] && ! is_private_ip "$SERVER_IP_TMP"; then
    NAT_INFO="--nat-info ${INTERNAL_IP}:${SERVER_IP_TMP}"
fi

PID_MAX=$(cat /proc/sys/kernel/pid_max 2>/dev/null || echo 32768)
NS_LAST_PID=$(cat /proc/sys/kernel/ns_last_pid 2>/dev/null || echo 0)
USE_UNSHARE=0

case "$FORCE_UNSHARE" in
    1) USE_UNSHARE=1 ;;
    0) USE_UNSHARE=0 ;;
    auto)
        # MTProxy падает на assert при PID > 65535, поэтому включаем PID namespace заранее.
        if [[ "$ENGINE" == "upstream" && ( "$PID_MAX" -gt 65535 || "$NS_LAST_PID" -gt 65535 ) ]]; then
            USE_UNSHARE=1
        fi
        ;;
esac

if [[ "$USE_UNSHARE" -eq 1 ]]; then
    if [[ ! -x /usr/bin/unshare ]]; then
        fail "Требуется /usr/bin/unshare (пакет util-linux), но он не найден"
    fi
    EXEC_PREFIX="/usr/bin/unshare --pid --fork --mount-proc --"
    info "Включён PID namespace workaround (FORCE_UNSHARE=$FORCE_UNSHARE, pid_max=$PID_MAX, ns_last_pid=$NS_LAST_PID)"
else
    EXEC_PREFIX=""
    info "PID namespace workaround не требуется (FORCE_UNSHARE=$FORCE_UNSHARE, pid_max=$PID_MAX, ns_last_pid=$NS_LAST_PID)"
fi

# ─── 9a. IPv6 (опционально, -6 включает поддержку IPv6) ────
IPV6_ARGS=""
IPV6_ADDR=""
if [[ "$ENABLE_IPV6" == "1" ]]; then
    IPV6_ADDR=$(curl -s -6 --max-time 5 https://api64.ipify.org 2>/dev/null | tr -d '[:space:]' || true)
    if [[ "$IPV6_ADDR" =~ : ]]; then
        IPV6_ARGS="-6"
        ok "IPv6 включён: $IPV6_ADDR"
    else
        warn "Публичный IPv6 не обнаружен — флаг --ipv6 проигнорирован"
        IPV6_ADDR=""
    fi
fi

# ─── 9b. Сохранение настроек в env-файл (для переустановки и mtproxy-user.sh) ──
# Безопасная запись: экранируем значения через %q, чтобы source не выполнить инъекцию
{
    printf 'INSTALL_DIR=%q\n' "$INSTALL_DIR"
    printf 'CONFIG_DIR=%q\n' "$CONFIG_DIR"
    printf 'STATS_PORT=%q\n' "$STATS_PORT"
    printf 'PROXY_PORT=%q\n' "$PROXY_PORT"
    printf 'WORKERS=%q\n' "$WORKERS"
    printf 'FAKE_TLS_DOMAIN=%q\n' "$FAKE_TLS_DOMAIN"
    printf 'FAKE_TLS_DOMAINS=%q\n' "$FAKE_TLS_DOMAINS"
    printf 'ENGINE=%q\n' "$ENGINE"
    printf 'DEPLOYMENT_MODE=%q\n' "$DEPLOYMENT_MODE"
    printf 'RATE_PROFILE=%q\n' "$RATE_PROFILE"
    printf 'RATE_LIMIT=%q\n' "$RATE_LIMIT"
    printf 'RATE_BURST=%q\n' "$RATE_BURST"
    printf 'SCANNER_SHIELD=%q\n' "$SCANNER_SHIELD"
    printf 'LETSENCRYPT_EMAIL=%q\n' "$LETSENCRYPT_EMAIL"
    printf 'USER_MAX_UNIQUE_IPS=%q\n' "$USER_MAX_UNIQUE_IPS"
    printf 'PROXY_TAG=%q\n' "$PROXY_TAG"
    printf 'NAT_INFO=%q\n' "$NAT_INFO"
    printf 'EXEC_PREFIX=%q\n' "$EXEC_PREFIX"
    printf 'IPV6_ARGS=%q\n' "$IPV6_ARGS"
    printf 'IPV6_ADDR=%q\n' "$IPV6_ADDR"
} > "$CONFIG_DIR/env"
chmod 600 "$CONFIG_DIR/env"
chown root:root "$CONFIG_DIR/env"

# ─── 9c. Wrapper-скрипт (секреты читаются в рантайме, а не хранятся в unit) ──
cat > "$CONFIG_DIR/run.sh" <<'RUNSCRIPT'
#!/bin/bash
set -euo pipefail
# shellcheck disable=SC1091
source /etc/mtproxy/env

if [[ "${ENGINE:-upstream}" == "telemt" ]]; then
    # telemt не принимает users через CLI, поэтому wrapper атомарно пересобирает
    # TOML при каждом запуске. Это также делает add/del пользователя простым restart.
    umask 077
    mkdir -p /etc/telemt /var/lib/telemt/tlsfront
    IFS=',' read -ra DOMAIN_ARRAY <<< "${FAKE_TLS_DOMAINS:-$FAKE_TLS_DOMAIN}"
    TLS_DOMAIN_PRIMARY="${DOMAIN_ARRAY[0]:-$FAKE_TLS_DOMAIN}"

    TMP_CONFIG=$(mktemp /etc/telemt/telemt.toml.XXXXXX)
    {
        cat <<EOF
[general]
use_middle_proxy = true
log_level = "normal"
EOF
        if [[ -n "${PROXY_TAG:-}" ]]; then
            printf 'ad_tag = "%s"\n' "$PROXY_TAG"
        fi
        cat <<EOF

[general.modes]
classic = false
secure = false
tls = true

[general.links]
show = "*"
EOF
        if [[ "${IPV6_ARGS:-}" == "-6" ]]; then
            cat <<EOF

[network]
ipv6 = true
prefer = 4
EOF
        fi
        cat <<EOF

[server]
port = $PROXY_PORT

[server.api]
enabled = true
listen = "127.0.0.1:9091"
whitelist = ["127.0.0.1/32", "::1/128"]
minimal_runtime_enabled = false
minimal_runtime_cache_ttl_ms = 1000

[[server.listeners]]
ip = "0.0.0.0"
EOF
        if [[ "${IPV6_ARGS:-}" == "-6" ]]; then
            cat <<EOF

[[server.listeners]]
ip = "::"
EOF
        fi
        cat <<EOF

[censorship]
tls_domain = "$TLS_DOMAIN_PRIMARY"
EOF
        if [[ ${#DOMAIN_ARRAY[@]} -gt 1 ]]; then
            printf 'tls_domains = ['
            sep=""
            for d in "${DOMAIN_ARRAY[@]:1}"; do
                printf '%s"%s"' "$sep" "$d"
                sep=", "
            done
            printf ']\n'
        fi
        cat <<EOF
mask = true
tls_emulation = true
tls_front_dir = "/var/lib/telemt/tlsfront"
mask_shape_hardening = true
EOF
        if [[ "${DEPLOYMENT_MODE:-standard}" == "own-domain" ]]; then
            cat <<EOF
unknown_sni_action = "mask"
mask_host = "127.0.0.1"
mask_port = 8443
EOF
        else
            cat <<EOF
unknown_sni_action = "drop"
EOF
        fi
        cat <<EOF

[access]
user_max_unique_ips_global_each = ${USER_MAX_UNIQUE_IPS:-0}
user_max_unique_ips_mode = "active_window"
user_max_unique_ips_window_secs = 30

[access.users]
EOF
        for f in /etc/mtproxy/secrets.d/*.secret; do
            [[ -e "$f" ]] || continue
            user_name=$(basename "$f" .secret)
            user_secret=$(tr -d '[:space:]' < "$f")
            printf '"%s" = "%s"\n' "$user_name" "$user_secret"
        done
    } > "$TMP_CONFIG"
    chmod 640 "$TMP_CONFIG"
    mv "$TMP_CONFIG" /etc/telemt/telemt.toml
    chown root:telemt /etc/telemt/telemt.toml

    exec /usr/local/bin/telemt run \
        --run-as-user telemt \
        --run-as-group telemt \
        --working-dir /var/lib/telemt \
        /etc/telemt/telemt.toml
fi

ARGS=(
    -u mtproxy
    -p "$STATS_PORT"
    -H "$PROXY_PORT"
    --http-stats
    --aes-pwd "$INSTALL_DIR/proxy-secret"
    "$INSTALL_DIR/proxy-multi.conf"
    -M "$WORKERS"
)
# upstream поддерживает несколько --domain; primary идёт первым
IFS=',' read -ra DOMAIN_ARRAY <<< "${FAKE_TLS_DOMAINS:-$FAKE_TLS_DOMAIN}"
for d in "${DOMAIN_ARRAY[@]}"; do
    [[ -n "$d" ]] && ARGS+=(--domain "$d")
done
# NAT и IPv6 — опционально
if [[ -n "${NAT_INFO:-}" ]]; then
    read -ra NAT_ARGS <<< "$NAT_INFO"
    ARGS+=("${NAT_ARGS[@]}")
fi
[[ -n "${IPV6_ARGS:-}" ]] && ARGS+=("$IPV6_ARGS")
[[ -n "${PROXY_TAG:-}" ]] && ARGS+=(-P "$PROXY_TAG")
# Секреты подмешиваем в рантайме, а не в unit — не видны через systemctl cat.
# Важно: аргументы процесса всё равно могут быть видны в ps/procfs, поэтому
# рекомендуется hidepid=2 для /proc на многопользовательских системах.
for f in /etc/mtproxy/secrets.d/*.secret; do
    [[ -e "$f" ]] || continue
    ARGS+=(-S "$(cat "$f")")
done
exec "$INSTALL_DIR/objs/bin/mtproto-proxy" "${ARGS[@]}"
RUNSCRIPT
chmod 700 "$CONFIG_DIR/run.sh"
chown root:root "$CONFIG_DIR/run.sh"

# ─── 9c1. Unit-файл (без секретов) + hardening ──────────
# Примечание: NoNewPrivileges=true не блокирует setuid() вниз (root→mtproxy via -u),
# но запрещает новые привилегии через exec. Сброс привилегий выполняет сам mtproto-proxy.
if [[ "$ENGINE" == "telemt" ]]; then
    SERVICE_WORKING_DIR="/var/lib/telemt"
    SERVICE_RW_PATHS="/etc/telemt /var/lib/telemt"
else
    SERVICE_WORKING_DIR="$INSTALL_DIR"
    SERVICE_RW_PATHS="$INSTALL_DIR"
fi
cat > /etc/systemd/system/MTProxy.service <<EOF
[Unit]
Description=MTProxy Telegram Proxy
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=60
StartLimitBurst=5

[Service]
Type=simple
WorkingDirectory=$SERVICE_WORKING_DIR
ExecStart=${EXEC_PREFIX} $CONFIG_DIR/run.sh
KillMode=control-group
Restart=on-failure
RestartSec=5
TimeoutStopSec=10
LimitNOFILE=65536
TasksMax=512
MemoryMax=256M
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=$SERVICE_RW_PATHS
ProtectHome=true
PrivateTmp=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
LockPersonality=true
RestrictSUIDSGID=true
RestrictRealtime=true
RemoveIPC=true
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable MTProxy.service > /dev/null 2>&1
if ! systemctl restart MTProxy.service; then
    journalctl -u MTProxy.service --no-pager -n 20
    fail "Не удалось запустить сервис MTProxy. Логи выведены выше."
fi
ok "Сервис MTProxy запущен и добавлен в автозагрузку"

# ─── 9d. Watchdog: автовосстановление сервиса ──────────────
cat > "$CONFIG_DIR/watchdog.sh" <<'WATCHDOGSCRIPT'
#!/bin/bash
# Watchdog MTProxy: проверка активности и эндпоинта статистики
set -uo pipefail

# Защита от параллельных срабатываний таймера (поставил и забыл)
exec 9>/run/mtproxy-watchdog.lock 2>/dev/null || exec 9>/tmp/mtproxy-watchdog.lock
flock -n 9 || exit 0

# shellcheck disable=SC1091
source /etc/mtproxy/env
FAILS_FILE="/run/mtproxy-watchdog.fails"
LOG_TAG="mtproxy-watchdog"

if ! systemctl is-active --quiet MTProxy.service; then
    logger -t "$LOG_TAG" "Сервис не активен — перезапуск"
    systemctl restart MTProxy.service
    exit 0
fi

if [[ "${ENGINE:-upstream}" == "telemt" ]]; then
    HEALTH_URL="http://127.0.0.1:9091/v1/health"
else
    HEALTH_URL="http://127.0.0.1:${STATS_PORT}/stats"
fi

if curl -s --max-time 5 "$HEALTH_URL" > /dev/null 2>&1; then
    rm -f "$FAILS_FILE"
else
    fails=$(( $(cat "$FAILS_FILE" 2>/dev/null || echo 0) + 1 ))
    echo "$fails" > "$FAILS_FILE"
    if [[ "$fails" -ge 3 ]]; then
        logger -t "$LOG_TAG" "Эндпоинт статистики недоступен ${fails} проверок подряд — перезапуск"
        systemctl restart MTProxy.service
        rm -f "$FAILS_FILE"
    fi
fi
WATCHDOGSCRIPT

chmod 700 "$CONFIG_DIR/watchdog.sh"
chown root:root "$CONFIG_DIR/watchdog.sh"

cat > /etc/systemd/system/mtproxy-watchdog.service <<EOF
[Unit]
Description=MTProxy watchdog check
After=MTProxy.service

[Service]
Type=oneshot
ExecStart=$CONFIG_DIR/watchdog.sh
EOF

cat > /etc/systemd/system/mtproxy-watchdog.timer <<EOF
[Unit]
Description=MTProxy watchdog timer

[Timer]
OnBootSec=2min
OnUnitActiveSec=2min
Unit=mtproxy-watchdog.service

[Install]
WantedBy=timers.target
EOF

systemctl daemon-reload
systemctl enable --now mtproxy-watchdog.timer > /dev/null 2>&1
ok "Watchdog настроен (проверка каждые 2 минуты)"

# ─── 10. Настройка планировщика обновлений ─────────────────
CRON_CMD="$CONFIG_DIR/update_config.sh"
CRON_LINE="0 4 * * * $CRON_CMD"

# Еженедельное обновление бинарника с откатом при неудачной сборке
cat > "$CONFIG_DIR/update_binary.sh" <<'BINSCRIPT'
#!/bin/bash
# Еженедельное обновление mtproto-proxy из upstream с откатом
set -euo pipefail

INSTALL_DIR="/opt/MTProxy"
LOG_TAG="mtproxy-update-bin"

# Для telemt бинарник обновляется отдельной процедурой/переустановкой,
# чтобы не смешивать релизные артефакты разных engine.
if grep -q '^ENGINE=telemt' /etc/mtproxy/env 2>/dev/null; then
    exit 0
fi

cd "$INSTALL_DIR"
if ! git config --global --get safe.directory 2>/dev/null | grep -qxF "$INSTALL_DIR"; then
    git config --global --add safe.directory "$INSTALL_DIR"
fi
git fetch --quiet origin

LOCAL=$(git rev-parse HEAD)
REMOTE=$(git rev-parse '@{u}' 2>/dev/null || echo "$LOCAL")
[[ "$LOCAL" == "$REMOTE" ]] && exit 0

if ! git merge --ff-only "$REMOTE" > /dev/null 2>&1; then
    logger -t "$LOG_TAG" "Ошибка: fast-forward до $REMOTE не удался"
    exit 1
fi

BACKUP=$(mktemp -p "$INSTALL_DIR" .mtproxy-backup.XXXXXX)
cp -a objs/bin/mtproto-proxy "$BACKUP" 2>/dev/null || true

if make -j"$(nproc)" > /tmp/mtproxy-build.log 2>&1; then
    chown -R mtproxy:mtproxy "$INSTALL_DIR"
    # CONFIG_DIR/run.sh и secrets должны оставаться root:root
    chown root:root "$INSTALL_DIR" 2>/dev/null || true
    systemctl restart MTProxy.service || true
    sleep 3
    if systemctl is-active --quiet MTProxy.service; then
        logger -t "$LOG_TAG" "Обновлён до ${REMOTE:0:8}"
        rm -f "$BACKUP" /tmp/mtproxy-build.log
        exit 0
    fi
    logger -t "$LOG_TAG" "Сервис не поднялся после сборки ${REMOTE:0:8}"
else
    logger -t "$LOG_TAG" "Сборка не удалась для ${REMOTE:0:8}: $(tail -n 20 /tmp/mtproxy-build.log 2>/dev/null | tr '\n' ' ')"
fi

# Откат при неудачной сборке или падении сервиса
if [[ -s "$BACKUP" ]]; then
    cp -a "$BACKUP" objs/bin/mtproto-proxy
    chown mtproxy:mtproxy objs/bin/mtproto-proxy
    chown root:root "$INSTALL_DIR" 2>/dev/null || true
    systemctl restart MTProxy.service || true
    logger -t "$LOG_TAG" "Ошибка обновления до ${REMOTE:0:8} — выполнен откат"
else
    logger -t "$LOG_TAG" "Ошибка обновления до ${REMOTE:0:8}, бэкап недоступен"
fi
rm -f "$BACKUP"
exit 1
BINSCRIPT

chmod 700 "$CONFIG_DIR/update_binary.sh"
chown root:root "$CONFIG_DIR/update_binary.sh"

CRON_BIN_LINE="17 3 * * 0 $CONFIG_DIR/update_binary.sh"
( { crontab -l 2>/dev/null || true; } | { grep -v "update_config\|getProxyConfig\|update_binary" || true; } ; echo "$CRON_LINE" ; echo "$CRON_BIN_LINE" ) | crontab -
ok "Cron настроен: конфиг ежедневно в 04:00, бинарник еженедельно (вс 03:17)"

# ─── 11. Настройка ограничения частоты соединений ──────────
RLIMIT_CHAIN="MTPROXY_LIMIT"

cleanup_rate_chain() {
    local cmd="$1"
    local p
    for p in "$PROXY_PORT" "${MIGRATED_PROXY_PORT:-}"; do
        [[ -n "$p" && "$p" != "0" ]] || continue
        "$cmd" -D INPUT -p tcp --dport "$p" -m conntrack --ctstate NEW -j "$RLIMIT_CHAIN" 2>/dev/null || true
    done
    "$cmd" -F "$RLIMIT_CHAIN" 2>/dev/null || true
    "$cmd" -X "$RLIMIT_CHAIN" 2>/dev/null || true
}

setup_rate_chain() {
    local cmd="$1" family="$2"
    cleanup_rate_chain "$cmd"
    "$cmd" -N "$RLIMIT_CHAIN" 2>/dev/null || return 1
    if [[ "$RATE_LIMIT" != "off" ]]; then
        "$cmd" -A "$RLIMIT_CHAIN" -m hashlimit \
            --hashlimit-above "$RATE_LIMIT" \
            --hashlimit-burst "$RATE_BURST" \
            --hashlimit-mode srcip \
            --hashlimit-name "mtproxy_ratelimit_${family}" \
            -j DROP 2>/dev/null || return 1
    fi
    "$cmd" -A "$RLIMIT_CHAIN" -j ACCEPT 2>/dev/null || return 1
    "$cmd" -I INPUT -p tcp --dport "$PROXY_PORT" -m conntrack --ctstate NEW -j "$RLIMIT_CHAIN" 2>/dev/null || return 1
    return 0
}

if command -v iptables &>/dev/null; then
    info "Настраиваю rate-limiting/firewall chain..."
    if setup_rate_chain iptables ipv4; then
        if [[ "$RATE_LIMIT" == "off" ]]; then
            ok "Rate-limiting отключён; порт $PROXY_PORT/tcp разрешён в iptables"
        else
            ok "IPv4 rate-limiting: $RATE_LIMIT (burst $RATE_BURST) на IP"
        fi
    else
        warn "Не удалось настроить IPv4 rate-limiting (модули hashlimit/conntrack недоступны)"
    fi
else
    warn "iptables не найден — IPv4 rate-limiting не настроен"
fi

if [[ "$ENABLE_IPV6" == "1" ]]; then
    if command -v ip6tables &>/dev/null; then
        if setup_rate_chain ip6tables ipv6; then
            if [[ "$RATE_LIMIT" == "off" ]]; then
                ok "IPv6 firewall chain настроен без rate-limiting"
            else
                ok "IPv6 rate-limiting: $RATE_LIMIT (burst $RATE_BURST) на IP"
            fi
        else
            warn "Не удалось настроить IPv6 rate-limiting"
        fi
    else
        warn "ip6tables не найден — IPv6 остаётся без паритетного rate-limiting"
    fi
fi

# ─── 11a. Опциональный scanner-shield на обновляемых abuse-list ──
if [[ "$SCANNER_SHIELD" == "1" ]]; then
    info "Настраиваю scanner-shield (FireHOL abuse list + NetAPI, опционально)..."
    if ! command -v ipset &>/dev/null; then
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ipset > /dev/null 2>&1 || true
    fi

    cat > "$CONFIG_DIR/update_scanner_shield.sh" <<'SCANNERSCRIPT'
#!/bin/bash
# Обновление ipset scanner-shield из FireHOL abuse list и списка атакующих адресов NetAPI
# (последние 48 часов). При ошибке старый set сохраняется, недоступный источник пропускается.
set -uo pipefail
exec 9>/run/mtproxy-scanner-shield.lock 2>/dev/null || exec 9>/tmp/mtproxy-scanner-shield.lock
flock -n 9 || exit 0
command -v ipset >/dev/null 2>&1 || exit 1
urls=(
    "https://iplists.firehol.org/files/firehol_abusers_1d.netset"
    "https://netapi.com/api2/netapi-compromised-ips.txt"
)
tmpfile=$(mktemp)
trap 'rm -f "$tmpfile" "$tmpfile.restore"; ipset destroy mtproxy_scanner_new 2>/dev/null; ipset destroy mtproxy_scanner6_new 2>/dev/null' EXIT
for url in "${urls[@]}"; do
    if ! curl -fsSL --max-time 30 "$url"; then
        logger -t mtproxy-scanner-shield "not loaded: $url"
    fi
    echo
done > "$tmpfile"

ipset create mtproxy_scanner hash:net -exist 2>/dev/null
ipset create mtproxy_scanner6 hash:net family inet6 -exist 2>/dev/null
ipset create mtproxy_scanner_new hash:net -exist 2>/dev/null || exit 1
ipset create mtproxy_scanner6_new hash:net family inet6 -exist 2>/dev/null || exit 1
ipset flush mtproxy_scanner_new
ipset flush mtproxy_scanner6_new

# Одна загрузка через ipset restore: по одному адресу десятки тысяч записей грузились бы около минуты.
count4=0
count6=0
while read -r line; do
    line="${line%%#*}"
    line="${line//[[:space:]]/}"
    [[ -n "$line" ]] || continue
    if [[ "$line" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(/([1-9]|[12][0-9]|3[0-2]))?$ ]]; then
        echo "add mtproxy_scanner_new $line"
        count4=$((count4+1))
    elif [[ "$line" == *:* && "$line" =~ ^[0-9A-Fa-f:]+(/([1-9]|[1-9][0-9]|1[01][0-9]|12[0-8]))?$ ]]; then
        echo "add mtproxy_scanner6_new $line"
        count6=$((count6+1))
    fi
done < "$tmpfile" > "$tmpfile.restore"

[[ "$count4" -gt 10 || "$count6" -gt 10 ]] || exit 1
ipset -exist restore < "$tmpfile.restore" 2>/dev/null || exit 1
ipset swap mtproxy_scanner_new mtproxy_scanner
ipset swap mtproxy_scanner6_new mtproxy_scanner6
logger -t mtproxy-scanner-shield "updated: ipv4=$count4 ipv6=$count6"
SCANNERSCRIPT
    chmod 700 "$CONFIG_DIR/update_scanner_shield.sh"
    chown root:root "$CONFIG_DIR/update_scanner_shield.sh"

    # iptables-restore не сможет загрузить правила, ссылающиеся на отсутствующие ipset.
    # Поэтому пустые sets создаются до netfilter-persistent, а cron позже наполняет их.
    cat > "$CONFIG_DIR/init_scanner_ipsets.sh" <<'INITIPSETSCRIPT'
#!/bin/bash
set -u
command -v ipset >/dev/null 2>&1 || exit 0
ipset create mtproxy_scanner hash:net -exist 2>/dev/null || true
ipset create mtproxy_scanner6 hash:net family inet6 -exist 2>/dev/null || true
exit 0
INITIPSETSCRIPT
    chmod 700 "$CONFIG_DIR/init_scanner_ipsets.sh"
    chown root:root "$CONFIG_DIR/init_scanner_ipsets.sh"
    cat > /etc/systemd/system/mtproxy-scanner-ipsets.service <<EOF
[Unit]
Description=Create MTProxy scanner ipsets before firewall restore
DefaultDependencies=no
Before=netfilter-persistent.service network-pre.target
Wants=network-pre.target

[Service]
Type=oneshot
ExecStart=$CONFIG_DIR/init_scanner_ipsets.sh
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable mtproxy-scanner-ipsets.service > /dev/null 2>&1 || true
    "$CONFIG_DIR/init_scanner_ipsets.sh"

    # Rules создаются даже при временной ошибке загрузки: ipset уже существует,
    # а cron наполнит его позже. Иначе первый сбой сети навсегда отключал бы shield.
    if command -v iptables &>/dev/null; then
        iptables -C INPUT -p tcp --dport "$PROXY_PORT" -m set --match-set mtproxy_scanner src -j DROP 2>/dev/null || \
            iptables -I INPUT 1 -p tcp --dport "$PROXY_PORT" -m set --match-set mtproxy_scanner src -j DROP 2>/dev/null || true
    fi
    if [[ "$ENABLE_IPV6" == "1" ]] && command -v ip6tables &>/dev/null; then
        ip6tables -C INPUT -p tcp --dport "$PROXY_PORT" -m set --match-set mtproxy_scanner6 src -j DROP 2>/dev/null || \
            ip6tables -I INPUT 1 -p tcp --dport "$PROXY_PORT" -m set --match-set mtproxy_scanner6 src -j DROP 2>/dev/null || true
    fi

    if "$CONFIG_DIR/update_scanner_shield.sh"; then
        ok "scanner-shield включён и будет обновляться ежедневно"
    else
        warn "Не удалось загрузить scanner-shield list сейчас; правила установлены, обновление повторится по cron"
    fi
    ( { crontab -l 2>/dev/null || true; } | { grep -v "update_scanner_shield" || true; } ; echo "25 4 * * * $CONFIG_DIR/update_scanner_shield.sh" ; echo "@reboot sleep 30; $CONFIG_DIR/update_scanner_shield.sh" ) | crontab -
fi

# ─── 12. Конфигурация межсетевого экрана ───────────────────
if command -v ufw &> /dev/null; then
    if ufw status | grep -qi inactive; then
        warn "UFW не активен — правило добавлено, но фаервол выключен"
    fi
    ufw allow "$PROXY_PORT"/tcp > /dev/null 2>&1
    ok "UFW: порт $PROXY_PORT/tcp открыт"
elif command -v firewall-cmd &> /dev/null; then
    if ! firewall-cmd --state >/dev/null 2>&1; then
        warn "firewalld не активен — правило добавлено, но фаервол выключен"
    fi
    firewall-cmd --permanent --add-port="$PROXY_PORT"/tcp > /dev/null 2>&1 || true
    firewall-cmd --reload > /dev/null 2>&1 || true
    ok "firewalld: порт $PROXY_PORT/tcp открыт"
elif command -v iptables &> /dev/null; then
    ok "iptables: порт $PROXY_PORT/tcp открыт через MTPROXY_LIMIT"
else
    warn "Межсетевой экран не обнаружен — откройте порт $PROXY_PORT/tcp вручную"
fi

# Rate-limit/scanner-shield chains должны переживать перезагрузку независимо от того,
# используется ли UFW/firewalld для базового открытия порта.
if command -v iptables &> /dev/null; then
    if ! dpkg -s iptables-persistent &>/dev/null 2>&1; then
        info "Устанавливаю iptables-persistent для сохранения правил..."
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq iptables-persistent > /dev/null 2>&1 || true
    fi
    if command -v netfilter-persistent &> /dev/null; then
        netfilter-persistent save > /dev/null 2>&1 || true
        ok "iptables/ip6tables: правила сохранены (устойчивы к перезагрузке)"
    else
        warn "Не удалось сохранить правила iptables — установите iptables-persistent вручную"
    fi
fi

# ─── 12a. Сетевой тюнинг (опционально, --tune-net) ─────────
if [[ "$TUNE_NET" == "1" ]]; then
    info "Применяю сетевой тюнинг (BBR, буферы, backlog)..."
    cat > /etc/sysctl.d/90-mtproxy.conf <<EOF
# MTProxy: пропускная способность и устойчивость
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
net.core.somaxconn=4096
net.ipv4.tcp_max_syn_backlog=8192
net.core.rmem_max=16777216
net.core.wmem_max=16777216
net.ipv4.tcp_rmem=4096 87380 16777216
net.ipv4.tcp_wmem=4096 65536 16777216
EOF
    sysctl --system > /dev/null 2>&1 || warn "Не все параметры sysctl применились"
    ok "Сетевой тюнинг применён (/etc/sysctl.d/90-mtproxy.conf)"
fi

# ─── 12b. Ограничение объёма журнала ───────────────────────
mkdir -p /etc/systemd/journald.conf.d
cat > /etc/systemd/journald.conf.d/90-mtproxy.conf <<EOF
[Journal]
SystemMaxUse=200M
EOF
systemctl restart systemd-journald > /dev/null 2>&1 || true

# ─── 13. Определение внешнего IP-адреса сервера ────────────
info "Определяю внешний IP-адрес..."
SERVER_IP=$(detect_external_ip)

if [[ "$SERVER_IP" == "YOUR_SERVER_IP" ]]; then
    warn "Не удалось определить внешний IP. Подставьте адрес вручную в ссылку ниже."
else
    ok "Внешний IP: $SERVER_IP"
fi

# Быстрая post-install диагностика. WARN/FAIL не отменяют установку, потому что
# часть проверок зависит от внешней сети/CDN и может быть временно недоступна.
if [[ -x /usr/local/bin/mtproxy-doctor.sh ]]; then
    echo ""
    info "Запускаю post-install диагностику маскировки..."
    /usr/local/bin/mtproxy-doctor.sh || warn "Doctor обнаружил проблемы — изучите вывод выше"
fi

# --- Финальный отчет о развертывании ---
MAIN_LINK="tg://proxy?server=${SERVER_IP}&port=${PROXY_PORT}&secret=${EE_SECRET}"

echo ""
echo "----------------------------------------------------------------------"
echo "Развертывание MTProxy успешно завершено"
echo "----------------------------------------------------------------------"
echo ""
printf "%-25s %s\n" "Внешний IP:" "$SERVER_IP"
printf "%-25s %s\n" "Порт:" "$PROXY_PORT"
printf "%-25s %s\n" "Домен Fake TLS:" "$FAKE_TLS_DOMAIN"
printf "%-25s %s\n" "Пользователей:" "$USER_COUNT"
echo ""
echo "Ссылки для подключения (по пользователям):"
for secret_file in "$SECRETS_DIR"/*.secret; do
    user_name=$(basename "$secret_file" .secret)
    user_secret=$(cat "$secret_file")
    user_ee="ee${user_secret}${DOMAIN_HEX}"
    echo "  [$user_name] tg://proxy?server=${SERVER_IP}&port=${PROXY_PORT}&secret=${user_ee}"
done
echo ""
echo "Альтернативный формат (default):"
echo "https://t.me/proxy?server=${SERVER_IP}&port=${PROXY_PORT}&secret=${EE_SECRET}"
IFS=',' read -ra FINAL_DOMAIN_ARRAY <<< "${FAKE_TLS_DOMAINS:-$FAKE_TLS_DOMAIN}"
if [[ ${#FINAL_DOMAIN_ARRAY[@]} -gt 1 ]]; then
    echo ""
    echo "Резервные ссылки default для альтернативных SNI:"
    for reserve_domain in "${FINAL_DOMAIN_ARRAY[@]:1}"; do
        reserve_hex=$(echo -n "$reserve_domain" | xxd -ps -c 200)
        echo "  [$reserve_domain] tg://proxy?server=${SERVER_IP}&port=${PROXY_PORT}&secret=ee${SECRET}${reserve_hex}"
    done
fi
if [[ -n "$IPV6_ADDR" ]]; then
    echo ""
    echo "IPv6-ссылка (default):"
    echo "tg://proxy?server=${IPV6_ADDR}&port=${PROXY_PORT}&secret=${EE_SECRET}"
fi
echo ""

# QR-код основной ссылки (если qrencode доступен)
if command -v qrencode &>/dev/null; then
    qrencode -t ANSIUTF8 "$MAIN_LINK" 2>/dev/null || true
    echo ""
fi

echo "----------------------------------------------------------------------"
echo "Управление пользователями:"
echo "  mtproxy-user.sh add <имя>   - Создать пользователя и получить ссылку"
echo "  mtproxy-user.sh del <имя>   - Отозвать доступ"
echo "  mtproxy-user.sh list        - Список пользователей"
echo "  mtproxy-user.sh link <имя>  - Показать ссылку пользователя"
echo ""
echo "Команды управления:"
echo "  systemctl status MTProxy          - Статус службы"
echo "  systemctl restart MTProxy         - Перезапуск"
echo "  journalctl -u MTProxy -f          - Просмотр журнала"
echo "  journalctl -t mtproxy-watchdog    - Журнал watchdog"
if [[ "$ENGINE" == "telemt" ]]; then
    echo "  curl localhost:9091/v1/health  - Health API telemt"
else
    echo "  curl localhost:$STATS_PORT/stats  - Диагностическая статистика"
fi
echo "  mtproxy-doctor.sh               - Проверка маскировки и эксплуатационной готовности"
echo ""
echo "Метаданные безопасности:"
echo "  Хранилище секретов: $SECRETS_DIR (по секрету на пользователя)"
echo "  Контекст:           Пользователь 'mtproxy' + systemd hardening"
echo "  Ограничение:        $RATE_LIMIT (burst $RATE_BURST)"
echo "  Протокол:           Fake TLS (домен: $FAKE_TLS_DOMAIN)"
echo "  Доменный пул:       $FAKE_TLS_DOMAINS"
echo "  Engine:             $ENGINE"
echo "  Watchdog:           проверка каждые 2 минуты (systemd timer)"
echo ""
if [[ -n "$PROXY_TAG" ]]; then
    warn "Публичный tag установлен. Публичная регистрация увеличивает вероятность обнаружения и блокировки."
    echo "Регистрация прокси (только для осознанно публичного режима): https://t.me/MTProxybot"
else
    echo "Приватный режим: proxy не зарегистрирован. Не публикуйте ссылку открыто — маленькие private proxy живут дольше."
fi
echo ""
