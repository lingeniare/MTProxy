# Changelog

## [1.4.0] - 2026-08-30

### Что нового

*   **Порт 443 по умолчанию.** Теперь прокси сначала пробует работать на обычном HTTPS-порту `443`. Так он меньше выделяется на фоне обычных сайтов. Если порт занят, скрипт сам подберёт другой.
*   **Несколько доменов для подключения.** Новый параметр `--domain-pool` позволяет заранее выдать пользователям запасные ссылки. Если один вариант перестанет работать, можно быстро перейти на другой.
*   **Новый улучшенный движок маскировки.** Параметр `--engine telemt` включает более современный вариант прокси. Он лучше отличает настоящих пользователей от автоматических проверок.
*   **Собственный сайт-прикрытие.** Режим `--mode own-domain` поднимает настоящий HTTPS-сайт на вашем домене. Для обычного посетителя сервер выглядит как обычный сайт, а владельцы ссылки получают доступ к прокси.
*   **Проверка после установки.** Новая команда `mtproxy-doctor.sh` показывает, что работает хорошо, а что стоит поправить. Больше не нужно вручную искать типичные ошибки настройки.
*   **Резервное копирование и переезд.** Команды `mtproxy-export.sh` и `mtproxy-import.sh` помогают быстро перенести пользователей и настройки на новый сервер, если старый IP заблокировали.
*   **Режим усиленной защиты.** Команда `mtproxy-lockdown.sh on` временно ужесточает ограничения подключений. Это полезно, когда сервер начали активно сканировать.
*   **Защита от массовых сканеров.** Новый параметр `--scanner-shield` автоматически обновляет список подозрительных адресов и не пускает их к прокси.
*   **Ограничение совместного использования ссылок.** Параметр `--max-unique-ips N` помогает заметить и ограничить ситуацию, когда одна ссылка утекла и ей пользуется слишком много разных людей.
*   **Автотесты.** Добавлен набор из 64 проверки и автоматический запуск в GitHub Actions. Это снижает риск сломать установку при следующих изменениях.

### Что улучшено

*   Повторная установка лучше сохраняет старые настройки, но при этом явно переданные параметры всё равно имеют приоритет.
*   Правила для IPv4 и IPv6 теперь настраиваются более единообразно.
*   Сетевые ограничения лучше сохраняются после перезагрузки сервера.
*   Обновлены предупреждения о публичных прокси: публичная регистрация увеличивает шанс быстрой блокировки.
*   Документация стала точнее: секреты не видны в systemd unit, но на общем сервере всё ещё стоит дополнительно ограничивать доступ к `/proc`.

### Что важно знать

*   Старый проверенный движок Telegram остаётся вариантом по умолчанию.
*   Для режима собственного сайта-прикрытия нужен ваш домен, свободный порт `443` и открытый порт `80` для выпуска сертификата.
*   Резервная копия содержит секреты пользователей. Храните её в защищённом месте.
*   Ни один прокси не даёт абсолютной гарантии защиты от блокировок, но версия 1.4.0 делает сервер заметно менее заметным и удобным для восстановления.

---

## [1.3.1] - 2026-08-30

### Безопасность (аудит 2026-08-30)

*   **CRITICAL: секреты скрыты из unit-файла**: создан `CONFIG_DIR/run.sh` wrapper — все `-S` подставляются в рантайме, `systemctl cat MTProxy` больше не раскрывает секреты. `mtproxy-user.sh` теперь не правит unit через `sed`, а только перезапускает сервис. Примечание: утверждение про `ps aux` в прежнем тексте было слишком сильным — аргументы процесса могут быть видны через procfs без `hidepid`.
*   **CRITICAL: защита от инъекции через env**: запись `/etc/mtproxy/env` через `printf '%q'`, чтение остаётся `source` но файл `0600 root:root` и значения экранированы.
*   **HIGH: изоляция владельцев**: `/etc/mtproxy` и `secrets.d/*.secret` теперь `root:root 0700/0600` (было `chown -R mtproxy:mtproxy` — компрометация `mtproxy` позволяла переписать секреты и скрипты). `INSTALL_DIR` остаётся `mtproxy:mtproxy` для сборки.
*   **HIGH: `NoNewPrivileges` документирован**: комментарий в unit объясняет совместимость с `-u mtproxy` (setuid вниз не блокируется).
*   **HIGH: `safe.directory` без дублей**: `git config --global --get | grep -qxF` guard в установщике и `update_binary.sh`.

### Маскировка (по опыту telemt)

*   **Расширен список Fake TLS доменов**: 5 → 11, добавлены `www.bing.com`, `outlook.live.com`, `cdnjs.cloudflare.com`, `www.adobe.com`, `www.spotify.com`, `www.dropbox.com` — все с проверкой реального TLS 1.3 рукопожатия (JA4/ECH).
*   **Усилена валидация домена**: `validate_domain()` теперь проверяет DNS + `curl --tlsv1.3 --fail` с валидным chain-of-trust, fallback на `HEAD` для CDN с 403. Снижает риск детекта DPI по отпечатку.
*   **Фильтр приватных IP в NAT-детекции**: `is_private_ip()` исключает `10/8`, `192.168/16`, `172.16/12` из `SERVER_IP_TMP` fallback.

### Стабильность («поставил и забыл»)

*   **Systemd hardening**: добавлены `TimeoutStopSec=10`, `TasksMax=512`, `LockPersonality`, `RestrictSUIDSGID`, `RestrictRealtime`, `RemoveIPC`, `SystemCallArchitectures=native` — паритет с telemt, защита от рестарт-шторма.
*   **Защита от гонок**: `update_config.sh` и `watchdog.sh` обернуты в `flock -n` — исключены параллельные срабатывания cron/timer и повреждение `proxy-multi.conf`; `mtproxy-user.sh` использует `flock` на `secrets.d/.lock`.
*   **Сборка с диагностикой**: `make` пишет в `/tmp/mtproxy-build.log` и показывает лог при ошибке (было `> /dev/null`).
*   **Бэкап бинарника**: `mktemp -p "$INSTALL_DIR"` вместо `/tmp` (не теряется после ребута tmpfs), логирование причины отката.
*   **Деинсталлятор**: порт берётся из `env` (wrapper скрывает `-H` из unit), `iptables` чистит только `MTPROXY_LIMIT` (не трогает чужие ACCEPT), убран глобальный `sysctl --system` — не затрагивает чужие drop-in, чистит `run/*.lock`.

---

## [1.3.0] - 2026-08-11

### New Features

*   **Multi-user secret management**: Per-user secrets in `/etc/mtproxy/secrets.d/` with `mtproxy-user.sh` utility (add / del / list / link). Revoking one user's access doesn't affect others.
*   **Fake TLS domain auto-selection**: Installer picks a plausible domain from a built-in list (Microsoft, Discord CDN, Cloudflare, etc.), verifying DNS resolution and TLS 1.3 support. Custom list via `--domain-list`.
*   **Port flexibility**: `--port auto` (random), `--port 443` (HTTPS camouflage), or explicit port number. Default is random to avoid fingerprinting.
*   **IPv6 support**: `--ipv6` flag enables `-6` mode and outputs an IPv6 connection link.
*   **Network tuning**: `--tune-net` applies sysctl tuning (BBR congestion control, buffer sizes, backlog).
*   **Watchdog**: systemd timer checks service health every 2 minutes and auto-restarts on failure (with 3-strike threshold for stats endpoint).
*   **Binary auto-update**: Weekly cron job pulls upstream changes, rebuilds, and restarts — with automatic rollback on build or startup failure.
*   **Configuration persistence**: Settings saved to `/etc/mtproxy/env` for seamless re-installs and use by `mtproxy-user.sh`.
*   **QR code**: Connection link displayed as QR code if `qrencode` is available.
*   **Journald limit**: Log volume capped at 200M via journald drop-in.

### Improvements

*   **Uninstall**: Now removes watchdog timer/service, `mtproxy-user.sh`, sysctl drop-in, journald drop-in, and watchdog state file.
*   **Rate-limiting resilience**: Installation continues with a warning if `iptables` modules (hashlimit/conntrack) are unavailable, instead of crashing.
*   **NAT detection**: Auto-detects internal vs external IP for cloud VPS (AWS, Hetzner, etc.) and adds `--nat-info`.
*   **Restart-storm protection**: `StartLimitIntervalSec=60` + `StartLimitBurst=5` in systemd unit.
*   **Documentation**: README rewritten in English (Russian preserved as `README.ru.md`). CONTRIBUTING.md and SECURITY.md translated to English.

---

## [1.2.0] - 2026-02-22

### Исправления

*   **Критическая ошибка установки**: Порог валидации файла `proxy-multi.conf` был установлен в 1024 байта, тогда как реальный размер файла от серверов Telegram составляет ~500-900 байт. Установка завершалась ошибкой «повреждён или слишком мал». Порог понижен до 64 байт с выводом фактического размера при ошибке.
*   **Конфликт systemd и setuid()**: Одновременное использование директивы `User=mtproxy` в systemd-юните и флага `-u mtproxy` в mtproto-proxy приводило к ошибке: процесс запускался от имени `mtproxy` и не мог выполнить `setuid()`. Директива `User=` удалена — сброс привилегий выполняется самим mtproto-proxy.
*   **Владелец файлов после обновления**: Скрипт `update_config.sh`, запущенный через cron от root, создавал файлы, недоступные для чтения пользователю `mtproxy`. Добавлен принудительный `chown` после каждого обновления конфигурации.

### Новые возможности

*   **Автоматическое определение NAT**: Для облачных VPS (AWS, Hetzner и др.) скрипт определяет внутренний и внешний IP и автоматически добавляет параметр `--nat-info`.
*   **Корректная установка xxd**: Обработка различий в именах пакетов между Ubuntu 22.04 (`vim-common`) и 23.10+ (`xxd`).
*   **Диагностика при ошибке запуска**: При невозможности запустить службу в терминал выводятся последние 20 строк журнала `journalctl`.
*   **Устойчивость rate-limiting**: При недоступности модулей iptables (hashlimit, conntrack) установка продолжается с предупреждением вместо аварийного завершения.

### Инфраструктурные изменения

*   Переход с `After=network.target` на `After=network-online.target` для корректного запуска при загрузке.
*   Улучшена диагностика при ошибках валидации (вывод фактического размера файла).
*   Оптимизирована установка зависимостей: безусловная установка вместо поэлементной проверки через dpkg.

---

## [1.1.0] - 2026-02-21

### Безопасность и обфускация протокола
*   Реализована поддержка Fake TLS с параметром `--domain` и секретами формата `ee`.
*   Переход от учетной записи `nobody` к выделенному пользователю `mtproxy`.
*   Изоляция секретов в директории `/etc/mtproxy/` с правами доступа `0600`.
*   Ограничение частоты соединений через `iptables hashlimit`.

### Отказоустойчивость
*   Скрипт обновления конфигурации с валидацией и откатом.
*   Сохранение правил межсетевого экрана через `netfilter-persistent`.
*   Каскадное определение внешнего IP через 8 независимых сервисов.
*   Добавлен параметр `--http-stats` для доступа к диагностической статистике.
*   Проверка и установка cron.

---

## [1.0.0] - 2026-02-11
### Первоначальный релиз
*   Автоматизированное развертывание MTProxy из исходного кода.
*   Интеграция с systemd и настройка межсетевого экрана.
