# DEPLOY_UBUNTU — сервер AetherLink на VPS

Пошагово, с нуля, под root. Итог: `systemctl`-сервис на 443 с wildcard-сертом.

> В примерах домен — `vpn.example.com`; подставьте свой. Скрипты берут домен
> из `DOMAIN=` (или первого аргумента), в конфиги он не зашит.

## -1. Одна команда (рекомендуется)

```bash
bash <(curl -Ls https://raw.githubusercontent.com/zuznpsecko-cell/AetherLink/main/deploy/linux/install-remote.sh)
```

Скрипт сначала спросит домен и Cloudflare-токен (токен вводится вслепую),
покажет план и попросит подтверждение — и только потом ставит зависимости,
собирает, выпускает LE-wildcard, генерит PSK и поднимает сервис.
Без токена — self-signed серт. Полностью неинтерактивно:

```bash
DOMAIN=vpn.example.com CLOUDFLARE_API_TOKEN=xxx bash <(curl -Ls <url>) --yes
```

Ниже — те же шаги вручную, по частям.

## 0. Что нужно заранее

- VPS: Ubuntu 22.04/24.04, root-доступ по SSH.
- DNS: A-запись `vpn.example.com` → IP VPS, режим **DNS-only (серое облако)**.
  Оранжевое (proxied) нельзя: клиенты упрутся в edge Cloudflare, а не в наш сервер.
- Порт **443/TCP** наружу (UDP для транспорта не нужен — всё внутри TLS).

## 1. База и репозиторий

Вариант A — с гитом на VPS:

```bash
apt update && apt install -y git curl
git clone <repo-url> ~/aetherlink && cd ~/aetherlink
# Тулчейн для сборки на самом VPS:
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"
# .NET SDK 10 (инструкция Microsoft для Ubuntu), затем:
dotnet --version
```

Вариант B — без гита на VPS (сборка в WSL, на VPS только распаковка):

```bash
# 1. На своей машине: поставить дистрибутив (wsl --install Ubuntu), внутри:
./scripts/run_server_ubuntu.sh server.yaml   # заполняет dist/
./scripts/make_bundle.sh                     # aetherlink-ubuntu-<дата>.tar.gz
# 2. Залить и распаковать на VPS (гит там не нужен):
scp aetherlink-ubuntu-*.tar.gz root@vps:/tmp/
ssh root@vps "mkdir -p /tmp/aetherlink && tar -xzf /tmp/aetherlink-ubuntu-*.tar.gz -C /tmp/aetherlink"
# 3. Дальше все пути — относительно распаковки: /tmp/aetherlink/deploy/...,
#    /tmp/aetherlink/scripts/..., подготовьте server.yaml на VPS (секреты
#    намеренно не входят в архив) и передайте его путь install.sh.
```

Полная кросс-сборка Linux-бинарей из-под Windows (без WSL/Linux) не
поддерживается: `.so` ядра собирается только Linux-тулчейном.

## 2. Сертификат (один раз)

Токен Cloudflare: dashboard → My Profile → API Tokens → Create Token →
шаблон «Edit zone DNS», зона `vpn.example.com`.

```bash
echo 'dns_cloudflare_api_token = TOKEN' | sudo tee /etc/letsencrypt/cloudflare.ini
sudo chmod 600 /etc/letsencrypt/cloudflare.ini
sudo DOMAIN=vpn.example.com ./scripts/provision_cert_ubuntu.sh
```

Проверка: `sudo openssl x509 -in /etc/letsencrypt/live/vpn.example.com-wildcard/fullchain.pem -noout -subject -dates`

## 3. Конфиг сервера

```bash
cp configs/server.example.yaml server.yaml
nano server.yaml
```

Выставить:
- `server.listen: "0.0.0.0:443"`, `server.psk` — сгенерировать:
  `openssl rand -base64 32` (тот же PSK потом в клиент!); короче 16 байт сервер
  и клиент не примут (`psk too short`, DEC-025);
- `local_static_root` — указать абсолютный путь `/opt/aetherlink/server/fallback`
  (там лежит многостраничный сайт-заглушка, см. `docs/FALLBACK_SITE.md`).
  `install.sh` подставляет этот путь сам в свежесозданный `server.yaml`;
  относительный `./fallback` из примера безопасен только потому, что юнит
  задаёт `WorkingDirectory=/opt/aetherlink/server` (без него systemd стартует
  с cwd `/` и сервер не открыл бы статику);
- `canonical_host` / `canonical_links` — необязательные ключи, по умолчанию
  выключены: страницы уже содержат свои `<link rel="canonical">`;
- `tls_cert` и `tls_key` — указать абсолютные пути к сертификату и ключу
  на VPS (например, пути из шага 2);
- `dns_upstream` — по умолчанию `1.1.1.1`/`8.8.8.8`, можно не трогать;
- `max_connections` (512), `max_streams` (4096), `egress` (`deny_private: true`)
  и блоклист рекламы — разумные значения по умолчанию, описаны прямо в
  `configs/server.example.yaml`.

### Опциональный каскад A → B (DEC-030)

Если нужен только обычный прямой сервер, блок `cascade` не добавляйте — ничего
не меняется. Для схемы «RU напрямую с A, остальное через B»:

1. Поднимите **B как обычный прямой сервер** (`configs/server.example.yaml`
   без `cascade`), со своим сертификатом, доменом и отдельным PSK. На B
   оставьте включённым `egress` (`deny_private: true` или осознанные
   allow/deny): B проверяет фактически разрешённый IP цели.
2. На A в `server.yaml` добавьте `cascade` (пример и комментарии — в
   `configs/server.example.yaml`): `mode: ru_direct_other_upstream`,
   `upstream.server_addr`, `outer_sni`, отдельный `psk` для A→B (не PSK
   клиента) и при необходимости inline `ca_pem`; без `ca_pem` используются
   системные trust roots. Явные `upstream_cidrs`/`upstream_domains`
   выигрывают у `direct_*` и RU-набора. Очевидный self-hop (`localhost`/loopback
   или тот же адрес/порт) отвергается уже при разборе конфига.
3. Клиент настраивайте **только на A**. В клиентском конфиге выключите
   `routing.presets: [ru]` и `action: direct`-правила: они обходят A на
   устройстве, а не выбирают выход A/B. Full-tunnel и DNS через виртуальный
   `10.255.0.1:53` оставьте как есть.

В split-режиме виртуальный DNS (включая RU-имена) идёт через B, а A видит
запрос/ответ для корреляции и применяет свой blocklist. Решение принимается
один раз на OPEN: явные исключения, затем подтверждённые DNS-наблюдения
конкретной клиентской сессии с TTL, затем российский IPv4 snapshot; неизвестные
имена/IPv6, а также общий IP с RU и non-RU именами идут через B. Это не
гарантирует «все сайты рунета»: DoH/DoT, ECH, общие CDN-IP и геозависимый DNS
могут увести имя по IP-признаку; точная доменная маршрутизация требует
отдельного протокола/метаданных. При отказе, обрыве или переполнении очереди B
закрываются только назначенные B потоки (без прямого fallback через A), RU
потоки продолжают работать; новые B-потоки переподключаются с ограниченным
backoff. Локальные E2E с двумя серверами зелёные, живая проверка на двух VPS
и сетевом capture — **PENDING** (см. `docs/CASCADE_PROGRESS.md`).

### Отдельные установки B, затем A (каскад без DNS-имени B)

Для связи серверов **достаточно публичного IP B**: A подключается к
`<IP_B>:443` по TCP/TLS, затем проходит AUTH с PSK B. `outer_sni` может быть
тем же IP, если **IP указан в SAN сертификата B**, а сертификат B доверен A.
Домен B и DNS-запись для этого не нужны. Новый установщик выдаёт self-signed
сертификат с IP SAN; на A сертификат B добавляется как trust anchor через
`cascade.upstream.ca_pem` (плюс обычные системные корни). Если на B уже
стоит публично доверенный сертификат по домену, используйте
`--b-sni b.example.org` при `--b-address <IP_B>`; проверка SNI обязательна.
Клиент по-прежнему подключается **только к A** с собственным PSK A; A→B
использует **другой** PSK — входящий ключ B. Приватный ключ TLS B никуда не
копируется.

Два **отдельных** скрипта запускаются на управляющей Linux-машине из
опубликованного checkout ветки. Они подключаются по SSH к каждому VPS по
отдельности. Требования: Ubuntu 22.04/24.04 x86_64, проверенные SSH host
keys в `known_hosts`, **разрешённый вход по паролю SSH** для отдельного
пользователя с правами `sudo`, а на управляющей Linux-машине — установленный
`sshpass` (`sudo apt install sshpass`). Доступ VPS к репозиторию и
репозиториям пакетов и TCP/443 от A к B и от клиента до A (проверьте также
cloud firewall) обязательны. Проверьте fingerprint SSH host key у провайдера
перед первым добавлением в `known_hosts`: скрипты не отключают эту проверку.
Используйте длинные уникальные пароли и ограничьте доступ к SSH по IP;
парольный вход увеличивает риск перебора. Если провайдер выдал только
`root@IP` с паролем, скрипт сможет работать от root напрямую и не будет
спрашивать пароль `sudo`, но для обычной эксплуатации безопаснее отдельный
пользователь с правами `sudo`. **Не передавайте пароли в чат и не вставляйте
их в аргументы команд.**

**Интерактивный запуск (рекомендуется):** на управляющей машине с терминалом
сначала запустите скрипт B, затем скрипт A. Каждый скрипт **сначала** спросит
режим (новая установка или настройка существующего сервера), SSH-адрес,
публичный адрес сервера, имя TLS/SNI (Enter = тот же IP) и путь к handoff-файлу.
Затем скрипт скрытым вводом (`getpass`) запросит SSH-пароль и пароль `sudo`;
если они совпадают, на второй вопрос просто нажмите Enter. Потом он покажет
план **без паролей и PSK** и попросит ввести `yes`. До подтверждения SSH,
установка и перезапуск не начинаются. После подтверждения всё выполняется
без дополнительных вопросов. Пароли находятся только в памяти управляющего
процесса и передаются в `sshpass` через приватный файловый дескриптор, а в
`sudo -S` — по защищённому SSH-каналу; они не записываются в argv, env,
логи и handoff-файл. Нужен интерактивный терминал на управляющей машине.

```bash
python3 deploy/linux/install-cascade-b.py
# После успешного завершения B (и появления handoff-файла):
python3 deploy/linux/install-cascade-a.py
```

**Шаг 1 — B (обычный direct-сервер без `cascade`):**

```bash
# Замените TEST-NET адрес на реальный IP B. Файл не создавайте заранее.
python3 deploy/linux/install-cascade-b.py \
  --b-ssh ubuntu@203.0.113.20 --b-address 203.0.113.20 \
  --bundle "$HOME/b.cascade-b.json"
```

B генерирует свой PSK и сертификат, затем по SSH передаёт **только**
параметры соединения (адрес, SNI, PSK B, публичный сертификат) на управляющую
машину. Handoff-файл создаётся с правами `0600`, повторная попытка
перезаписать его отклоняется. Он **секретный**: не отправляйте его в чат, не
коммитьте, передавайте между управляющими машинами только защищённым
каналом (например, `scp`). При одинаковой управляющей машине ничего
переносить не нужно. Храните его до завершения установки A и ожидаемых
обновлений B; затем удалите безопасным способом согласно вашей политике.

**Шаг 2 — A (RU напрямую с A, остальное через B):**

```bash
python3 deploy/linux/install-cascade-a.py \
  --a-ssh ubuntu@203.0.113.10 --a-address 203.0.113.10 \
  --bundle "$HOME/b.cascade-b.json"
```

Оба скрипта фиксируют HEAD опубликованной ветки: установка A потребует **тот
же коммит**, что использовался для B. Скрипт A перед включением `cascade`
проверит доверенную TLS-идентичность B по IP/SNI и свой сертификат A,
сверит адреса A/B против очевидного self-hop, сохранит разные PSK, затем
перезапустит A. При ошибке перезапуска старый конфиг A восстанавливается.
На первичной установке до шага 2 A был бы direct-only: **не подключайте к
нему клиентов до успешного завершения настройки**. Существующие `server.yaml`,
PSK и сертификаты при переустановке сохраняются: если SAN существующего
сертификата не соответствует адресу, укажите правильный `--a-sni` или
`--b-sni` (либо обновите сертификат). Если B использует Let's Encrypt из
`/etc/letsencrypt/`, A использует системные корни для продления без
перекопирования сертификата.

В приведённых примерах адреса переданы явно, но **пароли запрашиваются
скрытым вводом** и требуется подтверждение плана. Если убрать адресные флаги,
они будут запрошены перед паролями. Без терминала режим с SSH-паролем
недоступен: пароли через CLI, переменные окружения или файл не принимаются.
`--yes` с SSH-паролем не принимается: каждый запуск требует подтверждения.
Прежняя автоматизация с SSH-ключом доступна явно через `--auth key` и `--yes`
(для неё всё ещё требуется `sudo -n`).
Для уже установленных **каскад-совместимых** серверов выберите режим `2` в
диалоге или добавьте `--configure-only` в обе команды (на обоих VPS нужен
`python3-yaml`, например
`sudo apt-get install -y python3-yaml`). Handoff B в таком режиме не содержит
проверяемого коммита: оператор сам отвечает за совместимость версий A/B;
при новой установке A скрипт требует handoff от свежей установки B.
При повторном запуске управляемого A сохраняются `direct_*`/`upstream_*`
исключения, но неуправляемый существующий блок `cascade` не перезаписывается.
Остальные YAML-комментарии в конфиге A после первого обновления не сохраняются.

Для клиента на A отключите `routing.presets: [ru]` и `action: direct`:
иначе трафик обойдёт A на устройстве. При self-signed A клиент должен
доверять сертификату A (а не сертификату B). Скрипты проверяют TLS и
конфигурацию, **но не AUTH B и не реальный маршрут трафика**: двух-VPS L3
по [`CASCADE_ISSUES.md`](CASCADE_ISSUES.md) всё ещё `PENDING`. Особенно
проверьте RU→A, прочий трафик→B и отсутствие прямого egress через A при
отказе B.

Ключ (`tls_key`) принимается в любом из PEM-форматов: PKCS#8
(`BEGIN PRIVATE KEY`), PKCS#1 (`BEGIN RSA PRIVATE KEY`) или SEC1
(`BEGIN EC PRIVATE KEY`) — конвертировать ключ certbot или openssl не нужно
(DEC-024).

## 4. Сборка, установка, автозапуск

```bash
# Сборка обычным пользователем; не запускайте cargo/dotnet через sudo.
cargo build --locked --release -p aetherlink-ffi
dotnet publish dotnet/AetherLink.Server/AetherLink.Server.csproj -c Release -r linux-x64 -o dist/ubuntu-server
dotnet publish dotnet/AetherLink.Client/AetherLink.Client.csproj -c Release -r linux-x64 -o dist/ubuntu-client
cp target/release/libaetherlink_ffi.so dist/ubuntu-server/libaetherlink_core.so
cp target/release/libaetherlink_ffi.so dist/ubuntu-client/libaetherlink_core.so
# Fallback-сайт (G2): многостраничная заглушка, ставится установщиком.
mkdir -p dist/ubuntu-server/fallback
cp -a deploy/linux/fallback/. dist/ubuntu-server/fallback/
sudo ./deploy/linux/install.sh "$PWD/server.yaml"  # готовый конфиг → /opt/aetherlink
# При повторной установке существующий конфиг не перезаписывается.
# Для изменения сначала обновите /opt/aetherlink/server.yaml вручную с правами 0600.
sudo ufw allow 443/tcp
sudo systemctl enable --now aetherlink-server
```

## 5. Проверка

```bash
systemctl status aetherlink-server --no-pager
journalctl -u aetherlink-server -n 30 --no-pager
echo | openssl s_client -connect vpn.example.com:443 -servername vpn.example.com \
  -tls1_3 -alpn http/1.1 2>/dev/null | openssl x509 -noout -subject -dates
```

Должны увидеть: сервис active, handshake TLS 1.3 + ALPN `http/1.1`, серт на
`vpn.example.com` от Let's Encrypt. Сервер предлагает только `http/1.1`
(статический fallback отвечает HTTP/1.1); `h2` предлагает лишь клиент, и
туннель от ALPN не зависит (DEC-007).

Если listener сервера умер (например, отозвали сокет), процесс пишет в журнал
`AetherLink server stopped: <причина>` и выходит с кодом 1; unit с
`Restart=on-failure` поднимает его через 5 с. Временные ошибки `accept()`
(исчерпаны дескрипторы/память) сервер переживает сам, с паузой 10 мс…1 с
(DEC-024).

## 6. Продление серта без дауна

Штатный таймер certbot продлит серт сам, а хук
`/etc/letsencrypt/renewal-hooks/deploy/aetherlink-server` перезапустит сервер:
файлы серта он читает один раз, при старте, и без перезапуска отдавал бы старый
из памяти до истечения срока. Хук ставят `install-remote.sh`,
`provision_cert_ubuntu.sh` и оба скрипта обновления (§9). Вручную, если серт
выпущен иначе:

```bash
sudo install -D -m 0755 deploy/linux/certbot-deploy-hook.sh \
  /etc/letsencrypt/renewal-hooks/deploy/aetherlink-server
sudo certbot renew --dry-run   # проверка цепочки (хуки при этом не запускаются)
```

Перезапуск один раз обрывает открытые туннели. Клиенты на Windows и Linux
переподключаются сами, на Android нужно подключиться заново.

## 7. Клиент (для проверки)

```yaml
# client.yaml
server_addr: "vpn.example.com:443"
outer_sni: "vpn.example.com"
psk: "<тот же PSK, что на сервере>"
```

`sudo ./aether-client client.yaml up` (путь из своей сборки).
Диагностика: неверный PSK → сервер молча отдаёт **статический fallback**
(G2), а не ошибку — это ожидаемо, сверяйте PSK побайтово.

## 8. Типовые проблемы

| Симптом | Причина → действие |
|---|---|
| `aether_server_start failed` | битый конфиг — текст причины теперь в исключении |
| handshake висит | 443 закрыт фаерволом / DNS ведёт не туда (`dig +short vpn.example.com`) |
| клиент получает static вместо туннеля | PSK не совпал; `outer_sni` ≠ имени в серте |
| `cert.pem/key.pem not found` | забыты `TLS_CERT`/`TLS_KEY` при smoke-запуске |
| после продления отдаётся старый серт | нет хука certbot (§6) → поставить хук и `systemctl restart aetherlink-server` |
| `bad key pem` / `no private key found` / `bad cert/key` | ключ не PEM, пустой или не от этого серта; поддерживаются PKCS#8, PKCS#1, SEC1 |
| в журнале `AetherLink server stopped: …`, сервис перезапускается | умер listener; причина в той же строке, systemd поднимает сервис сам |
| в журнале `accept: … backing off` | нехватка дескрипторов/памяти (`EMFILE`, `ENOMEM`); сервер ждёт и продолжает, поднимите `LimitNOFILE` или снизьте `max_connections` |

## 9. Обновление

Два скрипта, оба запускаются на VPS под root: тянут свежий `main`, пересобирают,
обновляют блоклист и перезапускают сервис; `server.yaml` (PSK), серты, фаервол и
unit не трогают. Если сборка упала, сервис не останавливается — продолжает
работать старая версия. Скрипты независимы друг от друга.

| Скрипт | Сборка |
|---|---|
| `update-server.sh` | всегда с нуля, в `/tmp/aetherlink-update`: каждый раз заново компилирует все зависимости — долго |
| `update-server-cached.sh` | инкрементальная, кэш в `/var/cache/aetherlink`: зависимости компилируются один раз |

```bash
# update-server-cached.sh, первый раз (на VPS его ещё нет):
curl -fsSL https://raw.githubusercontent.com/zuznpsecko-cell/AetherLink/main/deploy/linux/update-server-cached.sh \
  -o /tmp/update-server-cached.sh && sudo bash /tmp/update-server-cached.sh
# Дальше — свежая копия скрипта всегда лежит в кэше:
sudo bash /var/cache/aetherlink/src/deploy/linux/update-server-cached.sh
```

Кэш `update-server-cached.sh` переживает перезагрузку (в отличие от `/tmp`):

| Каталог | Что даёт |
|---|---|
| `cargo-target/` | собранные сторонние крейты (aws-lc-sys, ring, tokio, rustls…) компилируются один раз и переиспользуются, пока не поменялись `Cargo.lock` или версия Rust |
| `src/` | чекаут обновляется на месте (`git fetch` + `reset`), а не клонируется заново: у неизменённых файлов сохраняется mtime, и cargo пересобирает только реально изменённые крейты проекта |
| `out/` + `out.stamp` | последняя удачная сборка (`libaetherlink_core.so` + publish .NET-хоста); тот же коммит и те же версии тулчейнов → cargo и dotnet не запускаются вовсе |

Первый запуск — полная сборка. Дальше: нет новых коммитов — сборка пропускается
целиком; Rust-код не менялся — cargo ничего не компилирует; менялся —
пересобираются только свои крейты плюс финальная линковка (LTO).

- `--clean` — сбросить кэш и собрать всё с нуля (если сборка ведёт себя странно).
- `CACHE_MAX_MB` (по умолчанию 4096) — потолок для `cargo-target/`: старые версии
  крейтов копятся после обновлений `Cargo.lock`/Rust; при превышении кэш
  очищается, и следующая сборка полная.
- Кэш удаляет `deploy/linux/uninstall.sh`.
