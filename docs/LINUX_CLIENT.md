# Клиент AetherLink на Linux: GUI, CLI и режим точки доступа Wi-Fi (Thin Client AP)

Клиент AetherLink на Linux (Ubuntu / Debian / Mint / Fedora x64) работает на том же Rust-ядре (`aetherlink-core` / `aetherlink-client` / `aetherlink-netstack`), что и на Windows и Android, используя нативный `/dev/net/tun` (`IFF_TUN | IFF_NO_PI`), `iproute2`, `resolvectl` / `/etc/resolv.conf`, `ip6tables` и `iptables`.

Поддерживаются три сценария запуска:

1. **Графический клиент (`AetherLink.Gui` на Avalonia)** — для рабочих станций и тонких клиентов с экраном (X11 / Wayland).
2. **Консольный клиент / `systemd` (`AetherLink.Client`)** — для фонового запуска и автозапуска при загрузке.
3. **Точка доступа Wi-Fi (Thin-Client Router Mode)** — тонкий клиент с Ethernet-аплинком и Wi-Fi-адаптером поднимает WPA2 точку доступа, а все подключённые беспроводные устройства (телефоны, ТВ, ноутбуки) прозрачно выходят в интернет и резолвят DNS через туннель AetherLink без утечек IPv6 и DNS.

---

## 1. Зависимости ОС (Ubuntu / Debian)

```bash
sudo apt-get update
sudo apt-get install -y iproute2 iptables ca-certificates
# Для GUI (X11 / XWayland), в т.ч. на минимальной установке:
sudo apt-get install -y libx11-6 libice6 libsm6 libfontconfig1

# Дополнительно для режима Wi-Fi точки доступа без NetworkManager (headless):
sudo apt-get install -y iw rfkill hostapd dnsmasq
```

*(На Ubuntu Desktop с `NetworkManager` точка доступа поднимается автоматически через `nmcli`, установка `hostapd` не требуется.)*

Для сборки из исходников нужны **Rust stable**, C/C++ toolchain (`build-essential`,
`cmake`, `pkg-config`) и **.NET SDK 10** (проекты используют `net10.0`, SDK 8/9
недостаточно). Self-contained-публикация включает .NET runtime, но не системные
библиотеки. Поддерживаемый RID этих скриптов — `linux-x64` (glibc), не ARM/musl.

Собирайте **обычным пользователем, без `sudo`**: пользовательские `cargo` и `dotnet`
обычно отсутствуют в root PATH. Права root запрашиваются только перед запуском.
Linux-клиент и сервер должны поддерживать один wire protocol **v2**; после
несовместимых изменений обновляйте обе стороны.

---

## 2. Запуск графического интерфейса (Avalonia GUI)

```bash
./scripts/run_gui_ubuntu.sh
```

Что делает скрипт:
1. Собирает `libaetherlink_ffi.so` в `release` и публикует self-contained `AetherLink.Gui` (`linux-x64`) в `dist/ubuntu-gui/`.
2. Кладёт рядом `libaetherlink_core.so`, `hotspot_linux.sh` и (при первом запуске) `client.local.yaml` с правами `0600`. Существующий конфиг не перезаписывается.
3. Запускает GUI через `sudo` с сохранением `DISPLAY`, `WAYLAND_DISPLAY`, `XAUTHORITY` и `XDG_RUNTIME_DIR`.

Только сборка без открытия окна:
```bash
./scripts/run_gui_ubuntu.sh --build-only
# Повторный запуск без пересборки и без установленного SDK:
./scripts/run_gui_ubuntu.sh --no-build
# Явный конфиг (путь может содержать пробелы):
./scripts/run_gui_ubuntu.sh --no-build /path/to/client.yaml
```

В Server задайте реальные `server_addr`, `outer_sni`, `PSK`. Пример из репозитория
не является рабочим подключением. GUI запускается с root-правами; для headless
автозапуска используйте CLI/systemd ниже (обычный XDG-autostart сам по себе права
root не выдаёт).

### Консольный клиент без точки доступа

```bash
cp configs/client.example.yaml configs/client.local.yaml
chmod 600 configs/client.local.yaml
# Отредактируйте client.server_addr, client.outer_sni и client.psk
./scripts/run_client_ubuntu.sh --build-only
./scripts/run_client_ubuntu.sh --no-build configs/client.local.yaml
```

Без `--no-build` скрипт сначала пересоберёт ядро и host. Неизвестный путь к конфигу
выдаёт ошибку, а не создаёт нерабочий шаблон. `Ctrl+C`, `SIGTERM` (systemd stop),
`SIGHUP` вызывают teardown. Если pump окончательно остановлен, host восстанавливает
сеть и завершается с ненулевым кодом для `Restart=on-failure`. При `SIGKILL` нужен
журнал восстановления:

```bash
sudo dist/ubuntu-client/AetherLink.Client cleanup
```

`cleanup` не требует конфига. Не запускайте GUI и CLI одновременно: они используют
один `aether0` и `/var/lib/aetherlink/state.json`.

---

## 3. Режим точки доступа Wi-Fi (Thin Client с Wi-Fi)

### Вариант А — прямо из графического интерфейса (`AetherLink.Gui`)
1. Во вкладке **Server** добавьте профиль сервера (`host:port`, `SNI`, `PSK`) и нажмите **Connect**.
2. Перейдите во вкладку **Hotspot**:
   - **Wi-Fi interface**: `auto` (автовыбор свободного Wi-Fi-адаптера, не занятого WAN) или конкретный интерфейс (`wlan0`, `wlp2s0`).
   - **SSID**: имя беспроводной сети (например `AetherLink-AP`).
   - **WPA2 password**: пароль от 8 до 63 символов (передаётся только через env, не пишется в логи).
   - **Band**: `bg` (2.4 ГГц — максимальная совместимость) или `a` (5 ГГц).
   - Оставьте включённой опцию **Allow Hotspot internet only via VPN (prevent WAN leak)**.
3. Нажмите **Start Hotspot**. GUI автоматически включает `full_tunnel.share_lan: true`, поднимает точку доступа и направляет трафик беспроводных клиентов в `aether0`.

### Вариант Б — через CLI / `systemd` (без экрана)
1. В `configs/client.local.yaml` (или `/etc/aetherlink/client.yaml`) включите шлюз:
   ```yaml
   full_tunnel:
     enabled: true
     mtu: 1400
     share_lan: true
     kill_switch: true
     restore_on_exit: true
     include_private_lan_direct: true
     dns_mode: tunnel
   ```
2. Поднимите точку доступа:
   ```bash
   sudo AETHERLINK_HOTSPOT_PASSWORD="your-strong-wifi-pass" \
     ./scripts/hotspot_linux.sh up \
       --iface auto \
       --ssid "AetherLink-AP" \
       --band bg \
       --cidr 192.168.50.1/24 \
       --vpn-only
   ```
3. Запустите туннель:
   ```bash
   ./scripts/run_client_ubuntu.sh configs/client.local.yaml
   ```
4. Проверка статуса и остановка точки доступа:
   ```bash
   ./scripts/hotspot_linux.sh status
   sudo ./scripts/hotspot_linux.sh down
   ```

### Автозапуск на тонком клиенте через `systemd`
Готовые unit-файлы лежат в `deploy/linux/aetherlink-client.service` и `deploy/linux/aetherlink-hotspot.service`.
Клиент устанавливается независимо от сервера (серверный `install.sh` для этого не нужен):

```bash
./scripts/run_client_ubuntu.sh --build-only
# При обновлении сначала остановите уже установленный клиент:
sudo systemctl stop aetherlink-client.service  # только если unit уже установлен
sudo install -d /opt/aetherlink/client /etc/aetherlink
sudo cp -a dist/ubuntu-client/. /opt/aetherlink/client/
sudo install -m 600 configs/client.local.yaml /etc/aetherlink/client.yaml
sudo install -m 644 deploy/linux/aetherlink-client.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now aetherlink-client.service
sudo journalctl -u aetherlink-client.service -f
```

Для AP дополнительно создайте `/etc/aetherlink/hotspot.env` (права `0600`):

```ini
HOTSPOT_IFACE=auto
HOTSPOT_SSID=AetherLink-AP
HOTSPOT_BAND=bg
HOTSPOT_CIDR=192.168.50.1/24
HOTSPOT_MODE=--vpn-only
AETHERLINK_HOTSPOT_PASSWORD=your-strong-wifi-pass
```

Затем установите `aetherlink-hotspot.service` в `/etc/systemd/system/`, выполните
`daemon-reload` и `enable --now aetherlink-hotspot.service`. В клиентском YAML
должен быть включён `full_tunnel.share_lan: true`. AP-скрипт ставится рядом с CLI
при сборке. Не включайте hotspot и из GUI, и через systemd одновременно.

---

## 4. Архитектура защиты от утечек на Linux

- **IPv6 No-Leak**: перед поднятием маршрутов создаётся цепочка `ip6tables` `AETHERLINK_IPV6` в `OUTPUT` и `FORWARD` (`-o lo -j ACCEPT`, остальное `REJECT`), исключающая утечку IPv6 как с самого хоста, так и от подключённых Wi-Fi-клиентов.
- **DNS No-Leak (хост + Wi-Fi AP)**:
  - На хосте: при активном `systemd-resolved` все домены (`~.`) привязываются к `aether0` (`10.255.0.1`); иначе заменяется `/etc/resolv.conf` с сохранением симлинка/бэкапа в `/var/lib/aetherlink/`.
  - Для Wi-Fi AP клиентов: цепочка `AETHERLINK_DNS` в `nat PREROUTING` перенаправляет **все** входящие с клиентских интерфейсов запросы UDP/TCP `:53` (даже если устройство стучится на `8.8.8.8:53` или `192.168.1.1:53`) на виртуальный резолвер туннеля `10.255.0.1:53` (сервер проксирует и UDP/53, и TCP/53 к своим upstream DNS с применением блоклиста).
- **Аварийное восстановление**: все изменения журналируются в `/var/lib/aetherlink/state.json`. При падении процесса повторный `Connect`, `AetherLink.Client cleanup` или кнопка **Restore network** идемпотентно снимает цепочки `iptables`/`ip6tables`, возвращает `ip_forward`, маршруты и DNS.


## 5. Проверки и границы верификации

- `bash scripts/tests/linux-launchers.sh` — без SDK и root: self-contained/locked
  флаги, staging `.so`, сохранение конфига, пути с пробелами, запуск без пересборки,
  передача кода выхода host.
- `cargo test --locked -p aetherlink-client` — в том числе регрессии журнала при
  частичной ошибке split-default и DNS (без сетевых привилегий).
- `python3 scripts/tests/linux-client-host.py dist/ubuntu-client` — после publish,
  с C-компилятором: настоящий .NET host + тестовая FFI-библиотека, SIGINT/SIGTERM/
  SIGHUP, остановка во время `up`, мёртвый pump, cleanup без YAML. Реальную сеть
  этот тест не меняет. Эти проверки добавлены в Linux CI.

Это не заменяет live-тест на Linux с `/dev/net/tun` и реальным сервером: сравнить
внешний IP до/после, проверить UDP/TCP DNS, затем `systemctl stop` и восстановление
DNS/маршрутов; отдельно `kill -9` → `cleanup`, Wi-Fi AP и отсутствие IPv6/DNS утечек.
На 2026-12-04 в среде этих правок нет Rust/.NET SDK и live VPS, поэтому сборка
и такой end-to-end прогон здесь не подтверждены.
