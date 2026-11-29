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

# Дополнительно для режима Wi-Fi точки доступа без NetworkManager (headless):
sudo apt-get install -y iw rfkill hostapd dnsmasq
```

*(На Ubuntu Desktop с `NetworkManager` точка доступа поднимается автоматически через `nmcli`, установка `hostapd` не требуется.)*

---

## 2. Запуск графического интерфейса (Avalonia GUI)

```bash
./scripts/run_gui_ubuntu.sh
```

Что делает скрипт:
1. Собирает `libaetherlink_ffi.so` в `release` и публикует self-contained `AetherLink.Gui` (`linux-x64`) в `dist/ubuntu-gui/`.
2. Кладёт рядом `libaetherlink_core.so`, `hotspot_linux.sh` и (при первом запуске) шаблон `client.local.yaml`.
3. Запускает GUI через `sudo` с сохранением `DISPLAY`, `WAYLAND_DISPLAY`, `XAUTHORITY` и `XDG_RUNTIME_DIR`.

Только сборка без открытия окна:
```bash
./scripts/run_gui_ubuntu.sh --build-only
```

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
   AETHERLINK_HOTSPOT_PASSWORD="your-strong-wifi-pass" \
     sudo ./scripts/hotspot_linux.sh up \
       --iface auto \
       --ssid "AetherLink-AP" \
       --band bg \
       --cidr 192.168.50.1/24 \
       --vpn-only
   ```
3. Запустите туннель:
   ```bash
   sudo ./scripts/run_client_ubuntu.sh configs/client.local.yaml
   ```
4. Проверка статуса и остановка точки доступа:
   ```bash
   ./scripts/hotspot_linux.sh status
   sudo ./scripts/hotspot_linux.sh down
   ```

### Автозапуск на тонком клиенте через `systemd`
Готовые unit-файлы лежат в `deploy/linux/aetherlink-client.service` и `deploy/linux/aetherlink-hotspot.service`.

---

## 4. Архитектура защиты от утечек на Linux

- **IPv6 No-Leak**: перед поднятием маршрутов создаётся цепочка `ip6tables` `AETHERLINK_IPV6` в `OUTPUT` и `FORWARD` (`-o lo -j ACCEPT`, остальное `REJECT`), исключающая утечку IPv6 как с самого хоста, так и от подключённых Wi-Fi-клиентов.
- **DNS No-Leak (хост + Wi-Fi AP)**:
  - На хосте: при активном `systemd-resolved` все домены (`~.`) привязываются к `aether0` (`10.255.0.1`); иначе атомарно заменяется `/etc/resolv.conf` с сохранением симлинка/бэкапа в `/var/lib/aetherlink/`.
  - Для Wi-Fi AP клиентов: цепочка `AETHERLINK_DNS` в `nat PREROUTING` перенаправляет **все** входящие с клиентских интерфейсов запросы UDP/TCP `:53` (даже если устройство стучится на `8.8.8.8:53` или `192.168.1.1:53`) на виртуальный резолвер туннеля `10.255.0.1:53` (сервер проксирует и UDP/53, и TCP/53 к своим upstream DNS с применением блоклиста).
- **Аварийное восстановление**: все изменения журналируются в `/var/lib/aetherlink/state.json`. При падении процесса повторный `Connect`, `AetherLink.Client cleanup` или кнопка **Restore network** идемпотентно снимает цепочки `iptables`/`ip6tables`, возвращает `ip_forward`, маршруты и DNS.
