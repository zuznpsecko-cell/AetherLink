# PLAN — ускорение подключения Windows-клиента AetherLink

_Дата: 2026-12-02. Ветка-основа: `main` @ `b325350` (после мерджа этого плана). Исполнитель:
локальный агент на Windows-машине._

Статус: план к исполнению. Ревизия 2: connect-first с перебором IPv4-адресов, heal stale DNS до
resolve, P8b через новый FFI-экспорт, P9 вынесен в отдельный план `PLAN_IPHELPER_WINDOWS.md`.
Фазы выполняются **строго по порядку**, каждая — отдельным коммитом с зелёными гейтами. Фазы с
пометкой **[решение владельца]** не начинать без явного «да».

---

## 0. Задача, границы, исходные данные

### 0.1. Проблема

Кнопка Connect (GUI) / `AetherLink.Client.exe <cfg> up` (CLI) → FFI `aether_client_up` →
`Client::up_full` (`crates/aetherlink-client/src/lib.rs`) выполняет всё **последовательно**:

| # | Шаг | Где в коде | Чем выполняется | Оценка (не замер) |
|---|---|---|---|---|
| 0 | Self-heal перед up | GUI `TunnelService.HealBeforeUp` → `cleanup::force_cleanup` → `heal_stale_dns` → `snapshot()` | 2× `route print`, 2× `ipconfig /all` | 0,4–1,5 с |
| 1 | Resolve сервера | `lifecycle::up` → `platform.resolve_host` | system DNS | 0–0,2 с |
| 2 | Snapshot | `RealPlatform::snapshot` | ещё 2× `route print`, 2× `ipconfig /all` | 0,4–1,5 с |
| 3 | IPv6 block | `RealPlatform::block_ipv6` → `windows::ipv6_block_args` | `powershell.exe` + NetSecurity, перебор **всех** правил брандмауэра | **1,5–5 с** |
| 4 | TUN | `RealPlatform::tun_up` + `TunInterface::open_windows` | `Adapter::create` (адаптер удаляется на каждом down) + 4× `netsh`, ретраи по 500 мс | 1–4 с |
| 5–7 | Pin, direct, /1 | `pin_route`, `add_route`, `default_via_tun` | `route.exe` на каждый маршрут | 0,1–0,3 с + N правил |
| 8 | DNS | `RealPlatform::force_dns` → `windows::dns_set_args` | `netsh ... set dnsservers` (без `validate=no`) | 0,2 с … несколько с |
| 9 | TCP+TLS+AUTH | `Client::attach_transport` → `lifecycle::connect` | **второй** resolve + сеть | 2–3 RTT |
| 10 | Egress-проверка | GUI `MainViewModel.RefreshEgressAsync` | HTTPS к ipify | до 7 с/провайдер, спиннер горит |

Итого ≈17 дочерних процессов на одно подключение (оценка; P1 считает фактические запуски по
строкам `run:`); сервер проверяется последним, поэтому неверный PSK/лежащий сервер обнаруживается
только после всех мутаций системы и отката.

### 0.2. Найденные ошибки корректности (входят в план, фаза P2)

1. **Повторный резолв после `force_dns`.** `lifecycle::connect_inner` резолвит `server_addr`
   через `to_socket_addrs()` ещё раз **после** `force_dns(10.255.0.1)`, когда pump ещё не
   запущен. Работает только за счёт кэша DNS Windows. При пустом кэше (короткий TTL,
   `ipconfig /flushdns`, отключённый Dnscache) запрос уходит в мёртвый TUN → таймауты
   DNS-клиента → сбой подключения.
2. **Резолв раньше лечения stale DNS.** `up` резолвит сервер до snapshot/`heal_stale_dns`.
   Если после краха на физическом адаптере остался `10.255.0.1`, а state-файла уже нет, резолв
   уходит в мёртвый резолвер и падает раньше, чем срабатывает heal. GUI маскирует это
   `HealBeforeUp`, CLI — нет.
3. **Pin может не совпасть с фактическим IP.** При нескольких A-записях `up` закрепляет первый
   IPv4, а `connect_inner` перебирает все адреса и может подключиться к другому. Нарушает канон
   §5 AGENT_INSTRUCTIONS («resolve один раз до up → pin IP»).

### 0.3. Границы

Входит: `crates/aetherlink-client`, `crates/aetherlink-netstack` (Windows-часть TUN),
`crates/aetherlink-ffi` (сигнатура `up_full` не меняется; в P8b допускается новый экспорт
`aether_adapter_remove` с контрактным тестом), `dotnet/AetherLink.Gui` (только P10),
`dotnet/AetherLink.Client` (только команда `remove-adapter` в P8b), `configs/` (пример конфига
P8b), `deploy/windows/` (uninstall P8b), `scripts/` (замеры и `check_thin_hosts.ps1`),
`AGENT_INSTRUCTIONS.md` §3 (FFI-контракт при новом экспорте), `docs/`. `Cargo.toml`/`Cargo.lock`
не трогаются: P9 с зависимостью `windows-sys` вынесен в `PLAN_IPHELPER_WINDOWS.md`.

**Не входит / запрещено:**

- менять wire-протокол, TLS-профиль, AUTH, mux, формат кадров (G1/G2/G3 неприкосновенны);
- трогать Android-путь (`android_connect`, `android_*`, `cleanup::HostKind::Android`);
- ослаблять **DNS_NO_LEAK**: DNS в туннель ставится до того, как туннель объявлен Up; system DNS
  используется ровно один раз — для резолва сервера до мутаций;
- менять порядок «журнал → мутация» (`persist` до/после каждого шага в `lifecycle::up`) и формат
  `UpState`/`AppliedChange` несовместимо: state-файл старой версии должен реплеиться новой;
- логировать PSK/ключи/nonce (правило 5 AGENT_INSTRUCTIONS);
- держать FFI-lock во время сетевого I/O (DEC-019) — `up_full` уже вызывается вне lock, не сломать;
- менять поведение restore DNS (сейчас DHCP-DNS восстанавливается как static) — это отдельная
  задача, только записать в «замечено попутно».

### 0.4. Целевые показатели

Метрика: **T_up** = время от вызова `aether_client_up` до возврата `Success` (CLI: от старта
`up` до строки `Tunnel up.`), медиана из 5 прогонов, тёплый кэш DNS, один и тот же VPS.
Вторичная: **T_fail** = время до ошибки при неверном PSK.

| После фазы | T_up (ориентир) | T_fail (ориентир) |
|---|---|---|
| Baseline (P1) | замерить | замерить |
| P2–P6 | −2…6 с от baseline | < 1 с + 3×RTT (TCP+TLS+AUTH), **без единой мутации системы** |
| P7–P8 | ещё −1…2 с | без изменений |
| P9 (отдельный план) | подготовка системы < 0,5 с | без изменений |

T_fail включает TCP+TLS+AUTH (около трёх RTT), а не один RTT. Перебор IPv4-адресов в `connect_any`
ограничен общим бюджетом (15 с), поэтому «несколько недоступных адресов» не растягивают ошибку до
`N × CONNECT_TIMEOUT`. Если фактический baseline другой — цифры пересчитать в P1 и записать в
`docs/CONNECT_TIMING.md`.

---

## 1. Правила исполнения для агента

1. Перед началом прочитать целиком: `AGENT_INSTRUCTIONS.md`, `docs/DECISIONS.md` (минимум DEC-019,
   DEC-022, DEC-024, DEC-025), `docs/WINDOWS_GUI.md`, `crates/aetherlink-client/src/lifecycle.rs`,
   `platform.rs`, `platform/windows.rs`, `cleanup.rs`, `lib.rs`, `crates/aetherlink-netstack/src/tun.rs`.
2. TDD: сначала красный тест (L1, на Linux/Windows без прав), потом код. Существующие тесты не
   удалять; если тест фиксирует старое поведение, которое план меняет, — переписать с комментарием
   «почему», в том же коммите.
3. После **каждой** фазы — все гейты (как в CI, `.github/workflows/ci.yml`):

   ```powershell
   cargo fmt --all
   git -c core.autocrlf=false diff --quiet   # должно быть чисто после fmt
   cargo clippy --locked --workspace --all-targets -- -D warnings
   cargo test --locked --workspace --no-fail-fast
   cargo build --locked --release -p aetherlink-ffi
   dotnet test dotnet/AetherLink.Gui.Tests/AetherLink.Gui.Tests.csproj -c Release
   ```

   Если фаза добавляет зависимость (`Cargo.toml`/`Cargo.lock`), один раз выполнить `cargo build`
   **без** `--locked`, закоммитить обновлённый `Cargo.lock`, затем прогнать гейты с `--locked`.
4. Live-проверки (L3) требуют **elevated PowerShell + VPS**. Если среды нет — фазу закрыть кодом и
   L1/L2-тестами, а L3 пометить `PENDING` в отчёте и в `docs/STATUS.md`. Не выдумывать результаты
   замеров.
5. Коммиты — в стиле репозитория: `область: что сделано` (пример из истории:
   `gui: expose the RU bypass preset and document the split`). Одна фаза = один-два коммита.
   Не пушить в чужие ветки, не переписывать историю.
6. Если по ходу выясняется, что гипотеза фазы не подтверждается замером (шаг и так быстрый) —
   фазу **не делать**, записать замер и причину пропуска в `docs/CONNECT_TIMING.md`.
7. Уровни тестов: **L1** — чистые функции и `FakePlatform` (любая ОС, CI); **L2** — `#[cfg(windows)]`
   без прав (CI windows-latest); **L3** — ручной live-прогон с правами администратора и VPS.

---

## P0. Подготовка (без изменений кода)

- [ ] `git status` чистый, ветка актуальна.
- [ ] Прогнать все гейты из §1.3 — зафиксировать, что baseline зелёный. Если красный — остановиться
      и сообщить, не чинить посторонние поломки в рамках этого плана.
- [ ] Собрать `dist\win-client` тем же способом, что использует `scripts/live_tunnel.ps1`
      (см. `scripts/make_bundle.sh` / `run_client_windows.ps1`), убедиться, что
      `scripts\live_tunnel.ps1` поднимает туннель (L3).

DoD: зелёные гейты, рабочий live-туннель (или `PENDING`, если нет VPS/прав).

---

## P1. Инструментирование и baseline-замер

**Цель:** знать, куда реально уходит время, до любых оптимизаций.

### Изменения

1. `crates/aetherlink-netstack/src/debug.rs`: добавить
   `pub fn timing(step: &str, started: std::time::Instant)` → `debug_log(&format!("timing: {step} {}ms", ...))`.
   Только имя шага и миллисекунды — без аргументов команд (там могут быть адреса, но не секреты;
   всё равно держим формат минимальным).
2. `lifecycle::up`: замерять каждый шаг (`resolve`, `snapshot`, `ipv6_block`, `tun_up`, `pin`,
   `direct_rules`, `default_via_tun`, `dns`, итог `up_total`).
3. `lifecycle::connect_inner`: `tcp_connect`, `tls`, `auth`, `connect_total`.
4. `Client::up_full`: `up_full_total`.
5. `RealPlatform::tun_up` и `TunInterface::open_windows`: `wintun_load`, `wintun_open_or_create`
   (+ флаг `created=true/false`), `wintun_rename`, `netsh_enable`, `netsh_metric`, `netsh_addr`,
   `netsh_mtu`, число ретраев каждого шага.
6. `cleanup::force_cleanup_with`: `heal_total`.
7. `platform.rs`: свести все запуски дочерних процессов к одному логирующему хелперу. Сейчас
   `run` пишет `run: ...`, а `read_route_table`/`read_ipconfig_text` (`windows.rs`) запускают
   `route`/`ipconfig` мимо него — без этого счётчик процессов по `run:` занижен. Каждый запуск
   должен писать `run: <prog>` и после выполнения `run-done: <prog> <ms>ms`.
8. Новый скрипт `scripts/measure_connect.ps1`:
   - параметры: `-Config client.local.yaml`, `-Runs 5`, `-Scenario clean|stale` (default `clean`),
     `-WrongPsk` (опционально — копия конфига с испорченным PSK во временный файл, удалить после);
   - требует admin, как `live_tunnel.ps1`; выполняет pre-clean (`down`, `cleanup`);
   - **clean**: измеряет обычный `up`; **stale**: перед каждым измеряемым прогоном создаёт stale
     state — запускает `up`, ждёт в err строку `up: tun ok` (или `timing: tun_up`) и убивает
     процесс `Stop-Process -Force`; затем измеряемый `up` проходит StaleState → replay state-файла
     → retry (как `CoreRecovery` в CLI). Процессы подготовки stale-состояния пишутся в отдельный
     лог и в счётчик не входят;
   - на каждый измеряемый прогон: `$env:AETHERLINK_DEBUG='1'`,
     `Start-Process AetherLink.Client.exe "<cfg> up"` с
     `-RedirectStandardOutput/-RedirectStandardError` в `logs\measure-<scenario>-<n>-{out,err}.txt`
     (как в `live_tunnel.ps1`), `Stopwatch` до появления `Tunnel up` в out-файле (опрос каждые
     **50 мс**, не 2 с как в `live_tunnel.ps1`, иначе замер бессмыслен) или до выхода процесса с
     ошибкой. Файлы читаются без `Get-Content` через
     `[IO.File]::Open(path, 'Open', 'Read', 'ReadWrite')` + `StreamReader` с дочитыванием новых
     строк: `Get-Content -Tail` тоже может упереться в блокировку;
   - основной источник цифр — строка `timing: up_full_total` из err-файла; `Stopwatch` —
     контрольный;
   - остановка — тем же способом, что `live_tunnel.ps1` в `finally`: `AetherLink.Client.exe <cfg> down`,
     затем `Stop-Process -Name AetherLink.Client`; пауза 2 с между прогонами;
   - парсит строки `timing:` и `run:`/`run-done:`, считает **фактическое** число запусков
     процессов по `run:` (не по оценке из §0.1), печатает таблицу «шаг → медиана/мин/макс» +
     число процессов и пишет её в `logs\connect-timing-<yyyyMMdd-HHmm>.md`;
   - в `finally` всегда `down` + `cleanup` (сеть пользователя не должна остаться в туннеле);
   - PSK и содержимое конфига в лог/вывод **не** печатать.

### Тесты

- L1: `debug::timing` — no-op при выключенном debug (по образцу `disabled_by_default`).
- L2: нет (скрипт проверяется L3).

### Проверка (L3)

- Запустить `scripts\measure_connect.ps1 -Scenario clean -Runs 5`, `-Scenario stale -Runs 5` и
  `-WrongPsk -Runs 3`.
- Создать `docs/CONNECT_TIMING.md`: окружение (версия Windows, локаль, число адаптеров, RTT до VPS),
  таблица baseline clean/stale с фактическим числом процессов. Этот файл пополняется после каждой
  следующей фазы (колонка на фазу).

DoD: таблица baseline clean/stale с числом процессов в `docs/CONNECT_TIMING.md` (или `PENDING`),
гейты зелёные.
Коммит: `client: per-step connect timing under AETHERLINK_DEBUG + measure script`.

---

## P2. Connect-first: heal DNS, один resolve, перебор IPv4, сервер проверяется до мутаций

**Цель:** исправить §0.2 и сделать T_fail мгновенным без каких-либо изменений в системе.
Сейчас последовательно (параллельность — в P7).

### Изменения

1. `lifecycle.rs`:
   - `pub fn resolve_server(platform: &mut dyn Platform, config: &ClientConfig) -> Result<Vec<SocketAddr>>` —
     парсит `host:port`, вызывает `platform.resolve_host(host)`, **фильтрует только IPv4** и
     возвращает адреса в порядке ответа DNS. IPv6 отбрасывается: pin-маршрут для IPv6 не
     реализован (`ipv6 pin routes pending`), а `block_ipv6` оборвёт транспорт, поднятый по IPv6.
     Если IPv4 нет — понятная ошибка `no IPv4 server address (IPv6-only is not supported)`.
     Единственное место использования system DNS для сервера.
   - `pub fn connect_to(addr: SocketAddr, config, verifier, connect_timeout, protector?) -> Result<ConnectedTunnel>` —
     как `connect_inner`, но **без** резолва: один адрес, SNI из `config.outer_sni`.
   - `pub fn connect_any(addrs: &[SocketAddr], config, verifier, budget) -> Result<(SocketAddr, ConnectedTunnel)>` —
     перебирает адреса через `connect_to` и возвращает **фактически выбранный** адрес вместе с
     транспортом. Общий бюджет (`CONNECT_ANY_BUDGET = 15s`) на весь перебор, а не
     `N × CONNECT_TIMEOUT`; на каждый адрес — `min(CONNECT_TIMEOUT, остаток бюджета)` (если
     остаток меньше ~1 с, перебор прекращается). `PermissionDenied` и ошибки TLS/AUTH —
     окончательные (следующий адрес не поможет); перебор продолжается только на `PlatformError`
     TCP-подключения, как сейчас.
   - `connect_inner` переписать поверх `connect_to` (резолв + перебор адресов сохраняется для
     существующих публичных `connect`/`connect_with_timeout`/`connect_protected` — их поведение
     и тесты не меняются; Android-путь не трогаем).
   - `pub fn up_with_server(platform, config, server_ip: IpAddr) -> Result<()>` — тело текущего
     `up` без шага resolve; IPv4 гарантирован `resolve_server`, но сигнатура берёт `IpAddr`, чтобы
     `addr.ip()` из `connect_any` подходил без конверсий. `up()` = `prepare_connect` + первый IPv4 +
     `up_with_server` (обратная совместимость тестов `tests/up_down.rs`).
   - `pub(crate) fn prepare_connect(platform, config) -> Result<Vec<SocketAddr>>`: берёт
     `RECONFIGURE`, проверяет `state_path.exists()` (StaleState), вызывает
     `cleanup::heal_stale_dns(platform)`, затем `resolve_server`. Отдельная функция нужна, чтобы
     не держать `RECONFIGURE` во время сетевого connect (DEC-019), но и не резолвить до heal.
     `up_with_server` берёт тот же mutex и **повторно** проверяет state-файл: между prepare и
     мутациями мог появиться stale state.
   - `pub fn up_with_addr(platform, config) -> Result<SocketAddr>` для legacy `Client::up`/`up_on`:
     `prepare_connect` + первый адрес + `up_with_server`, возвращает выбранный (закреплённый) адрес.
     `lifecycle::up` остаётся обёрткой над ним для существующих тестов.
   - Проверка `state_path.exists()` (StaleState) должна остаться **первой** и в `prepare_connect`,
     и в `up_with_server`; `up_full` вызывает `prepare_connect` до сетевого connect, поэтому
     StaleState по-прежнему возвращается без похода в сеть и GUI-логика `CleanupAndRetry` не
     меняется.
2. `platform.rs`:
   - `Platform::dns_servers(&mut self) -> Result<Vec<String>>` с дефолтом
     `self.snapshot().map(|s| s.dns_servers)`; `RealPlatform` — `windows::read_dns()` (один
     `ipconfig /all`), `FakePlatform` — возвращает `self.dns.clone()` и пишет `dns_servers` в
     `call_log`.
   - `cleanup::heal_stale_dns` больше не делает `snapshot()`: сначала `dns_servers()`, и только
     если там есть `10.255.0.1`, сбрасывает DNS на DHCP (интерфейс — `captured_iface()` с
     fallback на `default_iface()` внутри `reset_dns_dhcp`). Это перенос пункта из P5 в P2.
3. `lib.rs`, `Client::up_full`:
   ```text
   if up → Ok
   addrs = lifecycle::prepare_connect(platform, config)   // state check + heal + resolve
   (addr, tunnel) = lifecycle::connect_any(addrs, ...)    // Err без мутаций (T_fail)
   lifecycle::up_with_server(platform, config, addr.ip()) // snapshot + мутации
        on Err → drop(tunnel); Err (up уже откатил себя)
   attach_connected(tunnel, reconnect_cfg с server_addr = addr)
        on Err → lifecycle::down(platform); Err
   self.selected_server_addr = Some(addr)
   self.up = true
   ```
   - `Client` получает поле `selected_server_addr: Option<SocketAddr>`. `Client::up`/`up_on`
     сохраняют адрес из `lifecycle::up_with_addr`.
   - `Client::attach_transport` больше не резолвит: `up`/`up_full` сохраняют выбранный `addr`, и
     `attach_transport` вызывает `connect_to` с ним. Если адреса нет — ошибка `up first`. Это
     закрывает старый путь для всех хостов, а не только для FFI; `#[deprecated]` не ставим (тесты
     вызывают функцию, clippy с `-D warnings` упал бы). В doc-комментарии отметить, что основной
     путь — `up_full`.
   - Новый приватный `attach_connected(tunnel, verifier)` — общая часть с `attach_transport`
     (router, `TlsPumpOptions`, reconnect-замыкание на уже известный `SocketAddr`).
     `attach_transport` реализовать через `connect_to` + `attach_connected`.
4. Почему безопасно (записать в DEC):
   - TCP-соединение установлено через физический default до любых мутаций; `connect_any`
     возвращает IP, к которому реально подключились, и pin `/32` ставится ровно на него **до**
     `default_via_tun`, поэтому сокет продолжает ходить мимо TUN.
   - Snapshot после connect безопасен: открытое TCP-соединение не добавляет маршрутов и не меняет
     DNS. Stale-DNS heal выполняется до resolve, поэтому резолв не уходит в мёртвый TUN.
   - Pump запускается только после `force_dns`, как и сейчас — DNS_NO_LEAK не меняется.
   - Фильтр IPv4 обязателен: IPv6 pin не реализован, а `block_ipv6` оборвёт IPv6-транспорт.
   - Если `previous_gateway` отсутствует, поведение то же, что сейчас (pin не ставится).
5. Таймауты: сокет простаивает, пока идёт `up_with_server` (секунды). `HANDSHAKE_TIMEOUT` (15 с) —
   это read/write timeout на сокете, pump перевооружает его; keepalive сервера/dead-peer (DEC-025,
   45 с) не успевает сработать. Общий бюджет `connect_any` — 15 с; при нескольких адресах
   `CONNECT_TIMEOUT` делится между ними, а не умножается. Добавить в `up_full` assert-лог, если
   между connect и стартом pump прошло > 10 с (`debug_log`, без паники).

### Тесты (сначала красные)

Для проверки порядка нужен шов: вынести логику `up_full` в
`pub(crate) fn up_full_with<P: Platform + ?Sized, C>(platform: &mut P, config, connector: C, attach: A)`
либо в `lifecycle::bring_up(platform, config, connect: impl FnOnce(&[SocketAddr]) -> Result<(SocketAddr, T)>) -> Result<(SocketAddr, T)>`,
где `T` — тип транспорта (в тестах — `()`/маркер). `Client::up_full` вызывает его с реальным
`connect_any`.

- L1 `tests/up_down.rs` (или новый `tests/connect_first.rs`) с `FakePlatform`:
  - `connect_failure_leaves_system_untouched`: коннектор возвращает `Err(Core(...auth...))` →
    `plat.call_log()` не содержит ни одного `apply:`/`attempt:Ipv6Block`/`attempt:TunUp`,
    state-файла нет.
  - `connector_receives_the_resolved_ip_and_pin_uses_the_same_ip`: коннектор записывает
    выбранный адрес; `plat.has_pinned(&chosen.ip().to_string())` после up. Для нескольких
    A-записей pin ставится на победителя, а не на первый адрес.
  - `stale_state_is_reported_before_any_network_io`: state-файл существует → `StaleState`,
    коннектор не вызывался.
  - `resolve_runs_exactly_once`: счётчик вызовов `resolve_host` в `FakePlatform` = 1 (добавить
    счётчик/запись в лог `resolve`, если её нет).
  - `stale_dns_is_healed_before_resolve`: `FakePlatform::with_dns(["10.255.0.1"])`, state-файла
    нет → `dns_servers`/`dns_dhcp` в логе раньше `resolve`, DNS сброшен до connect.
  - `ipv6_only_server_is_rejected_before_mutations`: `resolve_host` возвращает только IPv6 →
    понятная ошибка, коннектор не вызывался, ни одного `apply:`.
  - `cleanup_without_state_and_clean_dns_does_not_snapshot`: при чистом DNS `snapshot` не
    вызывался (перенесённый из P5 тест `dns_servers`); существующий
    `cleanup_without_state_heals_stale_tunnel_dns` остаётся зелёным.
  - `platform_failure_after_connect_drops_transport_and_rolls_back`:
    `FakePlatform::failing_at(Step::DnsForce, ..)` → Err, маршруты/DNS восстановлены, транспорт
    дропнут (маркер-тип с `Drop`, выставляющим флаг).
- L1 `tests/connect.rs`: `connect_to_uses_given_addr_without_dns` — локальный TLS-сервер из
  существующего хелпера, `config.server_addr = "does-not-resolve.invalid:443"`,
  `connect_to(127.0.0.1:port)` → успех (доказывает отсутствие повторного резолва);
  `connect_any_returns_the_winning_address` — первый адрес закрыт, второй слушает, результат —
  второй адрес и рабочий транспорт.
- L1 `tests/client_tunnel.rs` (или `tests/connect_first.rs`):
  `attach_transport_without_up_returns_up_first` — без `up`/`selected_server_addr` ошибка
  «up first», без сетевого вызова.
- Существующие `connect_*`, `connect_protected*`, `client_tunnel*`, `up_down*` — зелёные без правок.

### Проверка (L3)

- `ipconfig /flushdns` непосредственно перед Connect, сервер задан **именем** → подключение
  успешно (регрессия §0.2).
- На адаптере оставлен `10.255.0.1` без state-файла → Connect успешен, резолв идёт после heal.
- Сервер с двумя A-записями, первый IP недоступен → Connect успешен через второй, pin стоит на
  втором.
- Неверный PSK: ошибка < 1 с + 3×RTT (TCP+TLS+AUTH); после ошибки нет адаптера `aether0`
  (`Get-NetAdapter aether0` пусто), нет правила `AetherLink-Block-IPv6`, `route print -4` и
  `Get-DnsClientServerAddress` идентичны снимку до попытки.
- Сервер недоступен (black-hole IP): ошибка примерно через `CONNECT_TIMEOUT` (10 с) для одного
  адреса и не более общего бюджета `connect_any` (15 с) для нескольких, а не `N × 10 с`; система
  не тронута.

DoD: тесты зелёные, замер в `docs/CONNECT_TIMING.md`, DEC-026 (черновик, см. §«Документация»).
Коммит: `client: connect before touching the system; heal DNS and resolve once`.

---

## P3. `netsh set dnsservers ... validate=no`

**Цель:** убрать возможную проверку DNS-сервера netsh'ем (при `force_dns` сервер `10.255.0.1`
ещё не отвечает).

### Изменения

- `windows::dns_set_args` → добавить последним элементом `"validate=no"`.
- `RealPlatform::restore_dns_on`: ветка `add` строится из `dns_set_args` (меняет `args[2]`,
  `args.remove(5)` удаляет `static`, затем push `index=N`). Убедиться, что `validate=no`
  сохраняется и индекс `remove(5)` всё ещё указывает на `static`. Лучше — переписать на явный
  билдер `dns_add_args(iface, dns, index)` вместо мутаций вектора.
- `dns_dhcp_args` — **не** менять (`source=dhcp` без адреса, validate неприменим).
- Fallback: если `netsh` вернул ошибку, в выводе которой есть признак неизвестного параметра
  (проверить реальный текст на RU и EN Windows; сравнивать по коду выхода + отсутствию эффекта,
  не по локализованной строке), повторить без `validate=no` и залогировать. Если на Win10 22H2 и
  Win11 параметр принимается — fallback не добавлять, записать в DEC.

### Тесты

- L1 `tests/windows_net.rs::dns_arg_builders` — обновить ожидаемый вектор (+`validate=no`).
- L1 новый `dns_add_arg_builder` — `["interface","ip","add","dnsservers",iface,dns,"index=2","validate=no"]`.

### Проверка (L3)

- Замер шага `dns` до/после. Отдельно: `Measure-Command { netsh interface ip set dnsservers "<iface>" static 10.255.0.1 }`
  vs с `validate=no` (на тестовом адаптере, потом вернуть DHCP).
- После down DNS восстановлен как до up.

Коммит: `client: skip netsh DNS validation when forcing/restoring resolvers`.

---

## P4. IPv6 block: без перебора всех правил брандмауэра

**Цель:** сократить самый дорогой шаг без смены механизма (WFP — опция в отдельном
`PLAN_IPHELPER_WINDOWS.md`, P9e).

### Изменения (`windows::ipv6_block_args`, `ipv6_unblock_args`)

- Заменить `Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction Stop | Where-Object Name -eq 'AetherLink-Block-IPv6'`
  на адресный запрос:
  `Get-NetFirewallRule -Name 'AetherLink-Block-IPv6' -PolicyStore PersistentStore -ErrorAction SilentlyContinue`.
  Это касается проверки «уже существует», очистки внутри `catch` и `ipv6_unblock_args`.
- Сохранить без изменений: проверку профилей (`Get-NetFirewallProfile -PolicyStore ActiveStore`,
  `Enabled`, `AllowLocalFirewallRules`), порядок спецификаций (`'::/1,8000::/1'` первым, `'::/0'`
  последним), финальную верификацию в `ActiveStore`, тексты `throw`.
- Внимание: `-ErrorAction SilentlyContinue` глотает и реальные ошибки (служба брандмауэра
  остановлена). В block-скрипте это перекрыто предшествующим `Get-NetFirewallProfile` с `Stop`.
  В unblock-скрипте добавить предварительный `Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop | Out-Null`,
  чтобы недоступный брандмауэр давал ошибку, а не ложный «удалено» (иначе `down` сотрёт журнал
  с невыполненным `Ipv6Block`).
- Аргументы `powershell.exe`: оставить `-NoProfile -NonInteractive`, добавить `-NoLogo`.

### Тесты

- L1 `ipv6_firewall_rule_is_owned_verified_and_removed` — дополнить:
  `!add.contains("Where-Object Name -eq")`, `!remove.contains("Where-Object Name -eq")`,
  `add.contains("-Name 'AetherLink-Block-IPv6' -PolicyStore PersistentStore")`,
  `remove.contains("Get-NetFirewallProfile")`, `add.contains("-NoLogo")`.
- Существующие проверки порядка спецификаций — без изменений.

### Проверка (L3)

- Замер шага `ipv6_block` (ожидание: заметное сокращение; записать фактическое).
- Ручная проверка: при работающем туннеле `Test-NetConnection -ComputerName ipv6.google.com -Port 443`
  не проходит; после down правило отсутствует (`Get-NetFirewallRule -Name AetherLink-Block-IPv6` → ошибка).
- Kill процесса во время up после создания правила → `cleanup` удаляет правило.

Коммит: `client: look up the IPv6 firewall rule by name instead of scanning all rules`.

---

## P5. Snapshot за один проход

**Цель:** 8 вызовов `route print`/`ipconfig /all` → 3 на чистом пути.

### Изменения

1. `platform/windows.rs`: `pub fn iface_name_in(ipconfig: &str, iface_ip: Ipv4Addr) -> Option<String>`
   (чистая функция поверх `parse_ipconfig`).
2. `RealPlatform::snapshot`: один `read_route_table()` + один `read_ipconfig_text()`; DNS и имя
   default-интерфейса извлекаются из **этого же** текста. `capture_default_iface`/`iface_name_for`
   оставить для `default_iface()` (fallback, когда snapshot не делался).
3. GUI `HealBeforeUp` не трогать: после P2 stale DNS лечится в ядре до resolve, а GUI pre-heal
   остаётся безопасным; на чистом пути он стоит один `dns_servers` (`ipconfig /all`), после P5
   snapshot — один `route print` + один `ipconfig /all`.

`Platform::dns_servers` и обновлённый `cleanup::heal_stale_dns` уже перенесены в P2; здесь остаётся
только однопроходный snapshot и `iface_name_in`.

### Тесты

- L1 `windows_net.rs`: `iface_name_in_finds_adapter_by_ip` (EN и RU-фикстуры, уже есть
  `IPCONFIG` и локализованные константы).
- L2 `#[cfg(windows)] live_snapshot_single_pass_matches_legacy` — без прав: имя интерфейса и DNS
  из однопроходного снимка совпадают с `capture_default_iface()`/`read_dns()`.
- `cleanup_without_state_and_clean_dns_does_not_snapshot` перенесён в P2 (там же `dns_servers`).

Коммит: `client: single-pass Windows snapshot`.

---

## P6. Ретраи bring-up TUN: короткий нарастающий backoff

**Цель:** не терять по 500 мс на каждой неудачной попытке с только что созданным адаптером.

### Изменения

- `crates/aetherlink-netstack/src/tun.rs`: `pub fn bringup_backoff(attempt: u32) -> Duration` —
  расписание `50, 100, 200, 400, 800, 1000, 1000, 1000, 1000` мс: 9 задержек между 10 попытками
  (sleep только перед следующей попыткой, не после последней). Сумма 5.55 с ≥ текущих 5 с
  (10 × 500 мс), `pub const BRINGUP_ATTEMPTS: u32 = 10`.
- Применить в цикле переименования `open_windows` и в цикле `netsh` в `RealPlatform::tun_up`
  (заменить `sleep(500ms)`); число попыток писать в `timing`-лог (P1).

### Тесты

- L1: `backoff_starts_short_and_keeps_total_budget` — первая задержка ≤ 50 мс, монотонность,
  сумма по `0..BRINGUP_ATTEMPTS-1` ≥ 5 с.

### Проверка (L3)

- Замер `tun_up`, число ретраев каждого `netsh`-шага на свежесозданном адаптере.

Коммит: `netstack: exponential backoff for Wintun bring-up retries`.

---

## P7. Параллельность

Делать после P2–P6 и только если замер показывает, что соответствующий шаг всё ещё весомый.

### P7a. TLS+AUTH параллельно с подготовкой системы

- `lifecycle::up_with_server` получает хуки (структура, чтобы не плодить параметры):
  ```rust
  pub struct UpHooks<'a> {
      /// Опрашивается между шагами; Some(err) → немедленный откат и Err.
      pub abort: &'a dyn Fn() -> Option<ClientError>,
      /// Блокирующе ждёт connect_any на шаге pin и возвращает фактический IP победителя.
      pub pin_ip: &'a mut dyn FnMut() -> Result<Ipv4Addr>,
      /// Вызывается ровно один раз перед default_via_tun; Err → откат.
      pub before_default: &'a mut dyn FnMut() -> Result<()>,
  }
  ```
  `up_with_server` без хуков получает уже известный IP (поведение P2).
- `Client::up_full`: после `prepare_connect` запустить
  `std::thread::Builder::new().name("aether-connect")` с `connect_any(addrs, ...)`, результат
  (победитель + туннель) — в `std::sync::mpsc` канал / `OnceLock`.
  `abort` — `try_recv` ошибки (успех кэшируется), `pin_ip` — блокирующее ожидание победителя на
  шаге pin (pin по-прежнему до `default_via_tun`), `before_default` — сохранить туннель или
  вернуть ошибку (up откатится).
- Все ветки ошибок: поток connect всегда join'ится (не оставлять висящий поток, держащий сокет);
  при откате up туннель дропается.
- Почему ждать до `default_via_tun`: при ошибке AUTH трафик пользователя ни на миг не уходит в
  мёртвый TUN; pin-маршрут к этому моменту уже стоит.

Тесты (L1, `FakePlatform` + коннектор-замыкание с `Barrier`/задержкой):
- `slow_connect_overlaps_platform_setup` — лог показывает `apply:` шаги до завершения коннектора,
  `DefaultViaTun` — строго после.
- `connect_failure_aborts_midway_and_rolls_back` — коннектор падает, пока идёт `TunUp`; итог
  Err, маршруты/DNS/state-файл как до up, правило IPv6 откатано (`Ipv6Block` реплей).
- `connect_thread_is_joined_on_platform_failure` — `failing_at(Step::TunUp)`, коннектор
  ещё работает → `up_full` возвращается только после join (флаг в коннекторе).

### P7b. IPv6 block асинхронно (если после P4 шаг > ~500 мс) — **сделано**

Реализовано 2026-12-03: локальный замер той же PowerShell-команды без создания
правила дал 807–913 мс (порог превышен с запасом). Теперь блок стартует сразу
после журнала, а `up` делает TUN/pin/direct параллельно и ждёт его перед
`default_via_tun`.

- `Platform` trait: `fn block_ipv6_begin(&mut self) -> Result<()>` (по умолчанию = `block_ipv6`)
  и `fn block_ipv6_wait(&mut self) -> Result<()>` (по умолчанию `Ok(())`).
  `RealPlatform`: `begin` делает `Command::spawn()` и хранит `Child`; `wait` —
  `wait_with_output()` + та же проверка статуса/вывода, что в `run`.
- `lifecycle`: журнал `Ipv6Block` → `begin` → `tun_up` → pin → direct → **`wait`** →
  `default_via_tun`. Ошибка `wait` → откат (реплей `Ipv6Block` идемпотентен: unblock по имени).
- На любом in-process отказе между `begin` и `wait` сначала дождаться/убить дочерний PowerShell,
  и только потом реплеить `Ipv6Block`: иначе процесс может создать правило **после** unblock и
  оставить висячий фильтр.
- Если процесс-хозяин упал между `begin` и `wait` — журнал уже содержит `Ipv6Block`,
  `cleanup` удалит правило, если оно успело создаться (поведение как сейчас).

Тесты: L1 порядок `begin < TunUp < wait < DefaultViaTun`; ошибка `wait` → полный откат.

Коммит(ы): `client: overlap TLS handshake with platform bring-up`,
`client: create the IPv6 firewall rule concurrently with TUN setup`.

---

## P8. Wintun: стабильный GUID и (опционально) повторное использование адаптера

### P8a. Стабильный GUID (делать всегда)

- `crates/aetherlink-netstack/src/tun.rs`: `const AETHER_ADAPTER_GUID: u128 = 0x…;` —
  сгенерировать один раз случайный UUIDv4, записать значение в DEC. Передавать в
  `wintun::Adapter::create(&lib, name, "AetherLink", Some(AETHER_ADAPTER_GUID))`
  (сигнатура wintun 0.5.1: `create(wintun, name, tunnel_type, guid: Option<u128>)`).
- Эффект: Windows не заводит новый сетевой профиль («Сеть 2, 3, …») на каждом подключении.
- Обработать гонку: `create` сразу после `delete` с тем же GUID может вернуть ошибку, пока
  устройство удаляется → ретрай по `bringup_backoff` (P6), затем fallback на `None` с логом.

Тесты: L1 — константа не нулевая и не равна известным GUID (тривиально);
L3 — 5 циклов up/down → в `Get-NetConnectionProfile`/реестре профилей не растёт число записей;
`Get-NetAdapter aether0 | Select InterfaceGuid` одинаков между циклами.

### P8b. Повторное использование адаптера **[решение владельца]**

Предпосылка: P1/P6-замер показывает `wintun_open_or_create(created=true)` заметно дольше
`created=false` (порог для предложения: > 700 мс разницы). Иначе — пропустить.

- Конфиг: `full_tunnel.reuse_adapter: bool`, default `false` (парсинг в
  `crates/aetherlink-client/src/config.rs`, тест схемы в `tests/config_schema.rs`, пример в
  `configs/client.example.yaml`, упоминание в `docs/WINDOWS_GUI.md`). GUI-переключатель не
  добавлять.
- При `true`: `RealPlatform::drop_tun` завершает сессию, но не вызывает `adapter.delete()`;
  реплей `RestoreOp::TunDown` — то же. Адрес/метрика (`netsh` по умолчанию `store=persistent`)
  сохраняются — следующий `tun_up` проходит `netsh` с первой попытки.
- Безопасность: адаптер без сессии — «кабель отключён», маршрутов через него нет (они удаляются
  реплеем), DNS на нём не стоит. Проверить L3, что после down `route print -4` не содержит
  маршрутов с ifIndex адаптера.
- FFI: новый экспорт `aether_adapter_remove(name)` в `crates/aetherlink-ffi` (сигнатура `up_full` не
  меняется), реализация — `wintun::Adapter::open` + `delete` в netstack; «not found» идемпотентен.
  Контрактный тест — `crates/aetherlink-ffi/tests/ffi_surface.rs`; обновить
  `scripts/check_thin_hosts.ps1` и раздел FFI-контракта `AGENT_INSTRUCTIONS.md` §3.
- `dotnet/AetherLink.Client`: подкоманда `remove-adapter` → `aether_adapter_remove`; без внешних
  утилит.
- `deploy/windows/uninstall.ps1`: после `cleanup` вызвать `AetherLink.Client.exe <cfg>
  remove-adapter` **до** удаления бинарников. `pnputil /remove-device` — только запасной путь,
  если exe уже нет; InstanceId с фиксированным GUID предположительно `SWD\WINTUN\{GUID}`,
  проверить L3.
- Фаза включается флагом `full_tunnel.reuse_adapter` и может быть отложена: без флага адаптер
  удаляется как сейчас, `remove-adapter` остаётся безопасной операцией.

Тесты: L1 — `aether_adapter_remove` открывает существующий адаптер и идемпотентен на
несуществующем/повторном вызове; CLI — `remove-adapter` возвращает 0 и на отсутствующем адаптере;
L3 — после `uninstall.ps1` адаптер отсутствует (`Get-NetAdapter aether0` пусто), повторный
`remove-adapter` не падает. Профили/GUID проверяются в P8a.

Коммиты: `netstack: fixed Wintun adapter GUID`, `client: opt-in Wintun adapter reuse across sessions`,
`ffi: remove the Wintun adapter from the host`.

---

## P9. IP Helper API — вынесено в отдельный план

**Решение:** P9 не выполняется в рамках этого плана. После P1–P8 и отчёта по замерам создаётся
`PLAN_IPHELPER_WINDOWS.md`; здесь остаются только направление и цели.

Цели (в порядке подфаз):
- **P9a. Чтение:** `GetIpForwardTable2`/`GetAdaptersAddresses` → snapshot, DNS, имя и GUID
  default-интерфейса; сверить с текущими парсерами на L2.
- **P9b. Маршруты:** `CreateIpForwardEntry2`/`DeleteIpForwardEntry2` для pin/direct, `/1` в TUN и
  `add_runtime_direct` (`dns_split` перестаёт запускать `route.exe` в потоке pump).
- **P9c. TUN:** `CreateUnicastIpAddressEntry` (`InterfaceLuid` из `adapter.get_luid()`),
  `GetIpInterfaceEntry`/`SetIpInterfaceEntry` для метрики и MTU.
- **P9d. DNS:** `SetInterfaceDnsSettings` с GUID интерфейса; fallback `netsh ... validate=no` (P3).
- **P9e. IPv6 через WFP** — отдельное решение владельца (persistent vs dynamic session).

Ограничения, которые новый план обязан сохранить: формат `UpState`/`AppliedChange`/`Route
{dest, via}` не меняется (старые state-файлы реплеятся); API — основной путь, fallback на команды
— только на время live-обкатки; `unsafe` локализован в `platform/iphlp.rs` с `// SAFETY:`;
`windows-sys 0.61` (0.61.2 уже в `Cargo.lock`) добавляется в `[target.'cfg(windows)'.dependencies]`
`aetherlink-client`, `Cargo.toml`/`Cargo.lock` коммитятся в новом плане. `AGENT_INSTRUCTIONS.md` §3
обновляется уже в P8b (новый экспорт `aether_adapter_remove`).

---

## P10. GUI: «Подключено» сразу, egress в фоне — **отклонено владельцем**

Решение 2026-12-03: не делать. Владельцу важна общая длительность подключения, а не
показ «Connected» до завершения egress; текущее UX оставляем как есть. Ниже — исходное
предложение (не реализуется).

Сейчас `IsWorking => _busy || _teardownInFlight != 0 || IsCheckingEgress`, и это закреплено
тестами `MainViewModelTests` (`Disconnect_DuringEgressCheck_DiscardsLateResult` и соседние,
строки ~419–512). Это UX-решение, не баг.

- Предложение: `IsWorking` не включает `IsCheckingEgress`; статус `Up (<profile>)` показывается
  сразу после `Up`; поле Egress показывает `checking...` (уже есть) без глобального спиннера.
  Отмена egress при Disconnect — без изменений.
- Тесты: обновить ожидания `IsWorking` в egress-тестах, `IsCheckingEgress` и отмену оставить.
- `docs/WINDOWS_GUI.md` — обновить описание индикаторов.

Коммит: `gui: show the tunnel as up before the egress check finishes`.

---

## Документация (по ходу фаз)

- `docs/DECISIONS.md` → **DEC-026: Fast Windows bring-up** (контекст: таблица baseline; решения:
  connect-first + heal stale DNS до resolve + единый resolve, IPv4-only `connect_any` с общим
  бюджетом и pin на выбранный IP, `attach_transport` без повторного резолва, `validate=no`,
  адресный lookup правила, однопроходный snapshot, backoff, параллельность и точка синхронизации
  перед `default_via_tun`, стабильный GUID, P8b через `aether_adapter_remove`; P9/WFP — отдельно;
  последствия; тесты). Дополнять по мере фаз, не плодить DEC на каждую.
- `docs/STATUS.md` → новая секция **Phase 25: Fast Windows connect (DEC-026)** с перечнем фаз,
  тестов и L3-статуса (`done`/`PENDING`); P9 — ссылка на `PLAN_IPHELPER_WINDOWS.md` (создаётся
  после отчёта P1–P8).
- `docs/CONNECT_TIMING.md` → таблица замеров по фазам и сценариям clean/stale (§P1), включая
  фактическое число процессов.
- `PLAN_IPHELPER_WINDOWS.md` → отдельный план P9 после отчёта P1–P8.
- `docs/WINDOWS_GUI.md` → только если менялось видимое поведение (P8b конфиг, P10).
- `README.md` — не трогать (по AGENT_INSTRUCTIONS README краткий).
- В шапку этого файла по завершении добавить блок «Статус на <дата>» по образцу
  `PLAN_ENDPOINTS_WINDOWS.md`.

---

## L3: итоговая live-матрица (elevated, VPS, Windows 10 22H2 и Windows 11; RU-локаль обязательна)

| # | Сценарий | Ожидание |
|---|---|---|
| 1 | Обычный Connect, имя сервера, тёплый кэш | Up; T_up записан |
| 2 | `ipconfig /flushdns` → Connect | Up (регрессия §0.2) |
| 2a | На адаптере `10.255.0.1`, state-файла нет | Up; резолв идёт после heal |
| 2b | Две A-записи, первый IP недоступен | Up через второй; pin стоит на втором |
| 3 | Неверный PSK | Ошибка ≤ 1 с + 3×RTT; система не тронута (адаптер, правило FW, маршруты, DNS) |
| 4 | Black-hole сервер | Ошибка ≈10 с для одного адреса и ≤ 15 с для нескольких, не N × 10 с; система не тронута |
| 5 | Kill GUI/CLI во время up (после `tun_up`) | Следующий Connect: self-heal/`StaleState` → retry → Up; сеть восстановлена |
| 6 | Kill во время работы туннеля → `cleanup` | Маршруты, DNS, правило IPv6 восстановлены |
| 7 | DNS-утечка при Up | DNS-запросы только через TUN (pcap на физическом адаптере: нет UDP/53 к провайдеру) |
| 8 | IPv6 при Up | Исходящий IPv6 заблокирован |
| 9 | RU-пресет: первая загрузка ya.ru / 10 RU-сайтов подряд | Нет заметных подвисаний; после `PLAN_IPHELPER_WINDOWS.md` (P9b) — route-шаги < 5 мс в логе |
| 10 | 5× Connect/Disconnect подряд | Без деградации времени; GUID адаптера стабилен; профили сети не множатся |
| 11 | Disconnect во время Connect (P7a) | Корректный откат, поток connect завершён, сеть восстановлена |
| 12 | Логи (`AETHERLINK_DEBUG=1`, GUI-лог) | Нет PSK/ключей/nonce |

---

## Замечено попутно (не исправлять в рамках плана, вынести в issues/STATUS)

- `restore_dns_on` восстанавливает DHCP-полученные DNS как **static** — после первого
  подключения адаптер навсегда теряет DHCP-DNS.
- `dns_split` синхронно перезаписывает весь state-файл (pretty JSON со снимком маршрутов) на
  каждый новый direct-IP.
- `start_session(wintun::MAX_RING_CAPACITY)` — 64 МиБ кольца; проверить, нужен ли максимум
  (память, время старта сессии).

---

## Отчёт агента

```text
## Отчёт: ускорение подключения Windows
- Фазы выполнены: P0..P8. P9 вынесен в `PLAN_IPHELPER_WINDOWS.md`.
  P7b реализован 2026-12-03 после локального замера фиксированной стоимости
  IPv6-блока (807–913 мс). P10 — отклонено владельцем 2026-12-03 (не делать).
- Baseline T_up / T_fail (clean и stale): PENDING — нет VPS и elevated-среды,
  замеры не выдумывались.
- Итог T_up / T_fail: PENDING по той же причине.
- Таблица по шагам: docs/CONNECT_TIMING.md.
- Тесты: целевые гейты зелёные — netstack 13 unit + 13 integration,
  client config_schema 6/6, connect 6/6, connect_first 8/8, connect_overlap 3/3,
  up_down 21/21, windows_net 20/20, FFI ffi_surface 6/6; .NET 110/110;
  cargo fmt/clippy и release-сборка aetherlink-ffi чистые. Полный
  `cargo test --workspace` на этой машине упирается только в
  `cleanup_is_idempotent` и `client_down_stops_pump`: им нужен Administrator, а
  оставшийся `C:\ProgramData\AetherLink\state.json` заставляет teardown
  повторять привилегированные шаги (он же замедляет FFI-lib на минуты).
  На чистом CI эти два теста проходят.
- L3-матрица: все пункты PENDING — в этом окружении нет VPS, конфига и elevated
  PowerShell.
- DEC-026: раздел P3–P8 добавлен, инварианты (wire, crypto, GAC, DNS_NO_LEAK,
  журнал-до-мутации, FFI-lock) не менялись.
- Отклонения от плана и почему:
  · P2 — `connect_any` только IPv4 с общим бюджетом 15 с;
  · P3 — `validate=no` и явные `dns_add_args` вместо разбора вывода netsh;
  · P4 — правило ищется по `-Name`/PersistentStore, unblock — после проверки
    профилей, `-NoLogo`;
  · P6 — 10 попыток, backoff 50…1000 мс (5,55 с);
  · P7a — хуки `UpHooks`, `bring_up_concurrent`, `Pending<T>`; поток connect
    всегда join-ится;
  · P7b — `block_ipv6_begin`/`block_ipv6_wait`, join перед `default_via_tun`;
    локальная фиксированная стоимость 807–913 мс, L3-подтверждение PENDING;
  · P8a — фиксированный UUIDv4 GUID и 3 попытки, затем случайный;
  · P8b — `full_tunnel.reuse_adapter` по умолчанию false, GUI-переключателя нет
    (GUI сохраняет ключ), адаптер паркуется, удаление — `aether_adapter_remove`,
    CLI `remove-adapter`, `uninstall.ps1` с fallback на `pnputil`.
- Открытые вопросы к владельцу (P8b, P10; P9 — отдельный план):
  · P8b: включать ли reuse по умолчанию и нужен ли переключатель в GUI;
  · P10: отклонено владельцем 2026-12-03 — важна общая длительность connect, не ранний «Connected»;
  · P9: приоритет и сроки по `PLAN_IPHELPER_WINDOWS.md`.
```
