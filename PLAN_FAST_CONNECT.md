# PLAN — быстрое подключение Windows-клиента (FAST_CONNECT)

_Дата: 2026-12-02. Цель: сократить время от нажатия **Connect** до **Up** в Windows-клиенте
(GUI и CLI) без изменения wire-протокола и без ослабления безопасности._

Статус: черновик к исполнению. Фазы независимы и выполняются последовательно,
одна фаза = один коммит, после каждой фазы полный набор проверок (§7).

Метрика успеха: `T_connect` = интервал в `logs/gui-<дата>.log` между строкой
`up requested (...)` и `tunnel up (...)`. Baseline фиксируется в фазе 0,
ожидаемый итог по фазам 1–7: **~4–8 с → ~1.5–2.5 с** (плюс отдельный эффект:
неудачная попытка подключения перестаёт трогать сеть вообще, §4).

---

## 0. Задача и границы

**Входит:**

- Rust-ядро клиента: `crates/aetherlink-client` (lifecycle, platform, cleanup),
  `crates/aetherlink-netstack` (wintun open/rename), `crates/aetherlink-core` (tls);
- тонкий хост GUI: `dotnet/AetherLink.Gui/Services/TunnelService.cs`,
  `dotnet/AetherLink.Gui/ViewModels/MainViewModel.cs`.

**Не входит:**

- wire-протокол, mux, crypto, server — не меняются (DEC-016: клиент и сервер
  шиппятся вместе; здесь протокол не трогаем вовсе);
- Android (`apps/android`, JNI) — не должен пострадать, но правки под него не делаем;
- замена всего `netsh`/`route` на WinAPI и WFP из Rust — вынесено в §8 (опционально, потом);
- failover/автопереключение серверов — не входит.

**Исполнитель (агент) обязан** следовать `AGENT_INSTRUCTIONS.md` (канон FFI,
тонкие хосты, не логировать PSK/ключи, инварианты ниже).

## 1. Как устроен текущий путь подключения (справка исполнителю)

Вызов: GUI `TunnelService.Up()` → FFI `aether_client_up` → `Client::up_full`
(`crates/aetherlink-client/src/lib.rs`, функция `up_full`) →
`lifecycle::up` + `attach_transport`.

Последовательность и где живёт код:

| # | Шаг | Где | Что делает |
|---|-----|-----|------------|
| 0 | `HealBeforeUp` | `dotnet/AetherLink.Gui/Services/TunnelService.cs` | на **каждый** коннект зовёт `aether_client_force_cleanup` → без state-файла делает `snapshot()` = `route print -4` + `ipconfig /all` (2 подпроцесса) |
| 1 | resolve + snapshot | `lifecycle::up`, `RealPlatform::snapshot` (`platform.rs`) | резолвит сервер + второй раз `route print` + `ipconfig /all` |
| 2 | `block_ipv6` | `platform/windows.rs::ipv6_block_args` | **PowerShell**-скрипт: `Get-NetFirewallProfile`, `Get/New-NetFirewallRule` — самый медленный внешний процесс на пути |
| 3 | `tun_up` | `platform.rs::tun_up` + `netstack/src/tun.rs::open_windows` | Wintun `create` (адаптер **удаляется** при каждом down, поэтому каждый раз пересоздаётся) + переименование (ретраи по 500 мс) + 3× `netsh` (enable/metric/address, ретраи по 500 мс) + best-effort MTU |
| 4 | маршруты + DNS | `platform.rs`: `pin_route`, `add_route`, `default_via_tun`, `force_dns` | ~4–5 подпроцессов `route`/`netsh` |
| 5 | транспорт | `lifecycle.rs::connect_inner` | резолв **ещё раз** (уже через туннельный DNS) + TCP + TLS 1.3 + AUTH (3 RTT) |
| 6 | egress IP | `MainViewModel.ConnectDisconnect` → `RefreshEgressAsync` | HTTPS-запрос уже через туннель (воспринимаемая задержка) |

Каждая мутация журналируется в state-файл **до** применения (`persist(&applied, ...)`
в `lifecycle::up`) — это crash recovery, порядок менять нельзя (§2).

## 2. Инварианты (нарушать нельзя)

1. **DNS_NO_LEAK** (`AGENT_INSTRUCTIONS.md` §1.3): resolve сервера — только
   pre-tunnel системным DNS; при `up` DNS физического адаптера принудительно
   `10.255.0.1`; при `down` — полный restore. Любое изменение порядка шагов
   не должно создать путь резолва в обход.
2. **Journal-before-mutation**: перед каждой мутацией (`block_ipv6`, `tun_up`,
   маршруты, DNS) запись `AppliedChange` уже в state-файле. Тест
   `crates/aetherlink-client/tests/up_down.rs::ipv6_block_is_journalled_before_tun_and_rolled_back_on_failure`
   фиксирует это. При перестановке шагов журналирование сохраняется для каждой мутации.
3. **Rollback-all-or-nothing**: первая ошибка в `up` → `failed(...)` откатывает всё
   применённое; полутуннелей не остаётся.
4. **Тонкие хосты**: в C# не появляется ни строчки протокола/сети, кроме вызовов FFI
   (DEC-019, DEC-024). Все правки фаз 2–7 — в Rust; GUI касается только фаза 1 и §8.
5. **Не логировать секреты** (PSK, nonce, ключи) — `debug_log` продолжает принимать
   только имена/коды/длины.
6. **Подсеть TUN фиксирована** (DEC-002): `10.255.0.0/30`, клиент `10.255.0.2`,
   виртуальный DNS `10.255.0.1` (константы `CLIENT_TUN_IP`, `VIRTUAL_DNS_IP` в
   `lifecycle.rs`).
7. **Проверки как в CI**: `cargo fmt --all -- --check`; `cargo clippy --locked
   --workspace --all-targets -- -D warnings`; `cargo test --locked --workspace`;
   `dotnet test dotnet/AetherLink.Gui.Tests/AetherLink.Gui.Tests.csproj -c Release`
   (последняя — на Windows-машине исполнителя). Всё `--locked` (DEC-025/DEC-023).

## 3. Фаза 0 — инструментация и baseline (обязательно первой)

**Цель:** получить числовую картину до и после, не по ощущениям.

`AETHERLINK_DEBUG=1` уже даёт `[aetherlink-debug +NNms]`-строки
(`crates/aetherlink-netstack/src/debug.rs`), но не все шаги трассируются.

**Правки:**

1. `crates/aetherlink-client/src/platform.rs`, `RealPlatform::snapshot` —
   `debug_log("snapshot: done (routes=N, dns=M)")` в конце (время видно по дельте).
2. `RealPlatform::block_ipv6` — после `run(...)`: `debug_log("up: ipv6 block ok")`.
3. `RealPlatform::tun_up` — по одному `debug_log` после enable/metric/address
   (`"tun_up: enable ok"` и т.д.) и после `start_session`.
4. `lifecycle.rs::connect_inner` — уже логирует `connect: tcp/tls/auth ok`; добавить
   `debug_log("connect: resolve ok (addrs=N)")` после резолва.
5. Ничего не дублировать: если точка уже есть — не добавлять вторую.

**Замер на живой Windows-машине (записать в этот файл, §6):**

```powershell
$env:AETHERLINK_DEBUG = "1"
# запуск GUI из консоли, чтобы видеть stderr ядра
.\scripts\run_gui_windows.ps1
# в GUI нажать Connect, затем:
#  - из консоли скопировать все строки [aetherlink-debug +...ms] (up → tunnel up)
#  - из logs\gui-<дата>.log взять t("up requested") и t("tunnel up")
```

Повторить 3 раза (холодный старт, тёплый коннект, reconnect), усреднить.

**Приёмка фазы:** в §6 заполнена таблица baseline по шагам 0–6 из §1;
все остальные фазы отчитываются против неё.

## 4. Фаза 1 — убрать двойной snapshot и `HealBeforeUp` (GUI, тривиально)

**Проблема.** `TunnelService.Up()` на каждый коннект вызывает `HealBeforeUp()`
→ `force_cleanup` → `snapshot()` (2 подпроцесса), а `lifecycle::up` тут же делает
свой snapshot. При этом функционально heal дублируется дважды:

- stale tunnel DNS (state-файла нет, на адаптере висит `10.255.0.1`) чинит сам
  `lifecycle::up` (`up_self_heals_stale_tunnel_dns` в тестах);
- оставшийся state-файл крэша → `up` вернёт `StaleState`, и GUI уже умеет
  автоматически `ForceCleanup + retry` (`MainViewModel.ConnectDisconnect`,
  ветка `!ok && _tunnel.StaleState`).

**Правки:**

1. `dotnet/AetherLink.Gui/Services/TunnelService.cs`: удалить вызов
   `HealBeforeUp()` из `Up()` и сам метод. В комментарии к `Up()` описать, почему
   это безопасно (два механизма выше + тесты `up_self_heals_stale_tunnel_dns`,
   `cleanup_without_state_heals_stale_tunnel_dns`).
2. Ничего больше в GUI не менять. FFI не трогается.

**Риск:** отказ heal при живом, но непрочитанном состоянии сети — покрыт
авто-ретраем по `StaleState`. Т.е. worst case чуть медленнее, best case — минус
snapshot на каждом коннекте.

**Приёмка:** `dotnet test ...Gui.Tests` зелёный (тесты CoreRecovery не зависят от
этого кода); ручной сценарий: оставить state-файл после `taskkill` GUI → Connect →
сообщение «restoring, retrying…» → туннель поднялся.

## 5. Фаза 2 — IPv6-блок: PowerShell → `netsh advfirewall` (Rust, главный выигрыш)

**Проблема.** `block_ipv6` и обратный `RemoveIpv6Block` стартуют `powershell.exe`
с 5 CIM-командлетами (`crates/aetherlink-client/src/platform/windows.rs::ipv6_block_args`,
`ipv6_unblock_args`): ~1–3 с на каждый up и на каждый down/recovery.

**Правки в `crates/aetherlink-client/src/platform/windows.rs`:**

1. `ipv6_block_args()` → argv для `netsh.exe`:

```text
advfirewall firewall add rule name="AetherLink-Block-IPv6"
  dir=out action=block protocol=ipv6 remoteip=::/0 profile=any enable=yes
```

2. Сохранить семантику «отказ, если правило уже есть» (сейчас PS кидает
   `AetherLink IPv6 rule already exists; run cleanup`): новая функция
   `ipv6_rule_present_args() -> Vec<String>` = `netsh advfirewall firewall show rule
   name="AetherLink-Block-IPv6"`; в `platform.rs::block_ipv6` сначала show:
   если вывод содержит имя правила (а не `No rules match...`) — вернуть ошибку
   `StaleState`-подобную (`ClientError::PlatformError("AetherLink IPv6 rule already
   exists; run cleanup")`), иначе add, затем show ещё раз и проверить, что правило
   найдено (верификация вместо PS-версии). Парсер вывода — простые строковые
   проверки на английских токенах `netsh`; заметить в комментарии, что вывод
   `show rule` локализуется, поэтому маркер отсутствия — имя правила.
3. `ipv6_unblock_args()` → `netsh advfirewall firewall delete rule
   name="AetherLink-Block-IPv6"`. В `restore_applied` (`RestoreOp::RemoveIpv6Block`)
   удаление должно быть идемпотентным, как `delete_route_if_present`: если `show rule`
   говорит «правила нет» — Ok, иначе delete + show-проверка. Оформить как
   `remove_ipv6_rule_if_present(&mut self)` рядом с `delete_route_if_present`.
4. **Осознанный trade-off (записать в DEC-026, §9):** PS-версия дополнительно
   проверяла, что все 3 профиля firewall включены и `AllowLocalFirewallRules` не
   запрещает локальные правила. У netsh такой проверки нет. Принимаем: правило в
   PersistentStore создаётся/удаляется одинаково, а «правило создано, но не
   применяется» — редкая политика, которая и PS-версией ловится только частично
   (ActiveStore-проверка). Полная замена на WFP (`FwpmFilterAdd0`) — §8.

**Тесты:**

- обновить `crates/aetherlink-client/tests/windows_net.rs::ipv6_firewall_rule_is_owned_verified_and_removed`:
  argv содержит `name="AetherLink-Block-IPv6"`, `dir=out`, `action=block`,
  `remoteip=::/0`, `protocol=ipv6`; в delete-argv есть `delete rule` и имя;
- добавить юнит-тест парсера «правило присутствует / отсутствует» на двух
  зафиксированных выводах `netsh show rule` (EN-локаль), включая `No rules match
  the specified criteria`;
- lifecycle-тесты не меняются (FakePlatform не знает про PowerShell/netsh).

**Приёмка:** clippy/test/workspace зелёные; на живой машине: up → в
Windows Firewall правило «AetherLink: block IPv6» есть; down → правила нет;
`Test-NetConnection -Address ipv6.google.com` при up — блок, после down — нет
(если у машины есть IPv6).

## 6. Сюда вписать таблицу baseline и итогов (заполняется по ходу работ)

| Шаг (§1) | Baseline, мс | После фаз, мс | Примечание |
|---|---|---|---|
| 0 heal + snapshot №1 | _tbd_ | 0 | фаза 1 |
| 1 resolve + snapshot №2 | _tbd_ | _tbd_ | фаза 3 (резолв один) |
| 2 ipv6 block (PowerShell) | _tbd_ | _tbd_ | фаза 2 |
| 3 tun_up (create+rename+netsh) | _tbd_ | _tbd_ | фазы 4 (адаптер живёт), 6 (backoff) |
| 4 маршруты + DNS | _tbd_ | _tbd_ | — |
| 5 TCP+TLS+AUTH | _tbd_ | _tbd_ | фазы 3 (раньше/параллельно), 7 (resumption) |
| Итого T_connect | _tbd_ | _tbd_ | |

Замер после каждой фазы — тем же способом, что в фазе 0.

## 7. Фаза 3 — транспорт до мутаций: `up_full` = connect → up → pump (Rust)

**Проблема.** `Client::up_full` сначала делает все сетевые мутации и только потом
TCP+TLS+AUTH. Два следствия:

- рукопожатие (3 RTT) идёт после всех netsh вместо того, чтобы лечь параллельно
  с ними;
- **недостижимый сервер оплачивает полный up + rollback** (сейчас: mutate up →
  connect fail → `lifecycle::down`), т.е. десятки секунд и лишние мутации сети.

**Правки в `crates/aetherlink-client/src/lib.rs` + `lifecycle.rs`:**

1. `lifecycle.rs`: добавить
   `pub fn up_with_resolved(platform, config, server_ip: IpAddr) -> Result<()>` —
   тело текущего `up`, где шаг 1 (resolve) заменён на принятый IP (резолв уже
   сделан вызывающим). Текущий `up(...)` = resolve + `up_with_resolved(...)`;
   существующие вызовы и тесты (`resolve_happens_before_any_mutation` и др.)
   не меняются.
2. `lifecycle.rs::connect_inner` уже принимает config; добавить в `connect*`
   параметр `pre_resolved: Option<IpAddr>` (или новый
   `connect_resolved(config, verifier, connect_timeout, ip)`), который при `Some`
   пропускает `to_socket_addrs`. Обычный `connect()` остаётся для reconnect-пути.
3. `Client::up_full` переписать:

```text
guard: если self.up → Ok
1) connect (pre-resolved = None; системный DNS, pre-tunnel, таймауты прежние 10/15 c)
   → ConnectedTunnel
2) lifecycle::up_with_resolved(platform, config, tunnel.server_ip())
   при ошибке: drop(tunnel) и вернуть ошибку (сеть НЕ тронута, откат не нужен)
3) spawn pump с уже готовым tunnel:
   - повторить логику attach_transport: reconnect_cfg.server_addr = peer_addr
     (это уже делается в attach_transport — вынести общий кусок в приватный
     spawn_pump_for_tunnel(tun, tunnel, config, verifier), чтобы reconnect-семантика
     «пин к resolved peer + outer_sni» не разъехалась между путями);
   - TUN handle берётся из platform.tun_handle() после up.
4) self.up = true
```

4. `attach_transport` остаётся как есть (его использует Android-путь и
   `start_pump_tls`), но внутренний spawn через общий `spawn_pump_for_tunnel`.

**Почему это безопасно:**

- установленный TCP не рвётся от последующих изменений маршрутов: сначала
  происходит connect, затем `/32`-пин и `0.0.0.0/1` — существующее соединение
  сохраняет свой путь; reconnect-путь и сегодня работает при живых маршрутах;
- резолв — по-прежнему pre-tunnel, системный DNS (инвариант DNS_NO_LEAK);
- если сервер недоступен → ошибка за `CONNECT_TIMEOUT` (обычно 1 RTT RST) и
  **ни одной мутации сети** — это и есть новый fail-fast путь;
- если `up_with_resolved` упал после успешного connect — tunnel drop, pump не
  запущен, ни один байт не ходит; rollback выполняет `up_with_resolved` как раньше.

**Тесты:**

- `tests/up_down.rs`: новый тест `up_with_resolved_skips_platform_resolve` —
  FakePlatform с `fail_at(Step::Resolve)`: `up_with_resolved` проходит (резолв
  не нужен), а `up()` падает — инвариант сохранён;
- тест, что при неудачном `up_with_resolved` (FailPlatform на `Step::TunUp`)
  transport не оставляет живого сокета — проверить через счётчик в тестовом
  verifier/обёртке (или минимум: ошибка возвращается, состояние `is_up=false`);
- существующие `connect.rs`, `client_tunnel.rs`, `pump_tls.rs` — зелёные.

**Приёмка:** все воркспейс-тесты; на живой машине: (а) обычный коннект быстрее;
(б) выключить сервер/закрыть порт → Connect выдаёт ошибку **быстрее 3 с** и
`ipconfig /all` не менялся (DNS физического адаптера не тронут).

## 8. Фаза 4 — персистентный Wintun-адаптер (Rust; чинит и recovery)

**Проблема.** `RealPlatform::drop_tun` → `TunInterface::delete()` — адаптер
удаляется на каждом down, каждый up платит create + rename (~0.3–1 с).
Побочный баг: после крэша mid-up адаптер остаётся включённым, его on-link
маршрут `10.255.0.0/30` попадает в snapshot, и `validate_desktop_routes`
отказывает up («existing route ... can bypass the tunnel») — восстановление
заклинивает до ручного удаления адаптера.

**Правки:**

1. `crates/aetherlink-netstack/src/tun.rs`: вместо `delete(self)` добавить
   `pub fn retire(self) -> Result<()>` — завершить ring-сессию (drop session),
   адаптер в ОС оставить. `delete` остаётся для явного удаления.
2. `crates/aetherlink-client/src/platform.rs`:
   - `drop_tun` → `retire` + `netsh` disable адаптера
     (`windows::iface_admin_args(name, false)`): при down адаптер живёт, но
     выключен → его on-link маршруты исчезают из таблицы, а следующий
     `tun_up` идёт по готовому пути open-existing → enable → metric/addr
     (этот путь уже реализован и покрыт ретраями).
   - имя адаптера зафиксировать константой (`pub const TUN_NAME: &str = "aether0"`)
     и использовать в `tun_up`, disable и п.3.
3. `lifecycle.rs::validate_desktop_routes`: явное исключение — маршрут `10.255.0.0/30`
   (DEC-002, наш собственный TUN) не считается «bypass»-маршрутом. Проверка
   остальных on-link маршрутов (LAN и пр.) сохраняется.
4. `force_cleanup` **не** удаляет адаптер (как и сегодня); документировать: адаптер
   `aether0` живёт между сессиями в выключенном состоянии (модель WireGuard).
   Явное удаление — только будущая опция деинсталлятора (в план не входит).

**Тесты:**

- `tests/up_down.rs`: `up_tolerates_leftover_tun_subnet_route` — FakePlatform
  `with_route("10.255.0.0/30", "On-link")` → up успешен; соседний тест
  `lan_bypass_disabled_removes_builtins_and_refuses_existing_lan_route`
  (192.168.x) продолжает падать — дифференциация сохранена;
- FakePlatform `tun_exists` семантику не менять (ретайр в фейке = просто снять флаг).

**Приёмка:** после Disconnect адаптер `aether0` в Device Manager есть и disabled;
повторный Connect быстрее; `route print -4` при down не содержит `10.255.0.0/30`;
сценарий «kill -9 GUI во время up» → Connect восстанавливается без ручных действий
(этот сценарий до фазы красный — зафиксировать в baseline, после фазы зелёный).

## 9. Фаза 5 — экспоненциальный backoff ретраев netsh/rename (Rust, тривиально)

**Проблема.** Фиксированные 500 мс между ретраями:
`platform.rs::tun_up` (3 шага × до 10 попыток) и `tun.rs::open_windows` (rename,
до 10 попыток). Первый неудачный шаг платит 500 мс вместо ~100.

**Правки:** общий хелпер (например, в `netstack/src/tun.rs` или маленький модуль
`aetherlink-netstack::retry`): последовательность задержек `100, 200, 400, 500,
500, ...` мс, суммарный бюджет прежний (~5 с на шаг). Применить в обоих местах.
Никаких других изменений поведения.

**Приёмка:** тесты зелёные; на живой машине видно по `debug_log`, что первый
retry наступает через ~100 мс.

## 10. Фаза 6 — кэш TLS ClientConfig → session resumption (Rust)

**Проблема.** `lifecycle.rs::connect_inner` при каждом коннекте строит новый
`ClientConfig` (`tls::system_client_config_with_ca(...)`). Кэш TLS-сессий rustls
живёт внутри `ClientConfig`, поэтому переиспользования сессии нет — каждый
коннект платит полный TLS-handshake по RTT и CPU.

**Правки в `crates/aetherlink-core/src/tls.rs`:**

1. Добавить кэш для desktop-пути (verifier = None):

```text
static CACHED: Lazy<Mutex<HashMap<String, Arc<ClientConfig>>>>
ключ: "system" | "ca:<sha256(ca_pem)>"
pub fn cached_system_client_config_with_ca(ca: Option<&str>) -> Result<Arc<ClientConfig>>
```

   внутри — существующие билдеры; `Resumption` оставить дефолтный
   (`in_memory_sessions`), ничего в протоколе не меняется (0-RTT НЕ включаем).
2. `lifecycle.rs::connect_inner`: ветка `None` (production desktop) использует
   кэшированную версию; ветка `Some(verifier)` (тесты, кастомные верифаеры) — как
   раньше, без кэша.
3. Не кэшировать при `ca_pem`, у которого не посчитался sha256 — просто строить
   заново (не должно случаться; падать молча нельзя, но и блокировать коннект
   не нужно).

**Тесты:** в `crates/aetherlink-core/tests/` (или рядом в `src/tls.rs #[cfg(test)]`)
— `cached_config_reuses_instance`: два вызова с одинаковым `ca: None` →
`Arc::ptr_eq`; вызов с другим CA → другой инстанс; убедиться, что
`client_config(verifier)`-путь не затронут.

**Приёмка:** тесты; на живой машине повторный Connect за сессию GUI: в
`debug_log` время TLS-шага сокращается (~1 RTT экономия видна при пинге ≥30 мс).

## 11. Фаза 7 — финальная приёмка и документация

1. Прогнать полный замер (§6), заполнить колонку «После фаз».
2. Матрица живых тестов на Windows (каждый пункт — фактически прогнать):

   - Connect → Up → egress IP показан; Disconnect → сеть восстановлена
     (DNS/DHCP, маршруты: `route print -4` без /1 и пина);
   - Connect → kill -9 GUI → повторный Connect (StaleState auto-retry);
   - сервер недоступен → fail-fast, сеть не менялась;
   - неверный PSK → AUTH-ошибка, сеть не менялась (после фазы 3 — тоже);
   - DNS no-leak: при up `nslookup ya.ru` идёт в `10.255.0.1`; после down DNS
     адаптера возвращён;
   - IPv6: правило появляется/исчезает (§5), при up `ping -6` блокируется;
   - два Connect подряд, Connect при поднятой сессии (idempotent), Cancel во
     время Connect;
   - CLI `AetherLink.Client` (тот же `up_full`) — smoke: connect/disconnect.

3. Документация:
   - `docs/DECISIONS.md`: **DEC-026** «IPv6-блок через netsh advfirewall»
     (trade-off из §5), **DEC-027** «Транспорт до мутаций в up_full» (§7),
     **DEC-028** «Персистентный Wintun-адаптер» (§8) — по шаблону существующих
     DEC (Context / Decision / Rationale / Implementation);
   - `docs/STATUS.md`: новая запись фазы + обновлённая скорость подключения;
   - `README.md`: строка в разделе GUI (опционально) про быстрый коннект.
4. Один PR со всеми фазами или по фазе на PR — на усмотрение владельца;
   каждый коммит проходит гейты §2.7.

## 12. §8 Опционально (следующая итерация, не выполнять сейчас)

- **WinAPI вместо парсинга текстов**: `GetAdaptersAddresses`/`GetIpForwardTable2`
  для snapshot (миллисекунды вместо двух подпроцессов, нет проблем локалей);
  `CreateIpForwardEntry2`/`SetIpInterfaceEntry` для маршрутов/адресов; WFP
  `FwpmFilterAdd0` для IPv6-блока (восстанавливает полную проверку профилей).
  Объёмно: нужен `windows`-крейт, аккуратная unsafe-обвязка и miri/ live-тесты.
- Параллельность внутри up: `block_ipv6` независимо от `tun_up` — можно запустить
  concurrently, но порядок журнала должен остаться детерминированным; делать
  только после фаз 3/4, если baseline покажет, что осталось что экономить.
- GUI: egress-IP проверку сделать fire-and-forget (кнопка свободна сразу после Up).
- DNS клиента: оставить как есть (инвариант).

## 13. Порядок исполнения для агента (резюме)

```text
0. Фаза 0: инструментация + baseline-замер на машине → заполнить §6.
1. Фаза 1 (GUI HealBeforeUp)        → gates → commit
2. Фаза 2 (netsh advfirewall)       → gates → commit
3. Фаза 5 (backoff, мелочь)         → gates → commit
4. Фаза 6 (TLS config cache)        → gates → commit
5. Фаза 3 (connect до мутаций)      → gates → commit → замер
6. Фаза 4 (персистентный адаптер)   → gates → commit → замер
7. Фаза 7 (финальный замер, DEC, матрица, docs)
```

Каждый commit: `cargo fmt --all -- --check && cargo clippy --locked --workspace
--all-targets -- -D warnings && cargo test --locked --workspace` и на Windows
`dotnet test dotnet/AetherLink.Gui.Tests/AetherLink.Gui.Tests.csproj -c Release`.
