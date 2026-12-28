# RU-каскад: журнал TDD и фактических проверок

Дата начала: 2026-12-28. Контракт: [`PLAN_CASCADE_SPLIT_TDD.md`](../PLAN_CASCADE_SPLIT_TDD.md).
Итог на 2026-12-28: **локальный каскад A→B реализован и проверен локальными
E2E; живая проверка на двух VPS — `PENDING`.** Это не заявление о проверке на
реальных VPS или о точной маршрутизации «всех сайтов рунета».

## 1. Исходная подготовка и baseline (до изменений)

- Ветка `arena/9e20ca62-aetherlink`, исходный коммит
  `8b1fab4561db5d16cd68aee7c5d6cb1105409efb`. В локальном клоне была только
  `main`; существующая удалённая ветка подтянута и включена, новая ветка не
  создавалась.
- Toolchain: `rustc 1.101.0 (4fe83d837 2026-12-22)`,
  `cargo 1.101.0`, pinned `1.101.0-x86_64-pc-windows-msvc` из
  `rust-toolchain.toml`. Для линковки на этой машине нужно окружение VS Build
  Tools (`vcvars64.bat`): без него `link.exe` не видел `msvcrt.lib`.
- `cargo fmt --all --check` на исходных заготовках был **красным** (diff в
  `cascade_mux.rs`, `config.rs`, `dns_observe.rs`, `route_policy.rs`,
  `upstream.rs` и тестах). После `cargo fmt --all` форматирование зелёное.
- `cargo check --locked --workspace --all-targets` с загруженным MSVC
  окружением прошёл (exit 0). То есть заготовки компилировались, но это не
  означало работоспособность каскада.
- Полный baseline `cargo test --locked --workspace --no-fail-fast` был запущен
  до изменений и выявил два существовавших дефекта:
  1. `aetherlink-client::connect_protected::protected_connect_honours_the_deadline`
     падает на Windows: тест ждёт `PlatformError`, приходит TLS timeout
     (`os error 10060`). Воспроизведено отдельным повторным запуском.
  2. `aetherlink-server::e2e_tunnel::infinite_fast_download_aborted_by_rst_immediately_allows_upload`
     зависает (>10 минут в общем прогоне и >120 секунд в изолированном).
     Процесс остановлен, чтобы не блокировать работу; это не зелёный тест.
- Подготовленные в `8b1fab4` тесты `route_policy`, `cascade_config`,
  `cascade_dns`, `cascade_mux` в baseline-логе прошли; это означало лишь
  корректность заготовок, а не подключённый мост. Классический RED для них
  подтвердить нельзя: реализация уже была написана до появления toolchain.
  Новые E2E и подключение проверялись честным RED→GREEN: первый прогон
  `cascade_e2e` дал 3 passed / 1 failed (наблюдение DNS для loopback
  игнорировалось политикой), после исправления — 4/4, затем расширены до 17.

## 2. Что реализовано и подключено

- `crates/aetherlink-server/src/cascade.rs`: `CascadeSession` на входящую
  аутентифицированную сессию; ленивый отдельный worker `cascade-B` на сессию,
  независимые TLS+AUTH+mux к B, без TUN и без изменения маршрутов хоста A.
- `CascadeMux`: отдельные id/generation/sequence/AEAD-ключи B; трансляция
  OPEN_TCP/OPEN_UDP, TCP DATA, UDP DATAGRAM, ответов, FIN (пустой DATA), RST и
  WINDOW_UPDATE; отбрасывание поздних/чужих поколений. Сырой ciphertext между
  сессиями не пересылается.
- Ограниченные каналы команд/событий (`256` каждый), неблокирующая отправка
  из входящего цикла; при переполнении/обрыве очереди B закрываются только
  B-bound потоки, RU-потоки продолжают работать. Backoff переподключения
  `200 ms … 5 s`; общий бюджет подключения B `10 s`, DNS-resolve ограничен
  дедлайном, AUTH — отдельным бюджетом `5 s` (неверный PSK против реального
  static-fallback B не держит поток 10 с).
- В `accept.rs` классификация выполняется один раз на OPEN. B-bound потоки не
  попадают в таблицу прямых маршрутов; при отказе/ошибке B нет direct fallback.
  `blocklist` A применяется до выбора выхода, включая QNAME виртуального DNS.
- Egress: literal IP проверяется политикой A до отправки на B; доменная цель
  резолвится и проверяется в worker A до OPEN на B; B независимо проверяет
  фактический resolved IP перед dial (включая DNS rebinding). Виртуальный DNS
  в split-режиме отправляется на B как исходный `10.255.0.1:53`, а не как
  `dns_upstream` A; при этом DNS egress идёт через B.
- DNS-корреляция получает только проверенный TLS+AEAD ответ B: совпадение
  flow id+generation, txid, QNAME/QTYPE; учитываются A/CNAME-цепочка, TTL,
  несколько A, сжатие, конфликт RU/non-RU имён на одном IP, истечение TTL,
  ошибочные/усечённые/NXDOMAIN ответы и переполнение pending/cache.
- `Server::bind` больше не отвергает валидный `cascade`; guard снят только
  после зелёных локальных E2E и fail-closed проверок. Без `server.cascade`
  сервер работает в прежнем direct-only режиме и не открывает соединение к B.

## 3. Тесты каскада (локально, без внешней сети/TUN/прав администратора)

Команда:

```text
cargo test --locked -p aetherlink-server \
  --test cascade_e2e --test cascade_config --test route_policy \
  --test cascade_dns --test cascade_mux --test upstream_connect
```

Результат: **50 passed, 0 failed**:

| Файл | Тестов | Что покрыто |
|------|-------:|-------------|
| `tests/cascade_e2e.rs` | 17 | RU→A / non-RU→B в одной и разных сессиях; UDP; виртуальный DNS через B и корреляция; blocklist DNS; несколько клиентов с одинаковыми id; большие передачи и FIN; RST/recycle id+generation; B offline/возврат; обрыв B и reconnect; неверные PSK и CA; private egress на A и B; медленный B + переполнение очереди; WINDOW_UPDATE; реальный `Server::bind` с двумя серверами |
| `tests/cascade_config.rs` | 6 | отсутствие `cascade` = старое поведение; typed config; секреты не в Debug; строгая валидация; self-hop (включая IPv6 bracket и loopback-алиасы); placeholder PSK; ленивый bind |
| `tests/route_policy.rs` | 12 | RU IPv4 snapshot / non-RU / IPv6; наблюдения и TTL; `.ru` на foreign IP и `.com` на RU IP; shared IP → B; явные исключения; насыщение кэша → B; изоляция сессий; domain OPEN |
| `tests/cascade_dns.rs` | 9 | CNAME/A/TTL; txid, flow id+generation, QNAME; unrelated A; сжатые указатели; несколько A; CNAME без A; NXDOMAIN/TC; TTL=0; истёкший pending; переполнение pending; некорректные указатели/count без panic |
| `tests/cascade_mux.rs` | 2 | независимые id/generation/ключи A/B; перешифровка OPEN/DATA; поздний ответ старого поколения |
| `tests/upstream_connect.rs` | 4 | TLS+AUTH к локальному B; неверный PSK; неверный SNI; неверный CA |

Существующий серверный suite (`cargo test --locked -p aetherlink-server
--tests --no-fail-fast -- --skip infinite_fast_download_aborted_by_rst_immediately_allows_upload`)
прошёл: 27 старых `e2e_tunnel` (один зависший baseline-тест исключён),
`egress_policy` 8, `pending_limit` 4, `resilience` 6 и остальные серверные
наборы — все зелёные.

## 4. Гейты и окружение (фактические результаты)

- `cargo fmt --all --check` — **PASS**.
- `cargo clippy --locked --workspace --all-targets -- -D warnings` — **PASS**
  (exit 0; Cargo печатает прежние manifest-предупреждения об unused
  dependencies, но rustc/clippy с `-D warnings` ошибок не дают).
- `cargo test --locked --workspace --no-fail-fast` без исключений на этой
  Windows-машине — **красный из-за двух baseline-дефектов выше**. С их
  исключением (`--skip infinite_fast_download_aborted_by_rst_immediately_allows_upload
  --skip protected_connect_honours_the_deadline`) полный workspace-прогон
  завершился exit 0: **631 passed, 0 failed** (77 успешных test-result строк),
  включая все новые каскадные тесты и FFI/client/core
  наборы. Linux-прогон в этой среде не выполнялся; CI не выдаётся за
  локально пройденный.
- `.NET`: `dotnet test dotnet/AetherLink.Gui.Tests/AetherLink.Gui.Tests.csproj
  -f net10.0-windows -c Release` — **128 passed, 0 failed**.
- Контрактные скрипты CI: `check_thin_hosts.ps1 -SkipArtifacts`,
  `check_gui_endpoints.ps1`, `check_quickstart.ps1`, `check_android_host.ps1` —
  **PASS**; `python scripts/check_static_site.py` — **PASS**.
- Android target clippy:
  `cargo ndk --platform 26 -t arm64-v8a clippy --locked -p aetherlink-ffi -- -D warnings`
  (NDK `26.3.11579264`, SDK `C:\Users\evgen\AppData\Local\Android\Sdk`) —
  **PASS**. Полная сборка APK и Kotlin/Robolectric L1 в этой среде **не
  запускались**: `java`/JDK не найден в PATH и стандартных путях; это не
  выдаётся за пройденный Android job.
- Живая проверка с двумя VPS и сетевым capture (публичный egress A/B,
  `.ru` на зарубежном IP, `.com` на RU IP, shared IP, TCP/UDP/DNS, отказ B,
  рестарт A/B, multi-client) — **PENDING**: VPS и прав для неё нет.

## 5. Что остаётся / ограничения

- **Продуктовое решение 2026-12-28:** владелец подтвердил, что RU IP +
  наблюдаемый DNS достаточны; точная маршрутизация каждого `.ru` не входит в
  критерии готовности. OPEN несёт IP/порт, а не домен; DoH/DoT, ECH, общие
  CDN IP и геозависимый DNS оставляют только IP/наблюдённое имя. Точная
  доменная маршрутизация потребовала бы отдельной фазы с per-flow
  метаданными/версией протокола.
- В split-режиме виртуальный DNS идёт через B, включая RU-имена; клиентский
  пресет `[ru]` и `action: direct` должны быть выключены (они обходят A на
  устройстве).
- B обязан держать собственный `egress`-контроль; A проверяет цель до B, но
  DNS rebinding окончательно закрывается проверкой B на фактическом IP.
- Остаются два baseline-дефекта тестов, не относящиеся к каскаду (см. §1);
  для их исправления нужны отдельные изменения/решение по ожидаемому типу
  ошибки `connect_protected` и разбору зависания `e2e_tunnel`.
- Реальная проверка на двух VPS — `PENDING`.
