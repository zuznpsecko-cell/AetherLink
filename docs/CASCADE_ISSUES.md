# Каскад: проблемы и проверки для агента с Rust toolchain

Статус на 2026-12-28: **реального каскада ещё нет**. Это review-список к
[`PLAN_CASCADE_SPLIT_TDD.md`](../PLAN_CASCADE_SPLIT_TDD.md), а не акт приёмки.
В текущей среде нет `cargo`, `rustc`, `rustfmt`, `clippy` и `.NET`; Rust-тесты
запустить не удалось. Tree-sitter проверил лишь синтаксическое дерево новых и
изменённых `.rs` файлов; типы, borrow-checker, формат и поведение он не
проверяет. `git diff --check` и идентичность перемещённого IP snapshot проверены.

## Блокирующие до включения режима

1. **P3 не является мостом.** `crates/aetherlink-server/src/upstream.rs` умеет
   соединиться с B (TLS+AUTH), но пока не пересылает OPEN/DATA/UDP/WINDOW_UPDATE
   и ответы. `Server::bind` в `src/lib.rs` преднамеренно отвергает `cascade`;
   **не удалять этот guard**, пока E2E через два сервера и fail-closed при
   отказе B не станут зелёными. Текущий опциональный блок конфигурации —
   подготовка схемы, а не рабочий флаг.
2. **DNS/домены ещё не соединены с политикой.** `dns_observe.rs` подготовлен,
   но должен получать только проверенный ответ на DNS-запрос конкретной
   сессии с совпадающими flow id, txid, QNAME/QTYPE, TTL и A/CNAME. Нельзя
   подавать туда непроверенные/несвязанные A-записи; иначе RU-решение может
   ошибочно направить соединение напрямую через A. Проверить RFC-случаи:
   compression pointers, CNAME без A, несколько A, ошибочные/обрезанные
   ответы, переполнение `pending`, освобождение при RST/recycle, TTL=0 и
   DOS границы парсера. DNS-over-HTTPS и общий IP не дают абсолютной
   гарантии «все RU / все остальные» без per-flow доменного контекста.
   Решение по IP фиксировать на OPEN, не менять на полпути.
3. **Политика egress до/после B.** `server.egress` проверяется на разрешённых
   IP при прямом dial (`relay.rs`). В каскаде A не должен посылать запрещённый
   literal/private/metadata IP на B, B должен проверять конечный resolved IP;
   для домена с DNS rebinding нужны проверки на фактическом IP B. Нельзя
   делать «fallback через A», если B недоступен. Виртуальный DNS должен
   открываться как `10.255.0.1:53` на B, а не как переписанный
   `dns_upstream` A из `accept.rs`. Не нарушать `blocklist` A.
4. **Лимиты и flow-control.** `cascade_mux.rs` переводит OPEN/DATA и проверяет
   id/generation ответа, но ещё не подключён к сокетам и не переводит
   WINDOW_UPDATE/FIN/RST. У A и B независимые mux ids/generations/AEAD keys.
   Старые ответы после RST/recycle не должны попадать в новый поток. Нужны
   двусторонние bounded очереди, трансляция WINDOW_UPDATE/FIN/RST,
   медленный B не блокирует остальные RU flows. Отдельные TLS-сессии на
   *каждый* сайт вместо одной на клиентскую сессию будут крайне дорогими;
   текущий `upstream::connect` только примитив для per-session bridge.

## Вероятные замечания при сборке / code review

- `crates/aetherlink-server/src/config.rs`: новый parser вручную валидирует
  host/SNI/PEM и отвергает **очевидный** self-hop, но DNS-имя B может
  разрешиться в тот же listener A или образовать цикл через другие A/B.
  Требуется preflight/операторская защита, тесты IPv6 bracket, а также
  ограничение времени DNS-resolve и явный запрет таких конфигураций.
  `ca_pem` сейчас inline; проверить старую/новую версию rustls в CI.
- `crates/aetherlink-server/src/upstream.rs`: TCP connect ограничен, но
  `to_socket_addrs()` выполняется до timeout и может зависнуть. TLS/AUTH
  используют таймаут *на отдельное чтение*, а не общий дедлайн handshake:
  trickle-пир может удерживать worker. В рабочем мосте нужен общий бюджет,
  ограничение числа попыток и конечный backoff.
- `crates/aetherlink-server/src/route_policy.rs`: при переполнении кэша
  выбирается B для всей сессии (без прямой утечки), но после насыщения выбор
  не восстанавливается; проверить UX/память и покрыть overflow тестами.
  Приоритет ручных `direct_domains` на shared IP — явное решение оператора,
  не доказательство имени потока. Вызовы `observe` пока отсутствуют.
- `crates/aetherlink-core/src/ru.rs`: общий RU snapshot перемещён из client
  в core (SHA256 сохранён), прежние client exports оставлены. Поведение
  `ru_name_matches` теперь принимает ASCII uppercase/trailing dot; прогнать
  клиентские, Android и Windows CI тесты. Проверить все старые пути к данным.
- Новые/изменённые Rust файлы написаны без rustfmt и без компилятора:
  возможны type errors, clippy warnings, неправильные lifetime/trait bounds
  или изменения форматирования. Не считать tree-sitter-парсинг зелёным тестом.
- `tests/upstream_connect.rs` использует rcgen с самоподписанным leaf в PEM
  как trust anchor. Проверить реальную совместимость с rustls; при проблеме
  выпустить test CA+leaf (не отключать проверку сертификата).

## Как продолжить на агенте с toolchain

1. Убедиться, что в PATH `cargo`/`rustc` и toolchain из
   `rust-toolchain.toml` (1.101.0 + rustfmt + clippy). На этом шаге впервые
   можно подтвердить RED и исправить компиляцию. Текущие тесты были
   написаны **до** реализации, но RED не удалось наблюдать.
2. `cargo fmt --all` и внимательно проверить diff; затем
   `cargo fmt --all --check`,
   `cargo clippy --locked --workspace --all-targets -- -D warnings`,
   `cargo test --locked --workspace --no-fail-fast` (Linux + Windows в CI),
   `dotnet test dotnet/AetherLink.Gui.Tests/AetherLink.Gui.Tests.csproj -c Release`;
   Android/контрактные jobs из `.github/workflows/ci.yml` после общих изменений.
3. Дописать локальные E2E тесты A→B→echo и A→RU echo, DNS через B, FIN/RST,
   recycle, B offline, slow B, независимые клиенты. Только затем удалить
   fail-closed guard из `Server::bind` и обновить операторскую документацию.
4. L3 с двумя VPS и сетевым capture: доказать egress A/B и отсутствие
   прямого foreign egress на A при падении B. Если не проведён — `PENDING`.
