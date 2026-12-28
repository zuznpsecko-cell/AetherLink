# RU-каскад: журнал TDD

Дата начала: 2026-12-28. Основной контракт и этапы: [`PLAN_CASCADE_SPLIT_TDD.md`](../PLAN_CASCADE_SPLIT_TDD.md).

## P0–P5 — подготовка, не принято

1. Тесты сначала добавлены в `crates/aetherlink-server/tests/route_policy.rs`:
   RU IP / foreign IP, домен вопреки IP, конфликты shared IP, TTL, изоляция
   клиентских сессий, явные исключения; тесты общих суффиксов/диапазонов — в
   `crates/aetherlink-core/src/ru.rs`.
2. Попытка **RED**: `cargo test --locked -p aetherlink-server --test route_policy`
   завершилась кодом 127: `/bin/bash: cargo: command not found`. Это **не**
   успешный падающий тест — среда не содержит Rust toolchain (`cargo`/`rustc`).
   Базовый Rust suite также нельзя прогнать. До появления toolchain этап P0/P1
   не засчитывать как пройденный TDD gate.
3. Добавлен общий классификатор RU в `aetherlink-core`, единственная копия
   snapshot переехала в `crates/aetherlink-core/data/ru.ipv4`. Старый
   `client::dns_split` экспортирует прежний API через core. Добавлен чистый
   `server::route_policy` (пока **не подключён к обработчику потоков**).
   SHA256 исходного и перенесённого списка совпал:
   `873d28eeb8b677f517a1fef39961a81ced57465c0be2208a0e66b9ed52c88e30`.
   `git diff --check` прошёл. Локальный tree-sitter проверил грамматику
   13 изменённых/новых Rust-файлов; типы и сборку это не проверяет.
   Эти проверки не заменяют Rust-тесты.
4. P2: написаны тесты и строгий parser `server.cascade` (`upstream`, PSK,
   SNI, CA, исключения). Пока **bind отказывает** при этом блоке: не включать
   режим, который не может выполнить контракт отказа B. Без `cascade`
   прежняя работа сервера не меняется.
5. P3: добавлен transport-only коннектор A→B и локальные TLS/AUTH тесты,
   но нет пересылки потоков, общего драйвера сессии и E2E. Это не готовый
   каскад.
6. Подготовка P4: добавлен `cascade_mux.rs` и тесты на отдельные id,
   поколения и ключи A/B, переработку OPEN/DATA и отбрасывание старого
   ответа. Это чистая трансляция кадров, **без сетевого драйвера и без
   обработки WINDOW_UPDATE/FIN/RST в соединении**.
7. Подготовка P5: написаны тесты и отдельный ограниченный парсер/коррелятор
   DNS A/CNAME/TTL с проверкой flow id, generation, txid и вопроса. Он пока
   **не подключён** к `accept.rs`; нельзя использовать наблюдения до проверки
   TLS/AEAD ответа B. Review-список: [`CASCADE_ISSUES.md`](CASCADE_ISSUES.md).

При доступном Rust toolchain: сначала подтвердить RED на тесте без
реализации (или честно зафиксировать невозможность воспроизвести RED после
написания кода), затем запустить `cargo fmt --all --check`,
`cargo clippy --locked --workspace --all-targets -- -D warnings`,
`cargo test --locked --workspace --no-fail-fast` и Windows/Android gates из
плана. После исправления ошибок и зелёных тестов отметить P0/P1 завершёнными
и только затем начинать подключение A→B.
