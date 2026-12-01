# Windows GUI: endpoint profiles

Статус: **Phase 1–3 закрыты** (код, тесты, гейты); `dotnet test` GUI (49 тестов)
и `check_gui_endpoints.ps1` блокируют PR в CI (DEC-023). Phase 4 — ручная приёмка
на живых серверах (требует admin и реальные PSK) — **не выполнена**. План и матрица приёмки:
[`PLAN_ENDPOINTS_WINDOWS.md`](../PLAN_ENDPOINTS_WINDOWS.md).

GUI умеет несколько профилей подключения (эндпоинтов): добавление,
редактирование, дублирование, удаление и выбор активного. Профиль — это
`name`, `server_addr`, `outer_sni`, `psk`. Full tunnel, MTU, DNS mode и
routing rules общие для всех профилей.

## IPv6 и ограничения маршрутизации

Ядро пока работает только с IPv4. При подключении Windows-клиент создаёт
правило `AetherLink-Block-IPv6` для исходящего IPv6 и проверяет, что профили
брандмауэра включены и локальные правила разрешены. При обычном отключении
правило удаляется; после аварии используйте штатный `cleanup` от администратора.
Правило постоянно хранится в политике Windows до удаления: оно может остаться
после сбоя или перезагрузки. При повреждённом файле состояния проверьте правило
в Windows Firewall и удалите **только** `AetherLink-Block-IPv6` вручную.
Не отключайте брандмауэр и не меняйте его политику во время соединения: клиент
проверяет её при подключении, а не отслеживает изменения. Реальная проверка на
Windows с IPv6, включая DNS и аварийное восстановление, ещё необходима.

Пересекающиеся IP-правила `direct` и `tunnel` отклоняются: приоритеты политики
нельзя безопасно воспроизвести простыми маршрутами Windows. Если выключен
`include_private_lan_direct`, а существующий LAN-маршрут обойдёт туннель,
подключение тоже отклоняется до изменения маршрутов. Снимок маршрутов и
состояние брандмауэра проверяются при подключении; последующие изменения сети
или политики требуют отдельной проверки и переподключения.

## Сборка и проверки

```powershell
dotnet build dotnet/AetherLink.Gui/AetherLink.Gui.csproj -c Release
dotnet test  dotnet/AetherLink.Gui.Tests/AetherLink.Gui.Tests.csproj -c Release
powershell -NoProfile -File scripts/check_gui_endpoints.ps1
powershell -NoProfile -File scripts/check_thin_hosts.ps1
.\scripts\run_gui_windows.ps1
```

`check_gui_endpoints.ps1` — контракт профилей: YAML-поля, привязки XAML,
команды Add/Duplicate/Delete, отсутствие PSK в логах, отсутствие
криптостека и заглушек `NotImplementedException` в GUI, а также то, что
стейдж не затирает сохранённые профили.
`check_thin_hosts.ps1` дополнительно проверяет, что в `dotnet/AetherLink.Gui`
нет `SslStream|ChaCha|HMAC|AesGcm`.

Пересборка не перезаписывает существующий `dist/win-gui/client.local.yaml`:
профили остаются. Заменить конфиг примером принудительно —
`.\scripts\run_gui_windows.ps1 -ResetConfig` (старый файл сохраняется рядом
как `client.local.yaml.bak-<дата>`).

## Использование

Вкладка **Server** — список профилей слева и редактор справа.

- **Add** — новый профиль `endpoint`, `endpoint 2`, … сразу выбран.
- **Duplicate** — копия выбранного: `home (copy)`, `home (copy 2)`, …
- **Delete** — удаляет выбранный профиль и выбирает соседний. Последний
  профиль удалить нельзя: кнопка disabled, `Connect` без профиля невозможен.
- Поля справа (`Name`, `Server address`, `Outer SNI`, `PSK`) правят выбранный
  профиль; PSK вводится под `PasswordChar="*"`.
- **Connect** всегда использует выбранный профиль. Перед `Up` конфиг
  сохраняется, и выбранный профиль зеркалится в legacy-поля.

Выбор другого профиля:

| Состояние туннеля | Поведение |
|---|---|
| Down | профиль просто выбирается и сохраняется, native не вызывается |
| Up | `Down` → сохранение конфига → `Up` на новом профиле; статус `Switching...`, затем `Up (<имя>)` |
| Up, новый профиль битый | `Down`, сеть восстановлена, показана ошибка, профиль остаётся выбранным для повтора через Connect |
| Up, нажат Disconnect во время switch | после `Down` reconnect не выполняется |

Статус при поднятом туннеле: `Up (<endpoint name>)`.

## Rules

Вкладка **Rules** использует отдельную Fluent-тему `Avalonia.Controls.DataGrid`:
без неё команда Add изменяла коллекцию, но строки таблицы не отображались.
**Add rule** создаёт и выделяет строку `rule`, `rule 2`, …; двойной щелчок
по ячейке включает редактирование. Поля: `Name`, `Action` (`direct`/`tunnel`),
`Match` (`domain`, `suffix`, `ip`, `cidr`, `ip_range`) и `Value`.
Заполните `Value` перед подключением: пустая строка не является готовым правилом.
Изменения сохраняются при Connect/закрытии и применяются при переподключении,
а не в уже запущенном туннеле. `Del` удаляет соответствующую строку.

`RulesViewTests` — headless UI-тест с настоящими стилями приложения и окном:
нажимает Add и проверяет видимую строку, а не только размер коллекции.
Драйвер, сеть и права администратора для этого теста не нужны.

## Подключение, Egress и диагностика

Во время Connect, переключения профиля, восстановления сети и Disconnect
показывается анимированный прогресс-бар с названием операции. Проценты не
показываются: синхронный FFI-вызов ядра не сообщает точную долю выполнения.
**Cancel** остаётся доступной при подключении; уже выполняющийся native-вызов
дожидается завершения/своего тайм-аута, затем туннель отключается.
Сетевые утилиты ядра (`route`, `ipconfig`, `netsh`, PowerShell) запускаются
с `CREATE_NO_WINDOW`, без всплывающих консолей. Ошибки и вывод сохраняются.
Запрос прав администратора Windows (UAC) этим не скрывается.

После `Up` отдельно проверяется внешний IP: `https://api.ipify.org`, затем
резервный `https://ifconfig.me/ip`. На каждый сервис отведено 7 секунд.
Используются обычные HTTPS-запросы через системные маршруты/DNS, без системного
HTTP-прокси (иначе измерялся бы IP прокси). Data plane остаётся в Rust.
При недоступности обоих сервисов Egress показывает `IP not verified; see Logs`:
это **не подтверждает** ни исправность, ни поломку туннеля и не отключает его.
В Logs записываются адрес сервиса, HTTP-ошибка/тайм-аут и полное исключение,
включая вложенную причину TLS/DNS/socket; тела неожиданных ответов не пишутся.
Disconnect и смена профиля отменяют проверку, запоздавший ответ не меняет UI.

### Если Egress сообщает «Этот хост неизвестен» / DNS resolution failed

Это ошибка разрешения имени, а не доказательство отказа сервиса проверки IP.
Один тайм-аут сам по себе ещё не позволяет отделить DNS от проблем TCP/TLS.

В Windows виртуальный DNS теперь назначается **также на `aether0`**, а не
только на физический интерфейс: DNS Client может привязывать запросы к
интерфейсу, которому принадлежит настройка DNS. На физическом интерфейсе
тоже остаётся только `10.255.0.1`, без резервного DNS провайдера.
`netsh` вызывается с `validate=no`, поскольку до запуска pump виртуальный
резолвер ещё не отвечает. DNS-кэш очищается **после** старта TLS pump и при
восстановлении сети. IP сервера, разрешённый и закреплённый до изменения DNS,
повторно не разрешается при attach: иначе получалась зависимость от ещё
неработающего туннеля. Настроенный SNI при этом не меняется.

Изменения DNS журналируются до применения. При Down/cleanup восстанавливается
физический DNS и очищается DNS нашего TUN, в том числе при восстановлении
после сбоя без живого Wintun handle.

После пересборки **GUI и ядра**, подключившись к серверу, можно сравнить:

```powershell
Get-DnsClientServerAddress -InterfaceAlias aether0 -AddressFamily IPv4
Resolve-DnsName api.ipify.org -Server 10.255.0.1 -Type A -DnsOnly
Resolve-DnsName api.ipify.org -Type A -DnsOnly
```

Если запрос напрямую к `10.255.0.1` тоже не отвечает, нужна проверка TUN/pump,
связи с сервером и доступности `server.dns_upstream` с VPS. Если прямой запрос
работает, а системный нет — нужны настройки DNS/NRPT и сетевых интерфейсов
Windows. Не исправляйте это установкой DNS провайдера или публичного DNS в
обход туннеля: это нарушит DNS_NO_LEAK. Реальный сценарий на машине пользователя
и VPS требует ручной проверки; headless/unit-тесты её не заменяют.

Для ручной проверки на Windows:
- Connect к рабочему серверу: виден прогресс, после `Up` — проверка Egress и IP VPS.
- Недоступный сервер: прогресс исчезает после ошибки, можно повторить Connect.
- Заблокировать сервисы проверки IP: `Up` сохраняется, причина видна в Logs.
- Нажать Disconnect во время проверки IP: Egress остаётся `-` после отключения.
- Убедиться, что при Connect/Disconnect не вспыхивают окна сетевых утилит.

## YAML

Файл: `client.local.yaml` рядом с exe (иначе `client.yaml`; путь виден в
редакторе как `Config: ...`). Логи: `logs/gui-yyyyMMdd.log` рядом с exe;
если каталог установки недоступен для записи — `%LOCALAPPDATA%\AetherLink\logs`.
Точный путь записывается в первой строке лога. Вкладка **Logs** читает активный
файл даже при открытом писателе и обновляется после проверки Egress.

```yaml
client:
  active_endpoint: "home"
  endpoints:
    - name: "home"
      server_addr: "server.example.com:443"
      outer_sni: "server.example.com"
      psk: "change-me-high-entropy"
    - name: "backup"
      server_addr: "backup.example.com:8443"
      outer_sni: ""          # пусто → host из server_addr

  # Зеркало активного профиля: core и CLI читают только эти три поля.
  server_addr: "server.example.com:443"
  outer_sni: "server.example.com"
  psk: "change-me-high-entropy"

  pad_multiple: 128
  keepalive_s: 15
  wintun_dll_path: "./wintun.dll"

full_tunnel: { ... }   # общее для всех профилей
routing: { ... }       # общее для всех профилей
```

`ConfigService.Load`:

| Ситуация | Результат |
|---|---|
| есть `endpoints` + известный `active_endpoint` | список и выбранный профиль |
| `active_endpoint` пуст/неизвестен | выбран первый профиль |
| `endpoints` нет, но есть `server_addr` | один профиль `default` (миграция старого конфига) |
| `endpoints` есть, зеркало отличается | побеждает список |
| `endpoints: []` | профиль `default` из зеркала (битый конфиг не теряет сервер) |
| нет ни списка, ни `server_addr` | пустой список, Connect блокируется |

`ConfigService.Save` пишет `endpoints` в порядке UI, `active_endpoint` и
зеркало `server_addr/outer_sni/psk` выбранного профиля (пустой SNI
зеркалится как host). `pad_multiple`, `keepalive_s`, `wintun_dll_path`,
`full_tunnel` и `routing` сохраняются как раньше. Запись пересобирает
документ целиком, поэтому комментарии и незнакомые ключи в YAML теряются —
это известное ограничение (см. план, §6).

## Валидация

Тонкая проверка в GUI до вызова native; окончательно конфиг проверяет core
при `aether_client_create`.

| Поле | Правило | Сообщение |
|---|---|---|
| `name` | trim, 1..64, уникален без учёта регистра | `endpoint name is empty`, `endpoint name 'x' is used twice` |
| `server_addr` | `host:port`, порт 1..65535 | `endpoint 'x': server address must be host:port` |
| `outer_sni` | может быть пустым → host адреса | — |
| `psk` | непустой, ≥ 16 байт UTF-8 (как в ядре, DEC-025) | `endpoint 'x': PSK is empty`, `endpoint 'x': PSK is too short (min 16 bytes)` |
| список | ≥ 1 профиля | `add at least one endpoint` |

Ошибка показывается как `config error: <текст>`; native при этом не
вызывается.

## Ограничения

- Только ручное переключение. Автоматического failover, health-check и
  замеров задержки нет: ошибка подключения показывается, туннель остаётся
  Down.
- PSK хранится в plaintext-YAML, как и раньше; в GUI он не логируется и не
  попадает в сообщения об ошибках, но и не шифруется at rest.
- PSK выбранного профиля намеренно продублирован в YAML (список + зеркало).
- Профили принадлежат Windows GUI. Core, FFI и CLI видят один сервер через
  зеркало; `client.endpoints` — host-only состояние.
- Новый FFI-код `-12 Busy` (DEC-024: вызов на занятом handle) GUI явно не
  обрабатывает, и на практике он недостижим: `up`/`down`/cleanup
  сериализованы `_opGate`, опрос статуса стартует после успешного `up` и
  останавливается до `down`. Если опрос всё же получит ненулевой код, он
  просто пропускает такт (2 с).
- Android пока не умеет профили: это отдельный этап после живого теста.
- Переименование выбранного профиля сохраняется при потере фокуса/переключении,
  отдельной кнопки «Save» нет.

## Ручная приёмка (Phase 4, L3)

Требует администратора (`app.manifest`: `requireAdministrator`) и реальных
серверов. Матрица — `PLAN_ENDPOINTS_WINDOWS.md` §5; отметки ставить после
прогона:

| # | Сценарий | Ожидание | Статус |
|---|---|---|---|
| 1 | старый `client.local.yaml` только с `server_addr` | профиль `default`, Connect работает | ⏳ |
| 2 | Add → ввод → Connect → перезапуск GUI | профиль сохранён и выбран | ⏳ |
| 3 | переключение профиля при Down | native не вызывается, выбор сохранён | ⏳ |
| 4 | переключение профиля при Up | `Switching...`, затем `Up (new)`, egress = новый сервер | ⏳ |
| 5 | переключение на неверный профиль | Down, сеть/DNS восстановлены, ошибка, Connect повторяет | ⏳ |
| 6 | пустое имя / битый адрес / пустой PSK | Connect заблокирован, native не вызван | ⏳ |
| 7 | Delete активного / Delete последнего | выбран сосед / кнопка disabled | ⏳ |
| 8 | routing rules и full tunnel у разных профилей | общие, не дублируются | ⏳ |
| 9 | профиль без SNI | подключается, SNI = host | ⏳ |
| 10 | PSK в логах и ошибках | отсутствует | ⏳ |
| 11 | kill процесса при активном профиле | после рестарта Connect/auto-restore stale state работает | ⏳ |

## TDD log

Формат: `шаг | команда | RED | GREEN | коммиты`. Тесты — xUnit,
`dotnet/AetherLink.Gui.Tests`, TFM `net10.0-windows`, `InternalsVisibleTo`
из GUI. Итог: **49/49** в Debug и Release.

```
E0-R1 smoke | dotnet test (EndpointBookTests) | RED: EmptyBook_RequiresAtLeastOneEndpoint — NotImplementedException; каркас тестов, модели и seam ITunnelController собраны | GREEN: pending | red: 7a37156
E1-R1 rules | dotnet test --filter EndpointRulesTests | RED: 14/14 — NotImplementedException (имя, длина, дубликаты, host:port, PSK, SNI-fallback) | GREEN: pending | red: 2cc3733
E1-G1 rules | dotnet test --filter EndpointRulesTests | RED: 14 failed | GREEN: 14 passed; EndpointRules + EndpointProfile | green: f5b5cef
E1-R2 book | dotnet test --filter EndpointBookTests | RED: 10 failed — NotImplementedException (Add/Duplicate/Remove/Select/Load/Validate) | GREEN: pending | red: 807cefc
E1-G2 book | dotnet test --filter EndpointBookTests | RED: 2 failed (имя копии `home (copy) 2`, регистр в сообщении о дубликате) | GREEN: 11 passed; уникальные имена, выбор соседа, последний профиль защищён | green: 6f7a7bf
E1-R3 config | dotnet test --filter ConfigServiceTests | RED: 8 failed — нет endpoints/active_endpoint, миграции и зеркала | GREEN: pending | red: ad8a7d8
E1-G3 config | dotnet test --filter ConfigServiceTests | RED: 8 failed | GREEN: 8 passed; Load/Save, миграция `default`, список побеждает зеркало, пустой SNI → host, общие routing/full_tunnel сохранены | green: cc87156
E1-R4 core | cargo test -p aetherlink-client --test config_schema | RED: characterization — core должен игнорировать client.endpoints и читать зеркало | GREEN: pending (ожидаемо: тест фиксирует текущее поведение) | red: 952a83c (вместе с E1-R5)
E1-G4/R5 core+example | cargo test -p aetherlink-client --test config_schema; check example | RED: n/a | GREEN: 3/3 passed; `gui_endpoint_list_is_ignored_by_core`, `configs/client.example.yaml` документирует endpoints/active_endpoint | green: 952a83c
E2-R1 switch | dotnet test --filter EndpointSwitcherTests | RED: 4 failed — NotImplementedException | GREEN: pending | red: b5bdf0b
E2-G1 switch | dotnet test --filter EndpointSwitcherTests | RED: 4 failed | GREEN: 4 passed; Down → buildConfig → Up, cancel после Down, ошибка Up оставляет Down | green: d7e838f
E2-R2..R5 view model | dotnet test --filter MainViewModelTests | RED: 8 failed — VM не использует профили | GREEN: pending | red: 7ffcaad
E2-G2..G5 view model | dotnet test --filter MainViewModelTests | RED: 8 failed (плюс AVLN2000: XAML ещё биндится на ServerAddr/OuterSni/Psk) | GREEN: 12 passed; SelectedEndpoint, Add/Duplicate/Delete, Down→Up, сохранение при выборе и Shutdown, отказ при дубликатах имён | green: c94ad96
E3 UI+gates | dotnet build -c Release; dotnet test -c Release; check_gui_endpoints.ps1; check_thin_hosts.ps1 | RED: нет привязок Endpoints/SelectedEndpoint и команд | GREEN: build 0/0, 49/49, all gui endpoint checks passed, thin-host checks passed | green: c94ad96
```

Замечания по прогону:

- `dotnet test` в Debug: 49/49 (150 ms), в Release: 49/49 (403 ms).
- `cargo test -p aetherlink-client --test config_schema`: 3/3 passed.
- Полные `cargo fmt --check` / `clippy -D warnings` / `cargo test --workspace`
  на момент этой итерации имели известные pre-existing падения; позже эти
  долги закрыты, и все три гейта зелёные и блокирующие в CI (DEC-023). В этой
  итерации Rust-код не менялся, кроме characterization-теста.
- Ручной smoke GUI (`--minimized`) и живые переключения не выполнялись: нужен
  admin и реальные PSK (см. матрицу выше).
