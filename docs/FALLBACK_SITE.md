# Fallback-сайт (G2) и его индексация

Сервер отдаёт по HTTPS либо туннель (валидный AUTH), либо статический сайт —
заглушку для всех остальных. Сайт живёт в `deploy/linux/fallback/` и
устанавливается в `local_static_root` (по умолчанию `./fallback`).

С 2026-12-09 это не одна страница, а **полноценный многостраничный статический
сайт** с реальным HTTP/1.1: коды ответов, MIME, `ETag`/`304`, `HEAD`,
keep-alive (DEC-027). Туннель от этого не менялся, TLS/ALPN тоже
(сервер предлагает только `http/1.1`).

> AUTH-гейт обязан читать из соединения, и всё прочитанное — начало запроса
> клиента: у браузера это `G` из `GET`, у пробы, похожей на AUTH-кадр, — до 89
> байт. `handshake_server_with_preface` отдаёт их роутеру
> (`accept::serve_connection` → `Site::serve`), и роутер разбирает запрос с
> первого байта. Если этот путь переписать и оставить только первый байт, сайт
> начнёт отвечать `405` (`ET / HTTP/1.1`); это проверяют
> `static_site_http.rs`, `bind_serve.rs` и `accept_loop.rs`.

## Что отдаётся

| URL | Файл | Тип |
|-----|------|-----|
| `/` | `index.html` | `text/html; charset=utf-8` |
| `/services` | `services.html` | `text/html` |
| `/cases` | `cases.html` | `text/html` |
| `/process` | `process.html` | `text/html` |
| `/about` | `about.html` | `text/html` |
| `/contacts` | `contacts.html` | `text/html` |
| `/privacy` | `privacy.html` | `text/html` |
| `/style.css` | `style.css` | `text/css` |
| `/robots.txt` | `robots.txt` | `text/plain` |
| `/sitemap.xml` | `sitemap.xml` | `application/xml` |
| `/favicon.ico` | `favicon.ico` | `image/vnd.microsoft.icon` |
| `/icon.svg`, `/og.png`, `/apple-touch-icon.png` | — | `image/*` |
| `/site.webmanifest` | — | `application/manifest+json` |
| любой другой | — | `404` + `four-oh-four.html` |

Правила разрешения путей:

- `/services` → `services.html` (как `$uri.html` в nginx); `/services.html`
  тоже работает.
- Каталог отдаёт свой `index.html`; каталог без него — `403` (без листинга).
- `..`, управляющие байты и симлинки за пределы корня — отказ (`403`/`404`).
- `/404` **не существует** специально: шаблон `four-oh-four.html` не должен
  индексироваться как дубль любой ошибки.

## Что нужно сделать снаружи (без этого индексации не будет)

1. **Домен и DNS.** Сайт отдаётся с того же адреса, что и туннель, поэтому имя
   одно. A-запись на IP сервера; AAAA — если есть IPv6.
2. **Сертификат.** `install-remote.sh` уже умеет Let's Encrypt (wildcard через
   Cloudflare DNS) или самоподписанный. Для индексации нужен публично
   доверенный сертификат — самоподписанный краулеры не примут.
3. **Порт 80 с редиректом на HTTPS.** Клиенты и краулеры начинают с `http://`.
   Вариант без отдельного процесса: на 80-м порту любой минимальный
   редиректор, например `socat`/`nginx` с `return 301 https://$host$request_uri`.
   Сам AetherLink слушает только 443 и HTTP-редирект не делает.
4. **Панели вебмастеров.** Google Search Console, Яндекс.Вебмастер, Bing
   Webmaster Tools: подтвердить домен и отправить `https://<домен>/sitemap.xml`.
5. **Проверка глазами.** `curl -I https://<домен>/`, `/robots.txt`,
   `/sitemap.xml`, заведомо несуществующий путь (должен быть `404`), а не
   `200` с главной.

Проверка с сервера после установки:

```bash
curl -sSI --tlsv1.3 https://site.example.com/services | head -20
curl -sS --tlsv1.3 https://site.example.com/nope -o /dev/null -w '%{http_code}\n'
curl -sS --tlsv1.3 https://site.example.com/ | grep -c '<title>'
```

Ожидается: `200` + `Date`/`ETag`/`Last-Modified`, `404` на мусорный путь,
ровно один `<title>`.

## Риски

Сайт существует, чтобы пробер видел обычный хостинг, а не туннель. Чем он
«настоящее», тем выше шанс, что его найдут люди: напишут на контактный адрес,
попадут в выдачу, попросят удалить контент. Поэтому:

- никаких форм и отправки данных — только `mailto:`/`tel:`/мессенджер;
- контент нейтральный, не скопированный с существующего сайта;
- на каждой странице ошибки `noindex`;
- адреса `hello@selmedia.ru` в шаблоне — заглушка: перед публикацией замените
  на реально контролируемый адрес или уберите блок контактов.

## Где править контент

- Страницы: `deploy/linux/fallback/*.html`; стили — `style.css`.
- `sitemap.xml` — список индексируемых URL; `robots.txt` — правила и ссылка
  на карту.
- Проверка перед коммитом:

  ```bash
  python3 scripts/check_static_site.py
  cargo test -p aetherlink-server
  ```

  Скрипт проверяет ссылки, sitemap ↔ страницы, дубли `<title>`/description,
  запрещённые слова (tunnel/proxy/vpn/AetherLink), наличие ассетов; Rust-тесты
  гоняют сайт по TLS (404, `HEAD`, `405`, `304`, keep-alive, traversal).
