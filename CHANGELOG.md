# AWG Connect 0.1.0

Derived from AmneziaWG Bridge 0.1.1 by nnmm768m-hash (commit 703533c, GPL-3.0-or-later). Independent fork, distinct ID, port and data directory. Added short-lived authenticated upload wizard for .conf, generated persistent local proxy password, private atomic profile storage, and explicit HTTPS tunnel check. Preserved original fail-closed TCP SOCKS5 bridge, parser and dependency pins. No existing plugin or router changes. Real device integration not yet tested.

# AWG Connect 0.1.1

Исправлена загрузка .conf в браузерах, которые из-за политики no-referrer отправляют Origin:null или не отправляют Origin. Каждая форма защищена независимым 256-битным токеном; чужой Origin и межсайтовый Sec-Fetch-Site по-прежнему отклоняются.

# AWG Connect 0.1.2

Импорт принимает on/off (в том числе в верхнем регистре) для RandomTrailers и DisableCookies, как в нативных экспортных конфигурациях AmneziaWG 3.x, переводя их в эквивалентные true/false. Остальные параметры сохраняются. Добавлены регрессионные тесты, проверка конфигурации самим движком AWG и безопасное пояснение при отказе в сетевых разрешениях.
