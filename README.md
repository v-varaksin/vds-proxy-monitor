# VDS & Xray Proxy Monitor

Лёгкая веб-панель на Python для мониторинга Linux VDS и управления клиентскими профилями Xray (VLESS Reality). Работает без тяжёлых фреймворков на стандартной библиотеке Python + SQLite.

![VDS & Xray Proxy Monitor](preview.png)

## Возможности

- **Мониторинг сервера в реальном времени:** загрузка CPU, RAM, диска, сетевого трафика и TCP-ретрансмитов с историей в SQLite (`metrics.db`).
- **Управление устройствами и клиентами Xray:** создание, включение/отключение, лимиты устройств, автоблокировка и синхронизация с `/usr/local/etc/xray/config.json`.
- **Генерация подписок и QR-кодов:** выдача персональных ссылок подписки (`VLESS Reality XHTTP / Vision`) и правил split-tunneling маршрутизации.
- **Безопасность:** вход по паролю (PBKDF2/salt), HMAC-подписанные cookie-сессии, скрытый URL-префикс (`/s/<secret_path>`), HTTPS (TLS) и защита от перебора паролей (lockout).

## Стек

- Python 3.10+ (`http.server`, `ssl`, `sqlite3`, `hmac`, `hashlib`, `threading`)
- Vanilla HTML / CSS / JavaScript + Chart.js
- Xray-core / Linux `/proc` metrics

## Быстрый старт

1. Скопируйте `auth.example.json` в `auth.json` и сгенерируйте свои значения (`secret_path`, `salt`, `pass_hash`, `cookie_key`).
2. Задайте параметры сервера через переменные окружения:
   ```bash
   export SERVER_HOST="203.0.113.10"
   export SUB_DOMAIN="your-domain.example"
   export TLS_CERT_PATH="/etc/letsencrypt/live/your-domain.example/fullchain.pem"
   export TLS_KEY_PATH="/etc/letsencrypt/live/your-domain.example/privkey.pem"
   export PANEL_PORT="8443"
   export SUB_PORT="8444"
   ```
3. Запустите сервер:
   ```bash
   python3 server.py
   ```

## Структура проекта

```text
vds-proxy-monitor/
├── server.py          # HTTPS-сервер, сбор метрик, API и управление Xray
├── index.html         # Тёмный веб-интерфейс панели
├── auth.example.json  # Шаблон файла авторизации
└── README.md
```
