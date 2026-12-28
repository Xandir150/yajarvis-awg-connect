# AWG Connect 0.1.0 QA

- Go 1.27.5: 7 tests passed (including 5 baseline/updated upstream tests and 2 new tests for file upload, access controls, profile permissions and validation).
- File upload exercised using multipart requests, synthetic config and mock tunnel. No real VPN credentials used. Wrong URL, origin, extension, size and repeated imports rejected.
- Existing parser restrictions, TCP-only SOCKS authentication and destination routing tested.
- No real-device installation or live AWG handshake tested. Voice runtime and memory usage on Lite 1 pending. Older AWG modes and UDP SOCKS not certified.

- `go vet` passed. Linux/amd64 process started with API 1 RPC and shut down normally. The cloud sandbox has no private LAN IPv4 address, so the real LAN listener could not be exercised there; HTTP handler tested in-process.
- Two static Linux ELF builds verified: AArch64 and ARM EABI5/ARMv7. ZIP CRC, manifests, architecture, sizes and SHA256 verified.

## 0.1.1

9 тестовых функций прошли, включая 10 подслучаев проверки браузерных Origin и CSRF. Импорт и проверка туннеля требуют отдельный токен формы; Origin:null и отсутствующий Origin допускаются только с ним. Явный чужой Origin, cross-site, неверный и отсутствующий токен отклоняются. Go vet прошёл. Реальная колонка ещё не проверена.

Дополнительный тест реальной формы Chromium подготовлен (go test -tags browsersmoke -run TestBrowserSmokeRealForm), но Chromium в среде не запустился из-за отсутствующего бинарника. Результат браузерного теста не засчитан. Go-тесты обработчика прошли.

## 0.1.2

Воспроизведён отказ парсера на обезличенной структуре экспортированного конфига AWG 3.x с синтетическими ключами и адресом тестового сервера: RandomTrailers=on вызывает strconv.ParseBool. После нормализации оба поля on/off принимаются, остальные параметры проходят полный парсер и трансляцию IPC. Постоянные регрессии используют исключительно синтетический профиль (никаких данных пользователя). 11 тестовых функций прошли, 1 пропущена: полный старт туннеля возвращает EPERM в облачной среде. Применение IPC-параметров к реальному движку AWG в userspace до старта сетевого сокета прошло. Реальный обмен с VPN и голос на Lite не проверялись.
