# NetConnect — SS-клиент для Windows

Графический Shadowsocks-клиент на C# (WinForms). Поднимает локальный SOCKS5-прокси
и туннелирует трафик через SS-сервер. Сторонние бинарники (sing-box, shadowsocks-libev)
не требуются — протокол реализован внутри приложения.

## Возможности

- Импорт профиля из ссылки `ss://` (SIP002, включая Outline-ссылки с параметром `prefix`)
- Поддерживаемые шифры: `aes-256-gcm`, `aes-128-gcm`, `chacha20-ietf-poly1305`
- Локальный SOCKS5-прокси (`127.0.0.1:1080` по умолчанию)
- Включение/выключение системного прокси Windows одной кнопкой
- Сохранение настроек в `%APPDATA%\NetConnect\config.json`
- Свертывание в трей

## Сборка exe

Требуется [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0) и Windows 10/11.

Один exe-файл со встроенным рантаймом (не требует установки .NET на целевой машине):

```bat
dotnet publish -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true
```

Готовый файл появится здесь:
`bin\Release\net8.0-windows\win-x64\publish\NetConnect.exe`

Лёгкий вариант (требует установленный .NET 8 Desktop Runtime):

```bat
dotnet publish -c Release -r win-x64 --self-contained false
```

## Использование

1. Запустите `NetConnect.exe`.
2. Вставьте вашу ссылку `ss://...` в верхнее поле и нажмите **Импорт** —
   поля сервера, порта, пароля и метода заполнятся автоматически.
3. Проверьте локальный порт (по умолчанию 1080) и нажмите **Подключить**.
4. Если включена галочка **«Включать системный прокси Windows»**, трафик большинства
   приложений пойдёт через туннель автоматически.

Для приложений, которые не читают системный прокси (Firefox и др.), задайте прокси
вручную: SOCKS5-хост `127.0.0.1`, порт `1080`. В Firefox включите
«Использовать SOCKS v5» и «Отправлять DNS через SOCKS5».

## Структура проекта

| Файл | Назначение |
| --- | --- |
| `MainForm.cs` | Интерфейс: импорт профиля, подключение, трей |
| `ProxyConfig.cs` | Сохранение настроек в JSON |
| `Shadowsocks/SsUriParser.cs` | Разбор ссылок `ss://` (SIP002 + Outline) |
| `Shadowsocks/CipherFactory.cs` | AEAD-шифры (AES-GCM, ChaCha20-Poly1305) |
| `Shadowsocks/KeyDerivation.cs` | Вывод ключа из пароля (EVP_BytesToKey) |
| `Shadowsocks/SsAeadStream.cs` | Поток с AEAD-чанками поверх TCP |
| `Shadowsocks/Socks5Server.cs` | Локальный SOCKS5-сервер и релей трафика |
| `Shadowsocks/SystemProxy.cs` | Включение системного прокси Windows |

## Замечание о безопасности

Не публикуйте в этом репозитории свои `ss://`-ссылки, пароли и конфиги —
они содержат секретные ключи доступа к серверу. Приложение хранит их локально
в `%APPDATA%\NetConnect\config.json`.
