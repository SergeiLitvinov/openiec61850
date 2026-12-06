<div align="center">

<img src="docs/theme/favicon.svg" width="96" height="96" alt="Синусоида переменного тока и цифровой импульс в контуре микросхемы">

# open-libiec61850

[English](README.md) · **Русский**

**Библиотека IEC 61850 для разработки клиентов и серверов IED на Rust и C.**

[![CI](https://github.com/SergeiLitvinov/openiec61850/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/SergeiLitvinov/openiec61850/actions/workflows/ci.yml)
[![Документация](https://github.com/SergeiLitvinov/openiec61850/actions/workflows/docs.yml/badge.svg?branch=main)](https://github.com/SergeiLitvinov/openiec61850/actions/workflows/docs.yml)
[![C ABI 1](docs/theme/abi.svg)](crates/openiec61850-ffi/README.md)
[![MIT или Apache-2.0](docs/theme/license.svg)](#лицензия)

[Руководство](docs/USER_GUIDE.md) · [Справочник API](docs/API.md) · [Примеры](examples/README.md) · [План разработки](ROADMAP.md)

</div>

## Скачать SDK · [v0.0.1-sdk.2](https://github.com/SergeiLitvinov/openiec61850/releases/tag/v0.0.1-sdk.2)

**Сборки GitHub Actions** · [Windows GNU x64 · ZIP](https://github.com/SergeiLitvinov/openiec61850/releases/download/v0.0.1-sdk.2/ci-open-libiec61850-6cadfd454751-windows-gnu.zip) · [Linux GNU x64 · tar.gz](https://github.com/SergeiLitvinov/openiec61850/releases/download/v0.0.1-sdk.2/ci-open-libiec61850-6cadfd454751-linux-gnu.tar.gz) · [SHA-256](https://github.com/SergeiLitvinov/openiec61850/releases/download/v0.0.1-sdk.2/CI-SHA256SUMS) · [GitHub Packages](https://github.com/users/SergeiLitvinov/packages/container/package/openiec61850-sdk)

**Локальные сборки** · [Windows x64 · ZIP](https://github.com/SergeiLitvinov/openiec61850/releases/download/v0.0.1-sdk.2/openiec61850-windows-gnu-x64.zip) · [Linux x64 · tar.gz](https://github.com/SergeiLitvinov/openiec61850/releases/download/v0.0.1-sdk.2/openiec61850-linux-gnu-x64.tar.gz) · [Контрольные суммы](https://github.com/SergeiLitvinov/openiec61850/releases/download/v0.0.1-sdk.2/SHA256SUMS)

Предварительная сборка GNU x64 без подписи. Включает динамическую и статическую библиотеки C, заголовки и цели CMake. Исходники Rust и требования указаны на странице выпуска.

## Возможности

| Задача | Что реализовано |
|---|---|
| Клиент и сервер IED | MMS по TCP, просмотр модели, чтение и запись, наборы данных, отчёты, управление, группы уставок, журналы и файлы |
| Подготовка модели | Импорт SCL, проверка и генерация модели с выбором редакции |
| Обмен по Ethernet | Публикация и приём GOOSE и SV, повторная передача GOOSE, контроль времени жизни, настраиваемое число ASDU, VLAN и захват кадров |
| Встраиваемые системы | Память выделяет приложение. Обмен обслуживается опросом с явными лимитами ресурсов. См. [пример STM32F746](examples/stm32f746-multicast/README.md). |

## Предварительный выпуск 0.0.1

[Скачать исходники и SDK](https://github.com/SergeiLitvinov/openiec61850/releases/tag/v0.0.1).
Бинарный SDK предназначен для Linux GNU x64. Приложения на Rust собираются из исходников.
Для C доступны динамическая и статическая библиотеки FFI и статический драйвер.
Windows GNU x64 и macOS ARM64 входят в матрицу CI.

Библиотека распознаёт SCL редакций 1, 2.0, 2.1 и 2.2. Поддерживаемые коды редакций
и ограничения перечислены в [описании SDK](docs/DEVELOPMENT.md#first-release-candidate-scope).
У TLS, R-Session и SNTP своя область проверки. Биндинги Python и .NET экспериментальные.

**Открытые вопросы** — полный паритет с upstream, испытания на промышленных IED,
нормативная сверка IEC, точность часов и гарантии доставки в реальном времени.
Сертификации и обязательств по промышленной поддержке нет.
Тег не подписан. См. [проверку происхождения файлов](release-notes/v0.0.1.md)
и [матрицу покрытия](docs/STANDARDS_AND_VERIFICATION.md#functional-coverage).

## Первый обмен

Нужен Rust 1.88 или новее, со встроенной SQLite — 1.89. Сначала соберите примеры.

```sh
cargo build -p openiec61850-server --examples
```

Запустите сервер, дождитесь сообщения `LISTENING` и в другом терминале запустите клиент.

```sh
cargo run -p openiec61850-server --example scl_server -- 127.0.0.1:8102
cargo run -p openiec61850-server --example scl_client -- 127.0.0.1:8102
```

Клиент получит каталог, прочитает значение, изменит его, повторит чтение и закроет соединение.

## Документация

В веб-руководстве выберите **RU** или **EN**. Переключение сохраняет текущий раздел.
Названия функций, параметры и примеры кода остаются одинаковыми на обоих языках.
Технические разделы содержат автоматический перевод. При сомнениях сверяйтесь с английским оригиналом.

```sh
python tools/docs.py install
python tools/docs.py build
python tools/docs.py serve
```

Откройте <http://127.0.0.1:8000>. Отдельные разделы посвящены
[C ABI](crates/openiec61850-ffi/README.md), [драйверу](drivers/README.md),
[биндингам](bindings/README.md), [сборке](docs/DEVELOPMENT.md) и [тестам](tests/README.md).

## Лицензия

Собственный код проекта распространяется по [MIT](LICENSE-MIT) или
[Apache-2.0](LICENSE-APACHE) на выбор пользователя. У внешних материалов IEC свои условия.
Копирование и перевод реализации под GPL в этот проект запрещены.
См. [правила участия](CONTRIBUTING.md) и [конфиденциальное сообщение о проблеме](SECURITY.md).
