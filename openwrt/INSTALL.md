# Установка WilyScout на роутер OpenWrt

## 1. Откуда скачать

**Исходники** (сборка идёт из них):

- Репозиторий: <https://github.com/kos19191/warp-scout-src>
- Ветка MVP: `arena/7a3e91ab-warp-scout-src`
- ZIP архивом: <https://github.com/kos19191/warp-scout-src/archive/refs/heads/arena/7a3e91ab-warp-scout-src.zip>
- Git:

```sh
git clone -b arena/7a3e91ab-warp-scout-src \
    https://github.com/kos19191/warp-scout-src.git
cd warp-scout-src/openwrt
```

Всё, что относится к роутеру, лежит в каталоге `openwrt/`.

**Готовый `.ipk`** — на данный момент не публикуется: пакет собирается
локально по инструкции ниже (2 шага). Если бинари появятся — их будут
класть в <https://github.com/kos19191/warp-scout-src/releases>.

## 2. Что нужно для сборки

- Linux-ПК (или WSL) с `make`, `python3`, `gcc` — обычный рабочий станции,
  не роутер;
- OpenWrt SDK **под ваш роутер** — та же версия OpenWrt, что стоит на
  устройстве. Скачивается с <https://downloads.openwrt.org/>:
  выберите ваш релиз → ваш таргет → архив `openwrt-sdk-*.tar.zst`
  (например, `x86/64`, `mediatek/filogic`, `ramips/mt76xx`).
  Архитектура SDK обязана совпадать с роутером, иначе `.ipk` не встанет.
- ~10 ГБ на диске и первая сборка занимает 10–30 минут.

## 3. Сборка `.ipk`

```sh
# 3.1 распаковать SDK
tar -xf openwrt-sdk-*.tar.zst && cd openwrt-sdk-*

# 3.2 положить пакет в дерево SDK
cp -r /путь/к/warp-scout-src/openwrt package/wilyscout

# 3.3 описать пакету зависимости из репозиториев OpenWrt
./scripts/feeds update -a
./scripts/feeds install -a

# 3.4 собрать
make package/wilyscout/compile V=s
```

Результат:

```sh
find bin -name 'wilyscout_*.ipk'
# например: bin/packages/x86_64/base/wilyscout_0.1.0_x86_64.ipk
```

Зависимости (`kmod-wireguard`, `wireguard-tools`, `curl`, `ip`,
`ca-bundle`) подтянутся из официальных репозиториев при установке —
отдельно ставить их не нужно.

## 4. Установка на роутер

```sh
scp bin/packages/*/base/wilyscout_0.1.0_*.ipk root@192.168.1.1:/tmp/

ssh root@192.168.1.1
opkg install /tmp/wilyscout_0.1.0_*.ipk

/etc/init.d/wilyscout enable
/etc/init.d/wilyscout start
```

Пакет ставит:

| Файл | Назначение |
|---|---|
| `/usr/sbin/wilyscoutd` | демон |
| `/etc/init.d/wilyscout` | служба procd |
| `/etc/config/wilyscout` | конфиг UCI (сохраняется при обновлении) |

## 5. Первый запуск

1. Откройте в браузере **http://192.168.1.1:8088/** (панель демона).
2. Нажмите **«Подключить»**. Демон:
   - возьмёт ключи WARP (зеркала → кеш → ручной в конфиге);
   - при необходимости прогонит подбор точек;
   - поднимет туннель `warp0` и маршрут полного туннеля.
3. Панель покажет состояние, handshake, трафик, exit IP и «Проверить связь».
4. **«Отключить»** возвращает роутер в исходное состояние: маршруты,
   DNS и интерфейс снимаются.

По умолчанию `enabled '0'` — при первой установке трафик **не** трогается,
пока вы сами не нажмёте «Подключить». Автозапуск при перезагрузке включается
в панели («Настройки» → «Поднимать при старте») или в конфиге:

```sh
uci set wilyscout.main.enabled='1'
uci set wilyscout.main.connect_on_start='1'
uci commit wilyscout
```

Служба при этом стартует всегда — панель доступна и при выключенном
туннеле.

## 6. Обновление и удаление

```sh
opkg install /tmp/wilyscout_0.1.0_<новый>_*.ipk   # поверх старого
opkg remove wilyscout                              # удалить
```

Конфиг `/etc/config/wilyscout` при удалении остаётся (как conffile).

## 7. Проверка без роутера (dry-run)

Ничего не применяет к системе — только логирует команды `wg`/`ip`:

```sh
cd openwrt
make -C src all
# конфиг с dry_run '1', см. openwrt/README.md
./src/wilyscoutd -c ./files/wilyscout.config -f -s
```

Полный набор тестов (нужен `python3` с пакетом `cryptography`):

```sh
PYTHON=python3 sh tests/run_tests.sh
```

## 8. Частые проблемы

| Симптом | Причина и решение |
|---|---|
| `opkg:` нет `kmod-wireguard` | Пакет собран не для этого релиза/таргета — пересобрать SDK своей версии |
| `Cannot satisfy dependency` | На роутере отключены официальные репозитории (`/etc/opkg/distfeeds.conf`) — включить |
| Панель не открывается | `logread -e wilyscoutd`; порт меняется `option panel_port` |
| Поднял — нет интернета | Смотрите журнал в панели: «точка входа», handshake; помогает «Подбор точек» |
| Роутер без `kmod-wireguard` в прошивке | Нужна официальная прошивка OpenWrt с этим модулем (есть у всех поддерживаемых таргетов с 19.07) |
| Ошибка `python3` при сборке SDK | SDK требует `python3` на хосте — поставить пакет дистрибутива |
