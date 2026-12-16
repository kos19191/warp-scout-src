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
```

Всё, что относится к роутеру, лежит в каталоге `openwrt/`.

## 1.1 Готовые пакеты — скачать и залить (рекомендуется)

CI собирает пакет под популярные таргеты при каждом изменении `openwrt/`.
Готовые файлы лежат в релизе:

**<https://github.com/kos19191/warp-scout-src/releases/tag/openwrt-preview>**

Какой файл брать:

| Ваш роутер | Файл |
|---|---|
| Релиз OpenWrt **25.12 и новее** (пакетный менеджер `apk`) | `wilyscout-25.12-<таргет>.apk` |
| Релиз OpenWrt **24.10 и старше** (пакетный менеджер `opkg`) | `wilyscout-24.10-<таргет>.ipk` |

Таргет в имени файла: `x86-64`, `mediatek-filogic`, `ramips-mt7621`,
`rockchip-armv8`, `ipq40xx-generic`, `ath79-generic`. Какой таргет у
роутера: погуглите «openwrt <модель> target» или посмотрите в
`/etc/openwrt_release`. Нет вашего таргета — напишите модель, добавим
в CI (или соберите сами, раздел 3).

Заливка и установка — раздел 4. **Файлы не переименовывать**: `.ipk` и
`.apk` — разные форматы, «просто поменять расширение» не работает.

**Или один файл — установщик:** скачайте `wilyscout-installer.exe` из
того же релиза, запустите на Windows и отвечайте на подсказки (папка с
файлами, IP роутера) — программа сама определит версию и таргет вашего
роутера, выберет нужный `.apk`/`.ipk` и установит его по SSH. Нужен
встроенный клиент OpenSSH (в Windows 10/11 есть по умолчанию).

<details>
<summary>Если готовых файлов нет или нужен другой таргет — собрать самому</summary>

Сборка идёт только под Linux — на чистом Windows пакет не собрать.
Но ничего не страшно: ставится **WSL2** (подсистема Linux внутри
Windows, работает на обычном ПК без виртуалок «для гостей»), и дальше
всё делается в её терминале. Ниже — путь для Windows, в конце — для
тех, у кого Linux уже есть.

---

## 2. Windows: подготовка (один раз)

### 2.1 Включить WSL2

Откройте **PowerShell от администратора** (ПКМ по «Пуск» → «Терминал
(администратор)») и выполните:

```powershell
wsl --install
```

Если вдруг ругается — то же самое с дистрибутивом:

```powershell
wsl --install -d Ubuntu
```

Перезагрузите ПК после установки. Затем запустите **Ubuntu** из меню
«Пуск» и придумайте логин/пароль Linux (это не пароль Windows).

> Нужен либо TPM, либо включённый в BIOS виртуализационный режим
> (Intel VT-x / AMD-V) — на большинстве ПК он уже включён.

### 2.2 Установить компиляторы

В терминале Ubuntu (дальше всё выполняется **в нём**):

```sh
sudo apt update
sudo apt install -y build-essential clang bison flex gawk gcc-multilib \
  g++-multilib gettext git libncurses5-dev libssl-dev python3 rsync \
  unzip zlib1g-dev file wget zstd
```

### 2.3 Скачать исходники ВНУТРИ WSL

Клонируйте в домашний каталог Linux, **не** в `C:\` (через `/mnt/c`
сборка работает медленно и глючит на правах):

```sh
cd ~
git clone -b arena/7a3e91ab-warp-scout-src \
    https://github.com/kos19191/warp-scout-src.git
```

Если скачивали ZIP через браузер — распакуйте его в Windows и скопируйте:

```sh
cp -r /mnt/c/Users/<ваш_логин>/Downloads/warp-scout-src-arena-7a3e91ab-warp-scout-src ~/
```

---

## 3. Сборка `.ipk` (Windows + WSL, или Linux)

### 3.1 Скачать OpenWrt SDK под ваш роутер

На <https://downloads.openwrt.org/> выберите:

1. **тот же релиз OpenWrt**, что стоит на роутере (посмотрите в
   веб-интерфейсе роутера: Система → Обновление ПО, или в выводе
   `cat /etc/openwrt_release` по SSH);
2. **ваш таргет** (например `x86/64`, `mediatek/filogic`,
   `ramips/mt76xx` — модель роутера можно погуглить «openwrt <модель>
   target»);
3. в каталоге таргета найдите файл вида `openwrt-sdk-*.tar.zst`
   (он же «SDK») и скопируйте его ссылку.

В терминале WSL:

```sh
cd ~
wget 'https://downloads.openwrt.org/<релиз>/targets/<таргет>/openwrt-sdk-....tar.zst'
tar -I zstd -xf openwrt-sdk-*.tar.zst
cd openwrt-sdk-*
```

Нужно ~10–15 ГБ на диске; первая сборка 10–30 минут.

### 3.2 Положить пакет и собрать

```sh
cp -r ~/warp-scout-src/openwrt package/wilyscout

./scripts/feeds update -a
./scripts/feeds install -a

make package/wilyscout/compile V=s
```

Результат:

```sh
find bin -name 'wilyscout_*.ipk'
# например: bin/packages/x86_64/base/wilyscout_0.1.0_x86_64.ipk
```

Зависимости (`kmod-wireguard`, `wireguard-tools`, `curl`, `ip`,
`ca-bundle`) при установке `opkg` возьмёт из официальных репозиториев
роутера — отдельно ставить их не нужно.

---

## 4. Установка на роутер

### 4.1 Залить `.ipk` на роутер

**Вариант А — из WSL (рекомендуется):**

```sh
scp bin/packages/*/base/wilyscout_0.1.0_*.ipk root@192.168.1.1:/tmp/
```

**Вариант Б — скопировать файл в Windows и залить из PowerShell:**

```sh
# в WSL — на рабочий стол Windows:
cp bin/packages/*/base/wilyscout_0.1.0_*.ipk /mnt/c/Users/<логин>/Desktop/
```

```powershell
# в PowerShell Windows (scp встроен с Windows 10):
scp $env:USERPROFILE\Desktop\wilyscout_0.1.0_*.ipk root@192.168.1.1:/tmp/
```

**Вариант В — через WinSCP/FileZilla** (графически): подключиться по
SFTP к `192.168.1.1`, пользователь `root`, перетащить файл в `/tmp/`.

При первом подключении спросит отпечаток сервера — ответьте `yes`.

### 4.2 Установить и включить службу

Откройте SSH-сессию (`ssh root@192.168.1.1` в PowerShell, PuTTY или
терминал WSL) и выполните **для вашего пакетного менеджера**:

```sh
# OpenWrt 25.12 и новее (apk):
apk add --allow-untrusted /tmp/wilyscout*.apk

# OpenWrt 24.10 и старше (opkg):
opkg install /tmp/wilyscout*.ipk

# служба (одинаково):
/etc/init.d/wilyscout enable
/etc/init.d/wilyscout start
```

Пакет ставит:

| Файл | Назначение |
|---|---|
| `/usr/sbin/wilyscoutd` | демон |
| `/etc/init.d/wilyscout` | служба procd |
| `/etc/config/wilyscout` | конфиг UCI (сохраняется при обновлении) |

---

## 5. Первый запуск

1. Откройте LuCI: **http://192.168.1.1/** → раздел **Сервисы → WilyScout**
   (панель демона внутри веб-интерфейса роутера, как в подкопе — отдельный
   порт снаружи не нужен; демон слушает только `127.0.0.1:8088`).
2. Нажмите **«Подключить»**. Демон возьмёт ключи WARP (кеш → официальная
   регистрация → зеркала), при необходимости прогонит подбор точек и
   поднимет туннель.
3. Панель покажет состояние, handshake, трафик, exit IP и проверки.
4. **«Отключить»** возвращает роутер в исходное состояние.

По умолчанию `enabled '0'` — сразу после установки трафик **не**
трогается, пока вы не нажмёте «Подключить». Автозапуск при перезагрузке:

```sh
uci set wilyscout.main.enabled='1'
uci set wilyscout.main.connect_on_start='1'
uci commit wilyscout
```

Служба стартует всегда — панель доступна и при выключенном туннеле.

## 6. Обновление и удаление

```sh
# 25.12+ (apk):
apk add --allow-untrusted /tmp/wilyscout*.apk      # поверх старого
apk del wilyscout                                  # удалить

# 24.10 и старше (opkg):
opkg install /tmp/wilyscout*.ipk
opkg remove wilyscout
```

Конфиг `/etc/config/wilyscout` остаётся (conffile).

## 7. Проверка без роутера (dry-run)

Ничего не применяет к системе — только логирует команды `wg`/`ip`.
Внутри WSL (или на Linux):

```sh
cd ~/warp-scout-src/openwrt
make -C src all
# конфиг с dry_run '1' — см. openwrt/README.md
./src/wilyscoutd -c ./files/wilyscout.config -f -s
```

Полный набор тестов (нужен `python3` с пакетом `cryptography`):

```sh
sudo apt install -y python3-venv
python3 -m venv ~/wsv && ~/wsv/bin/pip install cryptography
PYTHON=~/wsv/bin/python sh tests/run_tests.sh
```

## 8. Частые проблемы

| Симптом | Причина и решение |
|---|---|
| `wsl --install` не работает | Включите в BIOS VT-x/AMD-V, обновите Windows; либо используйте Docker Desktop с образом Ubuntu — команда сборки та же |
| `Cannot satisfy dependency` в opkg | На роутере отключены официальные репозитории (`/etc/opkg/distfeeds.conf`) — включить |
| `opkg:` нет `kmod-wireguard` | `.ipk` собран не для этого релиза/таргета — пересобрать под свою версию |
| Панель не открывается | `logread -e wilyscoutd`; порт меняется `option panel_port` |
| Поднял — нет интернета | Журнал в панели («точка входа», handshake); помогает «Подбор точек» |
| Ошибка `python3` при сборке SDK | SDK требует `python3` в WSL — установить пакет (шаг 2.2) |
| `tar: zstd: not found` | `sudo apt install -y zstd` |
</details>
