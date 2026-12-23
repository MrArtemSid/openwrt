# AX3000T hardware 6in4 — эксплуатационный runbook продукта

**Продукт:** `ppe-6in4-product`
**Плата:** Xiaomi Mi Router AX3000T, разметка OpenWrt U-Boot (`xiaomi,mi-router-ax3000t-ubootmod`)
**Основа:** OpenWrt 25.12.6 `r33311-981c978eff`, mediatek/filogic, ядро `6.12.112~f0a7348f9cb959e1bf4d0447669b031e-r1`
**Образ:** `ax3000t-ubootmod-25.12.6-ppe-6in4-product-squashfs-sysupgrade.itb`
**Маркер:** `/etc/ax3000t-build` содержит `OpenWrt 25.12.6 / AX3000T U-Boot layout / ppe-6in4-product / sysupgrade`

Документ описывает продуктовое состояние: ядро PPE5.30 с парным 6RD-движком (фикс FIN/teardown drain), sysfs/debugfs-интерфейсами и правилами безопасной эксплуатации. Команды даны на английском; пояснения и критерии — на русском.

> **Статус продуктовой сборки (2026-12-24).** Собран и проверен локально образ `ppe-6in4-product` с ядром PPE5.30 (фикс FIN/teardown drain), встроенным контроллером `/etc/init.d/ppe6rd` (UCI `/etc/config/ppe6rd`, default `enabled='0'`) и строгим sysctl `/etc/sysctl.d/12-ppe6rd-conntrack.conf` (`checksum=1`, `tcp_loose=0`). Образ: `ax3000t-ubootmod-25.12.6-ppe-6in4-product-squashfs-sysupgrade.itb`; SHA-256 `e2abd4736d41c80f3891e14a61a00b638decc80a72f0f80999ca9856618c16f2`. QEMU product smoke и независимый QEMU QA (`RESULT: PASS`) прошли, `sysupgrade -T` на плате вернул `Signature check OK`. На момент написания **роутер всё ещё на lab PPE5.29**: прошивка продукта и аппаратная приёмка (контроллер + FIN-close + Wi-Fi/LAN) — следующий шаг владельца роутера. До прошивки не считать lab-состояние продуктовым.
>
> **Текущее состояние стенда:** установлен lab PPE5.29 (`online529`), WED=Y, flowtable offload; gate был взведён вручную (`armed`), активных пар нет (`active_flows=0`). В продуктовом образе gate по умолчанию закрыт (`blocked`) и открывается только контроллером после preflight и установки защитных правил.
---

## 1. Что продукт предоставляет и чего не предоставляет

### 1.1 Предоставляет

| Возможность | Техническое содержание |
|---|---|
| Аппаратная пересылка HE 6in4 | Одна пара TX/RX записей PPE (6RD) на два PPE MT7981; пара принадлежит одному владельцу, публикуется только целиком. |
| Строгий отбор потока | Активация только для строгого conntrack-сеанса: клиентский TCP `sport 49061 -> dport 443` поверх 6in4 HE, с защитной меткой CT `0x36524436`. Произвольный трафик и «похожие» потоки пару не получают. |
| Bounded lease | `hold` даёт аренду пары до 60 секунд; аренда не наследуется через перезагрузку. `enable=1` только «взводит» gate и **не устанавливает пару**. |
| Безопасный gate | Firewall-gate по умолчанию блокирует; разрешение выдаётся только при действующей аренде и строгом сеансе. Allow-правила не доверяют одной лишь метке/lease; default-drop не зависит от lease. |
| Связка с flowtable | Пропатченный `nft_flow_offload` заявляет capability защиты (`nf_flowtable_protected_claim`) и не отдаёт в flowtable CT с метками `0x36524435`/`0x36524436`. Без claim допуск пары закрывается (fail-closed). |
| WED coexistence | WED wildcard `0x3ff` в forwarded WDMA-path принимается только после синхронной проверки идентичности станции (peer/BSS/queue/WDMA/событие). Обычные WED/flowtable-пользователи не должны ломать пару. |
| Fail-closed и очистка | При ошибке, смене политики/маршрута/TC, отключении STA или невозможности проверенного снятия записей пара снимается; при «грязном» снятии выставляется `quarantine`. Нет переиспользования неопределённых INVALID-остатков. |
| Наблюдаемость | `/sys/.../ppe6rd/{status,active_flows,enable,last_error,last_probe,ingress,shadow_fence}` и `/sys/kernel/debug/ppe0/ppe53`; диагностика причин отказа (`reason`, `detail`, `revoke_*`). |
| Целостность образа | 123 официальных модуля; ровно 5 замен `.ko` в overlay: `mac80211.ko`, `mt76.ko`, `mt76-connac-lib.ko`, `mt7915e.ko`, `nft_flow_offload.ko`. ABI: `vmlinux.symvers` = `stock.symvers` + ровно 7 экспортов (`mtk_ppe_wifi_sample`, `mtk_ppe_wifi_withdraw`, `mtk_ppe_wifi_barrier_enter`, `mtk_ppe_wifi_barrier_leave`, `nf_flowtable_protected_active`, `nf_flowtable_protected_claim`, `nf_flowtable_protected_release`). Остальные модули байт-в-байт соответствуют эталону. |
| Совместимость стека | Сохранены AX3CTL, `sing-box-extended`, DNS (`https-dns-proxy`), AmneziaWG/WARP-компоненты, пакетный baseline + `ax3ctl`, `sing-box-extended`; приватные профили, ключи и кэши в образ не встроены. `ax3ctl` и `sing-box` по умолчанию выключены. WED включён (`mt7915e wed_enable=1`). |

### 1.2 Не предоставляет

- **Готового production-контроллера.** Нет автоматического включения пары после `enable=1`, нет готового демона, который сам ставит и переиздаёт `hold` (см. §6).
- **Гарантий для проводного LAN-плеча.** Одновременное `arm` для LAN/DSA-пути (`MTK_6RD_WIRED=2`) проверено только офлайн/QEMU; на железе с контролируемым проводным клиентом не тестировалось.
- **Исправления FIN-tail.** При `Connection: close` теряется примерно последние 2 КБ ответа (см. §12).
- **Заметного выигрыша именно 6in4 на 100 Мбит/с.** Основной измеренный выигрыш относится к WED + IPv4 HW NAT, а не к 6in4; новых замеров пропускной способности 6in4 нет.
- **Восстановления приватных настроек после прошивки.** Образ не содержит профилей/ключей; их нужно восстанавливать из резервной копии вручную.
- **Счётчиков `tx_packets`/`rx_packets`.** Эти sysfs-файлы намеренно возвращают `unavailable`: MIB последовательный, общий и без привязки к поколению; нулевая дельта после другого читателя не является измеренным нулём.
- **Гарантии безопасности вне gate/PPE-механизма.** Это не secure boot, не runtime-аттестация и не замена штатному firewall. Целостность модулей проверяется на сборке/QA, а не аппаратным root-of-trust.
- **Автоматического rollback-раздела, телеметрии, удалённого обновления или управления питанием.**

---

## 2. Аппаратные и продуктовые предусловия

Обязательно проверить **до** любых операций записи во flash:

```sh
# 1. Плата и разметка. Должно быть ровно xiaomi,mi-router-ax3000t-ubootmod.
cat /tmp/sysinfo/board_name
cat /tmp/sysinfo/model
tr '\0' '\n' < /proc/device-tree/compatible

# 2. Ядро и продуктовая маркировка.
uname -a
cat /etc/ax3000t-build

# 3. WED и модули.
cat /sys/module/mt7915e/parameters/wed_enable     # ожидается Y
lsmod | grep -E 'nft_flow_offload|mt7915e|mt76'
cat /etc/modules.d/mt7915e                        # mt7915e wed_enable=1
```

Критерии:

- `board_name` — **только** `xiaomi,mi-router-ax3000t-ubootmod`. Стоковая разметка Xiaomi (`xiaomi,mi-router-ax3000t` и т.п.) не поддерживается; прошивка не для неё.
- В `/proc/device-tree/compatible` присутствует `xiaomi,mi-router-ax3000t-ubootmod`.
- В `/etc/ax3000t-build` нет `LAB ONLY`, `lab-only`, `gate blocked`; для продукта допустим только маркер `ppe-6in4-product`.
- Ядро и модули — из одного продуктового комплекта; не смешивать `.ko` от других сборок или более позднего kernel-релиза.
- Если `find /sys/devices/platform -maxdepth 2 -type d -name ppe6rd` ничего не находит — это не продуктовая сборка/не та плата; дальнейшая настройка бессмысленна.

Свободное место и память для образа (~37 МБ):

```sh
df -h /tmp
free -m
```

---

## 3. Резервная копия и проверка перед sysupgrade

### 3.1 Сохранить настройки и метаданные

```sh
DATE=$(date +%Y%m%d-%H%M%S)
sysupgrade -b "/tmp/ax3000t-settings-$DATE.tar.gz"
sysupgrade -l
cat /etc/ax3000t-build > "/tmp/ax3000t-build-$DATE.txt"
cat /proc/mtd > "/tmp/mtd-$DATE.txt" 2>/dev/null || true
sha256sum "/tmp/ax3000t-settings-$DATE.tar.gz"
```

Скопировать архив и метаданные на административный хост:

```sh
scp root@192.168.1.1:"/tmp/ax3000t-settings-$DATE.tar.gz" ./
scp root@192.168.1.1:"/tmp/ax3000t-build-$DATE.txt" ./
```

**Резервная копия содержит приватные данные** (ключи, профили, пароли, конфигурацию сети). Хранить её вне репозитория, не прикреплять к тикетам, не публиковать в открытых каналах.

### 3.2 Проверить сам образ на хосте

```sh
sha256sum -c SHA256SUMS
sha256sum ax3000t-ubootmod-25.12.6-ppe-6in4-product-squashfs-sysupgrade.itb
```

Если рядом лежит `release-manifest.json`/`CHECKLIST.md` — сверить SHA-256 образа и `controller_overlay.files` с ожидаемыми. Не прошивать образ с несовпадающей суммой.

### 3.3 Скопировать на роутер и выполнить `sysupgrade -T`

```sh
scp ax3000t-ubootmod-25.12.6-ppe-6in4-product-squashfs-sysupgrade.itb \
    root@192.168.1.1:/tmp/product.itb
```

На роутере:

```sh
sha256sum /tmp/product.itb
df -h /tmp
sysupgrade -T /tmp/product.itb
echo "test_rc=$?"
```

Ожидается код `0` и отсутствие `Image check failed`, `Unsupported board`, `Invalid image`. **`-T` ничего не пишет во flash.** При любом отказе проверки остановиться: не применять `-F`, не «обходить» проверку, не переименовывать образ.

Перед записью убедиться, что:

- есть проверенный путь восстановления для **ubootmod** (U-Boot recovery/initramfs известного хорошего релиза) и известный-good образ;
- питание стабильно, администрирование — по проводу, а не по нестабильному Wi-Fi;
- сохранена резервная копия и известен SHA-256 установленного сейчас образа/ядра.

### 3.4 Установка

```sh
# Обычное обновление product -> product с сохранением настроек:
sysupgrade /tmp/product.itb

# Первый переход с lab/другой сборки либо чистый стенд:
#   после backup и успешного sysupgrade -T:
sysupgrade -n /tmp/product.itb
```

`-n` означает «не сохранять конфигурацию»; это не `-F` и не отключает проверки. После `-n` приватные настройки восстанавливаются **выборочно** из резервной копии (см. §10).

После перезагрузки проверить:

```sh
cat /etc/ax3000t-build
uname -a
cat /sys/module/mt7915e/parameters/wed_enable
P=$(find /sys/devices/platform -maxdepth 2 -type d -name ppe6rd | head -n1)
echo "P=$P"
cat "$P/status" "$P/active_flows" "$P/enable" "$P/last_error" "$P/last_probe"
mount -t debugfs debugfs /sys/kernel/debug 2>/dev/null || true
cat /sys/kernel/debug/ppe0/ppe53
```

После чистой установки ожидается **default-off / fail-closed**: нет активной пары (`active_flows=0`), gate не взведён (`enable=0`), firewall-gate в режиме default drop. `status` может быть `off` или `blocked` в зависимости от стадии gate/interlock; `active` без явной аренды появиться не должен.

---

## 4. Состояние по умолчанию: default-off

Продукт не должен пересылать 6in4-пару «сам по себе» после загрузки:

- `enable=0` (allowed epoch не выставлен);
- `active_flows=0`;
- firewall-gate установлен в default drop;
- `hold` не выполнен → пары нет;
- после перезагрузки lease не восстанавливается, все эпохи/состояния сбрасываются;
- если контроллер не запущен, роутер продолжает работать как обычный OpenWrt-роутер, а 6in4-трафик идёт программным путём (если он настроен вне продукта) либо блокируется gate-политикой.

Проверка default-off:

```sh
P=$(find /sys/devices/platform -maxdepth 2 -type d -name ppe6rd | head -n1)
test "$(cat "$P/enable")" = 0
test "$(cat "$P/active_flows")" = 0
cat "$P/status"
cat "$P/last_error"
cat "$P/last_probe"
```

---

## 5. Конфигурация и активация

### 5.1 Ключевые файлы ядра (реальные интерфейсы)

Типичный путь sysfs (проверять обнаружением, если имя платформы отличается):

```sh
P=$(find /sys/devices/platform -maxdepth 2 -type d -name ppe6rd | head -n1)
# обычно: /sys/devices/platform/15100000.ethernet/ppe6rd
```

| Файл | Режим | Назначение |
|---|---|---|
| `enable` | rw, root/admin | Запись только `0` или `1` (допускается `\n`). Требует `CAP_NET_ADMIN` в `init_net`. `1` только взводит gate (`on`), **не устанавливает пару**; `0` снимает (`off`). Иное значение → `-EINVAL`, `last_error=-22`. |
| `status` | ro | `off`, `blocked`, `armed`, `preparing`, `active`, `quarantine`, `unavailable`. |
| `active_flows` | ro | `1` только если владелец опубликовал обе ноги пары и нет `quarantine`; иначе `0`. Это не счётчик пакетов. |
| `last_error` | ro | Числовой errno последней команды (`0` — успех). |
| `last_probe` | ro | `id=<n> errno=<n> reason=<...> detail=<...>` последнего завершённого probe/lease. |
| `ingress` | ro | Сводка shadow/ingress-классов (`blocked=...`, `class=...`); без адресов/MAC. |
| `shadow_fence` | wo | `begin` / `end` — software-fence управляемой транзакции fw4. Нужен контроллеру на время reload правил. |

Debugfs (нужен `mount -t debugfs debugfs /sys/kernel/debug`):

```sh
D=/sys/kernel/debug/ppe0/ppe53
ls -l "$D" /sys/kernel/debug/ppe0 /sys/kernel/debug/ppe1
```

- `/sys/kernel/debug/ppe0/ppe53` (`0600`): чтение — расширенный статус (`enabled`, `ready`, `interlock`, `busy`, `events`, `wifi_withdraw_events`, `wifi_report_match/miss`, `once_id`, `once_errno`, `reason`, `detail`, `revoke_*`, `bucket`, ...). Запись (5 байт для lease-команд): `once\n`, `hold\n`; (4 байта): `off\n`; (3 байта): `on\n`. Команды требуют `CAP_NET_ADMIN` в `init_net`.
- `/sys/kernel/debug/ppe0/entries`, `ppe1/entries`, `bind` — диагностика FOE; **содержат адреса/порты/MAC и вызывают MIB-чтения**, не использовать для постоянного мониторинга и не публиковать вывод.
- `/sys/kernel/debug/ppe1/online42`, `online43_tx`, `/sys/kernel/debug/ppe0/pair6rd` — пассивные/лабораторные наблюдатели. Не являются production-контроллером; `pair6rd` и `once` не дают длительной аренды.

### 5.2 Семантика `enable`, `hold`, `off`

1. `enable=1` → `status=armed`, `active_flows=0`. Пары ещё нет.
2. `hold\n` в `ppe0/ppe53`:
   - сначала ждёт до **1 секунды** появления строгого подходящего потока (клиентский TCP `49061 -> 443` поверх 6in4 HE, корректный CT с меткой `0x36524436`); без потока возвращает `-ESTALE` (`reason=probe_failed`, `detail=timeout` или др.);
   - при успехе публикует пару и удерживает её до **60 секунд**; **write-вызов блокируется на время аренды**, а при возврате/истечении/сигнале пара снимается;
   - требуется только один активный писатель `hold`: параллельный `hold` при живом владельце получает `-EBUSY` и может затереть диагностику `last_probe`;
   - после возврата `hold` контроллер обязан снова выдать `hold`, если сессия ещё нужна; между арендами возможен короткий разрыв.
3. `once\n` — короткий диагностический одноразовый probe (100 мс); не для постоянной эксплуатации.
4. `off\n` (или `enable=0`) — снятие владельца и аренды; gate снова закрыт. При невозможности проверить снятие записей выставляется `quarantine`, и новые публикации блокируются до восстановления/переинициализации PPE.

### 5.3 Ручная активация для приёмки/стенда (без production-контроллера)

> Это **не** штатный способ эксплуатации. Ручные команды допустимы только на изолированном стенде/при отладке. На рабочем роутере активацией должен управлять контроллер `ppe6rd`.

```sh
P=$(find /sys/devices/platform -maxdepth 2 -type d -name ppe6rd | head -n1)
D=/sys/kernel/debug/ppe0/ppe53
mount -t debugfs debugfs /sys/kernel/debug 2>/dev/null || true

# 0. Убедиться, что firewall-gate и защитные правила уже применены,
#    а тестовый строгий TCP-поток 49061->443 реально идёт через 6in4.
cat "$P/status" "$P/active_flows" "$P/last_probe"

# 1. Взвести gate. Пары после этого ещё нет.
printf '1\n' > "$P/enable"
cat "$P/status"          # ожидается armed
cat "$P/active_flows"    # ожидается 0

# 2. Запустить lease-writer в фоне/под supervisor.
#    Вызов блокируется до 60 с и снимает пару при возврате.
printf 'hold\n' > "$D" &
sleep 1
cat "$P/status" "$P/active_flows" "$P/last_probe"
```

Ожидаемо при наличии строгого потока: `status=active`, `active_flows=1`, `last_probe: id=... errno=0 reason=ok detail=none`. При отсутствии потока: `errno=-116`, `reason=probe_failed`, `detail=timeout`; пары нет.

Деактивация:

```sh
printf '0\n' > "$P/enable"
# Дождаться завершения hold-writer (или послать SIGTERM; -EINTR снимет аренду).
cat "$P/status" "$P/active_flows" "$P/last_error" "$P/last_probe"
# Ожидается: active_flows=0, status=off или blocked; пары нет.
```

Если sysfs недоступен, а снять аренду нужно немедленно, допустимо `printf 'off\n' > /sys/kernel/debug/ppe0/ppe53` с теми же правами; после этого всё равно проверить `status/active_flows` и закрыть gate.

---

## 6. Контроллер `ppe6rd`: состав и управление

**Состояние:** контроллер встроен в продуктовый образ; по умолчанию выключен (`ppe6rd.main.enabled='0'`), сервис создан в `/etc/rc.d/S97ppe6rd`.

| Файл | Назначение |
|---|---|
| `/etc/init.d/ppe6rd` | procd-сервис (`START=97`, `STOP=10`, respawn, reload trigger по UCI `ppe6rd`) |
| `/etc/config/ppe6rd` | UCI-конфигурация; default `enabled='0'`, пустые `source_ipv6`/`dest_ipv6` |
| `/usr/sbin/ppe6rd-controller` | основной fail-closed daemon/CLI (`check-config`, `run`, `status`, `cleanup`, `cleanup-if-dead`) |
| `/usr/lib/ppe6rd/lease-holder` | один writer `hold\n` в debugfs + watchdog на случай смерти daemon |
| `/usr/lib/ppe6rd/{parse-config.awk,ct-strict.awk,nft.ruleset.template}` | валидация конфига/CT и nft-шаблон (`table inet ppe6rd` + scoped accept в `fw4 forward`) |
| `/etc/sysctl.d/12-ppe6rd-conntrack.conf` | строгие CT-sysctl: `checksum=1`, `tcp_loose=0`, `be_liberal=0`, `ignore_invalid_rst=0` |

**Политика.** Ровно один owner и один явно заданный HE TCP-поток (ядро матчит `sport=49061`, `dport=443`, `2001:470::/32` и защищённую CT-метку `0x36524436`). Multi-flow/очереди ротации нет — не заявлять их. Контроллер открывает gate только перед bounded `hold` lease (максимум 60 с), закрывает при ошибке/потере flow/fw4 reload/сигнале; правила в `fw4 forward` добавляются только со своим comment и удаляются по handle; операции с `fw4 forward` и flowtable сериализуются через `/var/run/fw4.lock`.

**Настройка и включение (после прошивки продукта):**

```sh
# 1. Указать реальные адреса (пример синтаксиса, не приватные значения роутера)
uci set ppe6rd.main.source_ipv6='2001:470:...'   # адрес под 2001:470::/32
uci set ppe6rd.main.dest_ipv6='2001:db8::...'    # global unicast сервер
# опционально: uci set ppe6rd.main.client_mac='aa:bb:cc:dd:ee:ff'
uci set ppe6rd.main.enabled='1'
uci commit ppe6rd

# 2. Проверить, что sysctl строгий (иначе контроллер откажет fail-closed)
cat /proc/sys/net/netfilter/nf_conntrack_checksum          # 1
cat /proc/sys/net/netfilter/nf_conntrack_tcp_loose         # 0

# 3. Запустить/перезапустить и смотреть статус
/etc/init.d/ppe6rd restart
sleep 2
/usr/sbin/ppe6rd-controller status
logread -e ppe6rd | tail -30
cat /var/run/ppe6rd/status   # state, error, probe, lease, rules
```

**Выключение:** `uci set ppe6rd.main.enabled='0'; uci commit ppe6rd; /etc/init.d/ppe6rd restart` (штатный cleanup закроет gate, уберёт правила и lease). Аварийно: `/etc/init.d/ppe6rd stop` и `printf '0\n' > /sys/devices/platform/soc/15100000.ethernet/ppe6rd/enable`.

**Контракт/инварианты:** preflight требует продуктивную плату, WED, SIT/маршрут/neighbour/STA, загруженный `nft_flow_offload` с claim-меткой, flowtable с `sit_iface`, `ingress`, строгие sysctl и отсутствие stale-правил. Любая неопределённость → закрыть gate, удалить свои правила, снять lease. Не ослаблять CT (`INVALID`/loose/be_liberal), не открывать WAN, не использовать `once`/`pair6rd` как production-аренду. Не запускать одновременно с Momo/AX3CTL-конфликтующими контроллерами; AX3CTL/sing-box/WARP/DNS не затрагиваются, метка `0x10000` используется как требует движок.

---

## 7. Мониторинг

### 7.1 Быстрый статус

```sh
P=$(find /sys/devices/platform -maxdepth 2 -type d -name ppe6rd | head -n1)
D=/sys/kernel/debug/ppe0/ppe53

for f in enable status active_flows last_error last_probe; do
  printf '%-12s: ' "$f"
  cat "$P/$f"
done

# Расширенный статус ppe0/ppe53:
cat "$D"

# Shadow/ingress-классы без адресов:
cat "$P/ingress"
```

Интерпретация:

- `status=active` и `active_flows=1` — пара опубликована и не в quarantine.
- `status=armed` и `active_flows=0` — gate взведён, но пары нет: нет `hold`/строгого потока/идёт ожидание.
- `status=blocked` — допуск закрыт interlock/предусловиями; `status=quarantine` — снятие оказалось «грязным», новые публикации запрещены; `status=unavailable` — события/PPE ещё не готовы.
- `last_error=0` — последняя команда успешна; `last_probe` показывает `id`, `errno`, `reason`, `detail`.
- `busy=1` означает наличие владельца/карантина; `interlock=0` — gate открыт, `-95` — gate закрыт по умолчанию (default-closed); это штатное состояние до запуска контроллера.
- `once_id`/`once_errno` — последний probe; `revoke_tc_replace`, `revoke_tc_destroy`, `revoke_reset`, `revoke_policy` — причины отзыва; `wifi_withdraw_events`, `wifi_report_match/miss` — события WED/STA.
- `retired_alias_reads`, `bucket`, `neigh_filtered`, `neigh_revoke` — диагностика конфликтов/aliases/neighbour; полезны при `bucket_conflict`/`ownership_lost`.

### 7.2 PPE debugfs и счётчики

```sh
ls -l /sys/kernel/debug/ppe0 /sys/kernel/debug/ppe1
lsmod | grep -E 'nft_flow_offload|mt7915e|mt76'
cat /sys/module/mt7915e/parameters/wed_enable

# Счётчики интерфейсов (имена уточнить по ip link):
for i in wan sit0 wlan0 wlan1 lan1 lan2; do
  [ -d "/sys/class/net/$i/statistics" ] || continue
  printf '%s rx_pkts=%s tx_pkts=%s rx_err=%s tx_err=%s\n' "$i" \
    "$(cat /sys/class/net/$i/statistics/rx_packets)" \
    "$(cat /sys/class/net/$i/statistics/tx_packets)" \
    "$(cat /sys/class/net/$i/statistics/rx_errors)" \
    "$(cat /sys/class/net/$i/statistics/tx_errors)"
done

# Firewall/flowtable:
nft list table inet fw4 | grep -E 'gate|lease|counter|drop|accept' | head -80
nft list flowtables

# Conntrack: только наличие/метка, без публикации приватных адресов:
grep -E 'sport=49061|36524436' /proc/net/nf_conntrack 2>/dev/null | head -20
```

Ограничения:

- `/sys/.../tx_packets` и `rx_packets` возвращают `unavailable` — это нормально, не использовать в алертах.
- `/sys/kernel/debug/ppe*/entries` и `bind` — только ручная диагностика в окне обслуживания: вывод содержит адреса/MAC/порты и провоцирует MIB-чтения. Не собирать их автоматически и не прикладывать к публичным отчётам.
- `ppe0/ppe53` и `ppe6rd/status` — основной источник истины по владению/аренде; `active_flows` не является счётчиком байт/пакетов.

### 7.3 dmesg и события

```sh
dmesg | grep -Ei 'ppe|6rd|wed|flowtable|nf_flow|mtk' | tail -100
logread | tail -100
```

Искать: `PPE6RD sysfs registration failed`, `ppe53: lifecycle notifiers unavailable`, `WARNING:`, `BUG:`, `Oops:`, `Kernel panic`, ошибки WED/`wed_get`, сообщения отзыва/карантина. Отсутствие `ppe6rd` в sysfs или `registration failed` — признак неверной платы/ядра/модуля.

### 7.4 STA_REC / Wi-Fi

WED MCU присылает `WED_WO_STA_REC`:

- **BASIC** connect/disconnect/security-изменения и **malformed** вход приводят к отзыву аренды (`-ENOLINK` в `last_error`/`last_probe`, рост `wifi_withdraw_events`);
- рутинные BA/WTBL/KEY append-обновления станции здоровую аренду не убивают;
- `wifi_report_match`/`wifi_report_miss` в `ppe0/ppe53` показывают, насколько синхронная выборка станции совпадает с отчётами WED; рост `miss` — повод проверить WED/STA-путь;
- для проверки станции: `iw dev <wlan> station dump` (если установлен `iw`), `ubus call ...`/`iwinfo`; при отключении/переподключении STA или смене security ожидаемо теряется аренда, после чего контроллер должен переиздать `hold`.

---

## 8. Fail-closed, безопасность и инварианты

### 8.1 Обязательные инварианты

1. **Default blocked.** Gate по умолчанию дропает; разрешение возможно только при активной аренде и строгом сеансе. Drop-правила не должны доверять `@lease`/метке. При любом сомнении — дроп, не «серый» accept.
2. **Нет INVALID/loose состояний.** Не допускать публикацию пары для INVALID/untracked/нестрогого CT; не переиспользовать непроверенные INVALID-остатки; не ослаблять критерий `client TCP 49061 -> 443`; не использовать «широкий UDP» или произвольные порты.
3. **Один владелец, одна пара.** Пара TX/RX принадлежит одному владельцу; `enable=1` не создаёт пару; параллельные `hold` запрещены; старый владелец при смене политики/маршрута/TC отзывается до публикации нового.
4. **Метка и flowtable.** Защитные метки `0x36524435`/`0x36524436` не отдаются в flowtable; при наличии ingress-хуков допуск требует активного claim пропатченного `nft_flow_offload` и строгого CT с защитной меткой. Без claim — fail closed. WED wildcard `0x3ff` без подтверждённой идентичности станции не допускается.
5. **WAN не открывается.** Продукт не добавляет accept на WAN input; администрирование — только LAN; gate не должен открывать порты/протоколы «для проверки».
6. **Очистка.** `off`/`enable=0`, завершение lease-writer, снятие модуля/устройства должны снимать аренду; при неудачной проверке снятия — `quarantine`, без попыток «дозаписать» поверх чужой записи.
7. **Приватность.** В образе нет приватных профилей/ключей/кэшей; контроллер и мониторинг не печатают ключи, профили, адреса/MAC/conntrack в общие логи; резервные копии и `entries`/`bind` не публикуются; сырые `dmesg`/конфиги не выкладываются без санитизации.
8. **Доступ.** `ppe6rd/*` и `ppe0/ppe53` требуют `CAP_NET_ADMIN` в `init_net`; файлы root-only (`enable` rw, `status/active_flows/last_error/last_probe/ingress` ro, `ppe0/ppe53` 0600). Не монтировать/не публиковать debugfs на WAN, не давать эти файлы непривилегированным пользователям.
9. **Целостность.** Использовать только продуктовый образ с проверенными SHA-256; не подменять 5 custom `.ko`, не обновлять `nft_flow_offload`/Wi-Fi-модули из сторонних фидов поверх продукта; не менять `vmlinux.symvers`/ABI.

### 8.2 Поведение при отказах

- Нет строгого потока / истёк 60-секундный lease → пара снимается, `active_flows=0`; gate остаётся default drop.
- Ошибка проверки/пути/владельца/TC/станции → отзыв через `ppe53_cancel_locked`; при неполном снятии — `quarantine`.
- `fw4` reload/смена политики → отзыв по epoch (`revoke_policy`); fence не восстанавливает отозванную квитанцию; требуется повторный взвод контроллером.
- Перезагрузка → сброс gate/аренды; после старта снова default-off, пока контроллер не выполнит arm+hold.
- Падение/перезапуск контроллера → аренда не должна «залипнуть»: lease ограничен 60 с, `off`/reboot снимает; но до истечения возможна короткая работа старой пары в пределах lease.

---

## 9. Rollback и восстановление после перезагрузки

### 9.1 Немедленное отключение без перепрошивки

```sh
# Сначала остановить контроллер, если он запущен:
/etc/init.d/ppe6rd stop
P=$(find /sys/devices/platform -maxdepth 2 -type d -name ppe6rd | head -n1)
printf '0\n' > "$P/enable"
cat "$P/status" "$P/active_flows" "$P/last_error" "$P/last_probe"
```

Недостаточно один раз выключить `enable`: контроллер может снова взвести gate. Нужно остановить/отключить сервис (`/etc/init.d/ppe6rd stop`; для автозапуска — `uci set ppe6rd.main.enabled='0'`, `uci commit ppe6rd`), затем `enable=0` и проверить `active_flows=0`.

Крайний случай при зависшем gate/контроллере — перезагрузка: аренда не сохраняется, gate стартует default-off. Но если контроллер настроен на автозапуск, после старта он может снова включить gate; поэтому сначала отключить автозапуск сервиса или использовать failsafe/перепрошивку.

### 9.2 Rollback на известный-good образ

1. Сохранить текущие логи/состояние (без приватных данных в публичный канал): `cat /etc/ax3000t-build`, `cat $P/status`, `cat $P/last_probe`, `dmesg` в защищённый файл.
2. Остановить контроллер и снять аренду (§9.1).
3. Прошить известный-good образ (предыдущий продукт или штатный OpenWrt 25.12.6 ubootmod) с обязательным `sysupgrade -T` и без `-F`.
4. Если роутер не поднимается после записи: использовать проверенный U-Boot recovery/initramfs для ubootmod; не подавать `initramfs-recovery.itb` в `sysupgrade`; не использовать стоковую разметку Xiaomi.
5. После восстановления проверить `board_name`, маркер, SHA-256, отсутствие lab-строк, default-off состояние.

---

## 10. После прошивки: восстановление приватных настроек

1. Восстановить только нужные файлы из резервной копии (сеть, firewall, DNS, AX3CTL, `sing-box`, AWG/WARP, ключи), не таща лабораторные артефакты и тестовые резервации.
2. Проверить, что `ax3ctl`/`sing-box` остаются выключенными, пока не проверены защищённые маршруты.
3. Проверить DNS/https-dns-proxy, AWG, WARP/прокси-компоненты, отсутствие подмены `nft_flow_offload` и Wi-Fi-модулей.
4. Включить и проверить защищённые маршруты до подключения клиентов.
5. Проверить WED (`Y`), `nft_flow_offload`, `active_flows=0` до запуска контроллера.
6. Зафиксировать новый SHA-256 образа и `/etc/ax3000t-build` в журнале эксплуатации.

---

## 11. Troubleshooting

| Симптом / поле | Вероятная причина | Действие |
|---|---|---|
| `status=blocked` | Gate закрыт по умолчанию (boot default-closed interlock) / предусловия не готовы | Это штатное состояние до запуска контроллера и при его ошибке. Проверить `enable`, `interlock`, `ready`, `events` и `last_error`; запустить `ppe6rd` только после preflight/правил; вручную не открывать gate в обход контроллера. |
| `status=armed`, `active_flows=0` | `enable=1` только взводит gate; нет `hold`, нет строгого потока, идёт ожидание | Это штатное промежуточное состояние. Запустить один lease-writer `hold` (не параллельно), убедиться в наличии TCP `49061->443` с CT-меткой `0x36524436`. Проверить `last_probe`. |
| `last_error=-16` / `once_errno=-16` (`-EBUSY`) | Уже есть владелец/аренда, engine/TC/device lock busy, `policy_busy`, параллельный `hold` или `quarantine` | Не запускать второй `hold`; проверить `status`, `busy`, `revoke_*`. Дождаться окончания текущей аренды/отзыва или снять `off`; повторить после стабилизации. |
| `last_error=-116` / `once_errno=-116` (`-ESTALE`) | Нет строгого потока за 1 с (`probe_failed`/`timeout`), изменился маршрут/событие/epoch, устаревшая аренда | Проверить наличие строгого TCP `49061->443`, маршрут/SIT/neighbour/STA, `revoke_policy`; повторить `hold` после стабилизации. Не считать `-116` успехом. |
| `reason=ownership_lost` | Запись PPE больше не принадлежит ожидаемому владельцу: гонка, очистка другим писателем, TC/flowtable-конфликт, reset | Пара уже снята/не перезаписывается автоматически. Убрать конкурирующие изменения, проверить `status`/`revoke_*`, переиздать arm/hold после стабилизации; при quarantine — переинициализация/reboot. |
| `reason=bucket_conflict` (`detail=alias_or_sibling` и т.п.) | В том же 4-way bucket / 3T alias находится чужая запись FOE | Не удалять чужую запись и не форсировать публикацию. Это нормальный конфликт сосуществования; повторить позже/после истечения чужой записи или выбрать другой поток. |
| `last_error=-ENOLINK` / `reason=path_failed` / `lookup_*_failed` | Разорван путь: SIT/маршрут/neighbour, STA не авторизована/отключена, BASIC STA_REC или malformed STA_REC, WED `wed_get` | Восстановить WAN/SIT/маршрут/neighbour/STA; проверить `wifi_withdraw_events`, `wifi_report_match/miss`, `dmesg`; после подключения STA и появления трафика повторить аренду. |
| `status=quarantine` | Не удалось доказать корректное снятие записей PPE при отзыве | Fail-closed: публикации заблокированы. Не форсировать; проверить `dmesg`/`last_probe`, дождаться переинициализации PPE или перезагрузить роутер. |
| `status=unavailable` / нет `ppe6rd` | Не та плата/разметка, не то ядро, PPE/events не готовы, sysfs не зарегистрирован | Проверить `board_name`, `compatible`, `uname -a`, `dmesg` (`PPE6RD sysfs registration failed`), наличие обоих PPE. Не продолжать на неподдерживаемом образе. |
| `-95` / `EOPNOTSUPP` | Gate закрыт (default-closed interlock); контроллер ещё не открыл его или preflight не прошёл | Проверить `/etc/init.d/ppe6rd` и `status`; gate открывается контроллером после preflight; не путать с lab-образом (проверить маркер `/etc/ax3000t-build`). |
| `Connection: close`, потеря ~2 КБ в хвосте | До PPE5.30 — отзыв lease при уходе CT в FIN_WAIT/CLOSE | В PPE5.30 включён teardown drain 200 мс; проверить на прошитом ядре, SHA-256 полного тела. |
| LAN: одновременное `arm` не работает/не проверено | Проводной DSA lan2-путь (`MTK_6RD_WIRED=2`) не тестировался на железе из-за отсутствия контролируемого проводного клиента | Не включать LAN-плечо в production; использовать проверенный Wi-Fi/WED-путь. Офлайн/QEMU-проверки не заменяют аппаратную приёмку. |
| `active_flows=1`, но счётчики не растут | `active_flows` — флаг опубликованной аренды, не счётчик пакетов; трафик может идти не по этому потоку / поток истёк / MIB недоступен | Проверить `last_probe`, `status`, реальные счётчики интерфейсов/nft counters и `entries` вручную (с осторожностью к приватности). Не строить алерт на `active_flows` как на throughput. |

---

## 12. Производительность на 100 Мбит/с и границы применимости

- **Основной измеренный выигрыш — не 6in4.** В более раннем тесте WED + IPv4 HW NAT дали около **7,75% CPU против 21,75% CPU** в сравнительном режиме. Это единственный зафиксированный ориентир; он не является замером выигрыша именно 6in4 и не гарантирует такие же цифры на другом трафике/прошивке.
- **На канале 100 Мбит/с выигрыш от аппаратной 6in4-пары, вероятно, небольшой.** CPU на такой скорости обычно не является узким местом; основной практический эффект — запас CPU, совместимость с WED/flowtable и предсказуемость политики, а не кратное ускорение. Новых измерений пропускной способности 6in4 в этом продукте нет; не обещать «line-rate 6in4» или конкретный прирост.
- **Проверенная целостность Wi-Fi:** три одновременных keep-alive потока по **20 МиБ** каждый прошли полную проверку SHA-256 при native IPv6 и IPv4 HW NAT. Это подтверждает целостность и сосуществование, но не является бенчмарком скорости/задержки.
- **FIN-tail:** в PPE5.30 добавлен ограниченный teardown drain (200 мс) на переход CT в FIN_WAIT/CLOSE; host-тесты проходят, но аппаратная проверка `Connection: close` на роутере ещё не выполнена. Keep-alive-потоки ранее проходили полностью.
- **WED + IPv4 HW NAT** — основной источник экономии CPU; 6in4-пара использует WED wildcard `0x3ff` только после проверки станции и не должна ломать обычный WED/flowtable.
- **MTU/фрагментация, качество туннеля, провайдер и HE** остаются вне продукта; при проблемах с производительностью сначала измерять счётчики интерфейсов/CPU и проверять, идёт ли трафик по ожидаемому пути, а не менять gate/марки.

---

## 13. Обновление и удаление

### 13.1 Обновление продукта

1. Сохранить backup (`sysupgrade -b`), `sysupgrade -l`, текущий `/etc/ax3000t-build`, SHA-256 установленного образа.
2. Проверить новый образ: `sha256sum -c SHA256SUMS`, `sysupgrade -T` на плате; убедиться, что `board_name` и разметка ubootmod не изменились.
3. Просмотреть `release-manifest.json`/`CHECKLIST.md`: SHA образа, `controller_overlay.files`, 5 custom modules, 7 exports, baseline+2 packages, отсутствие lab-строк.
4. Остановить контроллер/снять аренду перед прошивкой (`enable=0`, `active_flows=0`).
5. Прошить: для product→product допустимо сохранение настроек; для перехода с lab/иной сборки — `-n` с последующим выборочным восстановлением. **Никогда не `-F`.**
6. После перезагрузки проверить маркер, WED, `nft_flow_offload`, default-off, затем запустить контроллер и проверить `status/active_flows/last_probe`, nft counters, Wi-Fi SHA-256 keep-alive.

### 13.2 Удаление / откат

- **Отключить функцию без перепрошивки:** остановить и отключить контроллер (`/etc/init.d/ppe6rd stop`), `printf '0\n' > $P/enable`, проверить `active_flows=0`; перезагрузка сбрасывает аренду, но ядро/модули остаются.
- **Полное удаление:** вернуть известный-good образ (предыдущий продукт или штатный OpenWrt 25.12.6 ubootmod) через `sysupgrade -T` + `sysupgrade` (без `-F`). Удалять `/lib/modules/...` вручную нельзя — это часть ядра/зависимостей; `firstboot` сбрасывает только конфигурацию и не является удалением продукта.
- **Если роутер не загрузился:** U-Boot recovery/initramfs ubootmod; не использовать образы для стоковой разметки Xiaomi.
- **Перед передачей/утилизацией:** очистить приватные резервные копии/ключи/профили, выполнить factory reset; помнить, что backup содержит секреты.

---

## 14. Известные ограничения и roadmap

### Ограничения

1. **Контроллер ограничен одним потоком/одним owner** (движок ppe53 не поддерживает multi-flow); lease ограничен 60 с и обновляется через короткий разрыв. Аппаратная приёмка контроллера на роутере ещё не выполнена.
2. **FIN-tail:** в PPE5.30 добавлен bounded teardown drain (200 мс) для `Connection: close`/FIN; host-тесты проходят, но аппаратная проверка на MT7981 ещё не выполнена после прошивки.
3. **LAN/DSA-плечо** одновременно с Wi-Fi не проверено на железе (нет контролируемого проводного клиента); только офлайн/QEMU.\n4. **Блокировка RTNL/device lock на время 60-секундного hold** (и WED `hw_lock`) — security-аудит B2; fw4 reload/маршруты могут ждать до завершения/отмены lease; контроллер сериализует fw4 и закрывает gate при reload, но kernel-level сокращение удержания — в roadmap.\n5. **Gate сохраняет armed-состояние после policy/reload до реакции контроллера (poll ~1 с)** — аудит B4; контроллер закрывает gate fail-closed, но kernel-level сброс — в roadmap.
6. **Нет счётчиков `tx_packets`/`rx_packets`** (намеренно `unavailable`); мониторинг ограничен статусом/арендой/`last_probe` и внешними счётчиками.
7. **Нет аппаратной аттестации/secure boot**; проверки целостности — на этапе сборки/QA и по SHA-256 поставки.
6. **Нет автоматического восстановления приватных настроек** после `sysupgrade -n`; только ручное из backup.
7. **Короткий разрыв между lease-циклами** при переиздании `hold` после возврата 60-секундного вызова; поведение должен учитывать контроллер (не запускать параллельный `hold`).
8. **QEMU/офлайн-тесты не доказывают** загрузку загрузчиком, NAND, радио, WED и PPE-кремний; аппаратная приёмка обязательна.

### Roadmap (не обещания сроков)

- Интегрировать production-контроллер (`arm/disarm/show`, lease-worker, fence fw4), убрать зависимость от lab-interlock и добавить его файлы в `controller_overlay`.
- Провести аппаратную проверку LAN/DSA-плеча с контролируемым проводным клиентом и зафиксировать ограничения.
- Исправить/подтвердить FIN-tail при `Connection: close` (целостность хвоста, а не только keep-alive).
- Добавить безопасные и документированные измерения производительности 6in4/WED на 100 Мбит/с и выше (с методикой и воспроизводимыми логами).
- Улучшить наблюдаемость без раскрытия приватности: безопасные счётчики/агрегаты вместо `unavailable` и сырых `entries`.
- Формализовать аппаратный acceptance-чек и автоматизировать проверку rollback/восстановления.

---

## 15. Приложение: минимальный чек-лист оператора

**Перед включением:**

- [ ] `board_name` = `xiaomi,mi-router-ax3000t-ubootmod`; не стоковая разметка.
- [ ] Продуктовый маркер `/etc/ax3000t-build`; lab-строк нет.
- [ ] `sysupgrade -b` сделан, архив вне репозитория; `SHA256SUMS` образа проверены.
- [ ] `sysupgrade -T` = 0; `-F` не использовался.
- [ ] Известный-good образ и путь U-Boot recovery готовы.
- [ ] WED `Y`; `nft_flow_offload` загружен; 5 custom `.ko` на месте.

**После включения:**

- [ ] `enable=0`, `active_flows=0` до запуска контроллера.
- [ ] `status` не `active` без аренды; `quarantine` отсутствует.
- [ ] Правила gate: default drop; allow только по lease; WAN input не открыт.
- [ ] Один lease-writer; `hold` переиздаётся; `last_probe errno=0 reason=ok`.
- [ ] `status=active`, `active_flows=1`; `last_error=0`.
- [ ] Wi-Fi/keep-alive 20 МиБ SHA-256 проходит; native IPv6 и IPv4 HW NAT работают.
- [ ] `Connection: close` проверен с учётом известной потери ~2 КБ; не заявлен исправленным.
- [ ] При отключении: `enable=0` → `active_flows=0`, gate закрыт; после reboot снова default-off.

**Запрещено:**

- `sysupgrade -F`; прошивка на стоковую разметку Xiaomi; запуск lab-образа как product.
- Параллельные `hold`; ручное удаление/подмена `.ko`; обновление `nft_flow_offload` поверх продукта.
- Открытие WAN/ослабление gate; снятие защитной метки; публикация ключей/профилей/сырых `entries`/backup.
- Заявление о поддержке LAN-плеча или исправлении FIN-tail без отдельной проверки.
