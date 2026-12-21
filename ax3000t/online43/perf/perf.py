"""Офлайн-анализ пассивных измерений AX3000T, Python 3.9+."""

import argparse
import re
from dataclasses import dataclass
from pathlib import Path
from statistics import median


@dataclass(frozen=True)
class Snapshot:
    boot: str
    cs: int  # uptime в сотых долях секунды
    cpu: tuple
    total: int
    available: int
    free: int
    net: tuple

    @property
    def used(self):
        return (self.total - self.available) / 1024


@dataclass(frozen=True)
class Interval:
    seconds: float
    ticks: int
    busy: float
    softirq: float
    iowait: float
    rx: float
    tx: float
    rx_pps: float
    tx_pps: float
    errors: int
    drops: int


@dataclass(frozen=True)
class Run(Interval):
    iface: str
    step: int
    samples: tuple
    windows: tuple
    used_mean: float
    used_delta: float


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def uint(token):
    require(re.fullmatch(r'[0-9]{1,20}', token), 'ожидалось целое без знака')
    n = int(token)
    require(n < 2**64, 'переполнение счётчика')
    return n


def parse_row(row, index):
    fields = row.split()
    require(len(fields) == 33 and fields[3] == 'cpu', 'неполный или искажённый снимок')
    require(uint(fields[0]) == index, 'пропуск или повтор снимка')
    boot, up = fields[1:3]
    require(re.fullmatch(r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}', boot), 'неверный boot ID')
    require(re.fullmatch(r'[0-9]{1,15}\.[0-9]{2}', up), 'неверный uptime')
    values = tuple(map(uint, fields[4:]))
    snap = Snapshot(boot, int(up.replace('.', '')), values[:10], *values[10:13], values[13:])
    require(snap.total > 0 and max(snap.free, snap.available) <= snap.total, 'неверные данные RAM')
    return snap


def delta(a, b, name):
    diff = tuple(y-x for x, y in zip(a, b))
    require(min(diff) >= 0, f'уменьшился счётчик {name}[{diff.index(min(diff))}]')
    return diff


def interval(a, b):
    require(a.boot == b.boot, 'сменился boot ID')
    require(a.total == b.total, 'изменился MemTotal')
    seconds = (b.cs - a.cs) / 100
    require(seconds > 0, 'uptime не растёт')
    c = delta(a.cpu, b.cpu, 'cpu')
    n = delta(a.net, b.net, 'net/dev')
    ticks = sum(c[:8])  # guest и guest_nice уже в user и nice
    require(ticks > 0, 'нулевая дельта CPU')
    for pos in (0, 8):
        require(bool(n[pos]) == bool(n[pos+1]), 'несогласованные байты и пакеты')
    return Interval(seconds, ticks, 100*(ticks-c[3]-c[4])/ticks, 100*c[6]/ticks,
                    100*c[4]/ticks, n[0]*8/seconds/1e6, n[8]*8/seconds/1e6,
                    n[1]/seconds, n[9]/seconds, n[2]+n[10], n[3]+n[11])


def analyze(text):
    lines = text.splitlines()
    require(lines and lines[-1] == 'END', 'нет завершения END')
    head = lines[0].split()
    require(len(head) == 4 and head[0] == 'PERF1', 'нет заголовка PERF1')
    iface = head[1]
    require(re.fullmatch(r'[a-zA-Z0-9._-]{1,15}', iface), 'неверный интерфейс')
    step, count = map(uint, head[2:])
    require(1 <= step <= 3600 and 1 <= count <= 3600, 'неверный шаг или число окон')
    require(len(lines) == count + 3, 'неверное число снимков')
    samples, windows = [], []
    area = 0.0
    for i, row in enumerate(lines[1:-1]):
        try:
            snap = parse_row(row, i)
            if samples:
                prev = samples[-1]
                win = interval(prev, snap)
                require(abs(snap.cs - prev.cs - 100*step) <= 10*step, 'отклонение шага более 10%')
                windows.append(win)
                area += (prev.used + snap.used) * win.seconds / 2
            samples.append(snap)
        except ValueError as exc:
            raise ValueError(f'снимок {i}: {exc}') from exc
    full = interval(samples[0], samples[-1])
    return Run(**vars(full), iface=iface, step=step, samples=tuple(samples), windows=tuple(windows),
               used_mean=area/full.seconds, used_delta=samples[-1].used-samples[0].used)


def check_load(a, b, direction, label):
    reverse = 'tx' if direction == 'rx' else 'rx'
    for key, tolerance, floor in [(direction, 0, 3), (reverse, .10, .5),
                                  (direction+'_pps', .10, 0), (reverse+'_pps', .10, 50)]:
        x, y = getattr(a, key), getattr(b, key)
        if key == direction:
            require(95 <= x <= 105 and 95 <= y <= 105,
                    f'{label}: {key} вне 95–105 Мбит/с ({x:.3f}, {y:.3f})')
        require(abs(x-y) <= max(floor, tolerance*min(x, y)),
                f'{label}: несопоставимый {key} ({x:.3f}, {y:.3f})')
    rates = [w.ticks/w.seconds for w in (a, b)]
    require(max(rates) <= 1.05*min(rates), f'{label}: несопоставимые такты CPU/с')
    require(not (a.errors or b.errors or a.drops or b.drops), f'{label}: ошибки или сбросы пакетов')


def describe(run):
    first, last = run.samples[0], run.samples[-1]
    return '\n'.join([
        f'{run.iface}, boot ID {first.boot}, uptime {first.cs/100:.2f}–{last.cs/100:.2f} с, '
        f'{len(run.windows)} окон, {run.seconds:.2f} с',
        f'RX/TX {run.rx:.3f}/{run.tx:.3f} Мбит/с, {run.rx_pps:.1f}/{run.tx_pps:.1f} пак/с; '
        f'ошибки {run.errors}, отброшено {run.drops}',
        f'CPU {run.busy:.2f}% (медиана окон {median(w.busy for w in run.windows):.2f}%), '
        f'в т.ч. softirq {run.softirq:.2f}%; отдельно iowait {run.iowait:.2f}%',
        f'RAM занято в среднем {run.used_mean:.2f} МиБ из {first.total/1024:.2f}; '
        f'{first.used:.2f} → {last.used:.2f} ({run.used_delta:+.2f} МиБ); '
        f'мин. MemAvailable {min(s.available for s in run.samples)/1024:.2f} МиБ, '
        f'MemFree в конце {last.free/1024:.2f} МиБ',
    ])


def compare(a, b, direction):
    require(direction in ('rx', 'tx'), 'выберите rx или tx')
    require(a.iface == b.iface, 'разные интерфейсы')
    require(a.step == b.step and len(a.windows) == len(b.windows), 'разная сетка окон')
    require(len(a.windows) >= 3 and a.step*len(a.windows) >= 30, 'нужно ≥3 окон и ≥30 с по плану')
    if a.samples[0].boot == b.samples[0].boot:
        require(a.samples[-1].cs <= b.samples[0].cs or b.samples[-1].cs <= a.samples[0].cs,
                'повтор или пересечение записей одной загрузки')
    for i, (x, y) in enumerate(zip(a.windows, b.windows), 1):
        check_load(x, y, direction, f'окно {i}')
    check_load(a, b, direction, 'весь замер')
    return '\n'.join([
        f'Сопоставимая нагрузка по {direction.upper()} (цель 100 Мбит/с)',
        'PPE4.2 Online: ' + describe(a), 'PPE4.3 Online: ' + describe(b),
        f'Δ 4.3 − 4.2: CPU {b.busy-a.busy:+.2f} п.п., softirq {b.softirq-a.softirq:+.2f} п.п., '
        f'RAM {b.used_mean-a.used_mean:+.2f} МиБ (средняя занятая).',
        'Минус — снижение расхода. Одна пара не доказывает аппаратное ускорение.',
    ])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    show = commands.add_parser('show', help='одна запись, без допуска по нагрузке')
    show.add_argument('file', type=Path)
    pair = commands.add_parser('compare', help='сравнить 4.3 с 4.2 при 100 Мбит/с')
    pair.add_argument('ppe42', type=Path)
    pair.add_argument('ppe43', type=Path)
    pair.add_argument('--direction', choices=['rx', 'tx'], required=True)
    args = parser.parse_args()

    def load(path):
        try:
            return analyze(path.read_text(encoding='ascii'))
        except (OSError, ValueError) as exc:
            raise ValueError(f'{path}: {exc}') from exc

    try:
        if args.command == 'show':
            run = load(args.file)
            print('Одна запись без проверки нагрузки.\n' + describe(run))
            print('Окно  сек    RX Мбит/с  TX Мбит/с   CPU %  softirq %  RAM в конце, МиБ')
            for i, w in enumerate(run.windows, 1):
                print(f'{i:4} {w.seconds:6.2f} {w.rx:10.3f} {w.tx:10.3f} {w.busy:7.2f} '
                      f'{w.softirq:10.2f} {run.samples[i].used:16.2f}')
        else:
            print(compare(load(args.ppe42), load(args.ppe43), args.direction))
    except ValueError as exc:
        parser.exit(2, f'Отклонено: {exc}\n')


if __name__ == '__main__':
    main()
