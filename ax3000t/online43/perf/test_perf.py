import subprocess
import unittest
from pathlib import Path

import perf

HERE = Path(__file__).resolve().parent
BOOT = 'aaaa0000-1111-4222-8333-123456789abc'
OTHER = 'bbbb0000-2222-4333-8444-123456789abc'


def sample(boot=BOOT, user=200, rx=125_000_000, tx=1_250_000, packets=100_000):
    rows = ['PERF1 wan 10 3']
    for i in range(4):
        cpu = [user, 20, 50, 1530-user, 200, 50, 150, 0, 100, 10]
        net = [rx, packets, 0, 0, 0, 0, 0, 0, tx, 5000, 0, 0, 0, 0, 0, 0]
        row = [i, boot, f'{100+i*10}.00', 'cpu', *[1000+i*x for x in cpu],
               262144, 131072-i*1024, 40000, *[2**54+i*x for x in net]]
        rows.append(' '.join(map(str, row)))
    return '\n'.join(rows + ['END', ''])


class TestPerf(unittest.TestCase):
    def test_wire_format(self):
        self.assertEqual(len(sample().splitlines()[1].split()), 33)
        self.assertEqual(len(sample().splitlines()), 6)

    def test_stats(self):
        run = perf.analyze(sample())
        self.assertEqual(run.busy, 23.5)
        self.assertEqual(run.softirq, 7.5)
        self.assertEqual(run.iowait, 10)
        self.assertEqual(run.used_mean, 129.5)
        self.assertEqual(run.used_delta, 3)
        self.assertEqual(run.rx, 100)
        self.assertEqual(run.tx, 1)
        self.assertEqual(run.rx_pps, 10000)

    def test_step_tolerance(self):
        start, end = sample().splitlines()[1:3]
        start = start.replace('100.00', '0.00')
        for step, elapsed, valid in [(1, '1.10', True), (1, '1.11', False),
                                     (9, '9.90', True), (9, '9.91', False)]:
            with self.subTest(step=step, elapsed=elapsed):
                text = '\n'.join([f'PERF1 wan {step} 1', start, end.replace('110.00', elapsed), 'END'])
                if valid:
                    self.assertEqual(perf.analyze(text).seconds, float(elapsed))
                else:
                    with self.assertRaisesRegex(ValueError, 'отклонение шага'):
                        perf.analyze(text)

    def test_bad_rows(self):
        rows = sample().splitlines()
        for field, value in [(0, '2'), (1, OTHER), (1, '-'), (2, '100.00'), (2, '130.00'),
                             (3, 'cpu0'), (4, '-1'), (6, '0'), (10, '0'), (13, '0'),
                             (14, '262145'), (15, '300000'), (16, 'NaN'), (17, '1'),
                             (18, '1'), (25, '1'), (32, '1'), (32, str(2**64))]:
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                tokens = rows[2].split()
                tokens[field] = value
                perf.analyze('\n'.join(rows[:2] + [' '.join(tokens)] + rows[3:]))

    def test_incomplete(self):
        rows = sample().splitlines()
        for text in ['', 'END', '\n'.join(rows[:-1]), '\n'.join(rows[:2]+rows[3:]),
                     sample().replace(' cpu ', ' '), sample().replace(' 40000 ', ' '),
                     sample().replace(' 40000 ', ' 40000 0 '), sample()+'noise']:
            with self.subTest(text=text[:20]), self.assertRaises(ValueError):
                perf.analyze(text)

    def test_compare(self):
        a, b = perf.analyze(sample()), perf.analyze(sample(OTHER, user=160))
        result = perf.compare(a, b, 'rx')
        self.assertIn('CPU -2.00 п.п.', result)
        self.assertIn('softirq +0.00 п.п.', result)
        self.assertIn('RAM +0.00 МиБ', result)
        self.assertIn('CPU +2.00 п.п.', perf.compare(b, a, 'rx'))

    def test_tx(self):
        a = perf.analyze(sample(rx=1_250_000, tx=125_000_000))
        b = perf.analyze(sample(OTHER, rx=1_250_000, tx=125_000_000))
        self.assertIn('TX', perf.compare(a, b, 'tx'))
        with self.assertRaises(ValueError):
            perf.compare(a, b, 'rx')

    def test_unmatched(self):
        a = perf.analyze(sample())
        # Просадка и всплеск взаимно компенсируются в среднем.
        spike = sample(OTHER).replace(str(2**54+125_000_000), str(2**54+155_000_000))
        for tag, text in [('повтор', sample()), ('интерфейс', sample(OTHER).replace('wan', 'lan')),
                          ('недогрузка', sample(OTHER, rx=100_000_000)), ('окно', spike),
                          ('pps', sample(OTHER, packets=50000)), ('обратный', sample(OTHER, tx=44_000_000)),
                          ('разница', sample(OTHER, rx=130_000_000))]:
            b = perf.analyze(text)
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                perf.compare(a, b, 'rx')

    def test_noncomparable_even_if_rates_equal(self):
        for rate in (0, 90_000_000, 135_000_000):
            args = dict(rx=rate, packets=100_000 if rate else 0)
            with self.subTest(rate=rate), self.assertRaisesRegex(ValueError, '95–105'):
                perf.compare(perf.analyze(sample(**args)), perf.analyze(sample(OTHER, **args)), 'rx')

    def test_counter_guards(self):
        a = perf.analyze(sample())
        for field in [19, 20, 27, 28, 7]:
            rows = sample(OTHER).splitlines()
            row = rows[-2].split()
            row[field] = str(int(row[field]) + 500)
            rows[-2] = ' '.join(row)
            b = perf.analyze('\n'.join(rows))
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'ошибки|CPU/с'):
                perf.compare(a, b, 'rx')

    def test_cli_rejects_truncation(self):
        result = subprocess.run(['python3', '-B', str(HERE/'perf.py'), 'show', '/dev/stdin'],
                                input=sample()[:-5], text=True, capture_output=True)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, '')
        self.assertIn('Отклонено', result.stderr)

    def test_host_proc(self):
        cmd = ['sh', str(HERE/'collect.sh')]
        capture = subprocess.check_output(cmd+['lo', '1', '1'], text=True)
        run = perf.analyze(capture)
        self.assertEqual(run.iface, 'lo')
        self.assertTrue(0 <= run.softirq <= run.busy <= 100)
        self.assertGreater(run.samples[0].total, 0)
        for args in [['lo', '0'], ['lo', '1', '-1'], ['lo:'], ['no_such_dev_42']]:
            proc = subprocess.run(cmd+args, text=True, capture_output=True)
            self.assertNotEqual(proc.returncode, 0)
            self.assertNotIn('END', proc.stdout)
