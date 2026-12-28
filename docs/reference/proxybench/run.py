"""Run local synthetic VLESS streams in a fresh loopback-only namespace."""
import csv
import os
import select
import socket
import subprocess
import sys
from pathlib import Path

assert socket.if_nameindex() == [(1, 'lo')]
bin_dir = Path(sys.argv[1])
cpu = sorted(os.sched_getaffinity(0))
assert len(cpu) >= 5
clock = os.sysconf('SC_CLK_TCK')
out = csv.writer(sys.stdout, lineterminator='\n')
out.writerow('round core users init_ms idle_rss_mib idle_heap_mib held_rss_mib held_heap_mib load_rss_mib gbps cpu_cores cpu_sec_per_gib'.split())


def spawn(name, args, cpus, **kwargs):
    return subprocess.Popen(
        ['taskset', '-c', ','.join(map(str, cpus)), bin_dir / name, *args],
        env={**os.environ, 'GOMAXPROCS': str(len(cpus))}, stdin=subprocess.PIPE, **kwargs)


def line(stream):
    if not select.select([stream], [], [], 15)[0]:
        raise TimeoutError('worker stalled')
    fields = stream.readline().split()
    if not fields:
        raise RuntimeError('worker exited')
    return fields


def send(p, msg):
    p.stdin.write(msg + b'\n')
    p.stdin.flush()


def measure(core, n, trial):
    # The server writes readiness to inherited fd 3.
    rd, wr = os.pipe()
    if rd == 3:
        rd = os.dup(rd)
    os.dup2(wr, 3)
    p = spawn(core, [str(n), bin_dir], cpu[:2], pass_fds=(3,), stdout=subprocess.DEVNULL)
    os.close(3)
    if wr != 3:
        os.close(wr)
    child = None
    proc = Path('/proc') / str(p.pid)

    def rss():
        return round(int((proc / 'status').read_text().split('VmRSS:')[1].split()[0])/1024, 2)

    def ticks():
        return sum(map(int, (proc / 'stat').read_text().split()[13:15]))

    try:
        with os.fdopen(rd, 'rb') as pipe:
            micros, heap = map(int, line(pipe))
            row = [trial, core, n, micros/1000, rss(), round(heap/2**20, 2)]
            if n > 1:
                child = spawn('load', [], cpu[2:5], stdout=subprocess.PIPE)
                assert line(child.stdout) == [b'held']
                send(p, b'gc')
                _, heap = map(int, line(pipe))
                row += [rss(), round(heap/2**20, 2)]
                send(child, b'start')
                assert line(child.stdout) == [b'warm']
                first = ticks()
                send(child, b'measure')
                count, seconds = map(float, line(child.stdout))
                consumed = (ticks()-first)/clock
                row += [rss(), round(count*8/seconds/1e9, 3),
                        round(consumed/seconds, 3), round(consumed*2**30/count, 4)]
                assert child.wait(timeout=8) == 0
            else:
                row += ['']*6
            send(p, b'stop')
            assert p.wait(timeout=10) == 0
            out.writerow(row)
            sys.stdout.flush()
    finally:
        for child_proc in [child, p]:
            if child_proc and child_proc.poll() is None:
                child_proc.kill()
                child_proc.wait()


for trial in range(1, 6):
    for core in (['singbox', 'xray'] if trial%2 else ['xray', 'singbox']):
        measure(core, 1, trial)
        measure(core, 10000, trial)
