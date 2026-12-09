#!/usr/bin/env python3
"""Offline correctness, crash recovery and performance evidence for CTR."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import random
import select
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
PYTHON = sys.executable or (os.readlink('/proc/self/exe') if sys.platform == 'linux' else shutil.which('python3'))
sys.path.insert(0, str(ROOT))
import chunked_transfer_records as ctr
from chunked_transfer_records.cli import execute
sys.path.insert(0, str(ROOT / 'tests'))
from reference import BODY, GOLDEN, HEAD, TAIL, alternate, interpret, plain

SEED = 583021
COMMAND = ['python3', '-B', 'tools/verify_baseline.py']


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def status(code):
    return os.waitstatus_to_exitcode(code)


def add_log(logs, command, code, stdout, stderr, cwd=ROOT):
    entry = dict(command=command, cwd=str(cwd), exit_status=code,
                 stdout=stdout.decode('utf-8', 'replace'), stderr=stderr.decode('utf-8', 'replace'))
    logs.append(entry)
    if stdout:
        print(entry['stdout'], end='' if stdout.endswith(b'\n') else '\n', flush=True)
    if stderr:
        print(entry['stderr'], end='' if stderr.endswith(b'\n') else '\n', file=sys.stderr, flush=True)


def run(logs, command, cwd=ROOT, timeout=30):
    with subprocess.Popen(command, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          stdin=subprocess.DEVNULL, start_new_session=True) as proc:
        try:
            out, err = proc.communicate(timeout=timeout)
        except BaseException:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            out, err = proc.communicate(timeout=5)
            add_log(logs, command, proc.returncode, out, err, cwd)
            raise
        add_log(logs, command, proc.returncode, out, err, cwd)
        return proc.returncode, out, err


def command(mode, source, target=None):
    result = [PYTHON, '-B', '-m', 'chunked_transfer_records', mode, str(source)]
    if target is not None:
        result += ['-o', str(target)]
    return result


def recover(base, logs):
    raw = plain(HEAD, BODY, TAIL)
    require(interpret(GOLDEN) == [(HEAD, BODY, TAIL, 0, 79)], 'golden oracle')
    evidence = []
    for mode, data, expected in (('encode', raw, GOLDEN), ('decode', GOLDEN, raw)):
        root = base / mode
        root.mkdir()
        source, target = root / 'source', root / 'target'
        source.write_bytes(data)
        old = b'previous published contents\x00' + mode.encode()
        target.write_bytes(old)
        before = target.stat()
        ready_r, ready_w = os.pipe()
        release_r, release_w = os.pipe()
        env = dict(os.environ, CTR_TEST_BARRIER=f'{ready_w},{release_r}')
        cmd = command(mode, source, target)
        proc = None
        try:
            proc = subprocess.Popen(cmd, cwd=ROOT, env=env, pass_fds=(ready_w, release_r),
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    stdin=subprocess.DEVNULL)
            os.close(ready_w)
            ready_w = None
            os.close(release_r)
            release_r = None
            require(select.select([ready_r], [], [], 10)[0] and os.read(ready_r, 1) == b'R',
                    f'{mode}: missing fsync barrier')
            staged, = root.glob('.ctr-stage-*')
            require(staged.read_bytes() == expected, 'staged data at fsync barrier')
            code, _, err = run(logs, cmd, timeout=8)
            require(code != 0 and json.loads(err)['category'] == 'busy', 'same-target lock contention')
            proc.kill()
            out, err = proc.communicate(timeout=5)
            add_log(logs, cmd, proc.returncode, out, err)
            require(proc.returncode == -signal.SIGKILL, 'actual SIGKILL exit')
            require(target.read_bytes() == old and target.stat().st_ino == before.st_ino, 'old output changed')
            require(staged.exists(), 'expected abandoned stage')
            pid = proc.pid
        finally:
            for fd in (ready_r, ready_w, release_r, release_w):
                if fd is not None:
                    os.close(fd)
            if proc is not None and proc.poll() is None:
                proc.kill()
                out, err = proc.communicate(timeout=5)
                add_log(logs, cmd, proc.returncode, out, err)
        code, out, _ = run(logs, cmd)
        require(code == 0 and target.read_bytes() == expected, 'restart produced incorrect output')
        require(not list(root.glob('.ctr-stage-*')) and source.read_bytes() == data, 'restart cleanup/input integrity')
        require(json.loads(out)['ctp_sha256'] == digest(raw), 'restart summary')
        evidence.append(dict(mode=mode, killed_pid=pid, exit_status=-signal.SIGKILL,
                             previous_sha256=digest(old), recovered_sha256=digest(expected)))
    return evidence


def prepare_round(root):
    inputs = []
    for worker in range(2):
        directory = root / str(worker)
        directory.mkdir(parents=True)
        rng = random.Random(SEED + worker)
        for group in range(3):
            original = bytearray()
            canonical = bytearray()
            noncanonical = bytearray()
            body_bytes = 0
            for index in range(64):
                if group == 0:
                    length = (0, 1, 4095, 4096)[index % 4]
                    body = rng.randbytes(length)
                    head, tail = ((b'X-A', b'first'), (b'x-a', b''), (b'X-A', b' :last')), ()
                elif group == 1:
                    body = (bytes(range(256)) * 33)[index:index + 8193]
                    head, tail = (), ((b'X-End', b'ok'), (b'x-end', b''), (b'X-Other', b'  :'))
                else:
                    body = rng.randbytes(65537)
                    head, tail = (), ()
                raw = plain(head, body, tail)
                canonical.extend(raw)
                # Name case is the only difference between these two raw representations.
                original.extend(raw.replace(b'x-a:', b'X-A:', 1) if group == 0 else raw)
                noncanonical.extend(alternate(head, body, tail))
                body_bytes += len(body)
            prefix = directory / str(group)
            prefix.with_suffix('.input').write_bytes(original)
            prefix.with_suffix('.expected').write_bytes(canonical)
            prefix.with_suffix('.alternate').write_bytes(noncanonical)
            inputs.append(dict(worker=worker, group=group, records=64, body_bytes=body_bytes,
                               input_bytes=len(original), input_sha256=digest(original),
                               ctp_sha256=digest(canonical), alternate_sha256=digest(noncanonical),
                               alternate_bytes=len(noncanonical)))
    return inputs


def convert_worker(directory, gate, ready):
    import traceback

    out = err = None
    code = 1
    try:
        out = (directory / 'stdout').open('w')
        err = (directory / 'stderr').open('w')
        sys.stdout, sys.stderr = out, err
        require(Path(ctr.__file__).resolve().is_relative_to(ROOT), 'worker imported unrelated package')
        os.write(ready, b'R')
        require(os.read(gate, 1) == b'G', 'start gate closed')
        summaries = []
        for group in range(3):
            p = directory / str(group)
            encoded = execute('encode', str(p.with_suffix('.input')), str(p.with_suffix('.ctr')))
            decoded = execute('decode', str(p.with_suffix('.ctr')), str(p.with_suffix('.ctp')))
            summaries.append((encoded, decoded))
        finished = time.monotonic_ns()
        print(json.dumps(dict(pid=os.getpid(), finished_ns=finished, summaries=summaries)))
        code = 0
    except BaseException:
        traceback.print_exc(file=err)
    finally:
        for stream in (out, err):
            if stream is not None:
                stream.close()
        os._exit(code)


def measured_round(root, logs):
    gate_r, gate_w = os.pipe()
    ready_r, ready_w = os.pipe()
    live = {}
    outcomes = {}
    end_by = time.monotonic() + 90
    try:
        for worker in range(2):
            pid = os.fork()
            if pid == 0:
                os.close(gate_w)
                os.close(ready_r)
                convert_worker(root / str(worker), gate_r, ready_w)
            live[pid] = worker
        os.close(ready_w)
        ready_w = None
        os.close(gate_r)
        gate_r = None
        remaining = 2
        while remaining:
            wait = max(0, end_by - time.monotonic())
            require(select.select([ready_r], [], [], wait)[0], 'worker readiness deadline')
            ready = os.read(ready_r, remaining)
            require(ready and ready == b'R' * len(ready), 'worker failed before readiness')
            remaining -= len(ready)
        start = time.monotonic_ns()
        require(os.write(gate_w, b'GG') == 2, 'start gate write')
        while live:
            require(time.monotonic() < end_by, 'worker round deadline')
            for pid in list(live):
                reaped, code, usage = os.wait4(pid, os.WNOHANG)
                if reaped:
                    outcomes[pid] = (live.pop(pid), status(code), usage.ru_maxrss)
            if live:
                time.sleep(0.005)
    finally:
        for fd in (gate_r, gate_w, ready_r, ready_w):
            if fd is not None:
                os.close(fd)
        for pid in live:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        for pid, worker in live.items():
            _, code, usage = os.wait4(pid, 0)
            outcomes[pid] = (worker, status(code), usage.ru_maxrss)
        for pid, (worker, code, _) in outcomes.items():
            directory = root / str(worker)
            out, err = (directory / 'stdout'), (directory / 'stderr')
            add_log(logs, ['fork', 'convert_worker', str(pid), str(directory)], code,
                    out.read_bytes() if out.exists() else b'', err.read_bytes() if err.exists() else b'')
    require(set(worker for worker, _, _ in outcomes.values()) == {0, 1}, 'missing worker')
    unit_factor = {'linux': 1, 'darwin': 1024}.get(sys.platform)
    require(unit_factor is not None, 'unknown wait4 RSS unit')
    rows = []
    for pid, (worker, code, rss) in outcomes.items():
        require(code == 0 and rss > 0, f'worker {pid} failed or missing RSS')
        stats = json.loads((root / str(worker) / 'stdout').read_text())
        require(stats['pid'] == pid and stats['finished_ns'] > start, 'worker timestamp/PID evidence')
        rows.append(dict(worker=worker, pid=pid, rss_kib=rss / unit_factor, **{
            'finished_ns': stats['finished_ns'], 'summaries': stats['summaries']}))
    seconds = (max(row['finished_ns'] for row in rows) - start) / 1e9
    return dict(seconds=seconds, throughput=384 / seconds, gate_monotonic_ns=start, workers=rows)


def compare_round(root, result, inputs):
    for row in result['workers']:
        worker = row['worker']
        directory = root / str(worker)
        for group, (encoded, decoded) in enumerate(row['summaries']):
            p = directory / str(group)
            expected = p.with_suffix('.expected').read_bytes()
            fixture = next(item for item in inputs if item['worker'] == worker and item['group'] == group)
            stats = dict(records=64, body_bytes=fixture['body_bytes'], raw_bytes=len(expected),
                         ctp_sha256=fixture['ctp_sha256'])
            require(encoded == decoded == stats, 'workload summary mismatch')
            require(p.with_suffix('.ctp').read_bytes() == expected, 'published CTP mismatch')
            for suffix in ('.ctr', '.alternate'):
                records = interpret(p.with_suffix(suffix).read_bytes())
                require(len(records) == 64 and b''.join(plain(h, b, t) for h, b, t, _, _ in records) == expected,
                        'independent wire interpretation mismatch')
            alternative = p.with_suffix('.alternative-output')
            require(execute('decode', str(p.with_suffix('.alternate')), str(alternative)) == stats and
                    alternative.read_bytes() == expected, 'alternate layout production mismatch')


def read_limit(filename):
    path = Path('/sys/fs/cgroup') / filename
    try:
        return path.read_text().strip()
    except OSError:
        return 'unknown'


def environment():
    return dict(machine=platform.node() or 'unknown', architecture=platform.machine(),
                execution_platform=platform.platform(), host_platform=os.environ.get('CTR_HOST_PLATFORM', 'unknown'),
                python=platform.python_version(), interpreter=PYTHON,
                image=os.environ.get('CTR_IMAGE', 'unknown'), image_digest=os.environ.get('CTR_IMAGE_DIGEST', 'unknown'),
                resources={name: read_limit(name) for name in ('cpu.max', 'memory.max', 'pids.max')},
                network='no network operations or downloads', package_path=str(Path(ctr.__file__).resolve()))


def alarm(_signum, _frame):
    raise TimeoutError('baseline exceeded 600 seconds')


def verify(logs):
    require(Path(ctr.__file__).resolve().is_relative_to(ROOT), 'wrong module import path')
    require(PYTHON and sys.version_info >= (3, 11), 'Python 3.11 or newer required')
    checks = []
    with tempfile.TemporaryDirectory(prefix='ctr-baseline-') as temp:
        base = Path(temp)
        isolated = base / 'source'
        for name in ('chunked_transfer_records', 'tests', 'tools'):
            shutil.copytree(ROOT / name, isolated / name, ignore=shutil.ignore_patterns('__pycache__'))
        build = [PYTHON, '-B', '-m', 'compileall', 'chunked_transfer_records', 'tests', 'tools']
        require(run(logs, build, isolated)[0] == 0, 'compileall failed')
        tests = [PYTHON, '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-v']
        require(run(logs, tests, isolated, timeout=60)[0] == 0, 'isolated tests failed')
        require(run(logs, tests, ROOT, timeout=60)[0] == 0, 'workspace tests failed')
        checks.extend(dict(name=name, passed=True) for name in (
            'offline compile and full unit suite in isolated copy and workspace',
            'golden records, independent interpreter, incremental input and exact offsets',
            'malformed, truncated and oversized records, session reset and atomic late failure'))
        faults = base / 'crashes'
        faults.mkdir()
        recovery = recover(faults, logs)
        checks.append(dict(name='both synchronized CLI writers SIGKILLed, lock contention and exact recovery', passed=True))
        rounds = []
        inputs = None
        for number in range(4):
            current = base / f'round-{number}'
            generated = prepare_round(current)
            if inputs is None:
                inputs = generated
            require(generated == inputs, 'nonreproducible workload')
            result = measured_round(current, logs)
            result.update(round=number, warmup=number == 0)
            compare_round(current, result, inputs)
            rounds.append(result)
        checks.append(dict(name='two synchronized workers per round, independent canonical and alternate layout verification', passed=True))
    measured = rounds[1:]
    throughput = statistics.median(row['throughput'] for row in measured)
    peak_rss = max(worker['rss_kib'] for row in measured for worker in row['workers'])
    require(all(math.isfinite(value) and value > 0 for value in (throughput, peak_rss)), 'invalid measurements')
    return dict(kind='systems-baseline-v1', checks=checks, command=COMMAND,
                workload=dict(records=384, concurrency=2, warmup=1, repetitions=3, seed=SEED,
                              inputs=inputs, body_bytes=sum(item['body_bytes'] for item in inputs),
                              input_bytes=sum(item['input_bytes'] for item in inputs),
                              generator='Random(seed + worker).randbytes for short and large bodies; rotated repeated 00..ff for medium',
                              io_plan='file reads and writes <=16384 bytes; canonical chunks 4096; alternate chunks 7919'),
                measurements=[dict(name='throughput', value=throughput, unit='records/s'),
                              dict(name='peak_rss', value=peak_rss, unit='KiB')],
                rss_scope='wait4 ru_maxrss, maximum of six direct measured worker lifetimes; Linux KiB, Darwin bytes / 1024',
                rounds=rounds, recovery=recovery, environment=environment(), logs=logs)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--report-dir', type=Path)
    args = parser.parse_args()
    logs = []
    signal.signal(signal.SIGALRM, alarm)
    signal.alarm(600)
    try:
        report = verify(logs)
    finally:
        signal.alarm(0)
    report['invocation'] = [PYTHON, '-B', *sys.argv]
    report['exit_status'] = 0
    text = json.dumps(report, ensure_ascii=True, sort_keys=True, allow_nan=False)
    if args.report_dir:
        args.report_dir.mkdir(parents=True, exist_ok=True)
        (args.report_dir / 'report.json').write_text(text + '\n', encoding='utf-8')
        (args.report_dir / 'report.sha256').write_text(digest((text + '\n').encode()) + '  report.json\n')
    print(text, flush=True)


if __name__ == '__main__':
    main()
