#!/usr/bin/env python3
"""Offline regression for CTR archive acceptance and batched retrieval.

Measurement protocol: the baseline seed 583021, worker 0, large-body group
non-canonical CTR copy (64 records, 65,537 body bytes each, 4,219,584 wire
bytes).  Fixture preparation and first acceptance run outside the measurement
window.  After one warm-up round, three measured rounds each use a fresh Python
process and a fresh working directory, performing exactly one retrieval of
[63, 1, 2, 1].  Read accounting covers every byte returned by the archive read
seam (repeat reads counted), and each underlying read request is asserted to be
at most 16 KiB.  The reported read count is the maximum of the three rounds and
must not exceed 197,793 bytes.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PYTHON = sys.executable or (os.readlink('/proc/self/exe') if sys.platform == 'linux' else shutil.which('python3'))
sys.path.insert(0, str(ROOT))
import chunked_transfer_records as ctr
from chunked_transfer_records import Archive, Error
sys.path.insert(0, str(ROOT / 'tests'))
from reference import interpret, plain
sys.path.insert(0, str(ROOT / 'tools'))
import verify_baseline

SEED = 583021
WORKER = 0
GROUP = 2
REQUEST = [63, 1, 2, 1]
READ_BUDGET = 197793
RECORDS = 64
BODY_SIZE = 65537
WIRE_BYTES = 4219584
LAST_DIGEST_OFFSET = WIRE_BYTES - 32
ROUND_COUNT = 3


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def prepare_fixture(base):
    """Build the deterministic fixture; prep and first acceptance are untimed."""
    verify_baseline.prepare_round(base)
    source = base / str(WORKER) / f'{GROUP}.alternate'
    data = source.read_bytes()
    require(len(data) == WIRE_BYTES, f'fixture wire size {len(data)} != {WIRE_BYTES}')
    rows = interpret(data)
    require(len(rows) == RECORDS and all(len(row[1]) == BODY_SIZE for row in rows),
            'fixture record count or body size mismatch')
    reference_stream = b''.join(plain(h, b, t) for h, b, t, _, _ in
                                (rows[i] for i in REQUEST))
    # First acceptance happens here, outside every measured round.
    archive = Archive()
    archive.accept(str(source))
    return source, reference_stream, rows


def worker_measure(source):
    """Fresh-process entry point: accept once, perform the single retrieval."""
    archive = MeteredArchive()
    accepted = archive.accept(source)
    output = archive.retrieve(REQUEST)
    result = dict(
        accepted=accepted,
        read_bytes=archive.read_bytes,
        max_read=archive.last_read_limit,
        output_sha256=sha256_hex(output),
        output_len=len(output),
        cwd=os.getcwd(),
        pid=os.getpid(),
    )
    require(archive.last_read_limit <= ctr.IO_SIZE, 'single read exceeded 16 KiB')
    print(json.dumps(result, sort_keys=True))


class MeteredArchive(Archive):
    """Archive variant that hard-fails on any read request above 16 KiB."""

    def _read(self, fd, offset, size):
        if size > ctr.IO_SIZE:
            raise AssertionError(f'read of {size} bytes exceeds IO_SIZE')
        return super()._read(fd, offset, size)


def worker_reject(source, candidate):
    """Accept the good source, then verify the tampered candidate is rejected."""
    archive = Archive()
    archive.accept(source)
    tampered = bytearray(Path(candidate).read_bytes())
    tampered[-1] ^= 1
    Path(candidate).write_bytes(bytes(tampered))
    rejection = None
    try:
        archive.accept(candidate)
    except Error as exc:
        rejection = dict(category=exc.category, offset=exc.offset, detail=exc.detail)
    require(rejection is not None, 'tampered candidate was accepted')
    require(rejection == dict(category='checksum', offset=LAST_DIGEST_OFFSET,
                              detail=rejection['detail']),
            f'wrong rejection coordinates: {rejection}')
    require(archive.active, 'previously active version was lost')
    output = archive.retrieve(REQUEST)
    print(json.dumps(dict(rejection=rejection, output_sha256=sha256_hex(output),
                          read_bytes=archive.read_bytes), sort_keys=True))


def cgroup_limit(name):
    path = Path('/sys/fs/cgroup') / name
    try:
        return path.read_text().strip()
    except OSError:
        return 'unknown'


def run_worker(base, mode, source, extra=None, round_index=None):
    command = [PYTHON, '-I', str(Path(__file__).resolve()), f'--{mode}', str(source)]
    if extra is not None:
        command += [str(extra)]
    cwd = base / (f'measured-{round_index}' if round_index is not None else mode)
    cwd.mkdir(parents=True, exist_ok=True)
    completed = subprocess.run(command, cwd=cwd, stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               timeout=120, check=False)
    if completed.returncode != 0:
        raise AssertionError(f'worker {mode} failed: {completed.stderr.decode()}')
    return json.loads(completed.stdout.decode()), completed.stderr.decode()


def run_unit_suite(base):
    isolated = base / 'unit'
    shutil.copytree(ROOT / 'chunked_transfer_records', isolated / 'chunked_transfer_records',
                    ignore=shutil.ignore_patterns('__pycache__'))
    shutil.copytree(ROOT / 'tests', isolated / 'tests',
                    ignore=shutil.ignore_patterns('__pycache__'))
    command = [PYTHON, '-B', '-m', 'unittest', 'discover', '-s', 'tests']
    completed = subprocess.run(command, cwd=isolated, stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               timeout=180, check=False)
    if completed.returncode != 0:
        raise AssertionError('unit suite failed:\n' + completed.stderr.decode())
    return completed.stdout.decode() + completed.stderr.decode()


def verify(logs):
    checks = []
    with tempfile.TemporaryDirectory(prefix='ctr-archive-regression-') as temp:
        base = Path(temp)
        fixture_base = base / 'fixture'
        source, reference_stream, rows = prepare_fixture(fixture_base)
        checks.append('fixture: 64 records, 65,537 body bytes, 4,219,584 wire bytes; first acceptance outside window')

        # Independent expectation assembled by the cursor-based reference only.
        reference_digest = sha256_hex(reference_stream)
        independent_records = [plain(h, b, t) for h, b, t, _, _ in
                               (rows[i] for i in REQUEST)]
        require(b''.join(independent_records) == reference_stream, 'reference assembly mismatch')
        checks.append('reference CTP vector built independently from interpreted wire records')

        unit_log = run_unit_suite(base)
        logs.append(dict(name='unit-suite', output=unit_log))
        checks.append('full unit suite (codec and archive regressions) passes in an isolated copy')

        warm, warm_err = run_worker(base, 'measure', source)
        require(warm['output_sha256'] == reference_digest, 'warm-up output mismatch')
        checks.append('warm-up round in a fresh process matches the reference vector')

        rounds = []
        for number in range(1, ROUND_COUNT + 1):
            result, stderr = run_worker(base, 'measure', source, round_index=number)
            require(result['output_sha256'] == reference_digest,
                    f'measured round {number} output mismatch')
            require(result['read_bytes'] <= READ_BUDGET,
                    f'round {number} read {result["read_bytes"]} > {READ_BUDGET}')
            require(result['max_read'] <= ctr.IO_SIZE, 'read request above 16 KiB')
            rounds.append(result)
            logs.append(dict(name=f'measured-{number}', result=result, stderr=stderr))
        max_read = max(round['read_bytes'] for round in rounds)
        require(max_read == READ_BUDGET, f'expected exact budget {READ_BUDGET}, got {max_read}')
        checks.append(f'three measured rounds, fresh process and cwd each; max read bytes {max_read} <= {READ_BUDGET}')

        candidate = base / 'candidate.ctr'
        shutil.copyfile(source, candidate)
        reject_result, reject_err = run_worker(base, 'reject', source, candidate)
        require(reject_result['rejection'] == dict(category='checksum',
                                                   offset=LAST_DIGEST_OFFSET,
                                                   detail=reject_result['rejection']['detail']),
                'tamper rejection mismatch')
        require(reject_result['output_sha256'] == reference_digest,
                'old version failed the original request after rejection')
        logs.append(dict(name='reject', result=reject_result, stderr=reject_err))
        checks.append(f'last-digest bit flip reports checksum at {LAST_DIGEST_OFFSET}; prior version still serves')

    report = dict(
        kind='archive-regression-v1',
        seed=SEED, worker=WORKER, group=GROUP, request=REQUEST,
        fixture=dict(records=RECORDS, body_bytes=BODY_SIZE, wire_bytes=WIRE_BYTES,
                     reference_ctp_sha256=reference_digest),
        budget=dict(max_allowed_read_bytes=READ_BUDGET, max_observed_read_bytes=max_read,
                    single_read_cap=ctr.IO_SIZE, repetitions=ROUND_COUNT, warmup=1),
        rounds=rounds,
        resources=dict(cpu_max=cgroup_limit('cpu.max'), memory_max=cgroup_limit('memory.max'),
                       pids_max=cgroup_limit('pids.max'),
                       python=platform.python_version(), machine=platform.machine()),
        checks=checks, logs=logs,
    )
    return report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--measure', metavar='SOURCE')
    parser.add_argument('--reject', metavar='SOURCE')
    parser.add_argument('candidate', nargs='?')
    parser.add_argument('--report-dir', type=Path)
    args = parser.parse_args()
    if args.measure:
        worker_measure(args.measure)
        return
    if args.reject:
        require(args.candidate, '--reject needs a candidate path')
        worker_reject(args.reject, args.candidate)
        return
    logs = []
    report = verify(logs)
    report['invocation'] = [PYTHON, '-I', *sys.argv]
    report['exit_status'] = 0
    text = json.dumps(report, ensure_ascii=True, sort_keys=True, allow_nan=False)
    if args.report_dir:
        args.report_dir.mkdir(parents=True, exist_ok=True)
        (args.report_dir / 'archive-report.json').write_text(text + '\n', encoding='utf-8')
        (args.report_dir / 'archive-report.sha256').write_text(
            sha256_hex((text + '\n').encode()) + '  archive-report.json\n')
    print(text, flush=True)


if __name__ == '__main__':
    main()
