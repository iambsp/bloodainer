#!/usr/bin/env python3
"""Bounded local measurements for a Bloodainer binary built from reviewed source."""

import argparse
import http.client
import json
import math
from pathlib import Path
import re
import socket
import statistics
import subprocess
import tempfile
import time


class UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=2)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


def command(*args):
    return subprocess.check_output(args, timeout=10, text=True).strip()


def api_baseline(binary, directory):
    path = str(Path(directory) / "api.sock")
    with subprocess.Popen(
        [binary, "docker-api", path], stdout=subprocess.DEVNULL
    ) as daemon:
        try:
            deadline = time.monotonic() + 3
            while not Path(path).exists():
                if daemon.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("Docker API socket did not become ready")
                time.sleep(0.01)
            time.sleep(1)
            idle_rss = int(command("/bin/ps", "-o", "rss=", "-p", str(daemon.pid)))
            samples = []
            for _ in range(101):
                connection = UnixHTTP(path)
                try:
                    start = time.perf_counter_ns()
                    connection.request("GET", "/_ping")
                    response = connection.getresponse()
                    if response.status != 200 or response.read(32) != b"OK":
                        raise RuntimeError("Unexpected Docker API ping response")
                    samples.append((time.perf_counter_ns() - start) / 1000)
                finally:
                    connection.close()
            samples = sorted(samples[1:])
            return {
                "idle_rss_kib_after_1s": idle_rss,
                "ping_samples_us": samples,
                "ping_p50_us": statistics.median(samples),
                "ping_p99_us": samples[math.ceil(0.99 * len(samples)) - 1],
            }
        finally:
            if daemon.poll() is None:
                daemon.terminate()
                try:
                    daemon.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    daemon.kill()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=lambda p: str(Path(p).resolve(strict=True)))
    args = parser.parse_args()
    host = {
        "model": command("/usr/sbin/sysctl", "-n", "hw.model"),
        "cpu": command("/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string"),
        "memory_bytes": int(command("/usr/sbin/sysctl", "-n", "hw.memsize")),
        "os": command("/usr/bin/sw_vers", "-productVersion"),
        "os_build": command("/usr/bin/sw_vers", "-buildVersion"),
        "battery": command("/usr/bin/pmset", "-g", "batt").splitlines()[0],
        "load_average": command("/usr/sbin/sysctl", "-n", "vm.loadavg"),
    }
    reclaim = []
    for _ in range(5):
        output = command(args.binary, "reclaim-bench", "64")
        times = [int(value) for value in re.findall(r": (\d+) us", output)]
        if len(times) != 2 or min(times) == 0:
            raise RuntimeError(f"Invalid timing output: {output!r}")
        reclaim.append(dict(zip(("per_page_madv_free_us", "map_fixed_us"), times)))
    with tempfile.TemporaryDirectory(prefix="ba-bench-", dir="/tmp") as directory:
        api = api_baseline(args.binary, directory)
    print(json.dumps({"host": host, "reclaim_64_mib": reclaim, "docker_api": api}, indent=2))


if __name__ == "__main__":
    main()
