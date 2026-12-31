#!/usr/bin/env python3
"""Check direct streams on simulated networks that reorder or lose packets.

Every run has its own Linux network namespace, so this needs `unshare`, `ip`, and
`tc` with netem, but no root access where user namespaces are allowed. Failures
that it must find:

- jitter without loss makes a stream slower than half of its normal speed
- recovery from real loss stops, with or without jitter
- data that crosses such a network is incomplete, changed, or never ends
"""

import argparse
import hashlib
import json
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import random
import re
import statistics
import subprocess
import sys
import tempfile
import time

DELAY = "delay 38ms"
QUEUE = "limit 100000"
# Name, netem settings for each direction, and the lowest speed: a share of the
# speed without jitter, or Mbit/s. Loss makes single runs vary a lot.
SPEED_CASES = [
    ("no jitter", f"{DELAY} {QUEUE}", None, 40.0),
    ("0.3 ms jitter", f"{DELAY} 0.3ms {QUEUE}", 0.5, None),
    ("3 ms jitter", f"{DELAY} 3ms {QUEUE}", 0.5, None),
    ("2% reordered", f"{DELAY} {QUEUE} reorder 2%", 0.25, None),
    ("1% loss", f"{DELAY} {QUEUE} loss 1%", None, 8.0),
    ("1% loss, 0.3 ms jitter", f"{DELAY} 0.3ms {QUEUE} loss 1%", None, 5.0),
]
COPY_NETWORK = f"{DELAY} 3ms {QUEUE} loss 1%"
COPY_BYTES = 8 << 20


def set_up_network(netem):
    for command in (
        "ip link set lo up",
        # Tailcat needs a default route and an address that is not loopback.
        "ip link add d0 type dummy",
        "ip addr add 10.9.0.1/24 dev d0",
        "ip link set d0 up",
        "ip route add default via 10.9.0.2",
        f"tc qdisc add dev lo root netem {netem}",
    ):
        subprocess.run(command.split(), check=True)


def wait_for_address(log):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        match = re.search(rb"tc[A-Za-z0-9_-]{60,}", log.read_bytes())
        if match:
            return match.group().decode()
        time.sleep(0.05)
    sys.exit(f"no server address: {log.read_text(errors='replace')}")


def run_inside(args):
    """Run one case in the namespace and print its result as JSON."""
    set_up_network(args.netem)
    with tempfile.TemporaryDirectory() as home:
        log, copy = Path(home, "log"), Path(home, "copy")
        environment = os.environ | {"HOME": home, "TS_DEBUG_TAILCAT_LOCAL_DERP": "1"}
        environment.pop("TS_DEBUG_ALWAYS_USE_DERP", None)
        services = ["serve", "--key=new", "perf"] if args.inside == "speed" else []
        with log.open("wb") as errors, copy.open("wb") as output:
            server = subprocess.Popen(
                [args.binary, *services],
                stdin=subprocess.DEVNULL,
                stdout=output,
                stderr=errors,
                env=environment,
            )
        try:
            address = wait_for_address(log)
            if args.inside == "speed":
                client = subprocess.run(
                    [args.binary, "--key=new", "--json", "perf",
                     f"--time={args.seconds}s", "--interval=0", address],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    env=environment,
                    timeout=args.seconds + 60,
                )
                if b"timed out draining" in client.stderr:
                    print(0.0)  # Too slow to deliver what perf had queued.
                    return
                if client.returncode:
                    sys.exit(client.stderr.decode(errors="replace"))
                report = json.loads(client.stdout)
                if not report["path"]["direct"]:
                    sys.exit("the path was not direct")
                received = report["serverReceived"]
                result = received["bytes"] * 8000 / received["duration"]  # From nanoseconds.
            else:
                data = random.Random(args.seed).randbytes(COPY_BYTES)
                start = time.monotonic()
                try:
                    subprocess.run(
                        [args.binary, address],
                        input=data,
                        stdout=subprocess.DEVNULL,
                        check=True,
                        env=environment,
                        timeout=90,
                    )
                    server.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    sys.exit("the copy did not end in time")
                result = time.monotonic() - start
                received = copy.read_bytes()
                if hashlib.sha256(received).digest() != hashlib.sha256(data).digest():
                    sys.exit(f"received {len(received)} of {len(data)} bytes, or wrong data")
        finally:
            server.kill()
            server.wait()
    print(json.dumps(result))


def run_case(args, kind, netem, seed):
    user = [] if os.geteuid() == 0 else ["--map-root-user"]
    run = subprocess.run(
        ["unshare", *user, "--net", sys.executable, __file__, "--inside", kind,
         "--netem", netem, "--seed", str(seed), "--binary", args.binary,
         "--seconds", str(args.seconds)],
        capture_output=True,
        text=True,
    )
    if run.returncode:
        raise RuntimeError(f"{netem}: {run.stderr.strip()}")
    return json.loads(run.stdout)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--binary", default="target/release/tailcat")
    parser.add_argument("--runs", type=int, default=5, help="parallel runs of each case")
    parser.add_argument("--seconds", type=int, default=8)
    parser.add_argument("--output", type=Path, help="also write the results as JSON")
    parser.add_argument("--inside", choices=["speed", "copy"], help=argparse.SUPPRESS)
    parser.add_argument("--netem", help=argparse.SUPPRESS)
    parser.add_argument("--seed", type=int, help=argparse.SUPPRESS)
    args = parser.parse_args()
    args.binary = str(Path(args.binary).resolve())
    if args.inside:
        return run_inside(args)

    results, passed, normal = [], True, None
    with ThreadPoolExecutor(args.runs) as pool:
        def repeat(kind, netem):
            return sorted(pool.map(lambda seed: run_case(args, kind, netem, seed), range(args.runs)))

        for name, netem, share, floor in SPEED_CASES:
            speeds = repeat("speed", netem)
            median = statistics.median(speeds)
            normal = normal or median
            minimum = floor or share * normal
            ok = median >= minimum
            passed &= ok
            results.append({"case": name, "netem": netem, "mbits": speeds,
                            "median": median, "minimum": minimum, "ok": ok})
            print(f"{'ok  ' if ok else 'FAIL'} {name:24} median {median:6.1f} Mbit/s, "
                  f"minimum {minimum:5.1f}, runs {[round(s, 1) for s in speeds]}", flush=True)
        name, seconds, error = "8 MiB copy, exact data", [], None
        try:
            seconds = repeat("copy", COPY_NETWORK)
        except RuntimeError as failure:
            error, passed = str(failure).splitlines()[-1], False
        results.append({"case": name, "netem": COPY_NETWORK, "seconds": seconds,
                        "error": error, "ok": not error})
        print(f"{'FAIL' if error else 'ok  '} {name:24} 3 ms jitter and 1% loss, "
              f"{error or f'seconds {[round(s, 1) for s in seconds]}'}")
    if args.output:
        args.output.write_text(json.dumps(results, indent=2) + "\n")
    sys.exit(not passed)


if __name__ == "__main__":
    main()
