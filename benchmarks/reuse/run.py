"""Compare keeping and recreating a sandbox between two identical tool calls."""

import argparse
import csv
from contextlib import closing, contextmanager, ExitStack
from datetime import datetime, timezone
from http.client import HTTPConnection, HTTPException
import json
import math
import os
import sys
import time
from urllib.parse import quote


FIXTURE_PATH = "/workspace/test.sh"
FIXTURE = b"""set -eu
discounted_cents() { echo "$(( ($1 * (100 - $2) + 50) / 100 ))"; }
test "$(discounted_cents 199 10)" = 179
test "$(discounted_cents 1 50)" = 1
echo PASS
"""


class Gateway:
    def __init__(self, port):
        self.port = port
        self.headers = {"Content-Type": "application/json"}
        token = os.environ.get("HOURGLASS_API_KEY")
        if token:
            self.headers["Authorization"] = f"Bearer {token}"

    def request(self, method, path, body=None):
        with closing(HTTPConnection("127.0.0.1", self.port, timeout=120)) as conn:
            conn.request(method, path, json.dumps(body) if body is not None else None, self.headers)
            response = conn.getresponse()
            if not 200 <= response.status < 300:
                raise RuntimeError(f"{method} {path} returned HTTP {response.status}")
            return json.load(response)["data"]


@contextmanager
def sandbox(gateway, args, gap, windows):
    start = time.perf_counter()
    handle = gateway.request("POST", "/v1/sandboxes", {
        "image": args.image,
        "egress": args.egress,
        "resources": {"vcpu": args.vcpu, "memory_mb": args.memory_mib},
        "ttl_secs": gap + 180,
        "strategy": {"type": "explicit", "provider": args.provider},
    })
    path = "/v1/sandboxes/" + quote(handle["sandbox_id"], safe="")
    try:
        gateway.request("PUT", path + "/files", {"path": FIXTURE_PATH, "contents": list(FIXTURE)})
        yield path
    finally:
        ack = gateway.request("DELETE", path)
        if not ack["destroyed"]:
            raise RuntimeError(f"Gateway did not confirm deletion of {path}")
        windows.append(time.perf_counter() - start)


def run_test(gateway, path):
    result = gateway.request("POST", path + "/exec", {"argv": ["sh", FIXTURE_PATH]})
    if result["exit_code"] != 0 or bytes(result["stdout"]).strip() != b"PASS":
        raise RuntimeError("Sandbox test failed or returned unexpected output")


def trial(gateway, args, gap, policy):
    windows = []
    with ExitStack() as active:
        path = active.enter_context(sandbox(gateway, args, gap, windows))
        run_test(gateway, path)
        due = time.perf_counter() + gap
        if policy == "recreate":
            active.close()  # Teardown can overlap the simulated model wait.
        time.sleep(max(0, due - time.perf_counter()))
        if policy == "recreate":
            path = active.enter_context(sandbox(gateway, args, gap, windows))
        run_test(gateway, path)
        result_time = time.perf_counter()
    return round(1000 * (result_time - due), 2), round(1000 * sum(windows), 2)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--provider", default="docker")
    parser.add_argument("--image", default="alpine:3.20", help="Image or provider template")
    parser.add_argument("--egress", choices=("none", "full"), default="none")
    parser.add_argument("--vcpu", type=float, default=1.0, help="Requested vCPUs")
    parser.add_argument("--memory-mib", type=int, default=512, help="Requested memory in MiB")
    parser.add_argument("--port", type=int, default=8080, help="Local Hourglass gateway port")
    parser.add_argument("--pairs", type=int, default=5, help="Trials per policy at each gap")
    parser.add_argument("--gaps", type=int, nargs="+", default=[0, 5], metavar="SECONDS")
    args = parser.parse_args()
    if not math.isfinite(args.vcpu) or args.vcpu <= 0 or args.memory_mib < 1:
        parser.error("Use a positive, finite vCPU count and a positive memory size")
    if args.pairs < 1 or any(gap < 0 for gap in args.gaps) or len(set(args.gaps)) != len(args.gaps):
        parser.error("Use a positive pair count and distinct, nonnegative gaps")

    gateway = Gateway(args.port)
    out = csv.writer(sys.stdout, lineterminator="\n")
    out.writerow(["started_utc", "provider", "requested_image", "egress", "pair", "gap_s",
                  "policy", "second_result_ms", "sandbox_window_ms", "status",
                  "requested_vcpu", "requested_memory_mib"])
    for pair in range(1, args.pairs + 1):
        gaps = args.gaps if pair % 2 else reversed(args.gaps)
        policies = ("reuse", "recreate") if pair % 2 else ("recreate", "reuse")
        for gap in gaps:
            for policy in policies:
                row = [datetime.now(timezone.utc).isoformat(timespec="seconds"), args.provider,
                       args.image, args.egress, pair, gap, policy]
                try:
                    result_ms, window_ms = trial(gateway, args, gap, policy)
                except (OSError, HTTPException, ValueError, KeyError, RuntimeError) as error:
                    out.writerow([*row, "", "", "failed", args.vcpu, args.memory_mib])
                    print(error, file=sys.stderr)
                    return 1
                out.writerow([*row, result_ms, window_ms, "ok", args.vcpu, args.memory_mib])
                sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
