#!/usr/bin/env python3
"""Minimal in-sandbox client for the host-side sequential task checker.

Contains zero ground-truth answers or future tasks; forwards CLI arguments over
the bound Unix domain socket `/run/eval/taskctl.sock`.
"""

import json
import os
import socket
import sys

SOCK_PATH = os.environ.get("EVAL_TASKCTL_SOCK", "/run/eval/taskctl.sock")


def main() -> int:
    req = {
        "argv": sys.argv[1:],
        "cwd": os.getcwd(),
    }
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.connect(SOCK_PATH)
            s.sendall((json.dumps(req) + "\n").encode("utf-8"))
            s.shutdown(socket.SHUT_WR)
            chunks = []
            while True:
                buf = s.recv(65536)
                if not buf:
                    break
                chunks.append(buf)
    except OSError as e:
        sys.stderr.write(f"taskctl: failed to contact harness socket ({SOCK_PATH}): {e}\n")
        return 2

    raw = b"".join(chunks).decode("utf-8", errors="replace").strip()
    if not raw:
        sys.stderr.write("taskctl: empty response from harness\n")
        return 2
    try:
        resp = json.loads(raw)
    except ValueError:
        sys.stdout.write(raw + "\n")
        return 0

    out = resp.get("stdout", "")
    err = resp.get("stderr", "")
    if out:
        sys.stdout.write(out)
        if not out.endswith("\n"):
            sys.stdout.write("\n")
    if err:
        sys.stderr.write(err)
        if not err.endswith("\n"):
            sys.stderr.write("\n")
    return int(resp.get("exit_code", 0))


if __name__ == "__main__":
    raise SystemExit(main())
