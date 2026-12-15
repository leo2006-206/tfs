#!/usr/bin/env python3
"""Generate deterministic, diverse general-purpose Tier A synthetic benchmark datasets
into bench/datasets/synth/ (anti-overfitting suite)."""

import json
import os
import random
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path

BASE = Path(__file__).resolve().parent / "datasets" / "synth"


def gen_nginx_access_log(rng: random.Random, path: Path, n_lines: int = 80_000):
    ips = [f"10.{rng.randint(0, 15)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}" for _ in range(400)]
    methods = ["GET"] * 75 + ["POST"] * 18 + ["PUT"] * 4 + ["DELETE"] * 3
    paths = [
        "/api/v2/users", "/api/v2/projects", "/api/v2/items/search?q=widget&page=1",
        "/static/js/app.a8f31c.js", "/static/css/main.91b2e4.css", "/healthz",
        "/api/v2/orders", "/api/v2/sessions/refresh", "/metrics", "/docs/getting-started",
    ]
    statuses = [200] * 82 + [201] * 4 + [204] * 3 + [304] * 5 + [400] * 2 + [404] * 3 + [500] * 1
    uas = [
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/128.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 Safari/605.1.15",
        "curl/8.5.0",
        "python-requests/2.32.3",
        "kube-probe/1.30",
    ]
    t = datetime(2026, 11, 1, 0, 0, 0, tzinfo=timezone.utc)
    with path.open("w", newline="\n") as f:
        for i in range(n_lines):
            t += timedelta(milliseconds=rng.randint(5, 450))
            ip = rng.choice(ips)
            m = rng.choice(methods)
            p = rng.choice(paths)
            if i % 11 == 0:
                p = f"/api/v2/items/{rng.randint(1000, 99999)}"
            st = rng.choice(statuses)
            sz = rng.randint(128, 65536) if st == 200 else rng.randint(0, 512)
            rt = rng.uniform(0.001, 0.350)
            ua = rng.choice(uas)
            ts = t.strftime("%d/%b/%Y:%H:%M:%S +0000")
            f.write(f'{ip} - - [{ts}] "{m} {p} HTTP/1.1" {st} {sz} "-" "{ua}" rt={rt:.3f}\n')


def gen_app_structured_log(rng: random.Random, path: Path, n_events: int = 55_000):
    services = ["auth-svc", "billing-worker", "search-api", "ingest-pipe", "cache-proxy"]
    hosts = [f"prod-node-{i:02d}" for i in range(1, 17)]
    t = datetime(2026, 11, 10, 8, 0, 0, tzinfo=timezone.utc)
    with path.open("w", newline="\n") as f:
        for i in range(n_events):
            t += timedelta(milliseconds=rng.randint(10, 800))
            ts = t.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
            svc = rng.choice(services)
            host = rng.choice(hosts)
            r = rng.random()
            if r < 0.70:
                f.write(
                    f"{ts} INFO  [{svc}@{host}] req_id={i:08d} handled request in "
                    f"{rng.uniform(1.2, 48.9):.2f}ms cache_hit={rng.choice(['true', 'false'])}\n"
                )
            elif r < 0.90:
                f.write(
                    f"{ts} DEBUG [{svc}@{host}] worker_pool active={rng.randint(1, 32)} "
                    f"queued={rng.randint(0, 128)} mem_mb={rng.randint(180, 512)}\n"
                )
            elif r < 0.985:
                f.write(
                    f"{ts} WARN  [{svc}@{host}] upstream timeout after {rng.randint(500, 3000)}ms "
                    f"attempt={rng.randint(1, 3)}/3 endpoint=db-replica-{rng.randint(1, 4)}\n"
                )
            else:
                f.write(
                    f"{ts} ERROR [{svc}@{host}] unhandled ConnectionResetError on req_id={i:08d}\n"
                    f"  Traceback (most recent call last):\n"
                    f'    File "/app/{svc}/handler.py", line {rng.randint(40, 290)}, in dispatch\n'
                    f"      resp = client.fetch(key, timeout=2.5)\n"
                    f'    File "/app/common/net.py", line 118, in fetch\n'
                    f"      raise ConnectionResetError(f'peer closed socket fd={{fd}}')\n"
                    f"  ConnectionResetError: peer closed socket fd={rng.randint(10, 4096)}\n"
                )


def gen_saas_analytics_csv(rng: random.Random, path: Path, n_rows: int = 80_000):
    regions = ["us-east-1", "us-west-2", "eu-central-1", "ap-northeast-1"]
    plans = ["free", "starter", "pro", "enterprise"]
    events = ["page_view", "query_run", "export_csv", "api_call", "login", "webhook_sent"]
    orgs = [f"org_{i:04d}" for i in range(1, 251)]
    notes = [
        "normal execution",
        '"retried, succeeded on attempt 2"',
        "",
        "cached response",
        '"quota warning: 85% used, notify admin"',
    ]
    t = 1762000000000
    with path.open("w", newline="\n") as f:
        f.write("event_id,ts_ms,org_id,region,plan,event_type,latency_ms,bytes_out,status_code,cost_usd,note\n")
        for i in range(n_rows):
            t += rng.randint(5, 250)
            st = 200 if rng.random() < 0.96 else rng.choice([400, 403, 429, 500])
            lat = rng.randint(4, 1800)
            bout = rng.randint(256, 2_000_000)
            cost = f"{bout * 0.00000012:.6f}"
            f.write(
                f"{i},{t},{rng.choice(orgs)},{rng.choice(regions)},{rng.choice(plans)},"
                f"{rng.choice(events)},{lat},{bout},{st},{cost},{rng.choice(notes)}\n"
            )


def gen_market_ohlcv_csv(rng: random.Random, path: Path, n_rows: int = 120_000):
    tickers = ["AAPL", "MSFT", "GOOG", "AMZN", "NVDA", "META", "TSLA", "AMD", "INTC", "ORCL"]
    prices = {tk: rng.uniform(50.0, 500.0) for tk in tickers}
    t = 1735689600
    with path.open("w", newline="\n") as f:
        f.write("ts_epoch,ticker,open,high,low,close,volume,vwap\n")
        for i in range(n_rows):
            tk = tickers[i % len(tickers)]
            if i % len(tickers) == 0:
                t += 60
            p = prices[tk]
            o = p
            c = max(1.0, o + rng.uniform(-0.8, 0.8))
            h = max(o, c) + rng.uniform(0.0, 0.4)
            l = max(0.5, min(o, c) - rng.uniform(0.0, 0.4))
            vol = rng.randint(100, 250000)
            vwap = (h + l + c) / 3.0
            prices[tk] = c
            f.write(f"{t},{tk},{o:.2f},{h:.2f},{l:.2f},{c:.2f},{vol},{vwap:.4f}\n")


def gen_torture_csv(rng: random.Random, path: Path, n_rows: int = 8_000):
    """Torture-test strict byte-exactness: leading # comment, CRLF, leading zeros,
    -0.00, ragged rows, embedded quotes and newlines, missing trailing newline."""
    with path.open("wb") as f:
        f.write(b"# exported by legacy-tool v1.2\r\n")
        f.write(b"id,zip_code,amount,label,comment\r\n")
        for i in range(n_rows):
            z = f"{rng.randint(100, 9999):05d}"  # Leading zeros!
            amt = rng.choice(["-0.00", "0.00", "+12.50", "100.000", "00042", f"{rng.uniform(-50, 50):.2f}"])
            if i % 37 == 0:
                # Embedded newline + escaped quotes
                row = f'{i},"{z}",{amt},"multi\nline ""quoted""","has, comma"\r\n'
            elif i % 53 == 0:
                # Ragged row (missing last column)
                row = f"{i},{z},{amt},ragged\r\n"
            else:
                row = f'{i},{z},{amt},normal,"ok {i % 17}"\r\n'
            f.write(row.encode("utf-8"))
        # Final row deliberately without trailing newline
        f.write(b"999999,00123,-0.00,final_no_eol,done")


def gen_otel_events_jsonl(rng: random.Random, path: Path, n_lines: int = 30_000):
    ops = ["http.server", "db.query", "cache.get", "rpc.call", "queue.publish"]
    svcs = ["gateway", "orders", "inventory", "payments", "notifications"]
    t = 1762000000_000_000_000
    with path.open("w", newline="\n") as f:
        for i in range(n_lines):
            t += rng.randint(50_000, 5_000_000)
            kind = i % 3
            if kind == 0:
                obj = {
                    "kind": "span",
                    "trace_id": f"{rng.getrandbits(128):032x}",
                    "span_id": f"{rng.getrandbits(64):016x}",
                    "ts_ns": t,
                    "service": rng.choice(svcs),
                    "op": rng.choice(ops),
                    "duration_us": rng.randint(120, 45000),
                    "ok": rng.random() < 0.97,
                    "attrs": {"http.status": 200, "region": "us-east-1"},
                }
            elif kind == 1:
                obj = {
                    "kind": "metric",
                    "ts_ns": t,
                    "service": rng.choice(svcs),
                    "name": rng.choice(["cpu.util", "mem.rss_mb", "req.qps", "gc.pause_ms"]),
                    "value": round(rng.uniform(0.0, 100.0), 3),
                    "host": f"node-{rng.randint(1, 20):02d}",
                }
            else:
                obj = {
                    "kind": "audit",
                    "ts_ns": t,
                    "actor": f"user_{rng.randint(1, 80):03d}",
                    "action": rng.choice(["read", "write", "rotate_key", "deploy"]),
                    "resource": f"env/prod/svc/{rng.choice(svcs)}",
                    "allowed": True,
                }
            f.write(json.dumps(obj, separators=(",", ":")) + "\n")


def gen_agent_transcripts_jsonl(rng: random.Random, path: Path, n_sessions: int = 120):
    system_prompt = (
        "You are an autonomous software engineering assistant. Follow repository conventions, "
        "run unit tests before finalizing edits, keep patches minimal and well-documented, "
        "and report exact file paths and verification commands in your summary.\n"
        "== Project Index ==\n- crates/core: storage & codec layer\n- crates/cli: user interface\n"
    )
    code_snippets = [
        "```rust\npub fn decode_varint(buf: &[u8]) -> Option<(u64, usize)> {\n    let mut val = 0u64;\n    for (i, &b) in buf.iter().enumerate() {\n        val |= ((b & 0x7f) as u64) << (7 * i);\n        if b & 0x80 == 0 { return Some((val, i + 1)); }\n    }\n    None\n}\n```\n",
        "```python\ndef summarize_metrics(rows):\n    total = sum(r['latency_ms'] for r in rows)\n    return {'count': len(rows), 'avg_ms': total / max(1, len(rows))}\n```\n",
    ]
    t = datetime(2026, 12, 1, 0, 0, 0, tzinfo=timezone.utc)
    with path.open("w", newline="\n") as f:
        for s in range(n_sessions):
            sid = f"sess-{s:04d}-{rng.getrandbits(32):08x}"
            for step in range(25):
                t += timedelta(seconds=rng.randint(2, 30))
                ts = t.strftime("%Y-%m-%dT%H:%M:%SZ")
                if step == 0:
                    rec = {
                        "session_id": sid,
                        "step_index": 0,
                        "type": "USER_INPUT",
                        "created_at": ts,
                        "content": system_prompt + f"\nTask #{s}: Fix edge case in module_{s % 12} and add regression tests.",
                    }
                elif step % 2 == 1:
                    rec = {
                        "session_id": sid,
                        "step_index": step,
                        "type": "PLANNER_RESPONSE",
                        "created_at": ts,
                        "model": rng.choice(["gemini-4-neon", "claude-4.5-sonnet"]),
                        "input_tokens": 8000 + step * 650,
                        "cache_read_tokens": 7200 + step * 500,
                        "output_tokens": rng.randint(120, 950),
                        "thinking": f"Inspecting module_{s % 12} step {step}. Checking boundary conditions and verifying round-trip invariants — unicode check: ✓ λ → Δ.",
                        "tool_calls": [{"name": rng.choice(["read_file", "run_command", "edit_file"]), "args": {"path": f"src/mod_{s % 12}.rs"}}],
                    }
                else:
                    rec = {
                        "session_id": sid,
                        "step_index": step,
                        "type": "TOOL_RESULT",
                        "created_at": ts,
                        "status": "OK" if rng.random() < 0.92 else "ERROR",
                        "content": f"Step {step} output for {sid}:\n" + rng.choice(code_snippets) * rng.randint(2, 5),
                    }
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")


def gen_nested_project_tree(rng: random.Random, root: Path, n_files: int = 2_500):
    """Nested small-file tree of .toml, .yaml, .json, .md, .txt with ~15% exact duplicates."""
    common_readme = (
        "# Service Module\n\nStandard service template.\n\n"
        "## Commands\n- `cargo test`\n- `cargo clippy --all-targets`\n"
    )
    common_toml = (
        "[package]\nname = \"shared-config\"\nversion = \"1.2.0\"\nedition = \"2021\"\n\n"
        "[features]\ndefault = [\"metrics\", \"tracing\"]\n\n"
        "[limits]\nmax_connections = 512\ntimeout_ms = 3000\n"
    )
    areas = ["services", "pipelines", "experiments", "configs", "agents"]
    for i in range(n_files):
        area = areas[i % len(areas)]
        grp = f"group_{i % 40:02d}"
        sub = f"run_{i % 250:03d}"
        d = root / area / grp / sub
        d.mkdir(parents=True, exist_ok=True)
        kind = i % 5
        if kind == 0:
            p = d / f"config_{i:04d}.toml"
            if i % 7 == 0:
                p.write_text(common_toml)
            else:
                p.write_text(
                    f"[run]\nid = {i}\narea = \"{area}\"\nseed = {1000 + i}\n"
                    f"workers = {rng.choice([2, 4, 8, 16])}\n"
                    f"codec = \"{rng.choice(['zstd', 'lz4', 'xz'])}\"\n\n"
                    f"[thresholds]\nlatency_p95_ms = {rng.uniform(10.0, 250.0):.2f}\n"
                    f"error_rate = {rng.uniform(0.0, 0.05):.4f}\n"
                )
        elif kind == 1:
            p = d / f"manifest_{i:04d}.yaml"
            p.write_text(
                f"apiVersion: v1\nkind: JobConfig\nmetadata:\n  name: job-{i:04d}\n"
                f"  namespace: {area}\nspec:\n  replicas: {rng.randint(1, 8)}\n"
                f"  retries: 3\n  env:\n    - name: LOG_LEVEL\n      value: info\n"
                f"    - name: SHARD_ID\n      value: \"{i % 16}\"\n"
            )
        elif kind == 2:
            p = d / f"summary_{i:04d}.json"
            p.write_text(
                json.dumps(
                    {
                        "id": i,
                        "area": area,
                        "status": rng.choice(["pass", "pass", "pass", "warn", "fail"]),
                        "duration_s": round(rng.uniform(0.5, 45.0), 3),
                        "metrics": {"rows": rng.randint(100, 50000), "ratio": round(rng.uniform(2.0, 18.0), 2)},
                    },
                    indent=2,
                )
                + "\n"
            )
        elif kind == 3:
            p = d / f"notes_{i:04d}.md"
            if i % 6 == 0:
                p.write_text(common_readme)
            else:
                p.write_text(
                    f"# Run Notes {i:04d}\n\n"
                    f"- Area: `{area}`\n- Group: `{grp}`\n"
                    f"- Observation: throughput stabilized at {rng.randint(80, 420)} MB/s after warmup.\n"
                )
        else:
            p = d / f"output_{i:04d}.txt"
            lines = [f"step={s:02d} status=ok items={rng.randint(10, 999)} elapsed_ms={rng.randint(1, 80)}" for s in range(18)]
            p.write_text("\n".join(lines) + "\n")


def gen_prose_docs(rng: random.Random, path: Path, target_bytes: int = 3_000_000):
    vocab = (
        "archive block byte cache chunk codec column compress container data decode delta dictionary "
        "directory encode entropy field file filter format frame header index integer json key layout "
        "line log lossless metadata offset pack parse payload query random ratio reader record schema "
        "search seekable semantic stream string table template text timestamp token transform verify "
        "workspace writer zstd analysis system performance benchmark storage memory latency throughput "
        "design module interface registry adapter plugin pipeline structured queryable human agent"
    ).split()
    written = 0
    with path.open("w", newline="\n") as f:
        para = 0
        while written < target_bytes:
            para += 1
            sents = []
            for _ in range(rng.randint(4, 8)):
                words = [rng.choice(vocab) for _ in range(rng.randint(10, 22))]
                words[0] = words[0].capitalize()
                sents.append(" ".join(words) + ".")
            block = f"Section {para}: " + " ".join(sents) + "\n\n"
            f.write(block)
            written += len(block)


def gen_random_blob(rng: random.Random, path: Path, size_bytes: int = 1_048_576):
    path.write_bytes(rng.randbytes(size_bytes))


def main():
    if BASE.exists():
        shutil.rmtree(BASE)
    BASE.mkdir(parents=True, exist_ok=True)
    rng = random.Random(42)

    gen_nginx_access_log(rng, BASE / "nginx_access.log")
    gen_app_structured_log(rng, BASE / "app_structured.log")
    gen_saas_analytics_csv(rng, BASE / "saas_analytics.csv")
    gen_market_ohlcv_csv(rng, BASE / "market_ohlcv.csv")
    gen_torture_csv(rng, BASE / "torture_edge_cases.csv")
    gen_otel_events_jsonl(rng, BASE / "otel_events.jsonl")
    gen_agent_transcripts_jsonl(rng, BASE / "agent_transcripts.jsonl")
    gen_nested_project_tree(rng, BASE / "project_tree")
    gen_prose_docs(rng, BASE / "prose_docs.txt")
    gen_random_blob(rng, BASE / "random_blob.bin")

    total = 0
    print(f"Generated synthetic Tier A suite in {BASE}:")
    for p in sorted(BASE.iterdir()):
        if p.is_file():
            sz = p.stat().st_size
            total += sz
            print(f"  {p.name:28s}: {sz / (1024 * 1024):6.2f} MB")
        else:
            files = [f for f in p.rglob("*") if f.is_file()]
            sz = sum(f.stat().st_size for f in files)
            total += sz
            print(f"  {p.name + '/':28s}: {sz / (1024 * 1024):6.2f} MB ({len(files):,} files)")
    print(f"  {'TOTAL SYNTH':28s}: {total / (1024 * 1024):6.2f} MB")


if __name__ == "__main__":
    main()
