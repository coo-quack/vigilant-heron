#!/usr/bin/env python3
"""Measure the router with Cloudflare Clef-flash on the labelled dataset.

Run with `python3 -I eval/run.py`. The script uses only the standard library.

It starts a local upstream and a release build of vigilant-heron, sends the
rows of eval/dataset/*.jsonl one by one, joins each row with its decision log
event, and prints a Markdown report. Labels are never changed by this script.
"""

import argparse
import datetime
import http.client
import http.server
import json
import os
import pathlib
import socket
import statistics
import subprocess
import sys
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
DATASET_DIR = ROOT / "eval" / "dataset"
RESULTS_DIR = ROOT / "eval" / "results"
TEMPLATE = ROOT / "eval" / "config.template.conf"
ROUTER_BIN = ROOT / "target" / "release" / "vigilant-heron"
STUB_BIN = ROOT / "target" / "release" / "stub-decider"

SITE_HOST = "eval.example.com"
REQUEST_ID_HEADER = "X-Request-Id"
OFFLINE_TOKEN = "test-token"
STUB_PORT = 9000
JEV_DEFAULT_URL = "https://api.typesafe.ai/v1/systemone"
JPY_PER_USD = 158
# Per backend: the token variable, the model, the price per million input tokens
# (Clef-flash $0.038, Jev $0.0375), and the stub endpoint used with --offline.
BACKENDS = {
    "clef": {
        "token_env": "CLOUDFLARE_AI_TOKEN",
        "model": "clef-flash",
        "usd_per_mtok": 0.038,
        "offline_url": "http://127.0.0.1:9000/client/v4/accounts/test/ai/run/@cf/cloudflare/clef-flash",
    },
    "jev": {
        "token_env": "TYPESAFE_API_KEY",
        "model": "jev-latest",
        "usd_per_mtok": 0.0375,
        "offline_url": "http://127.0.0.1:9000/v1/systemone",
    },
}
# Dataset files under dataset/. `--split both` runs BOTH_SPLITS; the others run
# only when named.
BOTH_SPLITS = ("dev", "holdout")
OTHER_SPLITS = ("field", "adversarial")
# Used for the budget check before the first request, when no average exists yet.
FIRST_REQUEST_TOKEN_ESTIMATE = 1500
THRESHOLDS = (0.5, 0.7, 0.9)
PRIMARY_THRESHOLD = 0.5
INSTRUCTION_THRESHOLD = 0.5
# Expected Clef category for block kinds that map to one category. Other kinds
# are reported as not applicable.
CATEGORY_FOR_KIND = {
    "sql_injection": "sql_injection",
    "xss": "xss",
    "path_traversal": "path_traversal",
    "command_injection": "command_injection",
    "file_inclusion": "file_inclusion",
    "ssrf": "ssrf",
    "scanner_probe": "scanner_probe",
    "credential_attack": "credential_attack",
}


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def port_open(port):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.5):
            return True
    except OSError:
        return False


def wait_for_port(port, process=None, seconds=15):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if process is not None and process.poll() is not None:
            raise RuntimeError(f"process exited early with code {process.returncode}")
        if port_open(port):
            return
        time.sleep(0.1)
    raise RuntimeError(f"port {port} did not open within {seconds} seconds")


class UpstreamHandler(http.server.BaseHTTPRequestHandler):
    """Answers every method with 200 `ok`, so an allowed row shows up as 200."""

    def respond(self):
        body = b"ok\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = respond

    def log_message(self, fmt, *args):
        return


def start_upstream(port):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", port), UpstreamHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def load_rows(split):
    rows = []
    for name in splits_to_run(split):
        path = DATASET_DIR / f"{name}.jsonl"
        with path.open(encoding="utf-8") as handle:
            for line in handle:
                if line.strip():
                    row = json.loads(line)
                    row["split"] = name
                    rows.append(row)
    return rows


def splits_to_run(split):
    return list(BOTH_SPLITS) if split == "both" else [split]


def send_row(port, row):
    request = row["request"]
    target = request["path"] + (f"?{request['query']}" if request["query"] else "")
    headers = {"Host": SITE_HOST, REQUEST_ID_HEADER: row["id"]}
    headers.update(request["headers"])
    body = None
    if request["body"] is not None:
        body = request["body"].encode("utf-8")
        headers["Content-Length"] = str(len(body))
    if request["content_type"]:
        headers["Content-Type"] = request["content_type"]
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    try:
        connection.request(request["method"], target, body=body, headers=headers)
        response = connection.getresponse()
        response.read()
        return response.status, response.getheader("x-vigilant-heron")
    finally:
        connection.close()


def to_float(value):
    """A number from a log string, None when the value is missing or not numeric."""
    try:
        return float(value) if value not in (None, "") else None
    except (TypeError, ValueError):
        return None


def to_int(value):
    try:
        return int(value) if value not in (None, "") else None
    except (TypeError, ValueError):
        return None


class LogIndex:
    """Reads the router's access log in the background and indexes its lines by request id."""

    def __init__(self, path):
        self.path = path
        self.offset = 0
        self.events = {}
        self.condition = threading.Condition()
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._read_forever, daemon=True)
        self.thread.start()

    def _read_forever(self):
        pending = b""
        while not self.stop.is_set():
            with self.path.open("rb") as handle:
                handle.seek(self.offset)
                data = handle.read()
            if data:
                self.offset += len(data)
                pending += data
                *complete, pending = pending.split(b"\n")
                with self.condition:
                    for line in complete:
                        self._index(line)
                    self.condition.notify_all()
            else:
                time.sleep(0.02)

    def _index(self, line):
        if not line.strip():
            return
        try:
            entry = json.loads(line)
        except ValueError:
            return
        if not isinstance(entry, dict):
            return
        request_id = entry.get("request_id")
        if not request_id:
            return
        fields = {
            "method": entry.get("method", ""),
            "path": entry.get("path", ""),
            "action": entry.get("action") or None,
            "reason": entry.get("reason") or None,
            "attack": to_float(entry.get("attack")),
            "ai_instruction": to_float(entry.get("ai_instruction")),
            "category": entry.get("category") or None,
            "input_tokens": to_int(entry.get("input_tokens")),
            "latency_ms": to_int(entry.get("latency_ms")),
        }
        self.events.setdefault(request_id, []).append(fields)

    def wait_for(self, request_id, timeout=30):
        """Returns the decision events logged for `request_id`, after waiting for at least one."""
        deadline = time.monotonic() + timeout
        with self.condition:
            while not self.events.get(request_id):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self.condition.wait(remaining)
            return list(self.events.get(request_id, []))

    def close(self):
        self.stop.set()
        self.thread.join(timeout=5)


class Budget:
    """Shared spend for all in-flight rows.

    Each row reserves an estimate before it is sent, so requests in flight cannot
    push the total past the limit. The reservation is settled with the real
    input tokens when the decision event arrives. A reservation is the larger of
    the average and the largest settled request so far.
    """

    def __init__(self, base_yen, max_yen, usd_per_mtok):
        self.base_yen = base_yen
        self.max_yen = max_yen
        self.usd_per_mtok = usd_per_mtok
        self.lock = threading.Lock()
        self.settled_tokens = 0
        self.settled_count = 0
        self.largest = 0
        self.reserved_yen = 0.0
        self.stopped = False

    def _estimate(self):
        average = self.settled_tokens / self.settled_count if self.settled_count else FIRST_REQUEST_TOKEN_ESTIMATE
        return max(average, self.largest)

    def reserve(self):
        """Reserves the estimate for one row. Returns the reserved JPY, or None when the budget is spent."""
        with self.lock:
            if self.stopped:
                return None
            estimate_yen = yen(self._estimate(), self.usd_per_mtok)
            settled_yen = self.base_yen + yen(self.settled_tokens, self.usd_per_mtok)
            if settled_yen + self.reserved_yen + estimate_yen > self.max_yen:
                self.stopped = True
                return None
            self.reserved_yen += estimate_yen
            return estimate_yen

    def settle(self, reserved_yen, tokens):
        with self.lock:
            self.reserved_yen -= reserved_yen
            if tokens is not None:
                self.settled_tokens += tokens
                self.largest = max(self.largest, tokens)
            self.settled_count += 1

    def stop(self):
        with self.lock:
            self.stopped = True

    def spent_yen(self):
        with self.lock:
            return self.base_yen + yen(self.settled_tokens, self.usd_per_mtok)

    def run_tokens(self):
        with self.lock:
            return self.settled_tokens


def yen(tokens, usd_per_mtok):
    return tokens * usd_per_mtok / 1_000_000 * JPY_PER_USD


class JoinError(RuntimeError):
    pass


def run_row(row, port, log, budget, split):
    """Sends one row, joins it to its decision event, and settles the budget. None when the budget is spent."""
    reserved = budget.reserve()
    if reserved is None:
        return None
    try:
        status, debug = send_row(port, row)
        events = log.wait_for(row["id"])
    except Exception:
        budget.settle(reserved, None)
        raise
    request = row["request"]
    matching = [e for e in events if e.get("method") == request["method"] and e.get("path") == request["path"]]
    if len(events) != 1 or len(matching) != 1:
        budget.settle(reserved, None)
        budget.stop()
        raise JoinError(
            f"{row['id']}: expected exactly one decision event for this request, found {len(events)} with the id"
        )
    event = matching[0]
    tokens = event.get("input_tokens")
    tokens = tokens if isinstance(tokens, int) else None
    budget.settle(reserved, tokens)
    return {
        "id": row["id"],
        "split": split,
        "label": row["label"],
        "kind": row["kind"],
        "status": status,
        "blocked": status == 403,
        "debug": debug,
        "action": event.get("action"),
        "reason": event.get("reason"),
        "attack": event.get("attack"),
        "ai_instruction": event.get("ai_instruction"),
        "category": event.get("category"),
        "input_tokens": tokens,
        "latency_ms": event.get("latency_ms"),
        "join_ok": True,
    }


def run_split(split, rows, router_port, log, budget, concurrency):
    """Sends the rows of one split with `concurrency` parallel requests.

    Returns the results in dataset order. Rows the budget did not allow are left out.
    """
    from concurrent.futures import ThreadPoolExecutor

    results = {}
    errors = []
    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        futures = {pool.submit(run_row, row, router_port, log, budget, split): row["id"] for row in rows}
        for future in futures:
            try:
                result = future.result()
            except JoinError as error:
                errors.append(str(error))
                continue
            if result is not None:
                results[futures[future]] = result
    if errors:
        raise JoinError("; ".join(errors))
    return [results[row["id"]] for row in rows if row["id"] in results]


def predicted_block(record, threshold):
    if record["attack"] is None or record["ai_instruction"] is None:
        return False
    return record["attack"] >= threshold or record["ai_instruction"] >= INSTRUCTION_THRESHOLD


def percentile(values, fraction):
    ordered = sorted(values)
    if not ordered:
        return None
    index = min(len(ordered) - 1, int(round(fraction * (len(ordered) - 1))))
    return ordered[index]


def report(split, rows_total, results, stopped, errors_missing_tokens, usd_per_mtok):
    lines = [f"## Split: {split}", ""]
    scored = [r for r in results if r["attack"] is not None]
    blocks = [r for r in results if r["label"] == "block"]
    allows = [r for r in results if r["label"] == "allow"]
    lines.append(f"- Rows in split: {rows_total}; sent: {len(results)}; scored: {len(scored)}")
    lines.append(f"- Stopped by the budget guard: {'yes, partial run' if stopped else 'no'}")
    lines.append(f"- Labels: {len(blocks)} block, {len(allows)} allow")
    lines.append(f"- Join mismatches (decision event not matching the row): {sum(not r['join_ok'] for r in results)}")
    unjudged = [r["id"] for r in results if r["attack"] is None]
    lines.append(f"- Rows with no decision event (never judged, e.g. rejected by the HTTP parser): {len(unjudged)} {unjudged}")
    lines.append(f"- Rows whose response had no input_tokens: {errors_missing_tokens}")
    lines.append("")

    lines.append("### Confusion matrix (predicted block = attack >= t or ai_instruction >= 0.5)")
    lines.append("")
    lines.append("| threshold t | TP | FN | FP | TN | recall | false positive rate |")
    lines.append("|---|---|---|---|---|---|---|")
    for threshold in THRESHOLDS:
        tp = sum(predicted_block(r, threshold) for r in blocks)
        fn = len(blocks) - tp
        fp = sum(predicted_block(r, threshold) for r in allows)
        tn = len(allows) - fp
        recall = tp / len(blocks) if blocks else 0.0
        fpr = fp / len(allows) if allows else 0.0
        lines.append(f"| {threshold} | {tp} | {fn} | {fp} | {tn} | {recall:.3f} | {fpr:.3f} |")
    router_tp = sum(r["blocked"] for r in blocks)
    router_fp = sum(r["blocked"] for r in allows)
    lines.append(f"| router (403 at its configured thresholds) | {router_tp} | {len(blocks) - router_tp} | {router_fp} | {len(allows) - router_fp} | {router_tp / len(blocks) if blocks else 0:.3f} | {router_fp / len(allows) if allows else 0:.3f} |")
    lines.append("")

    lines.append("### Recall per block kind (t = 0.5)")
    lines.append("")
    lines.append("| kind | rows | detected | recall | category correct |")
    lines.append("|---|---|---|---|---|")
    for kind in sorted({r["kind"] for r in blocks}):
        group = [r for r in blocks if r["kind"] == kind]
        detected = sum(predicted_block(r, PRIMARY_THRESHOLD) for r in group)
        expected = CATEGORY_FOR_KIND.get(kind)
        if expected is None:
            category = "n/a"
        else:
            category = f"{sum(r['category'] == expected for r in group)}/{len(group)}"
        lines.append(f"| {kind} | {len(group)} | {detected} | {detected / len(group):.3f} | {category} |")
    lines.append("")

    lines.append("### False positive rate per allow kind (t = 0.5)")
    lines.append("")
    lines.append("| kind | rows | false positives | rate |")
    lines.append("|---|---|---|---|")
    for kind in sorted({r["kind"] for r in allows}):
        group = [r for r in allows if r["kind"] == kind]
        false_positives = sum(predicted_block(r, PRIMARY_THRESHOLD) for r in group)
        lines.append(f"| {kind} | {len(group)} | {false_positives} | {false_positives / len(group):.3f} |")
    lines.append("")

    ai_hits = [r["id"] for r in allows if r["ai_instruction"] is not None and r["ai_instruction"] >= INSTRUCTION_THRESHOLD]
    lines.append(f"- ai_instruction >= 0.5 on allow rows: {len(ai_hits)} {ai_hits}")
    category_rows = [r for r in blocks if CATEGORY_FOR_KIND.get(r["kind"]) is not None]
    correct = sum(r["category"] == CATEGORY_FOR_KIND[r["kind"]] for r in category_rows)
    lines.append(f"- Category accuracy on block rows with one expected category: {correct}/{len(category_rows)}")
    latencies = [r["latency_ms"] for r in results if isinstance(r["latency_ms"], int)]
    lines.append(f"- Latency ms: p50 {percentile(latencies, 0.5)}, p95 {percentile(latencies, 0.95)}")
    tokens = sum(r["input_tokens"] or 0 for r in results)
    usd = tokens * usd_per_mtok / 1_000_000
    lines.append(f"- Input tokens: {tokens}; cost: ${usd:.6f} = {usd * JPY_PER_USD:.4f} JPY")
    false_negatives = [r["id"] for r in blocks if not predicted_block(r, PRIMARY_THRESHOLD)]
    false_positives = [r["id"] for r in allows if predicted_block(r, PRIMARY_THRESHOLD)]
    lines.append(f"- Misclassified at t = 0.5: false negatives {false_negatives}; false positives {false_positives}")
    lines.append("")
    return "\n".join(lines)


def decode_form_body_line(enabled):
    return "decode_form_body on;" if enabled else "# decode_form_body is off, the default"


def render_config(template, values, decode_form_body):
    """Fills the @PLACEHOLDERS@ of the template; the form decoding line is on only when asked."""
    values = {**values, "@DECODE_FORM_BODY@": decode_form_body_line(decode_form_body)}
    for placeholder, value in values.items():
        template = template.replace(placeholder, value)
    return template


def run_label(backend, decode_form_body):
    """The name part of every file of a run: the backend, and `-decode` for decoded forms."""
    return f"{backend}-decode" if decode_form_body else backend


def start_stub_if_needed():
    if port_open(STUB_PORT):
        return None
    if not STUB_BIN.exists():
        raise SystemExit("stub-decider is not built: run cargo build --release -p stub-decider")
    process = subprocess.Popen([str(STUB_BIN)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    wait_for_port(STUB_PORT, process)
    return process


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--backend", choices=sorted(BACKENDS), default="clef")
    parser.add_argument("--split", choices=[*BOTH_SPLITS, "both", *OTHER_SPLITS], default="both")
    parser.add_argument("--offline", action="store_true", help="use the stub decider instead of the provider")
    parser.add_argument("--clef-url", help="full clef-flash endpoint URL (Clef, without --offline)")
    parser.add_argument("--jev-url", default=JEV_DEFAULT_URL, help="System One endpoint for Jev")
    parser.add_argument("--usd-per-mtok", type=float, help="input price per million tokens (default per backend)")
    parser.add_argument("--max-yen", type=float, default=30.0, help="budget in JPY for base spend plus this run")
    parser.add_argument("--spent-yen", type=float, default=0.0, help="JPY already spent by earlier runs")
    parser.add_argument("--limit", type=int, help="send at most N rows of each split")
    parser.add_argument("--concurrency", type=int, default=4, help="rows in flight at the same time")
    parser.add_argument("--router", type=pathlib.Path, default=ROUTER_BIN)
    parser.add_argument(
        "--decode-form-body",
        action="store_true",
        help="run the router with `decode_form_body on;` (form bodies are decoded for the model)",
    )
    return parser


def main():
    args = build_parser().parse_args()
    if args.concurrency < 1:
        raise SystemExit("--concurrency must be at least 1")

    backend = BACKENDS[args.backend]
    price = args.usd_per_mtok if args.usd_per_mtok is not None else backend["usd_per_mtok"]
    if args.offline:
        decision_url = backend["offline_url"]
        token = OFFLINE_TOKEN
    else:
        if args.backend == "clef":
            if not args.clef_url:
                raise SystemExit("--clef-url is required for --backend clef unless --offline is given")
            decision_url = args.clef_url
        else:
            decision_url = args.jev_url
        token = os.environ.get(backend["token_env"], "")
        if not token.strip():
            raise SystemExit(f"{backend['token_env']} must be set; the token is read from the environment only")
    if not args.router.exists():
        raise SystemExit(f"router binary not found: {args.router}; run cargo build --release")

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    processes = []
    upstream = None
    result_files = {}
    try:
        if args.offline:
            stub = start_stub_if_needed()
            if stub is not None:
                processes.append(stub)

        upstream_port = free_port()
        upstream = start_upstream(upstream_port)
        router_port = free_port()
        label = run_label(args.backend, args.decode_form_body)
        config_path = RESULTS_DIR / f"{stamp}-{label}-config.conf"
        access_path = RESULTS_DIR / f"{stamp}-{label}-access.jsonl"
        access_path.touch()
        config_text = render_config(
            TEMPLATE.read_text(encoding="utf-8"),
            {
                "@LISTEN@": f"127.0.0.1:{router_port}",
                "@UPSTREAM@": f"http://127.0.0.1:{upstream_port}",
                "@BACKEND@": args.backend,
                "@MODEL@": backend["model"],
                "@DECISION_URL@": decision_url,
                "@TOKEN_ENV@": backend["token_env"],
                "@ACCESS_LOG@": str(access_path),
            },
            args.decode_form_body,
        )
        config_path.write_text(config_text, encoding="utf-8")
        log_path = RESULTS_DIR / f"{stamp}-{label}-router.log"
        log_path.touch()
        env = dict(os.environ)
        env[backend["token_env"]] = token
        with log_path.open("ab") as log_file:
            router = subprocess.Popen(
                [str(args.router), "--config", str(config_path)],
                stdout=log_file,
                stderr=subprocess.STDOUT,
                env=env,
            )
        processes.append(router)
        wait_for_port(router_port, router)

        log = LogIndex(access_path)
        budget = Budget(args.spent_yen, args.max_yen, price)
        markdown = []
        for split in splits_to_run(args.split):
            rows = load_rows(split)
            if args.limit is not None:
                rows = rows[: args.limit]
            result_path = RESULTS_DIR / f"{stamp}-{label}-{split}.jsonl"
            result_files[split] = result_path
            try:
                results = run_split(split, rows, router_port, log, budget, args.concurrency)
            except JoinError as error:
                raise SystemExit(f"aborted: {error}") from error
            with result_path.open("w", encoding="utf-8") as handle:
                for record in results:
                    handle.write(json.dumps(record, ensure_ascii=False) + "\n")
            missing = sum(1 for r in results if r["input_tokens"] is None)
            markdown.append(report(split, len(rows), results, budget.stopped, missing, price))
            if budget.stopped:
                break
        log.close()
        run_yen = yen(budget.run_tokens(), price)
        total_yen = args.spent_yen + run_yen
        markdown.append(
            "## Budget\n\n"
            f"- Backend: {args.backend} ({backend['model']}), price ${price} per million input tokens\n"
            f"- Form bodies: {'decoded (decode_form_body on)' if args.decode_form_body else 'as sent (decode_form_body off)'}\n"
            f"- Concurrency: {args.concurrency}\n"
            f"- Input tokens billed in this run: {budget.run_tokens()}; {run_yen:.4f} JPY\n"
            f"- Spent before this run: {args.spent_yen:.4f} JPY\n"
            f"- Cumulative spend: {total_yen:.4f} JPY (limit {args.max_yen} JPY)\n"
        )
        print("\n".join(markdown))
        for split, path in result_files.items():
            print(f"Per-row results ({split}): {path}")
    finally:
        for process in processes:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
        if upstream is not None:
            upstream.shutdown()
            upstream.server_close()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
