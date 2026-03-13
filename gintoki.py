#!/usr/bin/env python3
"""
Gintoki API Fuzzer
Elite Differential Analysis & API Fuzzing Tool
-------------------------------------------------------------------------
Version: 2.2 (Proxy Support Added)
Python: 3.9+

Features:
- Proxy Support (Burp Suite/ZAP)
- Intelligent Differential Fuzzing
- Automated WAF/Filter Evasion (403/404 probes)
- Advanced Rate Limit Handling (Exponential Backoff)
- Parameter Pollution Suite (HPP)
- Concurrent URL Processing
- Verbose Logging Mode
"""

import argparse
import concurrent.futures
import os
import sys
from typing import List

# Ensure config is loaded first (colorama, urllib3)
import config  # noqa: F401

from analyzer import DifferentialAnalyzer
from fuzzer import Fuzzer
from logger import logger
from models import FuzzContext, ResponseData
from utils import Utils


def process_target(context: FuzzContext):
    try:
        fuzzer = Fuzzer(context)
        fuzzer.run_tests()
    except Exception as e:
        logger.log_console(f"Thread Error on {context.url}: {e}", "FAIL")


def main():
    parser = argparse.ArgumentParser(
        description="Gintoki API Fuzzer - Elite Differential Analysis & API Fuzzing Tool"
    )
    parser.add_argument("--url", help="Target URL")
    parser.add_argument("--method", default="GET", help="HTTP Method")
    parser.add_argument("--headers", help="JSON file containing headers")
    parser.add_argument("--params", help="JSON file containing parameters")
    parser.add_argument(
        "--batch",
        help="Batch file with URL|METHOD|HEADERS_FILE|PARAMS_FILE",
    )
    parser.add_argument(
        "--payloads",
        default="examples/payload.txt",
        help="File with fuzzing payloads",
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=5,
        help="Number of concurrent URLs",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable detailed request/response logging",
    )
    parser.add_argument(
        "--proxy",
        help="Proxy URL (e.g. http://127.0.0.1:8080)",
    )
    args = parser.parse_args()

    payloads = Utils.load_file(args.payloads)
    if not payloads:
        payloads = [
            "'",
            '"',
            "<script>alert(1)</script>",
            "../../../etc/passwd",
            "WAITFOR DELAY '0:0:5'",
            "%00",
        ]
        logger.log_console(
            "Payload file not found, using minimal built-in set.", "WARN"
        )

    if args.proxy:
        logger.log_console(f"Proxy enabled: {args.proxy}", "INFO")

    targets: List[FuzzContext] = []

    if args.url:
        headers = Utils.load_json(args.headers) if args.headers else {}
        params = Utils.load_json(args.params) if args.params else {}
        if not headers and os.path.exists("examples/headers.txt"):
            with open("examples/headers.txt") as f:
                for line in f:
                    if ":" in line:
                        k, v = line.strip().split(":", 1)
                        headers[k.strip()] = v.strip()

        targets.append(
            FuzzContext(
                args.url,
                args.method,
                headers,
                params,
                payloads,
                verbose=args.verbose,
                proxy=args.proxy,
            )
        )

    if args.batch:
        lines = Utils.load_file(args.batch)
        for line in lines:
            try:
                parts = line.split("|")
                if len(parts) >= 2:
                    url = parts[0]
                    method = parts[1]
                    h_file = parts[2] if len(parts) > 2 else None
                    p_file = parts[3] if len(parts) > 3 else None

                    t_headers = Utils.load_json(h_file) if h_file else {}
                    t_params = Utils.load_json(p_file) if p_file else {}
                    targets.append(
                        FuzzContext(
                            url,
                            method,
                            t_headers,
                            t_params,
                            payloads,
                            verbose=args.verbose,
                            proxy=args.proxy,
                        )
                    )
            except Exception as e:
                logger.log_console(
                    f"Failed to parse batch line: {line} - {e}", "WARN"
                )

    if not targets:
        logger.log_console(
            "No targets provided. Use --url or --batch.", "FAIL"
        )
        sys.exit(1)

    logger.log_console(
        f"Loaded {len(targets)} targets. Starting {args.concurrency} worker threads.",
        "INFO",
    )
    logger.log_console("----------------------------------------------------------------", "HEADER")

    with concurrent.futures.ThreadPoolExecutor(
        max_workers=args.concurrency
    ) as executor:
        futures = [executor.submit(process_target, t) for t in targets]
        for future in concurrent.futures.as_completed(futures):
            pass

    logger.log_console("Scan Complete. Review api_fuzz_report.txt", "SUCCESS")


class TestDifferentialEngine:
    def run(self):
        print("Running Unit Tests...")
        base = ResponseData(
            200, {}, "Hello World", 0.1, 11, 2, 1, "text/plain"
        )
        analyzer = DifferentialAnalyzer(base)
        score, _ = analyzer.compare(base)
        assert score == 0.0, "Identical response should have 0 score"

        diff_status = ResponseData(
            500, {}, "Hello World", 0.1, 11, 2, 1, "text/plain"
        )
        score, reason = analyzer.compare(diff_status)
        assert score >= 0.6, "Status change should trigger high score"
        assert "STATUS_CHANGE" in reason[0]

        error_resp = ResponseData(
            200,
            {},
            "Hello World Syntax Error found",
            0.1,
            25,
            5,
            1,
            "text/plain",
        )
        score, reason = analyzer.compare(error_resp)
        assert score >= 0.8, "Error keyword should trigger high score"
        print("Unit Tests Passed.")


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        TestDifferentialEngine().run()
        sys.exit(0)

    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] Aborted by user.")
