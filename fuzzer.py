"""
Gintoki API Fuzzer - Fuzzing Logic
"""

import copy
from typing import Dict, Optional

from analyzer import DifferentialAnalyzer
from engine import RequestEngine
from logger import logger
from models import FuzzContext, ResponseData
from utils import Utils


class Fuzzer:
    def __init__(self, context: FuzzContext):
        self.ctx = context
        self.engine = RequestEngine(
            verbose=self.ctx.verbose, proxy=self.ctx.proxy
        )
        self.baseline: Optional[ResponseData] = None
        self.analyzer: Optional[DifferentialAnalyzer] = None

    def establish_baseline(self) -> bool:
        logger.log_console(f"Establishing baseline for {self.ctx.url}", "INFO")

        if self.ctx.method.upper() == "GET":
            self.ctx.params = Utils.flatten_json(self.ctx.params)

        self.baseline = self.engine.send(
            self.ctx.url, self.ctx.method, self.ctx.headers, self.ctx.params
        )

        if not self.baseline:
            logger.log_console(
                f"Failed to get baseline for {self.ctx.url}", "FAIL"
            )
            return False

        self.analyzer = DifferentialAnalyzer(self.baseline)
        logger.log_file(
            self.ctx.url,
            self.ctx.method,
            "BASELINE",
            "ALL",
            "ORIGINAL",
            self.baseline.status_code,
            0,
            0.0,
            "HOOK_BASELINE",
        )
        logger.log_console(
            f"Baseline established. Status: {self.baseline.status_code}, Size: {self.baseline.size}",
            "SUCCESS",
        )
        return True

    def run_tests(self):
        if not self.establish_baseline():
            return
        self.test_auth_bypass()
        self.fuzz_parameters()
        self.test_parameter_pollution()

    def test_auth_bypass(self):
        headers_copy = self.ctx.headers.copy()
        auth_keys = [
            k
            for k in headers_copy.keys()
            if "Authorization" in k or "Token" in k or "Cookie" in k
        ]

        if not auth_keys:
            return

        logger.log_console(
            f"Testing Auth Bypass on {self.ctx.url}", "INFO"
        )
        for k in auth_keys:
            del headers_copy[k]

        resp = self.engine.send(
            self.ctx.url, self.ctx.method, headers_copy, self.ctx.params
        )
        score, reasons = self.analyzer.compare(resp)

        if score < 0.4 and resp and resp.status_code == self.baseline.status_code:
            logger.log_console(
                f"Potential Auth Bypass detected on {self.ctx.url}",
                "CRITICAL",
            )
            logger.log_file(
                self.ctx.url,
                self.ctx.method,
                "AUTH_BYPASS",
                "HEADER",
                "DROP_AUTH",
                resp.status_code,
                resp.size - self.baseline.size,
                score,
                "AUTH_BYPASS",
            )

    def handle_error_bypass(self, params_copy: Dict, is_json: bool) -> bool:
        bypass_key = Utils.generate_random_string(5)
        bypass_val = Utils.generate_random_string(4096)

        logger.log_console(
            f"Attempting 403/404 Bypass injection on {self.ctx.url}", "WARN"
        )

        new_params = {bypass_key: bypass_val}
        new_params.update(params_copy)

        resp = self.engine.send(
            self.ctx.url,
            self.ctx.method,
            self.ctx.headers,
            new_params,
            is_json,
        )
        if not resp:
            return False

        if (
            resp.status_code == 200
            or resp.status_code != self.baseline.status_code
        ):
            logger.log_console("Bypass Successful via Dummy Param!", "SUCCESS")
            logger.log_file(
                self.ctx.url,
                self.ctx.method,
                "ERROR_BYPASS",
                "DUMMY",
                "4KB_JUNK",
                resp.status_code,
                resp.size,
                1.0,
                "ERROR_BYPASS",
            )
            return True
        return False

    def fuzz_parameters(self):
        params_keys = list(self.ctx.params.keys())

        for key in params_keys:
            logger.log_console(f"Fuzzing parameter: {key}", "INFO")
            sequential_anomalies = 0

            for payload in self.ctx.payloads:
                fuzzed_params = copy.deepcopy(self.ctx.params)

                if key in fuzzed_params:
                    final_payload = payload.replace("{{param}}", key)
                    fuzzed_params[key] = final_payload

                resp = self.engine.send(
                    self.ctx.url,
                    self.ctx.method,
                    self.ctx.headers,
                    fuzzed_params,
                )
                if not resp:
                    continue

                if resp.status_code in [403, 404]:
                    self.handle_error_bypass(
                        fuzzed_params,
                        is_json=(self.ctx.method != "GET"),
                    )

                score, reasons = self.analyzer.compare(resp)

                if score > 0.4:
                    sequential_anomalies += 1
                    hook_type = "HOOK_ANOMALY"
                    if sequential_anomalies > 1:
                        hook_type = f"HOOK_ANOMALY_SEQUENCE_{sequential_anomalies}"

                    details = ",".join(reasons)
                    logger.log_console(
                        f"Anomaly ({score:.2f}) on {key}: {details}", "WARN"
                    )
                    logger.log_file(
                        self.ctx.url,
                        self.ctx.method,
                        "FUZZING",
                        key,
                        payload,
                        resp.status_code,
                        resp.size - self.baseline.size,
                        score,
                        hook_type,
                    )
                else:
                    sequential_anomalies = 0

    def test_parameter_pollution(self):
        logger.log_console(
            f"Starting HPP Suite on {self.ctx.url}", "INFO"
        )

        base_params = self.ctx.params
        if not isinstance(base_params, dict):
            return

        for key, val in base_params.items():
            scenarios = [
                ("DUPE", [(key, val), (key, "pollute")]),
                ("ARRAY", [(f"{key}[]", val), (f"{key}[]", "pollute")]),
                ("INDEXED", [(f"{key}[0]", val), (f"{key}[1]", "pollute")]),
                ("MIXED", [(key, val), (f"{key}[]", "pollute")]),
                ("NULL_BYTE", [(f"{key}\0", "pollute")]),
                ("CASE", [(key.upper(), "pollute")]),
                (
                    "UNICODE",
                    [
                        (
                            key.replace("a", "α") if "a" in key else key,
                            "pollute",
                        )
                    ],
                ),
            ]

            for s_name, data in scenarios:
                current_payload = []
                for k, v in base_params.items():
                    if k != key:
                        current_payload.append((k, v))

                current_payload.extend(data)

                if self.ctx.method == "GET":
                    resp = self.engine.send(
                        self.ctx.url,
                        self.ctx.method,
                        self.ctx.headers,
                        current_payload,
                    )
                else:
                    headers_mod = self.ctx.headers.copy()
                    headers_mod[
                        "Content-Type"
                    ] = "application/x-www-form-urlencoded"
                    resp = self.engine.send(
                        self.ctx.url,
                        self.ctx.method,
                        headers_mod,
                        current_payload,
                        is_json=False,
                    )

                if resp:
                    score, reasons = self.analyzer.compare(resp)
                    if score > 0.5:
                        logger.log_console(
                            f"HPP Vuln ({s_name}) on {key}", "CRITICAL"
                        )
                        logger.log_file(
                            self.ctx.url,
                            self.ctx.method,
                            "HPP",
                            key,
                            s_name,
                            resp.status_code,
                            resp.size - self.baseline.size,
                            score,
                            "POLLUTION_VULN",
                        )
