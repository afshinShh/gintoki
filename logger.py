"""
Gintoki API Fuzzer - Logging
"""

import os
from datetime import datetime

from config import LOG_FILE, Colors


class Logger:
    def __init__(self):
        if not os.path.exists(LOG_FILE):
            with open(LOG_FILE, "w") as f:
                f.write(
                    "TIMESTAMP | URL | METHOD | TEST_TYPE | PARAMETER | PAYLOAD | STATUS | SIZE_DIFF | ANOMALY_SCORE | HOOK_TYPE\n"
                )

    def log_console(self, message: str, level: str = "INFO"):
        timestamp = datetime.now().strftime("%H:%M:%S")
        prefix = ""
        if level == "INFO":
            prefix = f"{Colors.OKBLUE}[*]"
        elif level == "SUCCESS":
            prefix = f"{Colors.OKGREEN}[+]"
        elif level == "WARN":
            prefix = f"{Colors.WARNING}[!]"
        elif level in ("CRITICAL", "FAIL"):
            prefix = f"{Colors.FAIL}[CRITICAL]"
        elif level == "DEBUG":
            prefix = f"{Colors.DEBUG}[DEBUG]"
        elif level == "HEADER":
            prefix = f"{Colors.HEADER}"

        print(f"{prefix} {timestamp} {message}")

    def log_file(self, url, method, test_type, param, payload, status, size_diff, score, hook_type):
        timestamp = datetime.now().isoformat()
        clean_payload = str(payload).replace("\n", " ").replace("|", "PIPE")[:50]
        line = f"{timestamp} | {url} | {method} | {test_type} | {param} | {clean_payload} | {status} | {size_diff} | {score:.2f} | {hook_type}\n"

        with open(LOG_FILE, "a") as f:
            f.write(line)


logger = Logger()
