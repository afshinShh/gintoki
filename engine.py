"""
Gintoki API Fuzzer - HTTP Request Engine
"""

import time
from typing import Any, Dict, Optional

import colorama
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from config import Colors, DEFAULT_TIMEOUT, MAX_RETRIES
from logger import logger
from models import ResponseData


class RequestEngine:
    def __init__(self, verbose: bool = False, proxy: Optional[str] = None):
        self.session = requests.Session()
        self.verbose = verbose

        if proxy:
            self.session.proxies = {
                "http": proxy,
                "https": proxy,
            }

        retries = Retry(
            total=MAX_RETRIES,
            backoff_factor=0.3,
            status_forcelist=[500, 502, 503, 504],
        )
        self.session.mount("http://", HTTPAdapter(max_retries=retries))
        self.session.mount("https://", HTTPAdapter(max_retries=retries))
        self.backoff_time = 5.0
        self.max_backoff = 300.0

    def send(
        self,
        url: str,
        method: str,
        headers: Dict,
        params: Any,
        is_json: bool = True,
    ) -> Optional[ResponseData]:
        current_wait = self.backoff_time

        while True:
            try:
                start_time = time.time()

                req_args = {
                    "headers": headers,
                    "timeout": DEFAULT_TIMEOUT,
                    "verify": False,
                }

                if method.upper() == "GET":
                    req_args["params"] = params
                else:
                    if is_json:
                        req_args["json"] = params
                    else:
                        req_args["data"] = params

                resp = self.session.request(method, url, **req_args)
                duration = time.time() - start_time
                response_data = ResponseData(
                    status_code=resp.status_code,
                    headers=dict(resp.headers),
                    body=resp.text,
                    response_time=duration,
                    size=len(resp.content),
                    word_count=len(resp.text.split()),
                    lines=len(resp.text.splitlines()),
                    content_type=resp.headers.get("Content-Type", ""),
                )

                if self.verbose:
                    req_preview = (
                        str(params)[:100] + "..."
                        if len(str(params)) > 100
                        else str(params)
                    )
                    body_preview = (
                        resp.text[:100].replace("\n", " ") + "..."
                        if len(resp.text) > 100
                        else resp.text.replace("\n", " ")
                    )
                    log_msg = (
                        f"\n    {Colors.BOLD}REQ :{colorama.Style.RESET_ALL} {method} {url} | DATA: {req_preview}"
                        f"\n    {Colors.BOLD}RESP:{colorama.Style.RESET_ALL} {resp.status_code} | TIME: {response_data.response_time:.2f}s | SIZE: {response_data.size}b | BODY: {body_preview}"
                    )
                    logger.log_console(log_msg, "DEBUG")

                if resp.status_code == 429 or "RATE" in resp.text.upper():
                    logger.log_console(
                        f"Rate Limit Hit ({url}). Sleeping {current_wait}s...",
                        "WARN",
                    )
                    logger.log_file(
                        url, method, "RATE_LIMIT", "ALL", "N/A", 429, 0, 1.0, "RATE_LIMIT"
                    )
                    time.sleep(current_wait)
                    current_wait = min(current_wait * 2, self.max_backoff)
                    continue
                else:
                    current_wait = self.backoff_time

                return response_data

            except requests.exceptions.RequestException as e:
                logger.log_console(f"Network Error: {e}", "WARN")
                return None
            except Exception as e:
                logger.log_console(f"Unexpected Error: {e}", "FAIL")
                return None
