"""
Gintoki API Fuzzer - Utility Functions
"""

import difflib
import json
import os
import random
import string
from typing import Dict, List

from logger import logger


class Utils:
    @staticmethod
    def generate_random_string(length=8):
        return "".join(random.choices(string.ascii_letters + string.digits, k=length))

    @staticmethod
    def load_file(filepath: str) -> List[str]:
        if not filepath or not os.path.exists(filepath):
            return []
        with open(filepath, "r", encoding="utf-8") as f:
            return [line.strip() for line in f if line.strip()]

    @staticmethod
    def load_json(filepath: str) -> Dict:
        if not filepath or not os.path.exists(filepath):
            return {}
        try:
            with open(filepath, "r") as f:
                return json.load(f)
        except json.JSONDecodeError:
            logger.log_console(f"Failed to parse JSON: {filepath}", "WARN")
            return {}

    @staticmethod
    def flatten_json(
        y: Dict, delimiter: str = "[", close_delimiter: str = "]"
    ) -> Dict:
        out = {}

        def flatten(x, name=""):
            if type(x) is dict:
                for a in x:
                    flatten(x[a], name + a + delimiter if name else a)
            elif type(x) is list:
                for i, a in enumerate(x):
                    flatten(a, name + str(i) + delimiter)
            else:
                k = (
                    name[:-1] + close_delimiter
                    if name.endswith(delimiter)
                    else name
                )
                out[k] = x

        flatten(y)
        return out

    @staticmethod
    def similarity_ratio(a: str, b: str) -> float:
        return difflib.SequenceMatcher(None, a, b).ratio()
