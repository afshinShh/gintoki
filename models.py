"""
Gintoki API Fuzzer - Data Structures
"""

from dataclasses import dataclass
from typing import Any, Dict, List, Optional


@dataclass
class ResponseData:
    status_code: int
    headers: Dict[str, str]
    body: str
    response_time: float
    size: int
    word_count: int
    lines: int
    content_type: str


@dataclass
class FuzzContext:
    url: str
    method: str
    headers: Dict[str, str]
    params: Dict[str, Any]
    payloads: List[str]
    verbose: bool = False
    proxy: Optional[str] = None
