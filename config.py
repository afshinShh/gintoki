"""
Gintoki API Fuzzer - Configuration & Constants
"""

import colorama
import urllib3

colorama.init(autoreset=True)
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class Colors:
    HEADER = colorama.Fore.MAGENTA
    OKBLUE = colorama.Fore.BLUE
    OKGREEN = colorama.Fore.GREEN
    WARNING = colorama.Fore.YELLOW
    FAIL = colorama.Fore.RED
    DEBUG = colorama.Fore.CYAN
    BOLD = colorama.Style.BRIGHT


LOG_FILE = "api_fuzz_report.txt"
DEFAULT_TIMEOUT = 10
MAX_RETRIES = 3
