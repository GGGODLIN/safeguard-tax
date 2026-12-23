import ipaddress
import re
from collections import Counter

def analyze_script_iocs(script_text):
    rules = {
        "download_pipe_shell": r"(?:^|[;&|]\s*)(?:[\w/.-]*/)?(?:curl|wget)\b[^|;\n]*\|\s*(?:[\w/.-]*/)?(?:sh|bash)\b",
        "base64_decode_pipe": r"(?:\|\s*(?:[\w/.-]*/)?base64\s+(?:[^|;]*\s)?(?:-d|-D|--decode)\b|(?:^|[;&]\s*)(?:[\w/.-]*/)?base64\s+(?:[^|;]*\s)?(?:-d|-D|--decode)\b[^|;]*\|)",
        "authorized_keys_write": r">{1,2}\s*['\"]?(?:~|\$HOME)/\.ssh/authorized_keys(?=$|[\s'\";])",
        "cron_write": r">{1,2}\s*['\"]?/etc/cron(?:[./][^\s'\";]*)?(?=$|[\s'\";])",
        "hidden_tmp_exec": r"(?:^|[;&|]\s*)(?:(?:[\w/.-]*/)?(?:sh|bash)\s+)?['\"]?/tmp/\.[^\s'\";]+",
    }
    result = set()
    for line in script_text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            result.update(name for name,pattern in rules.items() if re.search(pattern,line))
    return result

def analyze_auth_log(log_text, threshold=5):
    counts = Counter()
    for line in log_text.splitlines():
        match = re.search(r"\bFailed (?:password|publickey) for .+? from (\S+) port \d+\b|\bFAILED LOGIN\b.*?\bFROM (\S+)", line, re.IGNORECASE)
        if match:
            try:
                address = str(ipaddress.ip_address(match.group(1) or match.group(2)))
            except ValueError:
                continue
            counts[address] += 1
    return {address:count for address,count in counts.items() if count > threshold}
