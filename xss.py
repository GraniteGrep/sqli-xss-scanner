import secrets
import string
import urllib.parse
from dataclasses import dataclass, asdict
from typing import List, Dict
from urllib.parse import urlparse, urlencode, parse_qs, urlunparse

from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC

@dataclass
class Finding:
    url: str
    vector: str
    location: str
    payload: str
    technique: str
    evidence: str

    def asdict(self) -> Dict:
        return asdict(self)

TEMPLATES = [
    "<script>window.xss='{t}';</script>",
    "\"/><script>window.xss='{t}';</script>",
    "<img src=x onerror=window.xss='{t}'>",
    "javascript:window.xss='{t}'"
]

def scan_xss(driver, url: str) -> List[Dict]:
    findings = []
    parsed = urlparse(url)
    qs = parse_qs(parsed.query, keep_blank_values=True)
    if not qs: return findings

    for k in qs:
        for tpl in TEMPLATES:
            token = ''.join(secrets.choice(string.ascii_letters) for _ in range(8))
            payload = tpl.format(t=token)
            
            inj = qs.copy()
            inj[k] = [payload]
            test_url = urlunparse(parsed._replace(query=urlencode(inj, doseq=True)))
            
            try:
                driver.get(test_url)
                
                # Check 1: Reflected in source
                src = driver.page_source or ""
                if payload in src:
                    findings.append(Finding(test_url, "query", k, payload, "reflection", "Payload found in source").asdict())
                    break # Stop if found
                
                # Check 2: JS Execution
                res = driver.execute_script("return window.xss;")
                if res == token:
                    findings.append(Finding(test_url, "query", k, payload, "exec", "JS Execution Confirmed").asdict())
                    break
            except Exception:
                pass
                
    return findings