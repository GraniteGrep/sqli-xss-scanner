import re
import time
import difflib
import string
import secrets
from dataclasses import dataclass, asdict
from typing import List, Dict, Tuple
from urllib.parse import urlparse, urlencode, parse_qs, urlunparse

from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC

ERROR_PATTERNS = re.compile(
    r"(SQL syntax|SQLSTATE|mysql|mysqli|pg_query|PostgreSQL|ORA-\d+|ODBC|JET|DB2|Unclosed quotation mark)",
    re.I,
)

@dataclass
class Finding:
    url: str
    vector: str
    location: str
    payload: str
    technique: str
    evidence: str
    severity: str = "High"

    def asdict(self) -> Dict:
        return asdict(self)

def _scan_query_params(driver, url: str) -> List[Finding]:
    findings = []
    parsed = urlparse(url)
    qs = parse_qs(parsed.query, keep_blank_values=True)
    if not qs: return findings

    # Baseline
    try:
        driver.get(url)
        base_html = driver.page_source or ""
    except Exception:
        return findings

    # 1. Error-based (Fastest)
    for p in ["'", '"', "';", "')"]:
        for k in qs:
            inj = qs.copy()
            inj[k] = [p]
            test_url = urlunparse(parsed._replace(query=urlencode(inj, doseq=True)))
            try:
                driver.get(test_url)
                if ERROR_PATTERNS.search(driver.page_source or ""):
                    findings.append(Finding(test_url, "query", k, p, "error", "DB Error Message"))
                    return findings # Return early on confirm to save time
            except Exception:
                pass

    # 2. Boolean-based (Difflib)
    t_payload = "' OR 1=1 -- "
    f_payload = "' AND 1=2 -- "
    
    for k in qs:
        inj_t = qs.copy(); inj_t[k] = [t_payload]
        inj_f = qs.copy(); inj_f[k] = [f_payload]
        
        try:
            driver.get(urlunparse(parsed._replace(query=urlencode(inj_t, doseq=True))))
            html_t = driver.page_source or ""
            
            driver.get(urlunparse(parsed._replace(query=urlencode(inj_f, doseq=True))))
            html_f = driver.page_source or ""
            
            sim_t = difflib.SequenceMatcher(None, base_html, html_t).ratio()
            sim_f = difflib.SequenceMatcher(None, base_html, html_f).ratio()
            
            if sim_t > 0.95 and sim_f < 0.90:
                findings.append(Finding(url, "query", k, t_payload, "boolean", f"Structure Divergence (T:{sim_t:.2f} F:{sim_f:.2f})", "Medium"))
        except Exception:
            pass

    return findings

def scan_sqli(driver, url: str) -> List[Dict]:
    out = _scan_query_params(driver, url)
    return [f.asdict() for f in out]