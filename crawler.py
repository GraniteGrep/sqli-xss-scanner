import time
from typing import List, Tuple, Dict, Optional
from urllib.parse import urljoin, urldefrag, urlparse, urlunparse, parse_qsl, urlencode
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC

try:
    import tldextract
except ImportError:
    tldextract = None

PAGE_WAIT = 5

def _normalize_url(base: str, link: str) -> Optional[str]:
    if not link: return None
    link = link.strip()
    if link.lower().startswith(("mailto:", "javascript:", "tel:", "data:", "#")):
        return None
    try:
        joined = urljoin(base, link)
        joined, _ = urldefrag(joined)
        parsed = urlparse(joined)
    except Exception:
        return None

    if parsed.scheme not in ("http", "https"):
        return None

    netloc = parsed.netloc
    # Strip default ports
    if netloc.endswith(":80") and parsed.scheme == "http":
        netloc = netloc.rsplit(":", 1)[0]
    if netloc.endswith(":443") and parsed.scheme == "https":
        netloc = netloc.rsplit(":", 1)[0]

    try:
        qs = parse_qsl(parsed.query, keep_blank_values=True)
        query = urlencode(sorted(qs), doseq=True) if qs else ""
    except Exception:
        query = ""

    return urlunparse((parsed.scheme, netloc, parsed.path or "/", "", query, ""))

def _get_page_meta(driver) -> Tuple[str, List[str]]:
    try:
        title = driver.title.strip()
    except Exception:
        title = ""

    links = set()
    try:
        # Fast extraction via JS is more stable than finding elements one by one
        hrefs = driver.execute_script("""
            var links = [];
            document.querySelectorAll('a, [role="link"], button').forEach(e => {
                links.push(e.href || e.getAttribute('data-href') || e.getAttribute('formaction'));
            });
            return links;
        """)
        for h in hrefs:
            if h: links.add(h)
    except Exception:
        pass
        
    return title, list(links)

def crawl_site(driver, start: str, max_pages: int = 200, max_depth: int = 3) -> List[Dict]:
    parsed_origin = urlparse(start)
    origin_base = parsed_origin.netloc
    
    if tldextract:
        try:
            origin_base = tldextract.extract(start).registered_domain
        except Exception:
            pass

    seen = set()
    queue = [(start, 0)]
    results = []

    while queue and len(results) < max_pages:
        url, depth = queue.pop(0)
        norm_url = _normalize_url(url, url) or url
        
        if norm_url in seen: continue
        seen.add(norm_url)

        try:
            driver.get(url)
            WebDriverWait(driver, PAGE_WAIT).until(EC.presence_of_element_located((By.TAG_NAME, "body")))
            title, raw_links = _get_page_meta(driver)
            
            results.append({"url": norm_url, "title": title})
            
            if depth < max_depth:
                for link in raw_links:
                    n = _normalize_url(url, link)
                    if not n: continue
                    
                    # Domain scope check
                    link_host = urlparse(n).netloc
                    link_base = link_host
                    if tldextract:
                        try:
                            link_base = tldextract.extract(n).registered_domain
                        except Exception:
                            pass
                            
                    if link_base == origin_base or link_host == parsed_origin.netloc:
                        if n not in seen:
                            queue.append((n, depth + 1))
                            
        except Exception:
            continue
            
    return results