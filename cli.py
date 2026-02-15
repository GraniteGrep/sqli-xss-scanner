import sys
import json
import csv
import string
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Dict
from collections import defaultdict

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn, TimeElapsedColumn
from rich import box
from rich.rule import Rule
from rich.text import Text

from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.chrome.service import Service
from webdriver_manager.chrome import ChromeDriverManager

from crawler import crawl_site
from sqli import scan_sqli
from xss import scan_xss

console = Console()

REPORT_DIR = Path(__file__).resolve().parent / "reports"
REPORT_DIR.mkdir(parents=True, exist_ok=True)

MENU = """
[1] Scan a single webpage for SQLi
[2] Crawl site and scan for SQLi
[3] Scan a single webpage for XSS
[4] Crawl site and scan for XSS
[5] Crawl once, scan for SQLi + XSS
[6] Exit
"""

def print_banner():
    console.clear()
    console.print(Rule(style="dim white"))
    console.print("[bold]SQLi & XSS Vulnerability Scanner[/bold]", justify="center")
    console.print(Rule(style="dim white"))
    console.print(MENU.strip())
    console.print(Rule(style="dim white"))

def make_driver(headless=True):
    opts = Options()
    if headless:
        try:
            opts.add_argument("--headless=new")
        except Exception:
            opts.add_argument("--headless")
    opts.add_argument("--no-sandbox")
    opts.add_argument("--disable-dev-shm-usage")
    opts.add_argument("--window-size=1366,900")
    opts.add_argument("--disable-gpu")
    opts.add_argument("--disable-extensions")
    opts.add_argument("--disable-notifications")
    opts.add_argument("--lang=en-US")
    opts.add_experimental_option("excludeSwitches", ["enable-logging"])
    # Functional User-Agent
    opts.add_argument("--user-agent=SQLi-XSS-Scanner/1.0 (+research)")
    
    service = Service(ChromeDriverManager().install())
    return webdriver.Chrome(service=service, options=opts)

_SAFE_CHARS = "-_.() " + string.ascii_letters + string.digits

def _safe_name(s: str, maxlen: int = 80) -> str:
    if not s:
        return "target"
    s = s.replace("://", "_").replace("/", "_")
    out = "".join(ch for ch in s if ch in _SAFE_CHARS)
    out = out[:maxlen].rstrip(" _-.()")
    return out or "target"

def _ts() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

def save_json(obj, prefix, tag="findings"):
    safe = _safe_name(prefix)
    p = REPORT_DIR / f"{tag}_{safe}_{_ts()}.json"
    with p.open("w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False)
    return p

def save_csv(findings: List[Dict], prefix: str):
    safe = _safe_name(prefix)
    p = REPORT_DIR / f"findings_{safe}_{_ts()}.csv"
    if not findings:
        with p.open("w", encoding="utf-8", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["no_findings"])
        return p
    common_keys = ["url", "vector", "location", "payload", "technique", "evidence", "severity"]
    other_keys = sorted({k for it in findings for k in it.keys() if k not in common_keys})
    keys = common_keys + other_keys
    with p.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=keys)
        writer.writeheader()
        for r in findings:
            writer.writerow({k: r.get(k, "") for k in keys})
    return p

def save_txt_report(pages: List[Dict], findings: List[Dict], base_url: str):
    safe = _safe_name(base_url)
    p = REPORT_DIR / f"report_{safe}_{_ts()}.txt"
    with p.open("w", encoding="utf-8") as f:
        f.write(f"Scan Report for {base_url}\nGenerated: {datetime.now(timezone.utc).isoformat()}\n\n")
        f.write(f"Pages crawled: {len(pages)}\n")
        f.write(f"Vulnerabilities found: {len(findings)}\n\n")
        f.write("=== Pages ===\n")
        for i, pg in enumerate(pages, 1):
            f.write(f"[{i}] {pg.get('url')}  (Title: {pg.get('title','')})\n")
        f.write("\n=== Findings (grouped) ===\n")
        if not findings:
            f.write("No findings detected\n")
        else:
            grouped = group_findings(findings)
            for page, vulns in grouped.items():
                f.write(f"\nPage: {page}\n")
                for v in vulns:
                    f.write(f"  - [{v.get('severity')}] {v.get('technique')} via {v.get('vector')} ({v.get('location')})\n")
                    f.write(f"    Payload: {v.get('payload','')}\n")
    return p

def classify_severity(technique: str) -> str:
    t = (technique or "").lower()
    if t in ("exec", "time", "union", "error"):
        return "High"
    if t == "boolean":
        return "Medium"
    if t == "reflection":
        return "Low"
    return "Info"

def group_findings(findings: List[Dict]) -> Dict[str, List[Dict]]:
    grouped = defaultdict(list)
    for f in findings:
        item = dict(f)
        item["severity"] = classify_severity(item.get("technique", ""))
        page = item.get("url", "<unknown>")
        grouped[page].append(item)
    return grouped

def render_pages_table(pages: List[Dict]):
    tbl = Table(box=box.SIMPLE, expand=True)
    tbl.add_column("No", width=4, justify="right")
    tbl.add_column("URL", overflow="fold")
    tbl.add_column("Title", overflow="fold")
    for i, p in enumerate(pages, 1):
        tbl.add_row(str(i), p.get("url", ""), p.get("title", ""))
    return tbl

def render_findings_grouped(findings: List[Dict]):
    grouped = group_findings(findings)
    panels = []
    for page, vulns in grouped.items():
        t = Table(box=box.MINIMAL, expand=True)
        t.add_column("Sev", style="bold")
        t.add_column("Type")
        t.add_column("Vector")
        t.add_column("Payload")
        for v in vulns:
            sev = v.get("severity", "")
            style = "red" if sev == "High" else "yellow" if sev == "Medium" else "blue"
            t.add_row(
                Text(sev, style=style),
                v.get("technique", ""),
                f"{v.get('vector')} ({v.get('location')})",
                str(v.get('payload', ""))
            )
        panels.append(Panel(t, title=page, border_style="white"))
    return panels

def _single_page_meta(url: str) -> List[Dict]:
    return [{"url": url, "title": "Single Scan", "num_links": 0, "num_forms": 0}]

def run_scan(mode, target, max_pages=200, max_depth=5):
    driver = make_driver(headless=True)
    pages = []
    findings = []
    
    try:
        # Crawl Phase (if needed)
        if mode in [2, 4, 5]:
            with Progress(SpinnerColumn(), TextColumn("[cyan]Crawling..."), BarColumn(), TimeElapsedColumn()) as p:
                task = p.add_task("crawl", total=max_pages)
                pages = crawl_site(driver, target, max_pages=max_pages, max_depth=max_depth)
                p.update(task, completed=len(pages))
            console.print(render_pages_table(pages))
        else:
            pages = _single_page_meta(target)

        # Scan Phase
        targets = pages if mode in [2, 4, 5] else [{"url": target}]
        with Progress(SpinnerColumn(), TextColumn("[magenta]Scanning..."), BarColumn(), TimeElapsedColumn()) as p:
            task = p.add_task("scan", total=len(targets))
            for pg in targets:
                url = pg.get("url")
                
                if mode in [1, 2, 5]: # SQLi
                    fs = scan_sqli(driver, url) or []
                    findings.extend(fs)
                
                if mode in [3, 4, 5]: # XSS
                    fs = scan_xss(driver, url) or []
                    findings.extend(fs)
                
                p.advance(task)

        # Results
        console.print(Rule(title="[bold red]Scan Results", style="red"))
        if findings:
            for panel in render_findings_grouped(findings):
                console.print(panel)
        else:
            console.print(Panel("No vulnerabilities detected.", border_style="green"))
            
        save_artifacts(pages, findings, target)

    except Exception as e:
        console.print(f"[bold red]Error:[/bold red] {e}")
    finally:
        driver.quit()

def save_artifacts(pages, findings, base_url):
    j1 = save_json(pages, base_url, tag="pages")
    j2 = save_json(findings, base_url, tag="findings")
    cpath = save_csv(findings, base_url)
    tpath = save_txt_report(pages, findings, base_url)
    console.print(f"[green]Reports saved to {REPORT_DIR}[/green]")

def main():
    print_banner()
    while True:
        choice = console.input("[bold]Select option → [/bold]").strip()
        if choice == "6":
            sys.exit(0)
            
        target = console.input("Target URL → ").strip()
        if not target: continue
        
        mode = int(choice)
        if mode not in [1, 2, 3, 4, 5]:
            console.print("[red]Invalid selection[/red]")
            continue
            
        max_pages = 200
        max_depth = 5
        
        if mode in [2, 4, 5]:
            mp = console.input("Max pages (200) → ").strip()
            max_pages = int(mp) if mp.isdigit() else 200
            
            md = console.input("Max depth (5) → ").strip()
            max_depth = int(md) if md.isdigit() else 5
            
        run_scan(mode, target, max_pages, max_depth)
        print_banner()

if __name__ == "__main__":
    main()