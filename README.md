# SQLi & XSS Vulnerability Scanner

This is an experimental Dynamic Application Security Testing (DAST) tool designed to assess modern, client-side rendered web applications.

Many traditional security scanners rely on parsing static HTML, which often means they miss links and forms generated dynamically by JavaScript. This tool takes a different approach by running a headless Chrome browser (Selenium). This allows it to "see" the application exactly as a user does, enabling it to audit Single Page Applications (SPAs) and complex navigation paths that request-based scanners often overlook.

## How It Works

The tool operates as a hybrid engine that combines recursive crawling with targeted vulnerability scanning.

### The Crawler
Instead of simply scraping `href` tags from the source code, the crawler parses the live Document Object Model (DOM). It identifies navigation targets by analyzing standard links, buttons, and `onclick` handlers. It enforces strict domain scoping to ensure the scanner stays within the target application and does not drift to external sites.

### SQL Injection (SQLi) Detection
We employ two distinct methods to identify SQL injection flaws:
1. **Error-Based Detection:** The scanner injects standard syntax characters (like `'` and `"`) and monitors the response for specific error messages from major database systems (MySQL, PostgreSQL, Oracle, and MSSQL).
2. **Boolean Structural Analysis:** For "blind" injections where no errors are displayed, the tool uses Python's `difflib` library to perform a structural comparison of the page. It injects logical tests (such as `OR 1=1` vs `AND 1=2`) and analyzes how the page structure changes. A significant divergence in the HTML structure suggests the database is interpreting the injected logic.

### Cross-Site Scripting (XSS) Detection
The tool focuses on reducing false positives by verifying execution rather than just matching patterns.
* **Active Verification:** Instead of just checking if a payload is reflected in the text, the scanner injects a JavaScript payload designed to assign a unique token to a specific window object (`window.xss`).
* **Execution Check:** It then queries the browser's execution context. If the token variable exists, it confirms that the JavaScript payload actually executed, proving the vulnerability exists.

### Form Scanning
Unlike many basic crawlers, this tool explicitly identifies and interacts with HTML forms. It parses input fields, populates them with test payloads, and submits the forms to test for vulnerabilities in data entry points.

## Limitations

As an experimental tool intended for educational and research purposes, it has specific limitations you should be aware of:
* **Performance:** Because the tool launches a full browser instance for crawling and scanning, it is significantly slower than non-browser-based scanners.
* **Authentication:** The scanner does not currently handle login flows or session management; it can only assess public-facing pages.
* **Navigation:** While it handles dynamic links well, it does not currently "guess" hidden API endpoints or traverse purely POST-based navigation flows.
* **Scope:** This is not a replacement for professional-grade enterprise scanners or manual penetration testing.

## Requirements

* Python 3.8 or higher
* Google Chrome (installed on the system)

## Installation

1.  Clone the repository:
    ```bash
    git clone https://github.com/GraniteGrep/sqli-xss-scanner.git
    cd sqli-xss-scanner
    ```

2.  Install the dependencies:
    ```bash
    pip install -r requirements.txt
    ```
    *Note: The `webdriver-manager` package will automatically handle the installation and configuration of the correct ChromeDriver for your system.*

## Usage

Run the main interface using the command line:

```bash
python cli.py

```

Follow the on-screen menu to select your scan mode. You can choose to scan a single specific URL or crawl the entire domain. Reports will be generated in the `reports/` directory in JSON, CSV, and text formats.

## Disclaimer

**Authorized Use Only.**
This software is provided for educational purposes and for testing systems you own or have explicit permission to test. The author is not responsible for any misuse or damage caused by this software.
