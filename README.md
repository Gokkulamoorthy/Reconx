# reconx

Reconx is an async reconnaissance CLI tool for security practitioners. It aggregates data from Shodan and certificate transparency logs, resolves subdomains, probes HTTP services, checks for common misconfigurations, and prioritizes risk.

## Installation

```bash
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
pip install -r requirements.txt
```

Optionally install the package in editable mode:

```bash
pip install -e .
```

## Configuration

Edit `reconx/config/config.yaml`:

```yaml
shodan_api_key: "YOUR_SHODAN_KEY"
virustotal_api_key: ""
discord_webhook: ""
threads: 50
cache_ttl_hours: 24
timeout_seconds: 5
monitor_interval_hours: 6
```

## Usage

Run as a module:

```bash
python -m reconx reconx example.com
```

Or if you expose a console script pointing to `reconx.main:main`, simply:

```bash
reconx example.com
```

### Examples

- Basic scan:

  ```bash
  python -m reconx reconx example.com
  ```

- JSON output:

  ```bash
  python -m reconx reconx example.com -o json
  ```

- Silent mode (subdomains only) piped to `httpx`:

  ```bash
  python -m reconx reconx example.com -o json --silent | httpx
  ```

- Use specific sources and higher concurrency:

  ```bash
  python -m reconx reconx example.com -s shodan,crtsh -t 100
  ```

- Monitor mode with webhook:

  ```bash
  python -m reconx reconx example.com --monitor --webhook https://discord.com/api/webhooks/...
  ```

- Disable cache and export CSV:

  ```bash
  python -m reconx reconx example.com --no-cache -o csv > results.csv
  ```

