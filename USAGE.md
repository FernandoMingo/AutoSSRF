# SSRF entry-point discovery

`autossrf.py` crawls a configured lab origin, uses optional seed endpoints or a
local JSON OpenAPI document, and tests likely URL inputs with unique callback
URLs. Its reusable API is `discover(config) -> list[SSRFEntryPoint]`. It does
not fetch internal services or extract response data.

Example `lab-config.json`:

```json
{
  "base_url": "http://vuln-app:8080/",
  "callback_base_url": "http://autossrf:8000",
  "listen_host": "0.0.0.0",
  "listen_port": 8000,
  "timeout": 5,
  "callback_wait": 2,
  "max_pages": 20,
  "max_requests": 100,
  "openapi_spec": "openapi.json",
  "seed_endpoints": [
    {"url": "/fetch", "method": "GET", "params": {"url": "https://example.test/"}},
    {"url": "/lookup", "method": "POST", "json": {"resource": {"endpoint": "https://example.test/"}}},
    {"url": "/preview", "method": "POST", "form": {"image_url": "https://example.test/", "size": "small"}}
  ]
}
```

Run `python3 autossrf.py --config lab-config.json`. The callback listener must
be reachable from the lab application, and the callback origin must differ
from the target origin. The port in `callback_base_url` must either be `0`
(advertise whichever port the listener actually bound, which is the safest
choice) or match `listen_port` exactly; otherwise the config is rejected, since
a mismatch would send callbacks to a port nothing is listening on and silently
turn confirmed findings into `candidate` ones. Crawl requests and probes stay on the configured
target origin; redirects and external links are not followed. OpenAPI input is
JSON and may use local `$ref`s. Seed endpoint URLs must also stay on the
configured origin.

Use `--json-out findings.json` to save structured results, or
`--json-out -` to print JSON. Each finding includes the HTTP method, endpoint,
parameter and location, a reconstructable request template, probe ID, response
status, callback evidence, classification, and explanation.

Statuses are `confirmed` (matching callback received), `candidate` (accepted
input without callback proof), `blocked` (response explicitly says the URL
input was rejected), and `inconclusive` (request failure or insufficient
response evidence). A callback confirms server-side HTTP fetching; it does not
prove access to restricted internal services. Run the local tests with
`python3 -m unittest`.
