# vuln-app

Intentionally SSRF-vulnerable web app for the AutoSSRF lab. It is the lab's
single internet-facing entry point and is also attached to the `internal`
network, so a request it makes on your behalf can reach services you cannot
reach directly.

**Lab use only.** Every supplied URL is fetched server-side with no validation.
Do not run it anywhere reachable from a real network.

## Endpoints

| Method | Path       | SSRF sink                                    |
| ------ | ---------- | -------------------------------------------- |
| GET    | `/`        | landing page (crawlable links + a form)      |
| GET    | `/health`  | liveness probe; reports the active mode      |
| GET    | `/fetch`   | `?url=` is fetched server-side               |
| POST   | `/preview` | form field `image_url` is fetched            |
| POST   | `/lookup`  | JSON `{"resource": {"endpoint": "..."}}`     |

A successful fetch returns JSON with the upstream status and body, so internal
responses are reflected back to the client (in-band SSRF).

## Run

In the lab (from the repo root):

```bash
docker compose up -d --build vuln-app
curl "http://localhost:8080/fetch?url=http://example.test/"
```

## Test

```bash
cd docker/vuln-app
python -m unittest
```

## Modes

`VULN_APP_MODE` selects behaviour (default `vulnerable`). The default is always
vulnerable; a hardened configuration is added in a later stage, branching
inside `fetch_url()`.
