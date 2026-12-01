# AutoSSRF discovery

This standalone Python 3 tool checks a URL-fetch endpoint for **in-band** SSRF.
It needs a URL template with one `{url}` placeholder and a canary URL you
control that returns a unique marker in its response body.

```sh
python3 autossrf.py \
  --template 'https://app.example/fetch?url={url}' \
  --canary-url 'https://your-domain.example/autossrf-canary' \
  --marker 'random-unique-response-text'
```

The canary is checked directly first. AutoSSRF then makes one GET to the
supplied target template. The target and canary must have different origins
(scheme, host, and port), so a direct response from the canary cannot be
mistaken for a server-side fetch. `CONFIRMED` means the target response
included the marker. `NOT CONFIRMED` is inconclusive and does not rule out
blind SSRF. The tool does not crawl pages, guess parameter names, follow
redirects, or generate internal-address payloads. Use it only against systems
you are authorized to test.

Run the local self-check with `python3 -m unittest`.
