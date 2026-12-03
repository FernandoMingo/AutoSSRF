# AutoSSRF blind discovery

AutoSSRF detects server-side requests that do not return their response
(blind SSRF). It runs a callback receiver and injects a unique URL token into
a known request template or common URL parameter names. A callback confirms
that the target server made an outbound request.

The callback listener must be reachable from the target. For a remote target,
route a public host and port to the machine running AutoSSRF, then use that
public origin as `--callback-base-url`. The built-in receiver speaks HTTP; put
a TLS reverse proxy in front if you need HTTPS:

```sh
python3 autossrf.py \
  --endpoint 'https://app.example/fetch' \
  --callback-base-url 'http://scanner.example:8000' \
  --listen-host 0.0.0.0 --listen-port 8000
```

By default, the tool checks eight common query names (`url`, `uri`, `target`,
`dest`, `destination`, `link`, `src`, `source`), one request per name. Specify
names with repeated `--param` options to change the candidates. Use
`--template 'https://app.example/fetch?url={url}'` instead to test one known
input. `--wait` controls how long it waits for each callback.

`CONFIRMED` means the target contacted the callback receiver. `NOT CONFIRMED`
does not prove the target is safe; it may block outbound traffic or take longer
to make the request. The tool does not crawl pages, follow redirects, or try
internal addresses. Use it only against systems you are authorized to test.

Run the local end-to-end self-check with `python3 -m unittest`.
