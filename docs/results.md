# Results

What ai-preflight found on real services, and what it reports for each network in the lab. Runs from 2026-12-14
on Windows 11 with curl 8.23.0, on a home connection with no proxy.

## The AI providers

| Provider | Certificate issuer | HTTP/2 | WebSocket upgrade, no key | Streaming with a made-up key |
|---|---|---|---|---|
| OpenAI (`api.openai.com`) | WE1, Google Trust Services | yes | 101 with a valid accept, about 240 ms (`/v1/realtime`) | 401: reported as a key problem |
| Anthropic (`api.anthropic.com`) | WE1, Google Trust Services | yes | no WebSocket API, skipped | 401: reported as a key problem |
| Google Gemini (`generativelanguage.googleapis.com`) | WE2, Google Trust Services | yes | 101 with a valid accept, about 110 ms (Live API) | 400 `API_KEY_INVALID`: reported as a key problem |
| Mistral (`api.mistral.ai`, as `--target`) | WE1, Google Trust Services | yes | not checked | not checked |
| Amazon Bedrock (`bedrock-runtime.us-east-1.amazonaws.com`, as `--target`) | Amazon RSA 2048 S22 | yes | not checked | not checked |

Three things learned here changed the code:

- **The realtime endpoints upgrade before they ask for a key.** OpenAI's and Gemini's WebSocket endpoints send 101
  to an upgrade with no key, then close the socket. So the WebSocket check needs no key, and a 101 with the right
  `Sec-WebSocket-Accept` proves the whole path lets WebSockets through.
- **Gemini turns a bad key down with 400, not 401.** The streaming check first counted that as a failed request. It
  now reads the error body, sees that the complaint is about the key, and reports "the path is open, the key is the
  problem".
- **curl holds an unrequested 101 until it exits.** Asked for a plain response, curl printed Gemini's 101 only when
  the connection closed: 8 seconds later. The WebSocket check now reads curl's live trace (`-v`) instead, so the
  time shown is the network's, not curl's.

The real run, as printed:

```text
ai-preflight 0.1.0  |  windows  |  2026-12-14 10:20 UTC
Proxy settings on this machine
  HTTPS_PROXY        not set: apps and SDKs connect directly
  Windows setting    "Automatically detect settings" is on; no WPAD server answered
  WinHTTP            direct (used by Windows services)
WebSocket and streaming checks use C:\WINDOWS\System32\curl.exe (curl 8.23.0)
Streaming not timed: add --stream (uses OPENAI_API_KEY and the like) or --stream-url

OpenAI (api.openai.com:443)
  via direct (no HTTPS_PROXY: what apps and SDKs do)
    [ok]   name lookup  2606:4700:7::f3, 2a06:98c1:58::f3 +2 more (17 ms, system resolver)
    [ok]   connection   [2606:4700:7::f3]:443 (44 ms)
    [ok]   certificate  the provider's own: issued by WE1 (Google Trust Services), a public CA, valid until 2027-02-01
    [ok]   HTTP/2       accepted by the server
    [ok]   WebSocket    upgrade accepted: 101 with a matching Sec-WebSocket-Accept (238 ms)

Anthropic (api.anthropic.com:443)
  via direct (no HTTPS_PROXY: what apps and SDKs do)
    [ok]   name lookup  2607:6bc0::10, 160.79.104.10 (0 ms, system resolver)
    [ok]   connection   [2607:6bc0::10]:443 (26 ms)
    [ok]   certificate  the provider's own: issued by WE1 (Google Trust Services), a public CA, valid until 2027-02-17
    [ok]   HTTP/2       accepted by the server

Google Gemini (generativelanguage.googleapis.com:443)
  via direct (no HTTPS_PROXY: what apps and SDKs do)
    [ok]   name lookup  2001:4860:4847:400::, 2001:4860:4844:400:: +14 more (20 ms, system resolver)
    [ok]   connection   [2001:4860:4847:400::]:443 (35 ms)
    [ok]   certificate  the provider's own: issued by WE2 (Google Trust Services), a public CA, valid until 2027-02-22
    [ok]   HTTP/2       accepted by the server
    [ok]   WebSocket    upgrade accepted: 101 with a matching Sec-WebSocket-Accept (114 ms)

Nothing to fix: every check passed.
```

With made-up keys and `--stream`:

```text
OpenAI (api.openai.com:443)
    [warn] streaming    the provider turned the key down ("HTTP/1.1 401 Unauthorized"): the path is open, the key is the problem
Anthropic (api.anthropic.com:443)
    [warn] streaming    the provider turned the key down ("HTTP/1.1 401 Unauthorized"): the path is open, the key is the problem
Google Gemini (generativelanguage.googleapis.com:443)
    [warn] streaming    the provider turned the key down ("HTTP/1.1 400 Bad Request"): the path is open, the key is the problem
What to do
  1. The provider turned down the key or model for api.openai.com, api.anthropic.com and generativelanguage.googleapis.com: that is an account matter, not a network one.
```

## Broken certificates on public test hosts

[badssl.com](https://badssl.com) serves certificates that are wrong on purpose. Its servers are slow at times: some
runs stalled after the hello, which is why a stall now gets its own, more careful step.

| Host | Reported |
|---|---|
| `expired.badssl.com` | issued by COMODO RSA Domain Validation Secure Server CA but expired on 2015-04-12 |
| `wrong.host.badssl.com` | issued by YR2 (Let's Encrypt) but made out for `*.badssl.com, badssl.com`, not `wrong.host.badssl.com` |
| `self-signed.badssl.com` | self-signed by `*.badssl.com` (BadSSL): a box in the middle, or a server not set up for public use; accepted once named with `--trust-issuer badssl` |
| `untrusted-root.badssl.com` | replaced in the middle: issued by BadSSL Untrusted Root Certificate Authority, which is not a public CA |

The self-signed host first came out as "replaced in the middle" and as an inspection box. That was wrong, since a
self-signed certificate can just as well be the server's own; it now has its own finding and its own advice.

## Proxies, by hand

Before the lab existed, a 60-line throwaway proxy checked the proxy code on a real machine:

| Proxy answer | Reported |
|---|---|
| 407 with `Basic` | asks for a user name and password (Basic) |
| right user name and password in `--proxy` | tunnel opened, WebSocket ok; the password never printed |
| wrong user name and password | turned down the user name and password in the proxy address (407) |
| 407 with `NTLM` and `Negotiate` | asks for Windows sign-in (Negotiate, NTLM), which most AI SDKs can't do |
| 403 with an HTML block page | refused the tunnel: 403 Forbidden, with the block page's title, "Access Denied - Category: Generative AI" |
| nothing listening | can't reach the proxy: refused |
| set in `HTTPS_PROXY` | tested as the apps' route, beside the direct one |

`--dns` asked 1.1.1.1 and 9.9.9.9 directly, got NXDOMAIN for a made-up name through 8.8.8.8, and timed out on
192.0.2.1, a documentation address where nothing answers.

## The lab

`cargo run --example lab` builds each fake network, runs the same code as the `ai-preflight` program against it, and
prints the report. The ports change from run to run. `tests/lab.rs` runs the same networks as tests.

```text
=============== 1. A clean network, no proxy ===============

ai-preflight 0.1.0  |  windows  |  2026-12-14 10:24 UTC
WebSocket and streaming checks use C:\WINDOWS\System32\curl.exe (curl 8.23.0)

https://api.lab.test:61185
  via direct (--proxy none)
    [ok]   name lookup  127.0.0.1 (0 ms, DNS server 127.0.0.1:50493)
    [ok]   connection   127.0.0.1:61185 (0 ms)
    [ok]   certificate  the server's own: issued by WE1 (Google Trust Services), a public CA, valid until 2099-12-31
    [ok]   HTTP/2       accepted by the server

http://api.lab.test:61185
  via direct (--proxy none)
    [ok]   name lookup  127.0.0.1 (1 ms, DNS server 127.0.0.1:50493)
    [ok]   connection   127.0.0.1:61185 (0 ms)
    [ok]   WebSocket    upgrade accepted: 101 with a matching Sec-WebSocket-Accept (28 ms)
    [ok]   streaming    arrived piece by piece: 21 events between 47 ms and 816 ms

Nothing to fix: every check passed.
(exit code 0)

=============== 2. A plain proxy that only opens tunnels ===============

ai-preflight 0.1.0  |  windows  |  2026-12-14 10:24 UTC
WebSocket and streaming checks use C:\WINDOWS\System32\curl.exe (curl 8.23.0)

https://api.lab.test:61185
  via http://127.0.0.1:61186 (--proxy)
    [ok]   proxy        tunnel to api.lab.test:61185 opened (0 ms)
    [ok]   certificate  the server's own: issued by WE1 (Google Trust Services), a public CA, valid until 2099-12-31
    [ok]   HTTP/2       accepted by the server

http://api.lab.test:61185
  via http://127.0.0.1:61186 (--proxy)
    [ok]   proxy        tunnel to api.lab.test:61185 opened (0 ms)
    [ok]   WebSocket    upgrade accepted: 101 with a matching Sec-WebSocket-Accept (6 ms)
    [ok]   streaming    arrived piece by piece: 21 events between 47 ms and 817 ms

Nothing to fix: every check passed.
(exit code 0)

=============== 3. A proxy that wants a password ===============

ai-preflight 0.1.0  |  windows  |  2026-12-14 10:24 UTC
WebSocket and streaming checks use C:\WINDOWS\System32\curl.exe (curl 8.23.0)

https://api.lab.test:61185
  via http://127.0.0.1:61187 (--proxy)
    [FAIL] proxy        asks for a user name and password (Basic)

http://api.lab.test:61185
  via http://127.0.0.1:61187 (--proxy)
    [FAIL] proxy        asks for a user name and password (Basic)

What to do
  1. The proxy asks for a password for api.lab.test: give the app proxy credentials (HTTPS_PROXY=http://USER:PASS@proxy:port), or ask IT to exempt these hosts from proxy sign-in.
(exit code 1)

=============== 4. A proxy that wants Windows sign-in ===============

ai-preflight 0.1.0  |  windows  |  2026-12-14 10:24 UTC
WebSocket and streaming checks use C:\WINDOWS\System32\curl.exe (curl 8.23.0)

https://api.lab.test:61185
  via http://127.0.0.1:61188 (--proxy)
    [FAIL] proxy        asks for Windows sign-in (Negotiate, NTLM), which most AI SDKs can't do

http://api.lab.test:61185
  via http://127.0.0.1:61188 (--proxy)
    [FAIL] proxy        asks for Windows sign-in (Negotiate, NTLM), which most AI SDKs can't do

What to do
  1. The proxy wants Windows sign-in (NTLM or Kerberos) for api.lab.test, which most AI SDKs can't do: ask IT to exempt these hosts from proxy sign-in, or allow a service account with a password.
(exit code 1)

=============== 5. An inspection box that holds replies and blocks WebSockets ===============

ai-preflight 0.1.0  |  windows  |  2026-12-14 10:24 UTC
WebSocket and streaming checks use C:\WINDOWS\System32\curl.exe (curl 8.23.0)

https://api.lab.test:61185
  via http://127.0.0.1:61189 (--proxy)
    [ok]   proxy        tunnel to api.lab.test:61185 opened (0 ms)
    [FAIL] certificate  replaced in the middle: issued by Example Corp TLS Inspection CA (Example Corp), a TLS inspection certificate
    [warn] HTTP/2       the inspection box chose http/1.1 instead: REST calls and streaming still work; gRPC clients need HTTP/2

http://api.lab.test:61185
  via http://127.0.0.1:61189 (--proxy)
    [ok]   proxy        tunnel to api.lab.test:61185 opened (0 ms)
    [FAIL] WebSocket    refused: "HTTP/1.1 403 Forbidden" while a plain request gets "HTTP/1.1 426 Upgrade Required": a box in the middle blocks WebSocket upgrades
    [FAIL] streaming    all 21 events arrived at once, after 816 ms: a box in the middle holds the reply until it ends

What to do
  1. A TLS inspection box decrypts traffic to api.lab.test. Best: ask IT to exempt these hosts from inspection, which also keeps streaming and WebSockets intact. Otherwise apps that keep their own CA list need the inspection CA (rerun with --save-certs DIR to get it): NODE_EXTRA_CA_CERTS for Node, SSL_CERT_FILE or REQUESTS_CA_BUNDLE for Python.
  2. WebSocket upgrades to api.lab.test are blocked: ask IT to allow WebSockets to these hosts (voice and realtime features need them).
  3. A box holds streamed replies from api.lab.test instead of passing them on: ask IT to exempt these hosts from content scanning (text/event-stream responses), or from inspection altogether.
  4. HTTP/2 is not available to api.lab.test: fine for REST and streaming, but gRPC-based clients need it.
(exit code 1)

=============== 6. An inspection box that sends replies in batches and strips upgrades ===============

ai-preflight 0.1.0  |  windows  |  2026-12-14 10:24 UTC
WebSocket and streaming checks use C:\WINDOWS\System32\curl.exe (curl 8.23.0)

https://api.lab.test:61185
  via http://127.0.0.1:61190 (--proxy)
    [ok]   proxy        tunnel to api.lab.test:61185 opened (0 ms)
    [FAIL] certificate  replaced in the middle: issued by Example Corp TLS Inspection CA (Example Corp), a TLS inspection certificate
    [warn] HTTP/2       the inspection box chose http/1.1 instead: REST calls and streaming still work; gRPC clients need HTTP/2

http://api.lab.test:61185
  via http://127.0.0.1:61190 (--proxy)
    [ok]   proxy        tunnel to api.lab.test:61185 opened (0 ms)
    [FAIL] WebSocket    the server answered "HTTP/1.1 426 Upgrade Required", as it does to a plain request: a box in the middle removed the upgrade headers
    [FAIL] streaming    arrived in 3 batches (10 of 21 events in one): a box in the middle releases the reply in blocks

What to do
  1. A TLS inspection box decrypts traffic to api.lab.test. Best: ask IT to exempt these hosts from inspection, which also keeps streaming and WebSockets intact. Otherwise apps that keep their own CA list need the inspection CA (rerun with --save-certs DIR to get it): NODE_EXTRA_CA_CERTS for Node, SSL_CERT_FILE or REQUESTS_CA_BUNDLE for Python.
  2. WebSocket upgrades to api.lab.test are blocked: ask IT to allow WebSockets to these hosts (voice and realtime features need them).
  3. A box holds streamed replies from api.lab.test instead of passing them on: ask IT to exempt these hosts from content scanning (text/event-stream responses), or from inspection altogether.
  4. HTTP/2 is not available to api.lab.test: fine for REST and streaming, but gRPC-based clients need it.
(exit code 1)

=============== 7. DNS that blocks one name, and a firewall that cuts another ===============

ai-preflight 0.1.0  |  windows  |  2026-12-14 10:24 UTC
Streaming not timed: add --stream (uses OPENAI_API_KEY and the like) or --stream-url

https://blocked.lab.test:61185
  via direct (--proxy none)
    [FAIL] name lookup  no address (NXDOMAIN: the server says the name does not exist, DNS server 127.0.0.1:50493): check the name, or whether DNS here filters it

https://filtered.lab.test:61185
  via direct (--proxy none)
    [ok]   name lookup  127.0.0.1 (0 ms, DNS server 127.0.0.1:50493)
    [ok]   connection   127.0.0.1:61185 (0 ms)
    [FAIL] certificate  connection closed without a word right after the hello naming filtered.lab.test: a firewall filters this name

What to do
  1. Ask IT to let DNS resolve blocked.lab.test: the resolver here blocks or filters these names.
  2. A firewall filters connections to filtered.lab.test by name: ask IT to allow these hosts.
(exit code 1)
```
