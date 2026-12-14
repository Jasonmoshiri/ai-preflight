# ai-preflight

One program a customer's IT team runs to find out whether AI apps will work on their network, before anyone rolls
one out.

> The first thing I send a new customer's IT team.

AI rollouts inside companies rarely fail on the model. They fail on the network, in ways that all look like "the AI
is broken":

- a proxy asks for a password, or for Windows sign-in, which the SDK can't give;
- a TLS inspection box swaps the certificate, and Node or Python, which keep their own CA list, refuse it;
- a content scanner holds a streamed reply until it ends, so the chat sits frozen and then dumps the whole answer;
- a firewall drops WebSocket upgrades, so voice and realtime features never connect;
- DNS or the firewall filters the "Generative AI" category.

A browser test passes on the same machine, because browsers use the system proxy and the system's certificates while
apps and SDKs read `HTTPS_PROXY` and their own lists. ai-preflight checks what the apps need, for each AI provider,
on both routes, and ends with numbered steps IT can act on. It is one executable with nothing to install.

## What it checks

| Check | How | What it catches |
|---|---|---|
| name lookup | the system resolver, or a DNS server you name with `--dns` | NXDOMAIN, refused, sinkholed to `0.0.0.0`, no answer |
| connection | TCP to each address, IPv6 and IPv4 | refused, reset, timed out |
| proxy | finds it the way apps do (`HTTPS_PROXY`) and the way browsers do (Windows or macOS setting, PAC, WPAD), and opens a tunnel through each | a password prompt (Basic), Windows sign-in (NTLM, Kerberos), a block page (its title is shown), a dead upstream |
| certificate | reads the server's certificate out of the TLS handshake | a swapped certificate (the inspection vendor is named when it is known), a wrong name, expired, self-signed, a firewall that cuts the connection by name |
| HTTP/2 | the protocol the server picks in that same handshake | an inspection box that falls back to HTTP/1.1 |
| WebSocket | a real upgrade to the provider's realtime endpoint, compared with a plain request to the same address | upgrade headers stripped, upgrades refused, a bad accept key |
| streaming | with `--stream` and a key, times every event of a short streamed reply | replies that arrive all at once, or in a few large blocks |

OpenAI's and Gemini's realtime endpoints answer an upgrade without a key, so the WebSocket check needs none. Anthropic
has no WebSocket API, so it is skipped there.

## See it

A run on a clean network, against the real providers:

```text
ai-preflight 0.1.0  |  windows  |  2026-12-14 10:20 UTC
Proxy settings on this machine
  HTTPS_PROXY        not set: apps and SDKs connect directly
  Windows setting    "Automatically detect settings" is on; no WPAD server answered
  WinHTTP            direct (used by Windows services)

OpenAI (api.openai.com:443)
  via direct (no HTTPS_PROXY: what apps and SDKs do)
    [ok]   name lookup  2606:4700:7::f3, 2a06:98c1:58::f3 +2 more (17 ms, system resolver)
    [ok]   connection   [2606:4700:7::f3]:443 (44 ms)
    [ok]   certificate  the provider's own: issued by WE1 (Google Trust Services), a public CA, valid until 2027-02-01
    [ok]   HTTP/2       accepted by the server
    [ok]   WebSocket    upgrade accepted: 101 with a matching Sec-WebSocket-Accept (238 ms)
...
Nothing to fix: every check passed.
```

And one from the lab below: a corporate inspection box that holds streamed replies and blocks WebSockets.

```text
https://api.lab.test:49864
  via http://127.0.0.1:49868 (--proxy)
    [ok]   proxy        tunnel to api.lab.test:49864 opened (0 ms)
    [FAIL] certificate  replaced in the middle: issued by Example Corp TLS Inspection CA (Example Corp), a TLS inspection certificate
    [warn] HTTP/2       the inspection box chose http/1.1 instead: REST calls and streaming still work; gRPC clients need HTTP/2

http://api.lab.test:49864
  via http://127.0.0.1:49868 (--proxy)
    [ok]   proxy        tunnel to api.lab.test:49864 opened (0 ms)
    [FAIL] WebSocket    refused: "HTTP/1.1 403 Forbidden" while a plain request gets "HTTP/1.1 426 Upgrade Required": a box in the middle blocks WebSocket upgrades
    [FAIL] streaming    all 21 events arrived at once, after 815 ms: a box in the middle holds the reply until it ends

What to do
  1. A TLS inspection box decrypts traffic to api.lab.test. Best: ask IT to exempt these hosts from inspection, which also keeps streaming and WebSockets intact. Otherwise apps that keep their own CA list need the inspection CA (rerun with --save-certs DIR to get it): NODE_EXTRA_CA_CERTS for Node, SSL_CERT_FILE or REQUESTS_CA_BUNDLE for Python.
  2. WebSocket upgrades to api.lab.test are blocked: ask IT to allow WebSockets to these hosts (voice and realtime features need them).
  3. A box holds streamed replies from api.lab.test instead of passing them on: ask IT to exempt these hosts from content scanning (text/event-stream responses), or from inspection altogether.
  4. HTTP/2 is not available to api.lab.test: fine for REST and streaming, but gRPC-based clients need it.
```

All seven lab reports, and what the real providers answered, are in [docs/results.md](docs/results.md).

## The proof: a lab of fake networks

A network check is only worth something if it catches the broken network. [tests/fakes](tests/fakes/mod.rs) builds
each one on the test machine: a DNS server that blocks or sinkholes names, a fake provider with a public-CA style
certificate, and a proxy that can be told to ask for a password, ask for Windows sign-in, swap certificates, hold or
batch streamed replies, and strip or block WebSocket upgrades. [tests/lab.rs](tests/lab.rs) runs the real tool
against each and fails unless it reports the right finding:

| Network | Must report |
|---|---|
| clean, direct | every check ok, exit code 0 |
| clean proxy that only opens tunnels | every check ok, exit code 0 |
| DNS that blocks, sinkholes or ignores a name | NXDOMAIN, the `0.0.0.0` sinkhole, no answer |
| proxy that needs a password | asks for a password, and the password given on the command line never appears in the report |
| proxy that wants Windows sign-in | Windows sign-in, which most SDKs can't do |
| certificate-swapping proxy | the certificate was replaced, the chain saved with `--save-certs`, a known vendor named, and `--trust-issuer` accepted |
| buffering proxy | all events arrived at once; a proxy that releases them in blocks is caught too; one that only inspects still streams |
| proxy that blocks WebSockets | refused (403 against a 426 control); stripped headers are caught too |
| firewall that filters by name | the connection is cut right after the hello that names the host |
| closed port, dead proxy | refused, with the address |

```sh
cargo test                 # 45 unit tests and the 10 lab networks
cargo run --example lab    # prints the report for each network
```

## Build

You need Rust 1.80 or later. The project uses no crates: everything, down to the DNS client, the TLS handshake reader
and the certificate parser, is in `src/` on the standard library.

```sh
git clone https://github.com/Jasonmoshiri/ai-preflight
cd ai-preflight
cargo build --release
```

Hand IT the one file, `target/release/ai-preflight.exe` on Windows (about 600 KB). The WebSocket and streaming checks
use the system's `curl`, which ships with Windows 10 (1803 and later), Windows 11, macOS and most Linux systems.
Without it, those two checks are skipped and the report says so.

## Use

```text
ai-preflight [options]
ai-preflight serve [--bind ADDR]
```

| Command | What it does |
|---|---|
| `ai-preflight` | checks OpenAI, Anthropic and Gemini on every route this machine would use |
| `ai-preflight --stream` | also times a short streamed reply from each provider whose key is set (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`); a few cents at most |
| `ai-preflight --providers openai --model openai=gpt-4.1-mini --stream` | one provider, a chosen model |
| `ai-preflight --target https://llm-gateway.example.com` | adds your own gateway or proxy endpoint |
| `ai-preflight --ws-url wss://app.example.com/ws` | tries a WebSocket upgrade on your own address |
| `ai-preflight serve`, then `--stream-url https://app.example.com/stream` | times streaming through your own front door, with no key: `serve` sends 30 events, 50 ms apart |
| `ai-preflight --proxy http://proxy.example.com:8080` | tests only this proxy; `--proxy none` tests only the direct route |
| `ai-preflight --dns 10.0.0.53` | asks this DNS server directly |
| `ai-preflight --save-certs certs` | writes the certificates an inspection box presents, to hand to Node or Python |
| `ai-preflight --trust-issuer "Example Corp Root CA"` | counts a private CA you already trust as fine |
| `ai-preflight --json` | the same report as JSON, for a ticket or a script |

Exit code 0 means every check passed, 1 that something needs fixing, 2 a usage error. Keys are passed to `curl` on its
standard input, never on the command line, and go only to the provider. Proxy passwords are never printed.

## How it works

Each check is a short, plain step, written so that a failure says which step broke:

1. It finds the proxy the apps use and the proxy the browsers use, and treats them as two routes when they differ.
2. On each route it looks up the name, connects (or opens a tunnel through the proxy), and sends a TLS 1.2
   ClientHello. In TLS 1.2 the server's certificate chain and its HTTP/2 choice arrive unencrypted, so it reads them
   and hangs up. No TLS library is needed, and an inspection box can't hide its certificate.
3. It judges the issuer against a list of inspection products (Zscaler, Netskope, Palo Alto, Fortinet, and others)
   and a list of public CAs. Anything else counts as replaced in the middle, unless you name it with `--trust-issuer`.
4. For the WebSocket and streaming checks it hands the encrypted part to the system's `curl`, through the same route,
   and reads curl's live trace, so the timing is the network's and not curl's.
5. It turns the findings into steps, one per problem, worst first.

[docs/how-it-works.md](docs/how-it-works.md) has the details: the handshake, proxy discovery on each system, how
streaming is classified, and how the lab's fake networks are built.

## Limits

- It reads certificates by offering TLS 1.2. For a server that accepts only TLS 1.3, which encrypts the certificate,
  the report says so and skips the certificate and HTTP/2 lines. Every AI provider checked so far accepts TLS 1.2.
- It tests HTTP proxies that open tunnels (`CONNECT`). HTTPS and SOCKS proxies are not tested yet.
- It does not run PAC scripts. It lists the proxies named in one and tests the first, when no other system proxy is
  set.
- It reports that a proxy wants Windows sign-in; it does not try to sign in.
- I built and ran it on Windows. The macOS and Linux builds are compiled and tested by CI. On Linux it reads only
  the environment variables for the proxy; on macOS also `scutil --proxy`.
- `--stream` with real keys: I ran it against the providers only with invalid keys, and each one was reported as a
  key problem, not a network one. The timing itself is proven by the lab and against `ai-preflight serve`.
- "All at once" means every event arrived within 30 ms; "in blocks" means at least 40% of 10 or more events came in
  one burst. Those thresholds are a judgment, made on the lab's fake networks.

## Compared with

- **Network preflight tools** such as [can-i-reach](https://github.com/mcowser-p/can-i-reach) (TCP, UDP, ICMP and
  HTTP reachability from the host) and [aws-network-preflight](https://github.com/gcasanova/aws-network-preflight)
  (connectivity rules declared in YAML for AWS) check whether a host answers, not what AI apps need from it.
- **[Endpoint Doctor](https://pypi.org/project/apiwells/)** diagnoses OpenAI-compatible endpoints, including DNS,
  TLS, auth and broken streams. It is a Python install, and does not cover Anthropic's API or realtime WebSockets.
- **[netglance](https://timainge.github.io/netglance/reference/tools/tls/)** `tls verify` flags certificates signed
  by an unknown CA. That is one of the seven checks here.

The ones I found don't test proxy sign-in, inspection, WebSockets and streaming together, for the AI providers, in a
single file IT can run, and none ships fake networks proving each catch.

## How it's built

I ship software by directing AI coding agents and owning its correctness. ai-preflight was built with Claude Code. A
lab of fake networks checks it: ten tests build a broken network each (a buffering proxy, a certificate-swapping
proxy, a proxy that needs a password, blocked DNS, blocked WebSockets and more), and the run fails unless the tool
catches it. 45 unit tests cover the parsers, from DNS replies to certificates.

## License

MIT
