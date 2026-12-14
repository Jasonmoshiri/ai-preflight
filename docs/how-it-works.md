# How it works

ai-preflight is about 4,600 lines of Rust on the standard library alone, plus the lab. Each check is a short step whose failure
says which step broke. This page follows one host through those steps, then describes the lab.

## 1. Which routes to test

Apps and browsers often leave a corporate machine by different ways, so the first job is to find both.

- **What apps and SDKs use:** `https_proxy`, `HTTPS_PROXY`, then `all_proxy`, with `NO_PROXY` exceptions. Python's
  `requests`, Node's agents, curl and the AI SDKs follow these.
- **What browsers use:**
  - Windows: the WinINET setting in the registry (`ProxyEnable`, `ProxyServer`, `ProxyOverride`, `AutoConfigURL`),
    read through `RegGetValueW`. When "Automatically detect settings" is on (a flag in the
    `DefaultConnectionSettings` blob) and no PAC address is set, it fetches `http://wpad/wpad.dat`, as browsers do.
    The WinHTTP setting that Windows services use is shown too.
  - macOS: `scutil --proxy`.
  - Linux has no single desktop setting, so only the environment counts.
- **PAC files** are fetched (plain HTTP) but not run. ai-preflight lists the proxies named after `PROXY` and `HTTPS`
  in the script, and tests the first one when no other system proxy is set.

When the two routes differ, both are tested and the report shows each under its own "via" line. `--proxy URL` or
`--proxy none` replaces discovery with one route.

## 2. Name lookup and connection

The system resolver runs on a thread with a time limit, because a blocked resolver can otherwise hang for minutes.
With `--dns`, ai-preflight builds the query itself and asks that server over UDP, with a random query id, and reads
the answer code: NXDOMAIN, REFUSED, SERVFAIL. Answers of `0.0.0.0` or `::` count as a DNS filter's sinkhole; private
addresses are flagged, since they often mean an internal filter zone.

It then tries up to three addresses in turn: the first answer, the first of the other family (IPv6 or IPv4), then
one more. If IPv6 fails and IPv4 works, that is its own warning: apps that try IPv6 first stall before they fall back.

## 3. Through a proxy

On a proxy route it sends `CONNECT host:443`, with `Proxy-Authorization: Basic` when the proxy address carries a user
name and password. The answer is sorted by what IT has to do about it:

| Proxy answer | Finding |
|---|---|
| 200 | tunnel opened; the checks go on inside it |
| 407 with `Basic` | asks for a password, which apps can be given in `HTTPS_PROXY` |
| 407 with only `NTLM`, `Negotiate` or `Kerberos` | wants Windows sign-in, which most SDKs can't do |
| 407 after a password was sent | the password was turned down |
| 403 | blocked by policy; the block page's `<title>` is shown, since it usually names the category |
| 502, 503, 504 | the proxy can't reach the provider itself |
| no HTTP at all | not a proxy |

Passwords are never printed: URLs are shown without their user part, and the lab checks the report for the password.

## 4. Reading the certificate without a TLS library

ai-preflight sends its own TLS ClientHello, offering TLS 1.2 only, with the host name (SNI) and two protocols,
`h2` and `http/1.1` (ALPN). In TLS 1.2 the server's answer, the ServerHello and the Certificate message, travels
unencrypted, so ai-preflight reads both and hangs up. That gives the certificate chain the network actually
delivers and the protocol the server picked, which is the HTTP/2 check.

Whatever is in the middle has to answer that hello, so an inspection box can't hide its certificate. The ways it can
go wrong are findings too:

| What came back | Finding |
|---|---|
| ServerHello and certificates | judged below |
| alert `protocol_version` | the server speaks only TLS 1.3, which encrypts the certificate: skipped, not failed |
| another alert | a box in the middle refused the hello |
| the connection closed or reset right after the hello | a firewall that filters by name (SNI) |
| nothing within the time limit | a stall: a firewall that filters by name, or an overloaded server |
| plain HTTP | a proxy or a sign-in page answered instead |

## 5. Judging the certificate

A small DER parser reads each certificate's issuer and subject (common name and organization), its dates and its DNS
names. The leaf certificate is then checked in this order:

1. Wrong name or dates: reported with what the certificate says instead.
2. Self-signed: either a box in the middle or a server not set up for public use; the report says both.
3. The issuer, against three lists:
   - names given with `--trust-issuer` count as fine, whatever the other lists say;
   - about 50 name fragments from inspection products (Zscaler, Netskope, Palo Alto, Fortinet, Cisco Umbrella,
     Forcepoint, Broadcom, Sophos, Check Point, Cloudflare's gateway, antivirus web shields, mitmproxy and others):
     the report names the vendor;
   - organizations that run public CAs (Google Trust Services, Let's Encrypt, DigiCert, Sectigo, Amazon, Microsoft
     and others): the provider's own certificate.

   Any other issuer counts as replaced in the middle, and the report says how to name it with `--trust-issuer` if
   it is a CA the company already trusts. The inspection list is checked before the public one so that, for
   example, Cloudflare's inspection gateway isn't taken for Cloudflare's public CA.

With `--save-certs DIR`, the chain the box presented is written as PEM: the file IT hands to Node
(`NODE_EXTRA_CA_CERTS`) or Python (`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`).

## 6. The encrypted legs: the system's curl

A WebSocket upgrade and a streamed reply happen inside TLS, so they need a full TLS client. Rather than ship one,
ai-preflight drives the `curl` the system already has (on Windows, `%SystemRoot%\System32\curl.exe` first), through
the same route it tested:

- `--noproxy *` and `--resolve host:port:ip` on the direct route, so curl uses the address that was just checked;
- `--proxy ... --proxytunnel` on a proxy route;
- `-K -`: headers that carry keys and the proxy password go to curl on its standard input, never on its command line,
  where other programs could read them;
- `--ssl-revoke-best-effort` on Windows, because behind a proxy the revocation servers are often out of reach and
  Windows' curl would otherwise refuse every certificate;
- `-N --http1.1 -i`, so the reply comes back unbuffered, with its headers, over the protocol the checks are about.

curl itself answered one question in the wrong way: given an unrequested 101, it printed it only when the connection
closed, 8 seconds later for Gemini. The WebSocket check therefore reads curl's live `-v` trace and takes the time
the response line arrived. Request lines in the trace, which could hold headers, are never kept.

If curl is missing, both checks are skipped and the report says why.

## 7. The WebSocket check

ai-preflight sends an upgrade with a random `Sec-WebSocket-Key` and computes the `Sec-WebSocket-Accept` the server
must return (SHA-1, written for this, and checked against RFC 6455's example). A 101 with the right accept proves the
whole path carries WebSockets. When the upgrade fails, it sends a plain request to the same address as a control,
which separates the cases:

| Upgrade | Plain request | Finding |
|---|---|---|
| 101, right accept | not needed | ok |
| 101, wrong accept | not needed | something answered for the server |
| same answer as plain, not an error | e.g. 426 | the upgrade headers were removed on the way |
| an error, e.g. 403 | something else, e.g. 426 | a box in the middle blocks WebSocket upgrades |
| an error | the same error | the box blocks the whole site |
| connection cut | answered | a box in the middle cuts WebSockets |

## 8. Timing a stream

With `--stream`, ai-preflight asks each provider whose key is set to count from 1 to 60, streamed:

| Provider | Request |
|---|---|
| OpenAI | `POST /v1/chat/completions`, `stream: true` |
| Anthropic | `POST /v1/messages`, `stream: true`, effort `low` |
| Gemini | `POST /v1beta/models/{model}:streamGenerateContent?alt=sse` |

`--model provider=name` picks the model. With `--stream-url`, it times any server-sent-events address with a plain
GET instead, for example `ai-preflight serve` (30 events, 50 ms apart) placed behind the company's own front door.

It records when each event, a block ending in a blank line, finished arriving, then sorts the arrival times:

| Shape | Rule | Finding |
|---|---|---|
| too short | fewer than 5 events | can't judge |
| all at once | the first and last event within 30 ms of each other | a box holds the reply until it ends |
| in blocks | 10 or more events, and at least 40% of them in one burst (gaps of 5 ms or less) | a box releases the reply in blocks |
| piece by piece | anything else | ok |

A 401, or a 400 whose body complains about the key, means the path is open and the key is the problem; an unknown
model is reported the same way.

## 9. The steps at the end

Every finding carries a code (`proxy.auth.windows`, `tls.swapped`, `stream.buffered`, ...). The advice turns each
code into one step and lists the hosts it applies to, in a fixed order: DNS, connection, proxy, certificate, trust,
WebSockets, streaming, keys, HTTP/2. When the direct route fails but the system proxy works, the first step is to set
`HTTPS_PROXY` to that proxy. `--json` prints the same report, codes included, for tickets and scripts.

## The lab

`tests/fakes` builds a customer network on 127.0.0.1 from parts that know nothing of ai-preflight:

- **a DNS server** for `*.lab.test` that answers NXDOMAIN for `blocked.lab.test`, `0.0.0.0` for
  `sinkhole.lab.test`, and nothing at all for `silent.lab.test`;
- **an AI provider** that answers a TLS hello with a made-up certificate from "WE1, Google Trust Services" and `h2`,
  and plain HTTP with `ai-preflight serve`'s `/stream` and `/ws`. A hello naming `filtered.lab.test` gets the
  connection cut, as a firewall that filters by name does;
- **a proxy** that can ask for a password (Basic), ask for Windows sign-in, or swap certificates. As an inspection box
  it answers TLS hellos with "Example Corp TLS Inspection CA" and HTTP/1.1, then reads the HTTP inside the tunnel,
  where it can hold the reply until the end, release it in blocks of a few hundred bytes, strip the upgrade headers,
  or answer upgrades with a block page.

The fake TLS servers send only the first flight of a handshake, which is all ai-preflight reads. A full TLS server
would need a TLS library, so the lab runs the WebSocket and streaming checks over plain HTTP through the same proxy
tunnel: the same code paths, without the encryption. With real providers, those checks run over TLS through curl.

`tests/lab.rs` runs the tool against each network and checks the finding's code and wording, and for several
networks the step it leads to. The
lab needs nothing from the internet, so it runs the same way on CI's Windows, macOS and Linux machines.
