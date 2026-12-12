# ip-purity-check

Score how "clean" an IP address looks, from 0 to 100 — is it a regular
residential/ISP address, or does it look like a proxy, VPN, Tor exit node,
or datacenter range?

Zero dependencies, no API key, Node.js ≥ 18. It combines several free
public signals:

- **ip-api.com** and **ipwho.is** — geolocation, ISP/ASN, proxy/VPN/hosting flags
- **DNS blocklists** — Spamhaus ZEN, SpamCop, Barracuda (plain DNS queries)
- **Tor exit list** — via the Tor Project's DNS list
- **Reverse DNS + organisation-name heuristics** — datacenter/VPN keywords

## Usage

```bash
# Check your own public IP
node bin/cli.js

# Check specific IPs
node bin/cli.js 8.8.8.8 73.114.20.15

# Machine-readable
node bin/cli.js --json 8.8.8.8
```

Example output:

```
73.114.20.15  score 100/100 (A) — Clean — looks like a regular residential/ISP address
  location : Denver, Colorado, United States
  network  : Comcast Cable Communications · AS7922
  reverse  : c-73-114-20-15.hsd1.co.comcast.net
   0  No proxy/VPN/hosting/blocklist signals found
```

As a library:

```js
import { checkIp, scoreSignals, myIp } from 'ip-purity-check';

const result = await checkIp('8.8.8.8');
console.log(result.score, result.grade, result.verdict, result.reasons);
```

`scoreSignals(signals)` is the pure scoring function (no network), so you
can feed it signals from your own data sources.

## How scoring works

Starts at 100 and deducts per signal: Tor exit −45, VPN flag −35, proxy
flag −30, hosting/datacenter flag −30, VPN-looking organisation −25,
datacenter-looking organisation −20, each DNS blocklist listing −15
(capped at −30). Grades: A ≥ 90, B ≥ 75, C ≥ 55, D ≥ 35, F below that.
Every deduction is listed in `reasons`, so the score is explainable
rather than a black box.

## Limitations (honest ones)

- Free data sources disagree with each other and lag behind reality;
  treat the score as a heuristic, not ground truth. A "clean" score does
  not prove an address is residential, and a low score does not prove abuse.
- DNS blocklist and Tor checks need a DNS resolver that returns real
  answers. Spamhaus refuses queries from large public resolvers, and
  fake-IP proxy resolvers neutralise these checks (the tool detects
  non-`127.0.0.0/8` answers and ignores them instead of false-flagging).
- ip-api.com's free endpoint is HTTP-only and rate-limited (45 req/min);
  ipwho.is has its own free-tier limits. Fine for occasional checks,
  not for bulk scanning.
- IPv6 addresses get geolocation/ASN/flag checks, but DNSBL and Tor
  checks are IPv4-only.

## Web version

A fuller browser version with more data sources, per-source evidence and
11 languages lives at **[tomai.uk — IP Purity Check](https://tomai.uk/en/tools/ip-purity)**
(free, no signup). This repo is the small open-source core of the same idea.

## Tests

```bash
npm test   # node --test, no network needed
```

## License

MIT
