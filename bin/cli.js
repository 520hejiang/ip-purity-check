#!/usr/bin/env node
import { checkIp, myIp } from '../src/index.js';

const args = process.argv.slice(2);
const json = args.includes('--json');
const positional = args.filter((a) => !a.startsWith('--'));

if (args.includes('--help') || args.includes('-h')) {
  console.log(`ip-purity-check — score how "clean" an IP address looks (0-100)

Usage:
  ip-purity-check <ip> [more ips...]   Check one or more IPs
  ip-purity-check                       Check your own public IP
  ip-purity-check --json <ip>           Machine-readable output

Signals: ip-api.com + ipwho.is (proxy/VPN/hosting flags, ASN/ISP),
DNS blocklists (Spamhaus ZEN, SpamCop, Barracuda), Tor exit list,
reverse DNS and organisation-name heuristics. Free, no API key.

Web version with more data sources: https://tomai.uk/en/tools/ip-purity`);
  process.exit(0);
}

let ips = positional;
if (ips.length === 0) {
  try {
    ips = [await myIp()];
  } catch (e) {
    console.error(`Could not determine your public IP: ${e.message}`);
    process.exit(1);
  }
}

let failed = false;
const results = [];
for (const ip of ips) {
  try {
    results.push(await checkIp(ip));
  } catch (e) {
    failed = true;
    results.push({ ip, error: e.message });
  }
}

if (json) {
  console.log(JSON.stringify(results.length === 1 ? results[0] : results, null, 2));
} else {
  for (const r of results) {
    if (r.error) {
      console.log(`${r.ip}: ERROR — ${r.error}`);
      continue;
    }
    if (!r.public) {
      console.log(`${r.ip}: non-public address — ${r.note}`);
      continue;
    }
    const loc = [r.location.city, r.location.region, r.location.country]
      .filter(Boolean).join(', ');
    console.log(`${r.ip}  score ${r.score}/100 (${r.grade}) — ${r.verdict}`);
    if (loc) console.log(`  location : ${loc}`);
    console.log(`  network  : ${[r.network.isp, r.network.asn].filter(Boolean).join(' · ') || 'unknown'}`);
    if (r.network.rdns) console.log(`  reverse  : ${r.network.rdns}`);
    for (const reason of r.reasons) {
      console.log(`  ${reason.points < 0 ? reason.points : ' 0'}  ${reason.text}`);
    }
    if (r.errors.length > 0) {
      console.log(`  (some sources failed: ${r.errors.join('; ')})`);
    }
  }
}

process.exit(failed ? 1 : 0);
