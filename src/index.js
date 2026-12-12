// ip-purity-check — score how "clean" an IP address looks.
//
// Combines several free, no-key signals:
//   - ip-api.com   (geolocation, ISP/ASN, proxy + hosting flags)
//   - ipwho.is     (geolocation, connection/ASN, security flags when present)
//   - DNS blocklists (Spamhaus ZEN, SpamCop, Barracuda) via plain DNS
//   - Tor exit-node check via the Tor Project DNS list
//   - Reverse DNS + ASN/organisation name heuristics (datacenter keywords)
//
// Zero dependencies. Node >= 18 (uses global fetch).

import dns from 'node:dns/promises';
import net from 'node:net';

const DATACENTER_KEYWORDS = [
  'amazon', 'aws', 'google cloud', 'microsoft azure', 'azure', 'digitalocean',
  'linode', 'akamai', 'vultr', 'ovh', 'hetzner', 'cloudflare', 'fastly',
  'oracle cloud', 'alibaba cloud', 'tencent cloud', 'hosting', 'datacenter',
  'data center', 'server', 'vps', 'colo', 'leaseweb', 'contabo', 'choopa',
  'm247', 'datacamp', 'hostinger', 'namecheap', 'godaddy', 'ionos', 'scaleway',
  'upcloud', 'kamatera', 'serverius', 'worldstream', 'fdcservers',
];

const VPN_KEYWORDS = [
  'vpn', 'nordvpn', 'expressvpn', 'surfshark', 'mullvad', 'protonvpn',
  'private internet access', 'pia', 'cyberghost', 'ipvanish', 'windscribe',
  'torguard', 'purevpn', 'hidemyass', 'astrill', 'vyprvpn', 'strongvpn',
];

const DNSBLS = [
  { name: 'Spamhaus ZEN', zone: 'zen.spamhaus.org' },
  { name: 'SpamCop', zone: 'bl.spamcop.net' },
  { name: 'Barracuda', zone: 'b.barracudacentral.org' },
];

/** True for private / loopback / link-local / documentation / CGNAT ranges. */
export function isNonPublicIp(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 169 && b === 254) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    if (a === 192 && b === 0) return true; // TEST-NET-1 / special
    if (a === 198 && (b === 51 || b === 18 || b === 19)) return true;
    if (a === 203 && b === 0) return true; // TEST-NET-3
    if (a >= 224) return true; // multicast / reserved
    return false;
  }
  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    return (
      lower === '::1' || lower === '::' ||
      lower.startsWith('fe8') || lower.startsWith('fe9') ||
      lower.startsWith('fea') || lower.startsWith('feb') || // link-local
      lower.startsWith('fc') || lower.startsWith('fd') || // unique-local
      lower.startsWith('2001:db8') // documentation
    );
  }
  return true;
}

function keywordHit(text, keywords) {
  if (!text) return null;
  const lower = String(text).toLowerCase();
  return keywords.find((k) => lower.includes(k)) ?? null;
}

/**
 * Pure scoring function (no network) so it can be unit-tested.
 * signals: {
 *   hosting?: boolean, proxy?: boolean, vpn?: boolean, tor?: boolean,
 *   mobile?: boolean, org?: string, isp?: string, asnOrg?: string,
 *   rdns?: string|null, dnsblListed?: string[]  // names of lists hit
 * }
 * Returns { score: 0-100, grade, verdict, reasons: [{points, text}] }
 */
export function scoreSignals(signals = {}) {
  const reasons = [];
  let score = 100;
  const deduct = (points, text) => {
    score -= points;
    reasons.push({ points: -points, text });
  };

  if (signals.tor) deduct(45, 'Tor exit node');
  if (signals.vpn) deduct(35, 'Flagged as VPN by a data source');
  if (signals.proxy) deduct(30, 'Flagged as proxy by a data source');
  if (signals.hosting) deduct(30, 'Flagged as hosting/datacenter range');

  const orgText = [signals.org, signals.isp, signals.asnOrg, signals.rdns]
    .filter(Boolean).join(' | ');
  const dcHit = keywordHit(orgText, DATACENTER_KEYWORDS);
  if (dcHit && !signals.hosting) {
    deduct(20, `Organisation/reverse-DNS looks like a datacenter ("${dcHit}")`);
  }
  const vpnHit = keywordHit(orgText, VPN_KEYWORDS);
  if (vpnHit && !signals.vpn) {
    deduct(25, `Organisation/reverse-DNS looks like a VPN provider ("${vpnHit}")`);
  }

  const listed = signals.dnsblListed ?? [];
  if (listed.length > 0) {
    deduct(Math.min(15 * listed.length, 30),
      `Listed on DNS blocklist(s): ${listed.join(', ')}`);
  }

  if (signals.mobile) {
    reasons.push({ points: 0, text: 'Mobile carrier range (usually residential-grade trust)' });
  }
  if (reasons.length === 0) {
    reasons.push({ points: 0, text: 'No proxy/VPN/hosting/blocklist signals found' });
  }

  score = Math.max(0, Math.min(100, score));
  const grade =
    score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 55 ? 'C' :
    score >= 35 ? 'D' : 'F';
  const verdict =
    score >= 90 ? 'Clean — looks like a regular residential/ISP address' :
    score >= 75 ? 'Mostly clean — minor risk signals' :
    score >= 55 ? 'Mixed — some anonymisation/hosting signals' :
    score >= 35 ? 'Risky — likely proxy, VPN or datacenter' :
    'Very risky — multiple strong anonymisation/abuse signals';

  return { score, grade, verdict, reasons };
}

async function fetchJson(url, timeoutMs = 6000) {
  const res = await fetch(url, {
    signal: AbortSignal.timeout(timeoutMs),
    headers: { 'user-agent': 'ip-purity-check (github.com/520hejiang/ip-purity-check)' },
  });
  if (!res.ok) throw new Error(`HTTP ${res.status} from ${new URL(url).host}`);
  return res.json();
}

async function fromIpApi(ip) {
  const fields = 'status,message,country,countryCode,regionName,city,isp,org,as,asname,mobile,proxy,hosting,query';
  const d = await fetchJson(`http://ip-api.com/json/${encodeURIComponent(ip)}?fields=${fields}`);
  if (d.status !== 'success') throw new Error(d.message || 'ip-api lookup failed');
  return {
    source: 'ip-api.com',
    country: d.country, countryCode: d.countryCode, region: d.regionName,
    city: d.city, isp: d.isp, org: d.org, asn: d.as, asnOrg: d.asname,
    mobile: Boolean(d.mobile), proxy: Boolean(d.proxy), hosting: Boolean(d.hosting),
  };
}

async function fromIpWhoIs(ip) {
  const d = await fetchJson(`https://ipwho.is/${encodeURIComponent(ip)}`);
  if (d.success === false) throw new Error(d.message || 'ipwho.is lookup failed');
  const sec = d.security ?? {};
  return {
    source: 'ipwho.is',
    country: d.country, countryCode: d.country_code, region: d.region,
    city: d.city, isp: d.connection?.isp, org: d.connection?.org,
    asn: d.connection?.asn ? `AS${d.connection.asn}` : undefined,
    asnOrg: d.connection?.org,
    proxy: Boolean(sec.proxy), vpn: Boolean(sec.vpn), tor: Boolean(sec.tor),
    hosting: Boolean(sec.hosting),
  };
}

function reversedV4(ip) {
  return ip.split('.').reverse().join('.');
}

async function dnsblCheck(ip) {
  if (!net.isIPv4(ip)) return [];
  const rev = reversedV4(ip);
  const hits = await Promise.all(DNSBLS.map(async ({ name, zone }) => {
    try {
      const addrs = await dns.resolve4(`${rev}.${zone}`);
      // Real listings answer in 127.0.0.0/8. 127.255.255.x means "query
      // refused" (public resolver), and some fake-IP proxy resolvers answer
      // synthetic addresses for every query — neither is a listing.
      const real = addrs.filter(
        (a) => a.startsWith('127.') && !a.startsWith('127.255.255.'));
      return real.length > 0 ? name : null;
    } catch {
      return null; // NXDOMAIN = not listed; other errors = unknown, treat as no hit
    }
  }));
  return hits.filter(Boolean);
}

async function torCheck(ip) {
  if (!net.isIPv4(ip)) return false;
  try {
    const addrs = await dns.resolve4(`${reversedV4(ip)}.dnsel.torproject.org`);
    return addrs.includes('127.0.0.2');
  } catch {
    return false;
  }
}

async function reverseDns(ip) {
  try {
    const names = await dns.reverse(ip);
    return names[0] ?? null;
  } catch {
    return null;
  }
}

/**
 * Full check: gathers signals from all sources in parallel and scores them.
 * Individual source failures are reported in `errors`, not thrown, as long as
 * at least one geolocation source answered.
 */
export async function checkIp(ip) {
  if (!net.isIP(ip)) throw new Error(`Not a valid IP address: ${ip}`);
  if (isNonPublicIp(ip)) {
    return {
      ip, public: false,
      note: 'Private/reserved address — purity scoring only applies to public IPs.',
      score: null, grade: null, verdict: 'Non-public address', reasons: [],
      sources: [], errors: [],
    };
  }

  const [apiRes, whoRes, dnsblListed, tor, rdns] = await Promise.all([
    fromIpApi(ip).then((v) => ({ v }), (e) => ({ e })),
    fromIpWhoIs(ip).then((v) => ({ v }), (e) => ({ e })),
    dnsblCheck(ip),
    torCheck(ip),
    reverseDns(ip),
  ]);

  const sources = [apiRes.v, whoRes.v].filter(Boolean);
  const errors = [apiRes.e, whoRes.e].filter(Boolean).map((e) => e.message);
  if (sources.length === 0) {
    throw new Error(`All lookup sources failed: ${errors.join('; ')}`);
  }

  const merged = {
    hosting: sources.some((s) => s.hosting),
    proxy: sources.some((s) => s.proxy),
    vpn: sources.some((s) => s.vpn),
    tor: tor || sources.some((s) => s.tor),
    mobile: sources.some((s) => s.mobile),
    org: sources.map((s) => s.org).filter(Boolean).join(' | '),
    isp: sources.map((s) => s.isp).filter(Boolean).join(' | '),
    asnOrg: sources.map((s) => s.asnOrg).filter(Boolean).join(' | '),
    rdns,
    dnsblListed,
  };
  const { score, grade, verdict, reasons } = scoreSignals(merged);
  const first = sources[0];

  return {
    ip,
    public: true,
    score, grade, verdict, reasons,
    location: {
      country: first.country, countryCode: first.countryCode,
      region: first.region, city: first.city,
    },
    network: {
      isp: first.isp, org: first.org, asn: first.asn, rdns,
      hosting: merged.hosting, proxy: merged.proxy, vpn: merged.vpn,
      tor: merged.tor, mobile: merged.mobile,
    },
    dnsblListed,
    sources: sources.map((s) => s.source),
    errors,
  };
}

/** Your own public IP (via ipify, free, no key). */
export async function myIp() {
  const d = await fetchJson('https://api.ipify.org?format=json');
  return d.ip;
}
