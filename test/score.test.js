import { test } from 'node:test';
import assert from 'node:assert/strict';
import { isNonPublicIp, scoreSignals } from '../src/index.js';

test('isNonPublicIp recognises private/reserved ranges', () => {
  for (const ip of ['10.0.0.1', '172.16.5.4', '192.168.1.1', '127.0.0.1',
    '169.254.1.1', '100.64.0.1', '192.0.2.1', '203.0.113.9', '::1',
    'fe80::1', 'fd00::1', '2001:db8::1']) {
    assert.equal(isNonPublicIp(ip), true, ip);
  }
  for (const ip of ['8.8.8.8', '1.1.1.1', '73.114.20.15', '2606:4700:4700::1111']) {
    assert.equal(isNonPublicIp(ip), false, ip);
  }
});

test('clean residential signals score 100 / A', () => {
  const r = scoreSignals({ org: 'Spectrum', isp: 'Charter Communications', dnsblListed: [] });
  assert.equal(r.score, 100);
  assert.equal(r.grade, 'A');
});

test('hosting + proxy flags deduct heavily', () => {
  const r = scoreSignals({ hosting: true, proxy: true, org: 'Some Hosting LLC' });
  assert.equal(scoreSignals({ hosting: true, proxy: true, org: 'Some Hosting LLC' }).score, 40);
  assert.equal(r.grade, 'D');
});

test('datacenter keyword heuristic fires without a hosting flag', () => {
  const r = scoreSignals({ org: 'Amazon Technologies Inc.', rdns: 'ec2-1-2-3-4.compute.amazonaws.com' });
  assert.ok(r.score <= 80);
  assert.ok(r.reasons.some((x) => x.text.includes('datacenter')) && r.reasons.some((x) => x.text.includes('datacenter')));
});

test('Tor exit node is the strongest single deduction', () => {
  const r = scoreSignals({ tor: true });
  assert.equal(r.score, 55);
});

test('blocklist deductions cap at 30', () => {
  const r = scoreSignals({ dnsblListed: ['Spamhaus ZEN', 'SpamCop', 'Barracuda'] });
  assert.equal(r.score, 70);
});

test('score never goes below 0', () => {
  const r = scoreSignals({
    tor: true, vpn: true, proxy: true, hosting: true,
    dnsblListed: ['a', 'b', 'c'],
  });
  assert.equal(r.score, 0);
  assert.equal(r.grade, 'F');
});
