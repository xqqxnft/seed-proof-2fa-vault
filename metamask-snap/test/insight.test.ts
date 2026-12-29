// Copyright (c) 2026 XQ. All Rights Reserved.
import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeSignature, analyzeSite, analyzeTransaction, buildSignatureInsightContent, buildTransactionInsightContent } from '../src/insight';
import { onSignature, onTransaction } from '../src/index';

const usdc = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48'; // USDC, Ethereum
const utf8Hex = (s: string) => '0x' + Buffer.from(s, 'utf8').toString('hex');

test('site: trusted https domain is safe', () => {
  assert.equal(analyzeSite('https://opensea.io').risk, 'safe');
  assert.equal(analyzeSite('https://app.uniswap.org').verdict, '🟢 SAFE');
});

test('site: http, punycode, ip, typosquat, phishing are flagged', () => {
  assert.notEqual(analyzeSite('http://example-random-site.com').risk, 'safe');
  assert.equal(analyzeSite('https://xn--uniswap-xyz.org').risk, 'danger');
  assert.equal(analyzeSite('https://192.168.1.10').risk, 'danger');
  assert.equal(analyzeSite('https://uniswop.org').risk, 'danger');
  assert.equal(analyzeSite('https://finance.eligibility.cfd').risk, 'danger');
  assert.match(analyzeSite('https://opensea-claim-airdrop.xyz').verdict, /CAUTION|DANGER/);
});

test('signature: SIWE login is safe and explains purpose', () => {
  const msg = 'opensea.io wants you to sign in with your Ethereum account:\n0x74a3BAEDaA5AfD637E20A6cd4Fe8869982F41cDC\n\nNonce: abc123';
  const r = analyzeSignature({ signatureMethod: 'personal_sign', data: utf8Hex(msg), from: '0x74a3BAEDaA5AfD637E20A6cd4Fe8869982F41cDC' }, 'https://opensea.io');
  assert.equal(r.risk, 'safe');
  assert.match(r.purpose, /sign in|login/i);
});

test('signature: eth_sign is danger', () => {
  const r = analyzeSignature({ signatureMethod: 'eth_sign', data: '0x' + 'ab'.repeat(32) }, 'https://opensea.io');
  assert.equal(r.risk, 'danger');
});

test('signature: Permit2 PermitSingle is danger', () => {
  const typed = {
    domain: { name: 'Permit2', chainId: 1, verifyingContract: '0x000000000022D473030F116dDEE9F6B43aC78BA3' },
    primaryType: 'PermitSingle',
    types: { PermitSingle: [{ name: 'spender', type: 'address' }] },
    message: { spender: '0x7a250d5630B4cF539739dF2C5dAcb4c659F2488D', sigDeadline: '1' },
  };
  const r = analyzeSignature({ signatureMethod: 'eth_signTypedData_v4', data: typed }, 'https://app.uniswap.org');
  assert.equal(r.risk, 'danger');
  const r2 = analyzeSignature({ signatureMethod: 'eth_signTypedData_v4', data: JSON.stringify(typed) }, 'https://app.uniswap.org');
  assert.equal(r2.risk, 'danger');
});

test('signature: Seaport zero consideration is danger', () => {
  const typed = {
    domain: { name: 'Seaport', version: '1.5' },
    primaryType: 'OrderComponents',
    types: { OrderComponents: [] },
    message: { offer: [{ itemType: 2 }], consideration: [] },
  };
  assert.equal(analyzeSignature({ signatureMethod: 'eth_signTypedData_v4', data: typed }, 'https://opensea.io').risk, 'danger');
});

test('signature: login on phishing site becomes danger', () => {
  const r = analyzeSignature({ signatureMethod: 'personal_sign', data: utf8Hex('Login nonce 42') }, 'https://finance.eligibility.cfd');
  assert.equal(r.risk, 'danger');
});

test('transaction: unlimited approve danger, limited caution, setApprovalForAll danger', () => {
  const spender = '7a250d5630b4cf539739df2c5dacb4c659f2488d'; // Uniswap V2 Router
  const unlimited = '0x095ea7b3' + '0'.repeat(24) + spender + 'f'.repeat(64);
  assert.equal(analyzeTransaction({ to: usdc, data: unlimited, value: '0x0' }, 'https://app.uniswap.org').risk, 'danger');
  const limited = '0x095ea7b3' + '0'.repeat(24) + spender + '0'.repeat(60) + '03e8';
  assert.equal(analyzeTransaction({ to: usdc, data: limited, value: '0x0' }, 'https://app.uniswap.org').risk, 'caution');
  const all = '0xa22cb465' + '0'.repeat(24) + spender + '0'.repeat(63) + '1';
  assert.equal(analyzeTransaction({ to: usdc, data: all, value: '0x0' }, 'https://opensea.io').risk, 'danger');
  const revoke = '0xa22cb465' + '0'.repeat(24) + spender + '0'.repeat(64);
  assert.equal(analyzeTransaction({ to: usdc, data: revoke, value: '0x0' }, 'https://opensea.io').risk, 'safe');
});

test('transaction: plain ETH transfer from trusted site is safe; transferFrom caution', () => {
  const r = analyzeTransaction({ to: '0xC8f554FF40e5aEfA2BBc373DE7e872b648ae1b4C', data: '0x', value: '0x2386f26fc10000' }, 'metamask');
  assert.equal(r.risk, 'safe');
  assert.match(r.purpose, /0\.01 ETH/);
  const tf = '0x23b872dd' + '0'.repeat(192);
  assert.equal(analyzeTransaction({ to: usdc, data: tf, value: '0x0' }, 'https://opensea.io').risk, 'caution');
});

test('handlers return panel content and critical severity on danger', async () => {
  const res = (await onSignature({
    signature: { signatureMethod: 'eth_signTypedData_v4', from: '0xC8f554FF40e5aEfA2BBc373DE7e872b648ae1b4C', data: { primaryType: 'Permit', domain: {}, types: {}, message: { spender: '0x7a250d5630B4cF539739dF2C5dAcb4c659F2488D' } } },
    signatureOrigin: 'https://opensea.io',
  } as never)) as { content: { type: string; children: { value?: string }[] }; severity?: string };
  assert.equal(res.content.type, 'panel');
  assert.equal(res.severity, 'critical');
  const txt = JSON.stringify(res.content);
  assert.match(txt, /Site Security Check/);
  assert.match(txt, /Signature Security Check/);
  assert.match(txt, /What does this signature do/);
  assert.match(txt, /All Rights Reserved/);

  const tx = (await onTransaction({
    transaction: { from: '0x74a3BAEDaA5AfD637E20A6cd4Fe8869982F41cDC', to: usdc, data: '0x', value: '0x1', nonce: '0x0', gas: '0x5208', gasPrice: '0x1', estimateSuggested: '0x', estimateUsed: '0x' },
    chainId: 'eip155:97',
    transactionOrigin: 'https://opensea.io',
  } as never)) as { content: { type: string }; severity?: string };
  assert.equal(tx.content.type, 'panel');
  assert.equal(tx.severity, undefined);
  assert.match(JSON.stringify(buildTransactionInsightContent({ data: '0x' }, 'https://opensea.io').content), /Transaction Security Check/);
  assert.match(JSON.stringify(buildSignatureInsightContent({ signatureMethod: 'personal_sign', data: '0x' }, undefined).content), /CAUTION/);
});
