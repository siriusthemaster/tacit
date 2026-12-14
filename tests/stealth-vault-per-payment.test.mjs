// Silent stealth exits, stage 2 (dapp/stealth-vault-per-payment.js, contracts/src/stealth/StealthVaultFactory.sol, tools/stealth-vault-per-payment-sepolia.mjs):
// a one-time hash-signature vault per payment.
// Offline: vaultOf, the salt, the EIP-712 digest, the commitment and the calldata equal what StealthVaultFactory and cast compute; the one-time key's
// signature; the per-vault SLH-DSA seed; the payer's exit to a vault; and the scheme 1 and scheme 3 scanners finding a payment announced at its vault.
// With anvil, cast, forge and @noble/post-quantum (NOBLE_SLH may name its slh-dsa.js): on a fork of Sepolia (RPC_FORK, default the public node) it
// deploys the factory, pays two one-time vaults, claims both, withdraws with SLH-DSA and checks every ECDSA attempt reverts. Skipped, saying so, when not.
//   node tests/stealth-vault-per-payment.test.mjs
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { secp, keccak_256 } from '../dapp/vendor/tacit-deps.min.js';
import * as SW from '../dapp/stealth-withdraw.js';
import * as SR from '../dapp/stealth-receive.js';
import * as PQ from '../dapp/stealth-pq.js';
import * as SQ from '../dapp/stealth-receive-pq.js';
import * as VP from '../dapp/stealth-vault-pq.js';
import * as V2 from '../dapp/stealth-vault-per-payment.js';

let n = 0;
const t = async (name, f) => { await f(); n++; console.log('ok', name); };
const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const unhex = (h) => Uint8Array.from(h.replace(/^0x/, '').match(/../g) || [], (x) => parseInt(x, 16));
const word = (v) => BigInt(v).toString(16).padStart(64, '0');
const tail = (h) => { const s = h.replace(/^0x/, ''); return word(s.length / 2) + s + '0'.repeat((64 - (s.length % 64)) % 64); };
const addrOf = (k) => SW.checksum(hex(keccak_256(secp.getPublicKey(k.replace(/^0x/, ''), false).slice(1)).slice(12)));
// the factory as tools/stealth-vault-factory-deploy.sh deploys it (CREATE2, so this address on any chain with the same code and arguments)
const F = '0x59cd4875C65C03236Fd8516cFF6dCFCe2423CC92';
const CFG = { ...V2.SEPOLIA, factory: F };
const X = '0xBa1a85587c7411b22584379AE889faE5fd01FC3D', K = '0x' + '11'.repeat(32), S = '0x' + 'ab'.repeat(65);
const announcement = (to, epk, md, scheme) => ({ topics: [SW.T_ANNOUNCE, '0x' + word(scheme), '0x' + word(BigInt(to)), '0x' + word(1)], data: '0x' + word(64) + word(64 + tail(epk).length / 2) + tail(epk) + tail(md), transactionHash: '0x' + 'aa'.repeat(32), blockNumber: '0x10' });

await t('vaultOf and saltOf: equal StealthVaultFactory.vaultOf / saltOf (fork of Sepolia, real src MultisigFactory)', () => {
  assert.equal(V2.vaultOf(CFG, X), '0xe4221F64D45A0BE09095773F7B3Faa74b2a755D4');
  assert.equal(V2.saltOf(F, X), 40618547273130691728455812979081668187740665604002079345859246533324354054990n);
  assert.equal(V2.saltOf(F, X) >> 96n, BigInt(F), 'the salt starts with the factory, so only it can deploy there');
  assert.notEqual(V2.vaultOf(CFG, '0x' + '22'.repeat(20)), V2.vaultOf(CFG, X), 'another one-time address, another vault');
  assert.notEqual(V2.vaultOf({ ...CFG, factory: '0x' + '33'.repeat(20) }, X), V2.vaultOf(CFG, X), 'another factory, another vault');
});

await t('digest, commitment, calldata: equal the factory\'s configureDigest / commitmentOf and cast', () => {
  const vault = V2.vaultOf(CFG, X);
  assert.equal(V2.configureDigest({ chainId: 11155111, factory: F, vault, pqKey: K }), '0x8b0a61dd34e34329e2b4f09b995224bc675f1af6081326cd8c3e0dec5e973ae7');
  assert.notEqual(V2.configureDigest({ chainId: 1, factory: F, vault, pqKey: K }), '0x8b0a61dd34e34329e2b4f09b995224bc675f1af6081326cd8c3e0dec5e973ae7', 'another chain, another digest');
  assert.equal(V2.commitmentOf({ chainId: 11155111, factory: F, oneTime: X, pqKey: K, sig: S }), '0x23a4fd7d9edb3f9528daaf3a06056bfe5fecc3a57f1b75f62110e2bfb90df84d');
  assert.equal(V2.deployCalldata({ oneTime: X, pqKey: K, sig: S }), '0x8e1d783a000000000000000000000000ba1a85587c7411b22584379ae889fae5fd01fc3d000000000000000000000000000000000000000000000000000000000000006000000000000000000000000000000000000000000000000000000000000000a0000000000000000000000000000000000000000000000000000000000000002011111111111111111111111111111111111111111111111111111111111111110000000000000000000000000000000000000000000000000000000000000041ababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababab00000000000000000000000000000000000000000000000000000000000000');
  assert.equal(V2.commitCalldata('0x' + 'cd'.repeat(32)), '0xf14fcbc8' + 'cd'.repeat(32));
  assert.deepEqual(V2.ERRORS, { BadKey: '0xee9f2d53', BadSig: '0x05312688', NoCommit: '0xfbd0656a', TooEarly: '0x085de625' }, 'cast sig');
});

await t('signConfigure: 65 bytes, low s, recovers to the one-time address', async () => {
  const sk = '0x' + '42'.repeat(32), x = addrOf(sk);
  const d = V2.configureDigest({ chainId: 11155111, factory: F, vault: V2.vaultOf(CFG, x), pqKey: K });
  const sig = await V2.signConfigure(sk, d);
  assert.equal(sig.length, 2 + 130);
  const v = parseInt(sig.slice(-2), 16);
  assert.ok(v === 27 || v === 28);
  const rs = secp.Signature.fromCompact(sig.slice(2, 130)).addRecoveryBit(v - 27);
  assert.ok(!rs.hasHighS(), 'low s, as the factory requires');
  assert.equal(SW.checksum(hex(keccak_256(rs.recoverPublicKey(unhex(d)).toRawBytes(false).slice(1)).slice(12))), x);
});

await t('vaultPqSeed: 48 bytes, the same again, another for each one-time address and each root', () => {
  const r = '0x' + '07'.repeat(32), s = V2.vaultPqSeed(r, X);
  assert.equal(s.length, 48);
  assert.deepEqual(V2.vaultPqSeed(r, X), s);
  assert.notDeepEqual(V2.vaultPqSeed(r, '0x' + '22'.repeat(20)), s);
  assert.notDeepEqual(V2.vaultPqSeed('0x' + '08'.repeat(32), X), s);
  assert.throws(() => V2.vaultPqSeed('0x1234', X), /32 bytes/);
});

await t('exitToVault: the payer pays the vault; ephemeral key and view tag unchanged; two exits, two vaults', () => {
  const keys = SR.stealthKeys(unhex('09'.repeat(32)));
  const e1 = SW.stealthExit(keys.st), e2 = SW.stealthExit(keys.st);
  const v1 = V2.exitToVault(CFG, e1), v2 = V2.exitToVault(CFG, e2);
  assert.equal(v1.oneTime, SW.checksum(e1.to));
  assert.equal(v1.to, V2.vaultOf(CFG, e1.to));
  assert.deepEqual(v1.announce, e1.announce);
  assert.notEqual(v1.to, v2.to);
});

await t('scheme 1 scan: a payment announced at its vault is found with vaultOf (one-time address, vault, key), missed without; a plain one still found', () => {
  const keys = SR.stealthKeys(unhex('0a'.repeat(32)));
  const e = V2.exitToVault(CFG, SW.stealthExit(keys.st)), plain = SW.stealthExit(keys.st);
  const md = SW.ethMetadata(e.announce.viewTag, 10n ** 15n);
  const logs = [announcement(e.to, e.announce.ephemeralPublicKey, md, 1), announcement(plain.to, plain.announce.ephemeralPublicKey, SW.ethMetadata(plain.announce.viewTag, 1n), 1)];
  const hits = SW.scanStealth(logs, keys, { vaultOf: V2.vaultMatcher(CFG) });
  assert.equal(hits.length, 2);
  const h = hits.find((x) => x.vault);
  assert.equal(h.vault, e.to);
  assert.equal(h.stealthAddress, e.oneTime);
  assert.equal(addrOf(h.stealthPrivateKey), e.oneTime, 'the key opens the one-time address, which signs the claim');
  assert.equal(hits.find((x) => !x.vault).stealthAddress, SW.checksum(plain.to));
  assert.equal(SW.scanStealth(logs, keys).length, 1, 'without vaultOf only the plain payment');
  assert.equal(SW.scanStealth(logs, SR.stealthKeys(unhex('0b'.repeat(32))), { vaultOf: V2.vaultMatcher(CFG) }).length, 0, 'other keys find nothing');
});

await t('scheme 3 scan: a payment announced at its vault is found with vaultOf, and its one-time key is derived again from what is kept', () => {
  const keys = SQ.stealthKeysPq(unhex('0c'.repeat(32)));
  const e = V2.exitToVault(CFG, PQ.stealthExitPq(keys.meta));
  const logs = [announcement(e.to, e.announce.ephemeralPublicKey, SW.ethMetadata(e.announce.viewTag, 10n ** 15n), 3)];
  const hits = SQ.scanLogsPq(logs, keys, { vaultOf: V2.vaultMatcher(CFG) });
  assert.equal(hits.length, 1);
  assert.equal(hits[0].vault, e.to);
  assert.equal(hits[0].stealthAddress, e.oneTime);
  assert.equal(addrOf(SQ.oneTimeKeyPq(keys, hits[0])), e.oneTime);
  assert.equal(SQ.scanLogsPq(logs, keys).length, 0, 'without vaultOf it is not taken');
});

const env = { ...process.env, PATH: process.env.HOME + '/.foundry/bin:' + process.env.PATH };
const have = (cmd) => spawnSync(cmd, ['--version'], { env }).status === 0;
const NOBLE = process.env.NOBLE_SLH || '@noble/post-quantum/slh-dsa.js';
const slh = await import(NOBLE).then((m) => m.slh_dsa_sha2_128s, () => null);
if (slh) await t('vaultPqKey: an SLH-DSA-SHA2-128s pair from the seed, public key = last 32 bytes of the secret key, signs and verifies', () => {
  const kp = V2.vaultPqKey(slh, '0x' + '07'.repeat(32), X);
  assert.equal(kp.publicKey.length, 2 + 64);
  assert.equal(kp.secretKey.slice(-64), kp.publicKey.slice(2));
  assert.deepEqual(V2.vaultPqKey(slh, '0x' + '07'.repeat(32), X), kp);
  const m = unhex('55'.repeat(32));
  assert.ok(slh.verify(slh.sign(m, unhex(kp.secretKey)), m, unhex(kp.publicKey)));
});
if (!have('anvil') || !have('cast') || !have('forge') || !slh) console.log('skipped the fork run: needs anvil, cast, forge and @noble/post-quantum (set NOBLE_SLH)');
else await t('fork of Sepolia: factory, two payments to two one-time vaults, both claimed, SLH-DSA withdraws, every ECDSA attempt reverts', async () => {
  const port = 8900 + Math.floor(Math.random() * 300), RPC = 'http://127.0.0.1:' + port;
  const node = spawn('anvil', ['--fork-url', process.env.RPC_FORK || 'https://ethereum-sepolia-rpc.publicnode.com', '--port', String(port), '--silent'], { env, stdio: 'ignore' });
  try {
    for (let i = 0; i < 60; i++) { if (spawnSync('cast', ['chain-id', '--rpc-url', RPC], { env }).stdout?.toString().trim() === '11155111') break; await new Promise((r) => setTimeout(r, 500)); }
    const DEV = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';   // anvil's first dev account: a public key, fork only
    const dep = spawnSync('bash', ['tools/stealth-vault-factory-deploy.sh'], { env: { ...env, RPC, KEY: DEV }, encoding: 'utf8' });
    const factory = /FACTORY=(0x[0-9a-fA-F]{40})/.exec(dep.stdout)?.[1];
    assert.ok(factory, 'deployed: ' + dep.stdout + dep.stderr);
    const out = join(mkdtempSync(join(tmpdir(), 'svpp-')), 'run.json');
    const r = spawnSync('node', ['tools/stealth-vault-per-payment-sepolia.mjs'], { env: { ...env, RPC, FUNDER_KEY: DEV, FACTORY: factory, NOBLE_SLH: NOBLE, OUT: out }, encoding: 'utf8' });
    assert.equal(r.status, 0, r.stdout + r.stderr);
    const j = JSON.parse(readFileSync(out, 'utf8'));
    const [p1, p3] = [j.payments.scheme1, j.payments.scheme3];
    assert.notEqual(p1.vault, p3.vault, 'two payments, two vaults');
    assert.notEqual(p1.pqPublicKey, p3.pqPublicKey, 'two vaults, two SLH-DSA keys');
    for (const p of [p1, p3]) { assert.equal(p.oneTimeNonce, 0); assert.equal(p.oneTimeBalanceWei, '0'); assert.equal(p.vault, V2.vaultOf({ ...CFG, factory }, p.oneTimeAddress)); }
    const a = j.withdrawal.ecdsaAttempts;
    assert.equal(a.length, 4);
    assert.ok(a.every((x) => x.reverted));
    assert.ok(a.slice(0, 3).every((x) => x.revertData === VP.INVALID_SIG), 'ECDSA or the wrong vault key: InvalidSig()');
    assert.equal(a[3].revertData, '0x30116425', 'a second claim cannot replace the key: the vault exists');
  } finally { node.kill(); }
});
console.log(n + ' passed');
