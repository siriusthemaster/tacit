// Silent stealth exits, stage 2: a real run on Sepolia (or a Sepolia fork) with a TEST key. Never mainnet: it refuses any chain but 11155111.
// Two payments, one scheme 1 and one ERC-8441 scheme 3, each paid straight to its own one-time vault (dapp/stealth-vault-per-payment.js) and announced;
// the recipient scans, finds both vaults, claims each with a fresh SLH-DSA key (commit, then deploy a block later, both sent by the relayer: the
// one-time addresses never send a transaction and never hold anything), withdraws from one vault with an SLH-DSA signature through PQExecutor, and
// shows that ECDSA cannot: each attempt is an eth_call that must revert.
//   RPC=https://ethereum-sepolia-rpc.publicnode.com FUNDER_KEY=0x… FACTORY=0x… [AMOUNT_WEI=1000000000000000] [OUT=run.json] [NOBLE_SLH=…/slh-dsa.js] \
//     node tools/stealth-vault-per-payment-sepolia.mjs
//   FUNDER_KEY pays the two payments and relays every transaction (in a real exit the pool pays and a relayer relays); it has no authority over a vault.
//   The recipient's keys (scheme 1, scheme 3, and the vault root) are fresh and random for each run; OUT keeps the vault root so the vaults stay spendable.
import { writeFileSync } from 'node:fs';
import { secp, keccak_256 } from '../dapp/vendor/tacit-deps.min.js';
import * as SW from '../dapp/stealth-withdraw.js';
import * as SR from '../dapp/stealth-receive.js';
import * as PQ from '../dapp/stealth-pq.js';
import * as SQ from '../dapp/stealth-receive-pq.js';
import * as VP from '../dapp/stealth-vault-pq.js';
import * as V2 from '../dapp/stealth-vault-per-payment.js';

const { RPC, FUNDER_KEY, FACTORY, OUT = 'stealth-vault-per-payment-sepolia.json', NOBLE_SLH = '@noble/post-quantum/slh-dsa.js' } = process.env;
const AMOUNT = BigInt(process.env.AMOUNT_WEI || '1000000000000000');
const CHAIN = 11155111, EXPLORER = 'https://sepolia.etherscan.io';
if (!RPC || !FUNDER_KEY || !FACTORY) throw new Error('set RPC, FUNDER_KEY (a throwaway Sepolia test key) and FACTORY');
const { slh_dsa_sha2_128s: slh } = await import(NOBLE_SLH);
const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const unhex = (h) => Uint8Array.from(h.replace(/^0x/, '').match(/../g) || [], (x) => parseInt(x, 16));
const rnd = () => crypto.getRandomValues(new Uint8Array(32));
const addrOf = (k) => SW.checksum(hex(keccak_256(secp.getPublicKey(k.replace(/^0x/, ''), false).slice(1)).slice(12)));
let id = 0;
const raw = async (method, params) => (await (await fetch(RPC, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params }) })).json());
const rpcCall = async (method, params) => { const r = await raw(method, params); if (r.error) throw new Error(method + ': ' + r.error.message); return r.result; };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const waitReceipt = async (h) => { for (let i = 0; i < 150; i++) { const rc = await rpcCall('eth_getTransactionReceipt', [h]); if (rc) return rc; await sleep(2000); } throw new Error('no receipt for ' + h); };
const link = (h) => EXPLORER + '/tx/' + h;
const log = (...a) => console.log(...a);
const a32 = (a) => '0'.repeat(24) + SW.checksum(a).slice(2).toLowerCase();
const word = (n) => BigInt(n).toString(16).padStart(64, '0');
const bal = async (a) => BigInt(await rpcCall('eth_getBalance', [a, 'latest']));
const blockNo = async () => Number(BigInt(await rpcCall('eth_blockNumber', [])));

if (BigInt(await rpcCall('eth_chainId', [])) !== BigInt(CHAIN)) throw new Error('this tool runs on Sepolia (11155111) only');
const cfg = { ...V2.SEPOLIA, factory: SW.checksum(FACTORY) };
for (let i = 0; i < 30 && (await rpcCall('eth_getCode', [cfg.factory, 'latest'])) === '0x'; i++) await sleep(2000);
const funder = addrOf(FUNDER_KEY);
const signer = SR.oneTimeSigner({ rpcCall, hit: { stealthAddress: funder, stealthPrivateKey: FUNDER_KEY }, chainId: CHAIN });
const send = async (name, tx) => {
  let h;
  for (let i = 0; ; i++) {
    try { h = await signer.send(tx); break; }
    catch (e) { if (i >= 10 || !/estimateGas|nonce|underpriced|already known/i.test(String(e.message))) throw e; log(name, 'retry:', String(e.message).slice(0, 80)); await sleep(4000); }
  }
  const rc = await waitReceipt(h); if (rc.status !== '0x1') throw new Error(name + ' reverted: ' + h); log(name, link(h), 'gasUsed', BigInt(rc.gasUsed)); return { hash: h, block: Number(BigInt(rc.blockNumber)), gasUsed: BigInt(rc.gasUsed).toString() }; };
const start = await blockNo();
log('relayer and payer (test key)', funder, 'balance', await bal(funder), 'wei; factory', cfg.factory);

// the recipient: fresh scheme 1 keys, fresh scheme 3 keys, and a fresh hash-only vault root
const root1 = rnd(), root3 = rnd(), vaultRoot = '0x' + hex(rnd());
const keys1 = SR.stealthKeys(root1), keys3 = SQ.stealthKeysPq(root3);
// the payer: each one-time address, then its vault, paid and announced
const pays = { scheme1: V2.exitToVault(cfg, SW.stealthExit(keys1.st)), scheme3: V2.exitToVault(cfg, PQ.stealthExitPq(keys3.meta)) };
if (pays.scheme1.to === pays.scheme3.to) throw new Error('two payments, one vault');
// TEST secrets of the recipient, kept from the start so a run cut short leaves every vault claimable and spendable
const out = { chainId: CHAIN, factory: cfg.factory, relayer: funder, amountWei: AMOUNT.toString(), recipientTestSecrets: { scheme1Root: '0x' + hex(root1), scheme3Root: '0x' + hex(root3), vaultRoot }, payments: {} };
const save = () => writeFileSync(OUT, JSON.stringify(out, null, 2), { mode: 0o600 });
save();
for (const [name, p, scheme] of [['scheme1', pays.scheme1, 1], ['scheme3', pays.scheme3, 3]]) {
  if ((await rpcCall('eth_getCode', [p.to, 'latest'])) !== '0x') throw new Error(name + ': the vault already has code');
  const pay = await send(name + ' pay vault', { to: p.to, value: AMOUNT });
  const ann = await send(name + ' announce', { to: SW.ANNOUNCER, data: SW.announceCalldata(p.to, p.announce.ephemeralPublicKey, SW.ethMetadata(p.announce.viewTag, AMOUNT), scheme) });
  out.payments[name] = { oneTimeAddress: p.oneTime, vault: p.to, pay: pay.hash, announce: ann.hash };
  save();
  log(name, 'one-time address', p.oneTime, '→ vault', p.to, '(no code yet), balance', await bal(p.to));
}

// the recipient scans with the vault matcher
const vaultOf = V2.vaultMatcher(cfg);
const end = await blockNo();
const h1 = (await SR.scanAnnouncements({ rpcCall, keys: keys1, from: start, to: end, vaultOf })).hits.find((h) => h.vault === pays.scheme1.to);
const h3 = (await SQ.scanAnnouncementsPq({ rpcCall, keys: keys3, from: start, to: end, vaultOf })).hits.find((h) => h.vault === pays.scheme3.to);
if (!h1 || !h3) throw new Error('a vault payment was not found by its recipient keys');
if (h1.stealthAddress !== pays.scheme1.oneTime || h3.stealthAddress !== pays.scheme3.oneTime) throw new Error('found, but with the wrong one-time address');
const hits = { scheme1: { ...h1, stealthPrivateKey: h1.stealthPrivateKey }, scheme3: { ...h3, stealthPrivateKey: SQ.oneTimeKeyPq(keys3, h3) } };
log('found both vaults by scanning: scheme 1', h1.vault, 'scheme 3', h3.vault);

// claim each: fresh SLH-DSA key per vault, the one-time key signs one message, the relayer commits, then deploys a block later
const pq = {};
for (const name of ['scheme1', 'scheme3']) {
  const hit = hits[name], o = out.payments[name];
  pq[name] = V2.vaultPqKey(slh, vaultRoot, hit.stealthAddress);
  const c = await V2.prepareClaim({ rpcCall, cfg, hit, pqKey: pq[name].publicKey });
  const cm = await send(name + ' commit', c.commit);
  // the reveal must land in a later block than the commitment
  for (let i = 0; i < 90 && (await blockNo()) <= cm.block; i++) {
    if (i === 3 && /^http:\/\/(127\.0\.0\.1|localhost)[:/]/.test(RPC)) await raw('evm_mine', []);   // a local fork mines only on demand
    await sleep(2000);
  }
  for (let i = 0; i < 30; i++) { const r = await raw('eth_call', [{ from: funder, ...c.deploy }, 'latest']); if (!r.error) break; await sleep(3000); }
  const dp = await send(name + ' deploy', c.deploy);
  for (let i = 0; i < 30 && (await rpcCall('eth_getCode', [c.vault, 'latest'])) === '0x'; i++) await sleep(2000);
  const keys = await rpcCall('eth_call', [{ to: cfg.pqExecutor, data: VP.selector('getKeys(address)') + a32(c.vault) }, 'latest']);
  if (!keys.toLowerCase().includes(pq[name].publicKey.slice(2).toLowerCase())) throw new Error(name + ': PQExecutor does not hold this vault key');
  const owners = await rpcCall('eth_call', [{ to: c.vault, data: VP.selector('getOwners()') }, 'latest']);
  if (BigInt(owners.slice(2 + 64, 2 + 128)) !== 1n || SW.checksum('0x' + owners.slice(-40)) !== SW.checksum(cfg.pqExecutor)) throw new Error(name + ': PQExecutor is not the only owner');
  const nonce = Number(BigInt(await rpcCall('eth_getTransactionCount', [hit.stealthAddress, 'latest']))), held = await bal(hit.stealthAddress);
  if (nonce !== 0 || held !== 0n) throw new Error(name + ': the one-time address sent or holds something');
  save();
  Object.assign(o, { pqPublicKey: pq[name].publicKey, commit: cm.hash, deploy: dp.hash, deployGas: dp.gasUsed, vaultBalanceWei: (await bal(c.vault)).toString(), oneTimeNonce: nonce, oneTimeBalanceWei: '0' });
  log(name, 'vault claimed', c.vault, 'owner PQExecutor only, key', pq[name].publicKey.slice(0, 18) + '…; one-time address nonce 0, balance 0');
}
if (pq.scheme1.publicKey === pq.scheme3.publicKey) throw new Error('two vaults, one key');

// spend from the scheme 3 vault: SLH-DSA through PQExecutor; ECDSA cannot
const vault = out.payments.scheme3.vault, oneTimeSk = hits.scheme3.stealthPrivateKey, oneTime = hits.scheme3.stealthAddress;
const value = AMOUNT / 2n, to = funder;
const p = await VP.prepareWithdraw({ rpcCall, vault, to, value, executor: cfg.pqExecutor, chainId: CHAIN });
const attempts = [];
const attempt = async (name, to_, data) => {
  const r = await raw('eth_call', [{ from: funder, to: to_, data }, 'latest']);
  const reverted = !!r.error, reason = r.error?.data || null;
  const known = { [VP.INVALID_SIG]: 'InvalidSig()', '0x30116425': 'DeploymentFailed() (the vault exists)', ...Object.fromEntries(Object.entries(V2.ERRORS).map(([n, s]) => [s, n + '()'])) };
  const label = known[reason] || reason || r.error?.message;
  log('attempt', name, '→', reverted ? 'reverted ' + label : 'NOT REVERTED');
  attempts.push({ name, reverted, revertData: reason, error: reverted ? label : null });
  if (!reverted) throw new Error('an attempt that must fail did not: ' + name);
};
const ecdsaOver = async (sk, d) => { const s = await secp.signAsync(unhex(d), sk.replace(/^0x/, ''), { lowS: true }); return '0x' + hex(s.toCompactRawBytes()) + (27 + s.recovery).toString(16); };
const ecdsa = await ecdsaOver(oneTimeSk, p.digest);
await attempt('1 PQExecutor.execute with the one-time key\'s ECDSA signature over the real digest', cfg.pqExecutor, p.calldata([], ecdsa));
await attempt('2 PQExecutor.execute with an SLH-DSA signature from the other vault\'s key', cfg.pqExecutor, p.calldata([{ key: 0, signature: '0x' + hex(slh.sign(unhex(p.digest), unhex(pq.scheme1.secretKey))) }]));
const sigsPad = ecdsa.slice(2) + '0'.repeat(62);
await attempt('3 vault.execute directly, signed by the one-time key with ECDSA', vault, VP.selector('execute(address,uint256,bytes,bytes)') + a32(to) + word(value) + word(128) + word(160) + word(0) + word(65) + sigsPad);
const other = V2.vaultPqKey(slh, '0x' + hex(rnd()), oneTime).publicKey;
const resig = await V2.signConfigure(oneTimeSk, V2.configureDigest({ chainId: CHAIN, factory: cfg.factory, vault, pqKey: other }));
// 4: even committed in an earlier block, a second claim with a new key (signed by the one-time key) cannot replace the vault's key: it exists
const recommit = await send('commit for attempt 4 (a second claim)', { to: cfg.factory, data: V2.commitCalldata(V2.commitmentOf({ chainId: CHAIN, factory: cfg.factory, oneTime, pqKey: other, sig: resig })) });
for (let i = 0; i < 90 && (await blockNo()) <= recommit.block; i++) { if (i === 3 && /^http:\/\/(127\.0\.0\.1|localhost)[:/]/.test(RPC)) await raw('evm_mine', []); await sleep(2000); }
await attempt('4 StealthVaultFactory.deploy again after a commit, the one-time key\'s ECDSA signature for another SLH-DSA key', cfg.factory, V2.deployCalldata({ oneTime, pqKey: other, sig: resig }));
out.reclaimCommit = recommit.hash;

const t0 = Date.now();
const signature = '0x' + hex(slh.sign(unhex(p.digest), unhex(pq.scheme3.secretKey)));
log('SLH-DSA signature', (signature.length - 2) / 2, 'bytes, signed in', Date.now() - t0, 'ms');
const vb = await bal(vault);
const w = await send('withdraw (SLH-DSA through PQExecutor)', { to: cfg.pqExecutor, data: p.calldata([{ key: 0, signature }]) });
let va = vb;
for (let i = 0; i < 30; i++) { va = await bal(vault); if (vb - va === value) break; await sleep(2000); }
if (vb - va !== value) throw new Error('the vault balance did not drop by the amount');
out.withdrawal = { vault, to, amountWei: value.toString(), digest: p.digest, tx: w.hash, gasUsed: w.gasUsed, signatureBytes: (signature.length - 2) / 2, ecdsaAttempts: attempts };
out.links = Object.fromEntries([
  ...Object.entries(out.payments).flatMap(([n, o]) => ['pay', 'announce', 'commit', 'deploy'].map((k) => [n + ' ' + k, link(o[k])])),
  ['attempt 4 commit', link(recommit.hash)],
  ['withdrawal', link(w.hash)],
]);
save();
log('written', OUT);
