// Silent stealth exits, stage 1: withdraw from the vault with an SLH-DSA signature through PQExecutor, on Sepolia with a TEST key. Never mainnet: it refuses any chain but 11155111.
// Shows that ECDSA cannot do the same: three attempts, each run as an eth_call and each expected to revert with PQExecutor's InvalidSig().
//   RPC=https://ethereum-sepolia-rpc.publicnode.com SUBMIT_KEY=0x… VAULT=0x… PQ_KEY_FILE=pq_test_key.json [TO=0x…] [AMOUNT_WEI=1000000000000000] [OUT=withdraw.json] node tools/stealth-vault-sepolia-withdraw.mjs
//   SUBMIT_KEY only pays gas and sends the transaction: anyone can submit a signed withdrawal, it has no authority over the vault.
//   PQ_KEY_FILE is JSON { secretKey: '0x…' } of the SLH-DSA-SHA2-128s key the vault was configured with. NOBLE_SLH may name the path of @noble/post-quantum/slh-dsa.js.
import { readFileSync, writeFileSync } from 'node:fs';
import { secp, keccak_256 } from '../dapp/vendor/tacit-deps.min.js';
import * as SW from '../dapp/stealth-withdraw.js';
import * as SR from '../dapp/stealth-receive.js';
import * as SV from '../dapp/stealth-vault.js';
import * as VP from '../dapp/stealth-vault-pq.js';

const { RPC, SUBMIT_KEY, VAULT, PQ_KEY_FILE, OUT = 'stealth-vault-sepolia-withdraw.json', NOBLE_SLH = '@noble/post-quantum/slh-dsa.js' } = process.env;
const CHAIN = 11155111, EXPLORER = 'https://sepolia.etherscan.io', EXEC = SV.SEPOLIA.pqExecutor;
if (!RPC || !SUBMIT_KEY || !VAULT || !PQ_KEY_FILE) throw new Error('set RPC, SUBMIT_KEY (a throwaway Sepolia test key), VAULT and PQ_KEY_FILE');
const { slh_dsa_sha2_128s: slh } = await import(NOBLE_SLH);
const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const unhex = (h) => Uint8Array.from(h.replace(/^0x/, '').match(/../g) || [], (x) => parseInt(x, 16));
const addrOf = (k) => SW.checksum(hex(keccak_256(secp.getPublicKey(k.replace(/^0x/, ''), false).slice(1)).slice(12)));
let id = 0;
const raw = async (method, params) => (await (await fetch(RPC, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params }) })).json());
const rpcCall = async (method, params) => { const r = await raw(method, params); if (r.error) throw new Error(method + ': ' + r.error.message); return r.result; };
const waitReceipt = async (h) => { for (let i = 0; i < 120; i++) { const rc = await rpcCall('eth_getTransactionReceipt', [h]); if (rc) return rc; await new Promise((r) => setTimeout(r, 2000)); } throw new Error('no receipt for ' + h); };
const log = (...a) => console.log(...a);
const word = (n) => BigInt(n).toString(16).padStart(64, '0');
const a32 = (a) => '0'.repeat(24) + SW.checksum(a).slice(2).toLowerCase();
const bal = async (a) => BigInt(await rpcCall('eth_getBalance', [a, 'latest']));

if (BigInt(await rpcCall('eth_chainId', [])) !== BigInt(CHAIN)) throw new Error('this tool runs on Sepolia (11155111) only');
for (let i = 0; i < 30 && (await rpcCall('eth_getCode', [VAULT, 'latest'])) === '0x'; i++) await new Promise((r) => setTimeout(r, 2000));
await SV.checkVault({ rpcCall, vault: VAULT, chainId: CHAIN });
const submitter = addrOf(SUBMIT_KEY), to = SW.checksum(process.env.TO || submitter), value = BigInt(process.env.AMOUNT_WEI || '1000000000000000');
const sk = unhex(JSON.parse(readFileSync(PQ_KEY_FILE, 'utf8')).secretKey);
const pk = sk.slice(32);   // FIPS 205: SK = SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root, and PK = PK.seed ‖ PK.root
const cfgKeys = await rpcCall('eth_call', [{ to: EXEC, data: VP.selector('getKeys(address)') + a32(VAULT) }, 'latest']);
if (!cfgKeys.toLowerCase().includes(hex(pk))) throw new Error('this SLH-DSA key is not the one the vault was configured with');
log('vault', SW.checksum(VAULT), 'balance', await bal(VAULT), 'wei; withdraw', value, 'wei to', to);

const p = await VP.prepareWithdraw({ rpcCall, vault: VAULT, to, value, executor: EXEC, chainId: CHAIN });
log('digest', p.digest, '(matches PQExecutor.getExecuteHash), nonce', p.nonce, 'epoch', p.epoch, 'deadline', p.deadline);

// attempts that must fail: an eth_call each, from the submitter
const attempts = [];
const attempt = async (name, to_, data) => {
  const r = await raw('eth_call', [{ from: submitter, to: to_, data }, 'latest']);
  const reverted = !!r.error, reason = r.error?.data || null;
  log('attempt', name, '→', reverted ? 'reverted ' + (reason === VP.INVALID_SIG ? 'with InvalidSig()' : '(' + (r.error.message || '') + ' ' + (reason || '') + ')') : 'NOT REVERTED');
  attempts.push({ name, reverted, revertData: reason });
  if (!reverted) throw new Error('an attempt that must fail did not: ' + name);
};
const ecdsaOver = async (d) => { const s = await secp.signAsync(unhex(d), SUBMIT_KEY.replace(/^0x/, ''), { lowS: true }); return '0x' + hex(s.toCompactRawBytes()) + (27 + s.recovery).toString(16); };
const ecdsa = await ecdsaOver(p.digest);
// 1. PQExecutor: the right digest, signed with ECDSA by the submitter, in place of an SLH-DSA signature
await attempt('1 PQExecutor.execute with an ECDSA signature over the real digest', EXEC, p.calldata([], ecdsa));
// 2. PQExecutor: a well-formed SLH-DSA signature from a different key
const other = slh.keygen();
await attempt('2 PQExecutor.execute with an SLH-DSA signature from another key', EXEC, p.calldata([{ key: 0, signature: '0x' + hex(slh.sign(unhex(p.digest), other.secretKey)) }]));
// 3. the vault itself, called directly with an ECDSA signature (it has no ECDSA owner)
const sig65 = unhex(ecdsa), sigsPad = hex(sig65) + '0'.repeat(62);
await attempt('3 vault.execute directly, signed with ECDSA', VAULT, VP.selector('execute(address,uint256,bytes,bytes)') + a32(to) + word(value) + word(128) + word(160) + word(0) + word(65) + sigsPad);

// the withdrawal: SLH-DSA over the digest, sent through PQExecutor
const t0 = Date.now();
const signature = '0x' + hex(slh.sign(unhex(p.digest), sk));
log('SLH-DSA signature', (signature.length - 2) / 2, 'bytes, signed in', Date.now() - t0, 'ms');
const data = p.calldata([{ key: 0, signature }]);
const [vb, tb] = [await bal(VAULT), await bal(to)];
const signer = SR.oneTimeSigner({ rpcCall, hit: { stealthAddress: submitter, stealthPrivateKey: SUBMIT_KEY }, chainId: CHAIN });
const tx = await signer.send({ to: EXEC, data });
const rc = await waitReceipt(tx);
if (rc.status !== '0x1') throw new Error('the withdrawal reverted: ' + tx);
let va = vb, ta = tb;
for (let i = 0; i < 30; i++) { va = await bal(VAULT); ta = await bal(to); if (vb - va === value) break; await new Promise((r) => setTimeout(r, 2000)); }
if (vb - va !== value) throw new Error('the vault balance did not drop by the amount');
if (to !== submitter && ta - tb !== value) throw new Error('the recipient did not get the amount');
const after = await VP.readConfig({ rpcCall, vault: VAULT, executor: EXEC });
log('withdrawn', value, 'wei from the vault to', to, EXPLORER + '/tx/' + tx, 'gasUsed', BigInt(rc.gasUsed), 'module nonce', p.nonce, '→', after.nonce);
writeFileSync(OUT, JSON.stringify({ chainId: CHAIN, vault: SW.checksum(VAULT), to, amountWei: value.toString(), digest: p.digest, nonceBefore: p.nonce, nonceAfter: after.nonce, tx, link: EXPLORER + '/tx/' + tx, gasUsed: BigInt(rc.gasUsed).toString(), ecdsaAttempts: attempts }, null, 2));
log('written', OUT);
