// Silent stealth exits, stage 1: a real run on Sepolia (or a Sepolia fork) with a TEST key. Never mainnet: it refuses any chain but 11155111.
// Pays one scheme 1 and one scheme 3 (ERC-8441) one-time address from the test key, announces both on the ERC-5564 Announcer, scans as the recipient,
// and moves each into the vault with dapp/stealth-vault.js (the one-time key signs one transaction to the vault).
//   RPC=https://ethereum-sepolia-rpc.publicnode.com FUNDER_KEY=0x… VAULT=0x… [AMOUNT_WEI=2000000000000000] [OUT=run.json] node tools/stealth-vault-sepolia-run.mjs
import { writeFileSync } from 'node:fs';
import { secp, keccak_256 } from '../dapp/vendor/tacit-deps.min.js';
import * as SW from '../dapp/stealth-withdraw.js';
import * as SR from '../dapp/stealth-receive.js';
import * as PQ from '../dapp/stealth-pq.js';
import * as SQ from '../dapp/stealth-receive-pq.js';
import * as SV from '../dapp/stealth-vault.js';

const { RPC, FUNDER_KEY, VAULT, OUT = 'stealth-vault-sepolia-run.json' } = process.env;
const AMOUNT = BigInt(process.env.AMOUNT_WEI || '2000000000000000');
const CHAIN = 11155111, EXPLORER = 'https://sepolia.etherscan.io';
if (!RPC || !FUNDER_KEY || !VAULT) throw new Error('set RPC, FUNDER_KEY (a throwaway Sepolia test key) and VAULT');
const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const rnd = () => crypto.getRandomValues(new Uint8Array(32));
const addrOf = (k) => SW.checksum(hex(keccak_256(secp.getPublicKey(k.replace(/^0x/, ''), false).slice(1)).slice(12)));
let id = 0;
const rpcCall = async (method, params) => {
  const r = await (await fetch(RPC, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params }) })).json();
  if (r.error) throw new Error(method + ': ' + r.error.message);
  return r.result;
};
const waitReceipt = async (h) => { for (let i = 0; i < 120; i++) { const rc = await rpcCall('eth_getTransactionReceipt', [h]); if (rc) return rc; await new Promise((r) => setTimeout(r, 2000)); } throw new Error('no receipt for ' + h); };
const link = (h) => EXPLORER + '/tx/' + h;
const log = (...a) => console.log(...a);

if (BigInt(await rpcCall('eth_chainId', [])) !== BigInt(CHAIN)) throw new Error('this tool runs on Sepolia (11155111) only');
const funder = addrOf(FUNDER_KEY);
const signer = SR.oneTimeSigner({ rpcCall, hit: { stealthAddress: funder, stealthPrivateKey: FUNDER_KEY }, chainId: CHAIN });
const start = Number(BigInt(await rpcCall('eth_blockNumber', [])));
log('funder (test key)', funder, 'balance', BigInt(await rpcCall('eth_getBalance', [funder, 'latest'])), 'wei');

// the vault: a contract, with PQExecutor as its only owner
for (let i = 0; i < 30 && (await rpcCall('eth_getCode', [VAULT, 'latest'])) === '0x'; i++) await new Promise((r) => setTimeout(r, 2000));   // a public node can lag a block behind the deploy
const call = (to, data) => rpcCall('eth_call', [{ to, data }, 'latest']);
const owners = await call(VAULT, '0x' + hex(keccak_256(new TextEncoder().encode('getOwners()')).slice(0, 4)));
const executor = await call(VAULT, '0x' + hex(keccak_256(new TextEncoder().encode('executor()')).slice(0, 4)));
const ownerList = (() => { const n = Number(BigInt('0x' + owners.slice(2 + 64, 2 + 128))); return Array.from({ length: n }, (_, i) => SW.checksum(owners.slice(2 + 128 + i * 64 + 24, 2 + 128 + (i + 1) * 64))); })();
const vaultInfo = { vault: SW.checksum(VAULT), owners: ownerList, executor: SW.checksum('0x' + executor.slice(-40)), codeBytes: (await SV.checkVault({ rpcCall, vault: VAULT, chainId: CHAIN })).codeBytes };
log('vault', vaultInfo);
if (ownerList.length !== 1 || ownerList[0] !== SW.checksum(SV.SEPOLIA.pqExecutor)) throw new Error('the vault is not owned by PQExecutor alone');

// the recipient: fresh scheme 1 keys and fresh scheme 3 keys
const keys1 = SR.stealthKeys(rnd()), keys3 = SQ.stealthKeysPq(rnd());
const pay1 = SW.stealthExit(keys1.st), pay3 = PQ.stealthExitPq(keys3.meta);
const txs = {};
for (const [name, p, scheme] of [['scheme1', pay1, 1], ['scheme3', pay3, 3]]) {
  const fund = await signer.send({ to: p.to, value: AMOUNT });
  const rc1 = await waitReceipt(fund);
  const ann = await signer.send({ to: SW.ANNOUNCER, data: SW.announceCalldata(p.to, p.announce.ephemeralPublicKey, SW.ethMetadata(p.announce.viewTag, AMOUNT), scheme) });
  const rc2 = await waitReceipt(ann);
  if (rc1.status !== '0x1' || rc2.status !== '0x1') throw new Error(name + ': payment or announcement failed');
  txs[name] = { oneTimeAddress: SW.checksum(p.to), pay: fund, announce: ann };
  log(name, 'paid', SW.checksum(p.to), link(fund), 'announced', link(ann));
}

// the recipient scans and moves each payment into the vault
const found1 = (await SR.scanAnnouncements({ rpcCall, keys: keys1, from: start })).hits;
const found3 = (await SQ.scanAnnouncementsPq({ rpcCall, keys: keys3, from: start })).hits;
const mine1 = found1.find((h) => h.stealthAddress === SW.checksum(pay1.to)), mine3 = found3.find((h) => h.stealthAddress === SW.checksum(pay3.to));
if (!mine1 || !mine3) throw new Error('a payment was not found by its recipient keys');
const before = BigInt(await rpcCall('eth_getBalance', [VAULT, 'latest']));
let moved = 0n;
for (const [name, hit, key] of [['scheme1', mine1, mine1.stealthPrivateKey], ['scheme3', mine3, SQ.oneTimeKeyPq(keys3, mine3)]]) {
  const m = await SV.moveEthToVault({ rpcCall, hit: { stealthAddress: hit.stealthAddress, stealthPrivateKey: key }, vault: VAULT, chainId: CHAIN });
  const h = await rpcCall('eth_sendRawTransaction', [m.raw]);
  const rc = await waitReceipt(h);
  if (rc.status !== '0x1') throw new Error(name + ': the move failed');
  if (SW.checksum(rc.from) !== SW.checksum(hit.stealthAddress) || SW.checksum(rc.to) !== SW.checksum(VAULT)) throw new Error(name + ': wrong sender or recipient');
  moved += m.value;
  txs[name].move = h; txs[name].movedWei = m.value.toString();
  log(name, 'moved', m.value, 'wei into the vault', link(h));
}
let after = before;
for (let i = 0; i < 30; i++) { after = BigInt(await rpcCall('eth_getBalance', [VAULT, 'latest'])); if (after - before === moved) break; await new Promise((r) => setTimeout(r, 2000)); }   // wait for a lagging public node
if (after - before !== moved) throw new Error('the vault balance does not match what was moved');
log('vault balance +' + moved + ' wei, as moved');
writeFileSync(OUT, JSON.stringify({ chainId: CHAIN, funder, vault: vaultInfo, amountWei: AMOUNT.toString(), txs: Object.fromEntries(Object.entries(txs).map(([k, v]) => [k, { ...v, links: { pay: link(v.pay), announce: link(v.announce), move: link(v.move) } }])), vaultBalanceDeltaWei: (after - before).toString() }, null, 2));
log('written', OUT);
