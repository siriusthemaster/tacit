// Silent stealth exits, stage 1 (dapp/stealth-vault.js): the vault a recipient names is kept per chain, checked before anything is signed (the node's
// chain, and code at the address, so an EOA is refused), and a found one-time address (scheme 1 and scheme 3) moves into it in one step.
// Offline; the moves run against a bare anvil on chain id 11155111 (Sepolia's) when one is installed and are skipped, saying so, when not.
//   node tests/stealth-vault.test.mjs
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import * as SW from '../dapp/stealth-withdraw.js';
import * as SR from '../dapp/stealth-receive.js';
import * as SV from '../dapp/stealth-vault.js';

let n = 0;
const t = async (name, f) => { await f(); n++; console.log('ok', name); };
const W1 = '0x' + '11'.repeat(32);
const VAULT = '0x' + '5a'.repeat(20);
const mem = () => { const m = new Map(); return { getItem: (k) => (m.has(k) ? m.get(k) : null), setItem: (k, v) => m.set(k, String(v)), removeItem: (k) => m.delete(k), m }; };

await t('vault: kept per chain as a checksummed address, never anything else; null forgets it', () => {
  const s = mem();
  assert.equal(SV.loadVault(s, 11155111), null);
  assert.equal(SV.saveVault(s, 11155111, VAULT.toLowerCase()), SW.checksum(VAULT));
  assert.equal(SV.loadVault(s, 11155111), SW.checksum(VAULT));
  assert.equal(SV.loadVault(s, 1), null, 'another chain has its own vault');
  assert.throws(() => SV.saveVault(s, 1, '0x1234'), /40 hex/);
  assert.equal(SV.saveVault(s, 11155111, null), null);
  assert.equal(SV.loadVault(s, 11155111), null);
  assert.deepEqual([...s.m.values()].filter((v) => !/^0x[0-9a-fA-F]{40}$/.test(v)), []);
});

await t('check: refuses an address with no code, another chain, the zero and burn addresses; accepts a contract', async () => {
  const rpc = (code, chain = '0xaa36a7') => async (m) => (m === 'eth_chainId' ? chain : code);
  assert.deepEqual(await SV.checkVault({ rpcCall: rpc('0x6080604052'), vault: VAULT, chainId: 11155111 }), { vault: SW.checksum(VAULT), codeBytes: 5 });
  await assert.rejects(SV.checkVault({ rpcCall: rpc('0x'), vault: VAULT, chainId: 11155111 }), /no contract/);
  await assert.rejects(SV.checkVault({ rpcCall: rpc('0x6080', '0x1'), vault: VAULT, chainId: 11155111 }), /another chain/);
  await assert.rejects(SV.checkVault({ rpcCall: rpc('0x6080'), vault: '0x' + '00'.repeat(20), chainId: 11155111 }), /burns/);
  await assert.rejects(SV.checkVault({ rpcCall: rpc('0x6080'), vault: '0x000000000000000000000000000000000000dEaD', chainId: 11155111 }), /burns/);
  await assert.rejects(SV.checkVault({ rpcCall: rpc('0x6080'), vault: VAULT, chainId: null }), /chain to sign for/);
  assert.equal(SV.SEPOLIA.chainId, 11155111);
  assert.equal(SV.SEPOLIA.pqExecutor, SW.checksum(SV.SEPOLIA.pqExecutor), 'the PQExecutor address is checksummed');
});

await t('token: transfer(vault, amount) calldata', () => {
  const d = SV.vaultTransferCalldata(VAULT, 5n);
  assert.equal(d.slice(0, 10), '0xa9059cbb');
  assert.equal(d.length, 2 + 8 + 128);
  assert.equal('0x' + d.slice(34, 74), VAULT);
  assert.equal(BigInt('0x' + d.slice(74)), 5n);
  assert.throws(() => SV.vaultTransferCalldata(VAULT, 0n), /nothing to move/);
});

// a scheme 1 payment and a scheme 3 payment (the ERC-8441 reference vector's one-time key), each as a hit the page would hold
const scheme1Hit = () => {
  const me = SR.stealthKeys(W1), x = SW.stealthExit(me.st);
  const word = (v) => BigInt(v).toString(16).padStart(64, '0');
  const tail = (h) => { const b = h.replace(/^0x/, ''); return word(b.length / 2) + b.padEnd(Math.ceil(b.length / 64) * 64, '0'); };
  const e = tail(x.announce.ephemeralPublicKey), md = tail(SW.ethMetadata(x.announce.viewTag, 10n ** 16n));
  const log = { topics: [SW.T_ANNOUNCE, SW.SCHEME_TOPIC, '0x' + word(BigInt(x.to)), '0x' + word(1)], data: '0x' + word(64) + word(64 + e.length / 2) + e + md, transactionHash: '0x' + 'ab'.repeat(32), blockNumber: '0x1' };
  return SW.scanStealth([log], me)[0];
};
const scheme3Hit = () => {
  const v = JSON.parse(readFileSync(new URL('./vectors/erc8441-scheme3-exit.json', import.meta.url), 'utf8'));
  return { stealthAddress: v.stealthAddress, stealthPrivateKey: v.stealthPrivateKey, scheme: 3 };
};

const anvilBin = spawnSync('anvil', ['--version']).status === 0;
await t(anvilBin ? 'move: ETH from a scheme 1 and a scheme 3 one-time address into a contract vault, a token transfer too, and an EOA refused, on a bare anvil (chain 11155111)' : 'move: skipped (no anvil on this machine)', async () => {
  if (!anvilBin) return;
  const PORT = 18900 + Math.floor(Math.random() * 300), URL = `http://127.0.0.1:${PORT}`;
  const anvil = spawn('anvil', ['--port', String(PORT), '--chain-id', '11155111', '--silent'], { stdio: 'ignore' });
  try {
    let id = 0;
    const rpcCall = async (method, params) => {
      const r = await (await fetch(URL, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params }) })).json();
      if (r.error) throw new Error(r.error.message); return r.result;
    };
    for (let i = 0; i < 100; i++) { try { await rpcCall('eth_chainId', []); break; } catch { await new Promise((r) => setTimeout(r, 100)); } }
    const receipt = async (h) => { let rc = null; for (let i = 0; i < 50 && !rc; i++) { rc = await rpcCall('eth_getTransactionReceipt', [h]); if (!rc) await new Promise((r) => setTimeout(r, 100)); } return rc; };
    // the vault stand-in: an account with code (a single STOP), which takes ETH and any call, as a src multisig does for ETH
    await rpcCall('anvil_setCode', [VAULT, '0x00']);
    const hits = [scheme1Hit(), scheme3Hit()];
    let expected = 0n;
    for (const hit of hits) {
      await rpcCall('anvil_setBalance', [hit.stealthAddress, '0x' + (10n ** 16n).toString(16)]);
      const tx = await SV.moveEthToVault({ rpcCall, hit, vault: VAULT, chainId: 11155111 });
      assert.equal(tx.vault, SW.checksum(VAULT));
      assert.equal(await rpcCall('eth_sendRawTransaction', [tx.raw]), tx.txHash);
      const rc = await receipt(tx.txHash);
      assert.equal(rc.status, '0x1');
      assert.equal(SW.checksum(rc.from), SW.checksum(hit.stealthAddress));
      assert.equal(SW.checksum(rc.to), SW.checksum(VAULT));
      expected += tx.value;
      assert.equal(BigInt(await rpcCall('eth_getBalance', [VAULT, 'latest'])), expected, 'the vault holds what each one-time address sent');
    }
    console.log(`   (${hits.length} one-time address(es) moved: scheme ${hits.map((h) => h.scheme ?? 1).join(' and ')})`);
    // a token transfer into the vault, signed by the one-time key (a token stand-in with code, so the call lands; the calldata is what is checked)
    const TOKEN = '0x' + '70'.repeat(20);
    await rpcCall('anvil_setCode', [TOKEN, '0x00']);
    const h = hits[0];
    await rpcCall('anvil_setBalance', [h.stealthAddress, '0x' + (10n ** 16n).toString(16)]);
    const mt = await SV.moveTokenToVault({ rpcCall, hit: h, vault: VAULT, chainId: 11155111, token: TOKEN, amount: 7n });
    const rc = await receipt(mt.txHash);
    assert.equal(rc.status, '0x1');
    const sent = await rpcCall('eth_getTransactionByHash', [mt.txHash]);
    assert.equal(SW.checksum(sent.to), SW.checksum(TOKEN));
    assert.equal(sent.input, mt.data);
    // an EOA vault and a vault on another chain are refused before anything is signed
    const eoa = '0x' + '5b'.repeat(20);
    await assert.rejects(SV.moveEthToVault({ rpcCall, hit: h, vault: eoa, chainId: 11155111 }), /no contract/);
    await assert.rejects(SV.moveEthToVault({ rpcCall, hit: h, vault: VAULT, chainId: 1 }), /another chain/);
    await assert.rejects(SV.moveEthToVault({ rpcCall, hit: { ...h, stealthAddress: VAULT }, vault: VAULT, chainId: 11155111 }), /one-time address/);
  } finally { anvil.kill(); }
});

console.log(`${n} passed`);
