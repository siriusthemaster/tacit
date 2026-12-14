// Silent stealth exits, stage 1, vault side (dapp/stealth-vault-pq.js, tools/stealth-vault-sepolia-withdraw.mjs): spending from the vault takes an SLH-DSA
// signature through PQExecutor, and ECDSA cannot. Offline: the EIP-712 digest and the execute calldata equal what the live contracts and cast produce.
// With anvil and @noble/post-quantum installed (NOBLE_SLH may name its slh-dsa.js): a fork of Sepolia (RPC_FORK, default the public node) deploys a fresh vault with a fresh
// SLH-DSA key, withdraws from it with that key's signature, and shows three ECDSA / wrong-key attempts revert with InvalidSig(). Skipped, saying so, when not.
//   node tests/stealth-vault-pq.test.mjs
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as VP from '../dapp/stealth-vault-pq.js';
import * as SV from '../dapp/stealth-vault.js';

let n = 0;
const t = async (name, f) => { await f(); n++; console.log('ok', name); };
const VAULT = '0xfc0E666D0cC1E9a2C8532A03f320C5227feD17d9', TO = '0xBa1a85587c7411b22584379AE889faE5fd01FC3D';

await t('digest: equals PQExecutor.getExecuteHash on Sepolia (the one signed in the real withdrawal)', () => {
  assert.equal(VP.executeDigest({ executor: SV.SEPOLIA.pqExecutor, chainId: 11155111, vault: VAULT, to: TO, value: 10n ** 15n, data: '0x', nonce: 0, epoch: 1, deadline: 1797259198 }),
    '0x96581320e94fabd5ba19c0c762729ebcee48fcbbd1662fddeb08a31708d8ac87');
  assert.notEqual(VP.executeDigest({ executor: SV.SEPOLIA.pqExecutor, chainId: 1, vault: VAULT, to: TO, value: 10n ** 15n, nonce: 0, epoch: 1, deadline: 1797259198 }),
    '0x96581320e94fabd5ba19c0c762729ebcee48fcbbd1662fddeb08a31708d8ac87', 'another chain signs another digest');
});

await t('calldata: execute(...) with two signatures, data and an ecdsa blob equals what cast encodes', () => {
  assert.equal(VP.executeCalldata({ vault: VAULT, to: TO, value: 1000n, data: '0x1234', deadline: 1797259198, sigs: [{ key: 0, signature: '0xaabbcc' }, { key: 2, signature: '0x' }], ecdsa: '0xdd' }), "0x2a4f6953000000000000000000000000fc0e666d0cc1e9a2c8532a03f320c5227fed17d9000000000000000000000000ba1a85587c7411b22584379ae889fae5fd01fc3d00000000000000000000000000000000000000000000000000000000000003e800000000000000000000000000000000000000000000000000000000000000e0000000000000000000000000000000000000000000000000000000006b1fffbe00000000000000000000000000000000000000000000000000000000000001200000000000000000000000000000000000000000000000000000000000000260000000000000000000000000000000000000000000000000000000000000000212340000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000004000000000000000000000000000000000000000000000000000000000000000c0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000400000000000000000000000000000000000000000000000000000000000000003aabbcc00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000004000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001dd00000000000000000000000000000000000000000000000000000000000000");
  assert.equal(VP.INVALID_SIG, '0xc90c66b5');
});

const have = (cmd) => spawnSync(cmd, ['--version'], { env: { ...process.env, PATH: process.env.HOME + '/.foundry/bin:' + process.env.PATH } }).status === 0;
const NOBLE = process.env.NOBLE_SLH || '@noble/post-quantum/slh-dsa.js';
const slh = await import(NOBLE).then((m) => m.slh_dsa_sha2_128s, () => null);
if (!have('anvil') || !have('cast') || !slh) console.log('skipped the fork run: needs anvil, cast and @noble/post-quantum (set NOBLE_SLH)');
else await t('fork of Sepolia: fresh vault, fresh SLH-DSA key: the signature withdraws, ECDSA and a wrong key revert with InvalidSig()', async () => {
  const env = { ...process.env, PATH: process.env.HOME + '/.foundry/bin:' + process.env.PATH };
  const port = 8600 + Math.floor(Math.random() * 300), RPC = 'http://127.0.0.1:' + port;
  const node = spawn('anvil', ['--fork-url', process.env.RPC_FORK || 'https://ethereum-sepolia-rpc.publicnode.com', '--port', String(port), '--silent'], { env, stdio: 'ignore' });
  try {
    for (let i = 0; i < 60; i++) { if (spawnSync('cast', ['chain-id', '--rpc-url', RPC], { env }).stdout?.toString().trim() === '11155111') break; await new Promise((r) => setTimeout(r, 500)); }
    const dir = mkdtempSync(join(tmpdir(), 'svpq-'));
    const kp = slh.keygen(), hx = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
    writeFileSync(join(dir, 'pq.json'), JSON.stringify({ secretKey: '0x' + hx(kp.secretKey) }));
    const DEV = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';   // anvil's first dev account: a public key, fork only
    const dep = spawnSync('bash', ['tools/stealth-vault-sepolia-deploy.sh'], { env: { ...env, RPC, KEY: DEV, PQ_PUBKEY: '0x' + hx(kp.publicKey) }, encoding: 'utf8' });
    const vault = /VAULT=(0x[0-9a-fA-F]{40})/.exec(dep.stdout)?.[1];
    assert.ok(vault, 'deployed: ' + dep.stdout + dep.stderr);
    assert.equal(spawnSync('cast', ['send', vault, '--value', '0.01ether', '--private-key', DEV, '--rpc-url', RPC], { env }).status, 0);
    const bal = (a) => BigInt(spawnSync('cast', ['balance', a, '--rpc-url', RPC], { env, encoding: 'utf8' }).stdout.trim());
    const dest = '0x' + '77'.repeat(20), before = bal(dest);
    const out = join(dir, 'out.json');
    const r = spawnSync('node', ['tools/stealth-vault-sepolia-withdraw.mjs'], { env: { ...env, RPC, SUBMIT_KEY: DEV, VAULT: vault, PQ_KEY_FILE: join(dir, 'pq.json'), NOBLE_SLH: NOBLE, OUT: out, TO: dest, AMOUNT_WEI: '1000000000000000' }, encoding: 'utf8' });
    assert.equal(r.status, 0, r.stdout + r.stderr);
    const j = JSON.parse(readFileSync(out, 'utf8'));
    assert.equal(j.nonceAfter, j.nonceBefore + 1);
    assert.equal(j.ecdsaAttempts.length, 3);
    assert.ok(j.ecdsaAttempts.every((a) => a.reverted && a.revertData === VP.INVALID_SIG), 'every ECDSA or wrong-key attempt reverts with InvalidSig()');
    assert.equal(bal(dest) - before, 10n ** 15n, 'the recipient got the amount');
  } finally { node.kill(); }
});
console.log(n + ' passed');
