// Silent stealth exits, stage 1, vault side: spending from the vault with a hash-based signature. The vault is a src multisig whose only owner is
// PQExecutor, which verifies an SLH-DSA-SHA2-128s signature (FIPS 205, SHA-256 only) over an EIP-712 digest and then makes the wallet send. An ECDSA
// signature moves nothing: the wallet has no ECDSA owner, and PQExecutor holds no ECDSA signers for it (hash-only mode).
// Nothing here signs or sends: it builds the digest to sign and the calldata that carries the signature; the page or tool signs and sends.
import { keccak_256 } from './vendor/tacit-deps.min.js';
import * as SW from './stealth-withdraw.js';

const strip = (h) => String(h ?? '').replace(/^0x/, '');
const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const bytesOf = (h) => { const s = strip(h); if (s.length % 2 || /[^0-9a-fA-F]/.test(s)) throw new Error('vault: not hex'); return Uint8Array.from(s.match(/../g) || [], (x) => parseInt(x, 16)); };
const word = (n) => BigInt(n).toString(16).padStart(64, '0');
const pad32 = (h) => h + '0'.repeat((64 - (h.length % 64)) % 64);
const k256 = (u8) => keccak_256(u8);
const text = (s) => new TextEncoder().encode(s);
export const selector = (sig) => '0x' + hex(k256(text(sig)).slice(0, 4));

export const EXECUTE_SIG = 'execute(address,address,uint256,bytes,uint48,(uint256,bytes)[],bytes)';
export const INVALID_SIG = selector('InvalidSig()');   // the error PQExecutor reverts with for any signature it does not accept
const EXECUTE_TYPEHASH = '0x' + hex(k256(text('PQExecute(address multisig,address target,uint256 value,bytes data,uint32 nonce,uint32 epoch,uint48 deadline)'))) ;
const DOMAIN_TYPEHASH = '0x' + hex(k256(text('EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)'))) ;
const addr = (a) => { const s = strip(SW.checksum(a)).toLowerCase(); return '0'.repeat(24) + s; };
const bytesTail = (h) => { const s = strip(h); return word(s.length / 2) + pad32(s); };

/// The digest PQExecutor asks the signer to sign for "wallet \`vault\` sends \`value\` wei and \`data\` to \`to\`" at module nonce and epoch (EIP-712, domain PQExecutor 1).
export function executeDigest({ executor, chainId, vault, to, value = 0n, data = '0x', nonce, epoch, deadline }) {
  const domain = k256(Uint8Array.from([...bytesOf(DOMAIN_TYPEHASH), ...k256(text('PQExecutor')), ...k256(text('1')), ...bytesOf(word(chainId)), ...bytesOf(addr(executor))]));
  const struct = k256(bytesOf(strip(EXECUTE_TYPEHASH) + addr(vault) + addr(to) + word(value) + hex(k256(bytesOf(data))) + word(nonce) + word(epoch) + word(deadline)));
  return '0x' + hex(k256(Uint8Array.from([0x19, 0x01, ...domain, ...struct])));
}

/// Calldata of PQExecutor.execute(vault, to, value, data, deadline, sigs, ecdsa). sigs = [{ key, signature }] (key indexes the vault's key list in
/// PQExecutor, strictly ascending; signature is the verifier's bytes), ecdsa = '0x' for a hash-only vault.
export function executeCalldata({ vault, to, value = 0n, data = '0x', deadline, sigs = [], ecdsa = '0x' }) {
  const d = bytesTail(data), e = bytesTail(ecdsa);
  const items = sigs.map((s) => word(s.key) + word(64) + bytesTail(s.signature));
  let offs = '', acc = 32 * sigs.length;
  for (const it of items) { offs += word(acc); acc += it.length / 2; }
  const sg = word(sigs.length) + offs + items.join('');
  const head = addr(vault) + addr(to) + word(value) + word(7 * 32) + word(deadline) + word(7 * 32 + d.length / 2) + word(7 * 32 + d.length / 2 + sg.length / 2);
  return selector(EXECUTE_SIG) + head + d + sg + e;
}

/// The module's state for the vault: { threshold, nonce, epoch, ecdsaThreshold } (PQExecutor.configs).
export async function readConfig({ rpcCall, vault, executor }) {
  const r = strip(await rpcCall('eth_call', [{ to: executor, data: selector('configs(address)') + addr(vault) }, 'latest']));
  if (r.length < 4 * 64) throw new Error('vault: PQExecutor did not answer for this vault');
  const w = (i) => Number(BigInt('0x' + r.slice(i * 64, (i + 1) * 64)));
  return { threshold: w(0), nonce: w(1), epoch: w(2), ecdsaThreshold: w(3) };
}

/// Everything to sign for one withdrawal: reads nonce and epoch, builds the digest, and checks it against the contract's own getExecuteHash before anything
/// is signed. → { digest, nonce, epoch, deadline, threshold, ecdsaThreshold, calldata(sigs, ecdsa) }.
export async function prepareWithdraw({ rpcCall, vault, to, value = 0n, data = '0x', executor, chainId, deadlineSecs = 3600, now = () => Math.floor(Date.now() / 1000) }) {
  const net = BigInt(await rpcCall('eth_chainId', []));
  if (net !== BigInt(chainId)) throw new Error('vault: the node is on another chain than this page signs for, so nothing was signed');
  const cfg = await readConfig({ rpcCall, vault, executor });
  if (cfg.threshold === 0) throw new Error('vault: PQExecutor has no keys for this vault');
  const deadline = now() + deadlineSecs;
  const digest = executeDigest({ executor, chainId, vault, to, value, data, nonce: cfg.nonce, epoch: cfg.epoch, deadline });
  const args = addr(vault) + addr(to) + word(value) + word(7 * 32) + word(cfg.nonce) + word(cfg.epoch) + word(deadline) + bytesTail(data);
  const onchain = strip(await rpcCall('eth_call', [{ to: executor, data: selector('getExecuteHash(address,address,uint256,bytes,uint32,uint32,uint48)') + args }, 'latest']));
  if ('0x' + onchain !== digest) throw new Error('vault: the digest does not match the contract, so nothing was signed');
  return { digest, ...cfg, deadline, calldata: (sigs, ecdsa = '0x') => executeCalldata({ vault, to, value, data, deadline, sigs, ecdsa }) };
}
