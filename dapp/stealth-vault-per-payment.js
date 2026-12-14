// Silent stealth exits, stage 2 (tacit gov proposal "Silent stealth exits"): a one-time hash-signature vault per payment.
//
// Stage 1 moved a found payment from its one-time address into one vault the recipient named: one secp256k1-signed hop, and one vault for every
// payment (so all of a recipient's exits meet at one address). Stage 2 removes both:
//
//   pay        the payer derives the one-time address X as before (scheme 1 or ERC-8441 scheme 3), and pays vaultOf(X) instead of X, then announces
//              vaultOf(X) as the stealth address (same view tag, same metadata). vaultOf(X) is a counterfactual src multisig address that only
//              StealthVaultFactory can deploy, fixed by X alone: no two payments share it, and it holds ETH and tokens before it has code.
//   find       the recipient's scan derives X and also accepts an announcement of vaultOf(X) (vaultMatcher below, scanStealth / scanStealthPq vaultOf).
//   claim      the recipient makes a fresh SLH-DSA-SHA2-128s key for this one vault (vaultPqKey: from a hash-only root secret and X), signs with X's
//              one-time key an EIP-712 message "configure my vault with this key" (no transaction, no ETH at X), sends commit(commitment) and, a block
//              later, deploy(X, pqKey, sig). Both can be sent by anyone (a relayer). The vault is created with PQExecutor as its only owner and the key.
//   spend      only an SLH-DSA signature through PQExecutor moves what it holds (stealth-vault-pq.js prepareWithdraw, as in stage 1).
//
// Nothing here sends a transaction: it computes addresses, digests, commitments and calldata, and signs only when given a key.
import { keccak_256, secp } from './vendor/tacit-deps.min.js';
import * as SW from './stealth-withdraw.js';

export const SEPOLIA = {
  chainId: 11155111,
  multisigFactory: '0x000000000e8CB9ed9DC2114d79d9215eacb9cB07',
  multisigImpl: '0xD54cb65224410F3Ff97a8E72f363f224419f4FB0',
  pqExecutor: '0x00000000b6283E903Fb49E8734609676d494c2cE',
  slhDsaVerifier: '0x5Ce3A739757323aF403Be00E0C574b9ecABcCD42',
  factory: '0x59cd4875C65C03236Fd8516cFF6dCFCe2423CC92',   // StealthVaultFactory, from tools/stealth-vault-factory-deploy.sh (CREATE2: same code and arguments, same address)
};

const strip = (h) => String(h ?? '').replace(/^0x/, '');
const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const bytesOf = (h) => { const s = strip(h); if (s.length % 2 || /[^0-9a-fA-F]/.test(s)) throw new Error('stealth vault: not hex'); return Uint8Array.from(s.match(/../g) || [], (x) => parseInt(x, 16)); };
const word = (n) => BigInt(n).toString(16).padStart(64, '0');
const addr = (a) => '0'.repeat(24) + strip(SW.checksum(a)).toLowerCase();
const k = (h) => hex(keccak_256(bytesOf(h)));
const text = (s) => hex(new TextEncoder().encode(s));
const pad32 = (h) => h + '0'.repeat((64 - (h.length % 64)) % 64);
const bytesTail = (h) => { const s = strip(h); return word(s.length / 2) + pad32(s); };
export const selector = (sig) => '0x' + k(text(sig)).slice(0, 8);

export const SALT_TAG = '0x' + k(text('tacit/stealth-vault/v1'));
const CONFIGURE_TYPEHASH = k(text('StealthVaultConfigure(address vault,bytes32 pqKeyHash)'));
const DOMAIN_TYPEHASH = k(text('EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)'));
const CLONE_PRE = '602d5f8160095f39f35f5f365f5f37365f73', CLONE_POST = '5af43d5f5f3e6029573d5ffd5b3d5ff3';
export const ERRORS = { BadKey: selector('BadKey()'), BadSig: selector('BadSig()'), NoCommit: selector('NoCommit()'), TooEarly: selector('TooEarly()') };

/// The multisig salt for one-time address `oneTime`: the factory's address, then the low 96 bits of keccak256(abi.encode(SALT_TAG, oneTime)).
export function saltOf(factory, oneTime) {
  return BigInt('0x' + strip(SW.checksum(factory))) << 96n | BigInt('0x' + k(strip(SALT_TAG) + addr(oneTime)).slice(-24));
}

/// vaultOf(X): where the src MultisigFactory deploys the vault of one-time address X (CREATE2 of its PUSH0 minimal proxy). `cfg`: { factory, multisigFactory, multisigImpl }.
export function vaultOf(cfg, oneTime) {
  const codeHash = k(CLONE_PRE + strip(SW.checksum(cfg.multisigImpl)).toLowerCase() + CLONE_POST);
  return SW.checksum(k('ff' + strip(SW.checksum(cfg.multisigFactory)).toLowerCase() + word(saltOf(cfg.factory, oneTime)) + codeHash).slice(-40));
}

/// For the scanners (stealth-withdraw.js scanStealth, stealth-pq.js scanStealthPq, and the scanAnnouncements of both): X → vaultOf(X).
export const vaultMatcher = (cfg) => (x) => vaultOf(cfg, x);

/// The payer's side: a stage 1 exit (stealthExit / stealthExitPq output, { to, announce, ... }) paid to its one-time vault instead. The announcement
/// names the vault; view tag and ephemeral key are unchanged. → { ...exit, oneTime, to: vault }.
export function exitToVault(cfg, exit) {
  return { ...exit, oneTime: SW.checksum(exit.to), to: vaultOf(cfg, exit.to) };
}

/// What X's one-time key signs to claim its vault for SLH-DSA public key `pqKey` (EIP-712, domain TacitStealthVault 1).
export function configureDigest({ chainId, factory, vault, pqKey }) {
  const domain = k(DOMAIN_TYPEHASH + k(text('TacitStealthVault')) + k(text('1')) + word(chainId) + addr(factory));
  const struct = k(CONFIGURE_TYPEHASH + addr(vault) + k(pqKey));
  return '0x' + k('1901' + domain + struct);
}

/// The one-time key's signature, 65 bytes r ‖ s ‖ v (v 27 or 28, low s).
export async function signConfigure(oneTimeSk, digest) {
  const s = await secp.signAsync(bytesOf(digest), strip(oneTimeSk), { lowS: true });
  return '0x' + hex(s.toCompactRawBytes()) + (27 + s.recovery).toString(16);
}

/// The commitment sent before the reveal: keccak256(abi.encode(chainId, factory, oneTime, keccak256(pqKey), keccak256(sig))).
export const commitmentOf = ({ chainId, factory, oneTime, pqKey, sig }) => '0x' + k(word(chainId) + addr(factory) + addr(oneTime) + k(pqKey) + k(sig));
export const commitCalldata = (commitment) => selector('commit(bytes32)') + strip(commitment).padStart(64, '0');
export const deployCalldata = ({ oneTime, pqKey, sig }) => {
  const a = bytesTail(pqKey), b = bytesTail(sig);
  return selector('deploy(address,bytes,bytes)') + addr(oneTime) + word(96) + word(96 + a.length / 2) + a + b;
};

/// The 48-byte SLH-DSA-SHA2-128s seed (SK.seed ‖ SK.prf ‖ PK.seed) of the vault of X, from the recipient's hash-only root secret `vaultRoot` (32 bytes,
/// kept like the wallet's other stealth keys and never derived from a secp256k1 key, so breaking secp256k1 does not give it).
export function vaultPqSeed(vaultRoot, oneTime) {
  const r = strip(vaultRoot);
  if (r.length !== 64) throw new Error('stealth vault: the vault root is 32 bytes');
  const part = (i) => k(text('tacit/stealth-vault/v1/slh') + r + addr(oneTime) + word(i)).slice(0, 32);
  return bytesOf(part(0) + part(1) + part(2));
}

/// The vault's SLH-DSA key pair, made with `slh` (@noble/post-quantum slh_dsa_sha2_128s): { publicKey (32 bytes, 0x), secretKey (64 bytes, 0x) }.
export function vaultPqKey(slh, vaultRoot, oneTime) {
  const kp = slh.keygen(vaultPqSeed(vaultRoot, oneTime));
  return { publicKey: '0x' + hex(kp.publicKey), secretKey: '0x' + hex(kp.secretKey) };
}

/// Everything to claim the vault of a found payment, checked against the factory before anything is signed: the chain, the factory's own vaultOf and
/// configureDigest, and that the vault has no code yet. `hit`: { stealthAddress (X), stealthPrivateKey }. → { vault, oneTime, digest, sig, commitment,
/// commit, deploy } (commit and deploy are { to, data } for any sender).
export async function prepareClaim({ rpcCall, cfg, hit, pqKey }) {
  if (BigInt(await rpcCall('eth_chainId', [])) !== BigInt(cfg.chainId)) throw new Error('stealth vault: the node is on another chain, so nothing was signed');
  const oneTime = SW.checksum(hit.stealthAddress), vault = vaultOf(cfg, oneTime);
  const call = (data) => rpcCall('eth_call', [{ to: cfg.factory, data }, 'latest']);
  const onchainVault = SW.checksum('0x' + strip(await call(selector('vaultOf(address)') + addr(oneTime))).slice(-40));
  if (onchainVault !== vault) throw new Error('stealth vault: the factory computes another vault, so nothing was signed');
  if (strip(await rpcCall('eth_getCode', [vault, 'latest'])).length) throw new Error('stealth vault: this vault is already deployed');
  if (strip(pqKey).length !== 64) throw new Error('stealth vault: an SLH-DSA-SHA2-128s public key is 32 bytes');
  const digest = configureDigest({ chainId: cfg.chainId, factory: cfg.factory, vault, pqKey });
  const onchainDigest = '0x' + strip(await call(selector('configureDigest(address,bytes)') + addr(oneTime) + word(64) + bytesTail(pqKey)));
  if (onchainDigest !== digest) throw new Error('stealth vault: the digest does not match the factory, so nothing was signed');
  const sig = await signConfigure(hit.stealthPrivateKey, digest);
  const commitment = commitmentOf({ chainId: cfg.chainId, factory: cfg.factory, oneTime, pqKey, sig });
  return { vault, oneTime, digest, sig, commitment, commit: { to: cfg.factory, data: commitCalldata(commitment) }, deploy: { to: cfg.factory, data: deployCalldata({ oneTime, pqKey, sig }) } };
}
