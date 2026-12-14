// Silent stealth exits, stage 1 (tacit gov proposal "Silent stealth exits"): a recipient names their hash-signature vault once, and a payment found in
// Private receive moves from its one-time address into that vault in one step. The vault is a contract, such as a src multisig whose only owner is
// PQExecutor (live on Sepolia, see SEPOLIA below), so after this one hop nothing a secp256k1 key signs can move the funds.
//
//   vault      kept per chain on the device (an address, never a key). It must have code on the chain the page signs for: an empty address is refused,
//              since an EOA vault would put the funds straight back under a secp256k1 key.
//   ETH        the one-time key sends all it holds, less its own gas, to the vault (stealth-receive.js sweepEthTx).
//   tokens     the one-time key sends a token transfer to the vault (stealth-receive.js oneTimeSigner), which needs some ETH at the one-time address for
//              gas. TAC with no ETH keeps its re-shield path (reshieldStealth) instead.
//
// Honest limit (as the proposal says): the hop into the vault is still signed once by the one-time address's secp256k1 key. Stage 2 (a one-time vault
// per payment) removes it. Scheme 1 and scheme 3 one-time addresses move the same way: only how their key is derived differs.
// Nothing here sends a transaction: it returns a signed raw transaction or a hash from the signer the page gives.
import * as SW from './stealth-withdraw.js';
import { sweepEthTx, oneTimeSigner } from './stealth-receive.js';

export const SEPOLIA = { chainId: 11155111, pqExecutor: '0x00000000b6283E903Fb49E8734609676d494c2cE', slhDsaVerifier: '0x5Ce3A739757323aF403Be00E0C574b9ecABcCD42' };
const BURN = '0x000000000000000000000000000000000000dead';
const keyOf = (chainId) => `tacit/stealth/v1/vault/${BigInt(chainId)}`;
const strip = (h) => String(h ?? '').replace(/^0x/, '');

/// The vault a recipient named for `chainId`, from `storage` (localStorage, or anything with getItem/setItem/removeItem), or null.
export function loadVault(storage, chainId) {
  const v = storage?.getItem?.(keyOf(chainId));
  return v && /^0x[0-9a-fA-F]{40}$/.test(v) ? SW.checksum(v) : null;
}

/// Keeps `vault` for `chainId`; null or '' forgets it. Only the address is kept.
export function saveVault(storage, chainId, vault) {
  if (vault == null || vault === '') { storage.removeItem(keyOf(chainId)); return null; }
  if (!/^0x[0-9a-fA-F]{40}$/.test(String(vault))) throw new Error('vault: type a 0x address of 40 hex digits');
  const v = SW.checksum(vault);
  storage.setItem(keyOf(chainId), v);
  return v;
}

/// Checks `vault` before anything is signed: the node is on `chainId` and the vault has code there. → { vault, codeBytes }.
export async function checkVault({ rpcCall, vault, chainId }) {
  if (chainId == null || !/^\d+$/.test(String(chainId))) throw new Error('vault: the chain to sign for is needed');
  if (!/^0x[0-9a-fA-F]{40}$/.test(String(vault))) throw new Error('vault: type a 0x address of 40 hex digits');
  const v = SW.checksum(vault);
  if (/^0x0{40}$/i.test(v) || v.toLowerCase() === BURN) throw new Error('vault: that address burns what it gets');
  const [net, code] = await Promise.all([rpcCall('eth_chainId', []), rpcCall('eth_getCode', [v, 'latest'])]);
  if (BigInt(net) !== BigInt(chainId)) throw new Error('vault: the node is on another chain than this page signs for, so nothing was signed');
  const codeBytes = strip(code).length / 2;
  if (codeBytes === 0) throw new Error('vault: no contract at this address on this chain, so a secp256k1 key would hold the funds: name your hash-signature vault');
  return { vault: v, codeBytes };
}

/// ETH at a found one-time address, all of it less its own gas, into the vault. `hit` carries stealthAddress and stealthPrivateKey (scheme 1 or 3).
/// → what sweepEthTx returns ({ raw, txHash, value, gas, maxFeePerGas, from }) plus { vault }.
export async function moveEthToVault({ rpcCall, hit, vault, chainId, ...o }) {
  const c = await checkVault({ rpcCall, vault, chainId });
  if (c.vault.toLowerCase() === SW.checksum(hit.stealthAddress).toLowerCase()) throw new Error('vault: the vault cannot be the one-time address');
  return { ...(await sweepEthTx({ rpcCall, hit, to: c.vault, chainId, ...o })), vault: c.vault };
}

/// ERC-20 transfer(vault, amount) calldata.
export function vaultTransferCalldata(vault, amount) {
  const a = BigInt(amount);
  if (a <= 0n) throw new Error('vault: nothing to move');
  return '0xa9059cbb' + strip(SW.checksum(vault)).toLowerCase().padStart(64, '0') + a.toString(16).padStart(64, '0');
}

/// `amount` of `token` at a found one-time address into the vault, signed by the one-time key; the address pays the gas in ETH. → { txHash, vault, data }.
export async function moveTokenToVault({ rpcCall, hit, vault, chainId, token = SW.TAC_TOKEN, amount, ...o }) {
  const c = await checkVault({ rpcCall, vault, chainId });
  const data = vaultTransferCalldata(c.vault, amount);
  const txHash = await oneTimeSigner({ rpcCall, hit, chainId, ...o }).send({ to: SW.checksum(token), data, value: 0n });
  return { txHash, vault: c.vault, data };
}
