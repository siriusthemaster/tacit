// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

/// Silent stealth exits, stage 2 (tacit gov proposal "Silent stealth exits"): a one-time hash-signature vault per stealth payment.
///
/// A payer who has found a recipient's one-time address X (ERC-5564 scheme 1 or ERC-8441 scheme 3) pays vaultOf(X) instead of X. That address is a
/// src multisig the src MultisigFactory will deploy at a CREATE2 address fixed by this factory and X alone (the multisig salt starts with this
/// factory's address, so no one else can ever deploy there), so it can receive ETH and tokens before it has code. Funds never sit at a secp256k1 address.
///
/// The recipient claims it with deploy(X, pqKey, sig): the multisig is created with PQExecutor as its only owner and executor and configured, in the
/// same call, with a fresh SLH-DSA public key `pqKey` the recipient made for this one vault. After that only an SLH-DSA signature can move what it holds.
///
/// Who may set the key: the holder of X's one-time secp256k1 key, by an EIP-712 signature over (vault, keccak256(pqKey)). That signature is not a
/// transaction and needs no ETH at X. It is protected by commit then reveal: deploy only accepts it if commit(commitmentOf(X, pqKey, sig)) landed in an
/// earlier block. X's public key is first seen when the reveal is sent, so someone who could forge a secp256k1 signature from it (a quantum attacker)
/// is one block too late: their commitment would come after the recipient's. Honest limit: a payer, who knows X's public key from the start, and who
/// could break secp256k1, could commit first; and for scheme 1 (not post-quantum) a quantum attacker can compute X's public key from the announcement.
contract StealthVaultFactory {
    error BadKey();
    error BadSig();
    error NoCommit();
    error TooEarly();

    event Committed(bytes32 indexed commitment, uint256 blockNumber);
    event VaultDeployed(address indexed vault, bytes32 indexed pqKeyHash);

    struct KeyInput {
        address verifier;
        bytes publicKey;
    }

    bytes32 public constant SALT_TAG = keccak256("tacit/stealth-vault/v1");
    bytes32 public constant CONFIGURE_TYPEHASH = keccak256("StealthVaultConfigure(address vault,bytes32 pqKeyHash)");
    uint256 constant HALF_N = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;

    address public immutable multisigFactory;
    address public immutable pqExecutor;
    address public immutable slhDsaVerifier;
    bytes32 public immutable cloneCodeHash;

    mapping(bytes32 commitment => uint256 blockNumber) public commitBlock;

    constructor(address _multisigFactory, address _pqExecutor, address _slhDsaVerifier) {
        multisigFactory = _multisigFactory;
        pqExecutor = _pqExecutor;
        slhDsaVerifier = _slhDsaVerifier;
        address impl = IMultisigFactory(_multisigFactory).implementation();
        // the src MultisigFactory's PUSH0 minimal proxy init code (Multisig.sol, MultisigFactory.create)
        cloneCodeHash = keccak256(abi.encodePacked(hex"602d5f8160095f39f35f5f365f5f37365f73", impl, hex"5af43d5f5f3e6029573d5ffd5b3d5ff3"));
    }

    /// The multisig salt for one-time address `oneTime`: this factory's address, then 96 bits of keccak256(SALT_TAG, oneTime).
    function saltOf(address oneTime) public view returns (uint256) {
        return (uint256(uint160(address(this))) << 96) | uint96(uint256(keccak256(abi.encode(SALT_TAG, oneTime))));
    }

    /// The vault a payer pays for one-time address `oneTime`. It has code only after deploy.
    function vaultOf(address oneTime) public view returns (address) {
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), multisigFactory, saltOf(oneTime), cloneCodeHash)))));
    }

    function DOMAIN_SEPARATOR() public view returns (bytes32) {
        return keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("TacitStealthVault"),
                keccak256("1"),
                block.chainid,
                address(this)
            )
        );
    }

    /// What the one-time key signs: "the vault of my one-time address is configured with this SLH-DSA key".
    function configureDigest(address oneTime, bytes calldata pqKey) public view returns (bytes32) {
        bytes32 s = keccak256(abi.encode(CONFIGURE_TYPEHASH, vaultOf(oneTime), keccak256(pqKey)));
        return keccak256(abi.encodePacked("\x19\x01", DOMAIN_SEPARATOR(), s));
    }

    /// The commitment to send first. It hides the one-time public key, the SLH-DSA key and the signature.
    function commitmentOf(address oneTime, bytes calldata pqKey, bytes calldata sig) public view returns (bytes32) {
        return keccak256(abi.encode(block.chainid, address(this), oneTime, keccak256(pqKey), keccak256(sig)));
    }

    /// Step 1, from any address (a relayer): records the block of `commitment` the first time it is seen.
    function commit(bytes32 commitment) external {
        if (commitBlock[commitment] == 0) {
            commitBlock[commitment] = block.number;
            emit Committed(commitment, block.number);
        }
    }

    /// Step 2, from any address, in a later block: deploys vaultOf(oneTime) owned by PQExecutor alone, configured hash-only with `pqKey`
    /// (SLH-DSA-SHA2-128s, 32 bytes). `sig` is the one-time key's 65-byte signature over configureDigest(oneTime, pqKey). Reverts if the vault exists.
    function deploy(address oneTime, bytes calldata pqKey, bytes calldata sig) external returns (address vault) {
        if (pqKey.length != 32) revert BadKey();
        uint256 b = commitBlock[commitmentOf(oneTime, pqKey, sig)];
        if (b == 0) revert NoCommit();
        if (b >= block.number) revert TooEarly();
        _checkSig(oneTime, configureDigest(oneTime, pqKey), sig);
        vault = _create(oneTime, pqKey);
        emit VaultDeployed(vault, keccak256(pqKey));
    }

    function _checkSig(address oneTime, bytes32 digest, bytes calldata sig) internal pure {
        if (sig.length != 65) revert BadSig();
        bytes32 r = bytes32(sig[0:32]);
        bytes32 s = bytes32(sig[32:64]);
        if (uint256(s) > HALF_N) revert BadSig();
        address signer = ecrecover(digest, uint8(sig[64]), r, s);
        if (signer == address(0) || signer != oneTime) revert BadSig();
    }

    function _create(address oneTime, bytes calldata pqKey) internal returns (address) {
        address[] memory owners = new address[](1);
        owners[0] = pqExecutor;
        KeyInput[] memory keys = new KeyInput[](1);
        keys[0] = KeyInput(slhDsaVerifier, pqKey);
        bytes[] memory datas = new bytes[](1);
        datas[0] = abi.encodeWithSelector(IPQExecutor.configure.selector, keys, uint16(1), new address[](0), uint16(0));
        return IMultisigFactory(multisigFactory).createWithCalls(owners, 0, 1, pqExecutor, saltOf(oneTime), owners, new uint256[](1), datas);
    }
}

interface IMultisigFactory {
    function implementation() external view returns (address);
    function createWithCalls(
        address[] calldata owners,
        uint32 delay,
        uint256 threshold,
        address executor,
        uint256 salt,
        address[] calldata targets,
        uint256[] calldata values,
        bytes[] calldata datas
    ) external payable returns (address);
}

interface IPQExecutor {
    function configure(StealthVaultFactory.KeyInput[] calldata keys, uint16 threshold, address[] calldata ecdsaSigners, uint16 ecdsaThreshold) external;
}
