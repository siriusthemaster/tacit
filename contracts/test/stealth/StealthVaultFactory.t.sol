// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {StealthVaultFactory} from "../../src/stealth/StealthVaultFactory.sol";

// Silent stealth exits, stage 2: StealthVaultFactory against the live src MultisigFactory, PQExecutor and SLH-DSA verifier, on a fork of Sepolia.
//   cd contracts && SEPOLIA_RPC=https://ethereum-sepolia-rpc.publicnode.com FOUNDRY_PROFILE=stealth forge test
// Skipped when SEPOLIA_RPC is not set. No forge-std: the few cheatcodes it uses are declared below.
interface Vm {
    function envOr(string calldata name, string calldata defaultValue) external view returns (string memory);
    function createSelectFork(string calldata url) external returns (uint256);
    function addr(uint256 sk) external pure returns (address);
    function sign(uint256 sk, bytes32 digest) external pure returns (uint8 v, bytes32 r, bytes32 s);
    function roll(uint256 blockNumber) external;
    function deal(address who, uint256 amount) external;
    function prank(address who) external;
    function expectRevert(bytes4 sel) external;
    function expectRevert() external;
    function skip(bool skipTest) external;
}

interface IMultisig {
    function getOwners() external view returns (address[] memory);
    function executor() external view returns (address);
    function threshold() external view returns (uint16);
    function execute(address to, uint256 value, bytes calldata data, bytes calldata sigs) external payable returns (bool, bytes memory);
}

interface IPQExec {
    struct Key { address verifier; bytes32 id; bytes publicKey; bytes32 codehash; }
    function configs(address) external view returns (uint16 threshold, uint32 nonce, uint32 epoch, uint16 ecdsaThreshold);
    function getKeys(address) external view returns (Key[] memory);
}

contract StealthVaultFactoryForkTest {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    address constant MSF = 0x000000000e8CB9ed9DC2114d79d9215eacb9cB07;
    address constant PQEXEC = 0x00000000b6283E903Fb49E8734609676d494c2cE;
    address constant SLHDSA = 0x5Ce3A739757323aF403Be00E0C574b9ecABcCD42;
    uint256 constant N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;

    StealthVaultFactory f;
    bool on;
    uint256 constant ONE_TIME_SK = 0xa11ce;         // stands in for a found one-time key
    uint256 constant OTHER_SK = 0xb0b;
    bytes constant PQ_KEY = hex"1111111111111111111111111111111111111111111111111111111111111111";
    bytes constant PQ_KEY_2 = hex"2222222222222222222222222222222222222222222222222222222222222222";

    function setUp() public {
        string memory rpc = vm.envOr("SEPOLIA_RPC", string(""));
        if (bytes(rpc).length == 0) return;
        vm.createSelectFork(rpc);
        on = true;
        f = new StealthVaultFactory(MSF, PQEXEC, SLHDSA);
    }

    modifier fork() {
        if (!on) vm.skip(true);
        _;
    }

    function _sig(uint256 sk, address oneTime, bytes memory pqKey) internal view returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(sk, f.configureDigest(oneTime, pqKey));
        return abi.encodePacked(r, s, v);
    }

    function _commit(address oneTime, bytes memory pqKey, bytes memory sig) internal {
        f.commit(f.commitmentOf(oneTime, pqKey, sig));
    }

    function test_vaultOf_is_where_the_multisig_lands_and_it_takes_ETH_before_code() public fork {
        address x = vm.addr(ONE_TIME_SK);
        address v = f.vaultOf(x);
        require(v.code.length == 0, "no code before deploy");
        vm.deal(address(this), 1 ether);
        (bool ok,) = v.call{value: 0.3 ether}("");
        require(ok && v.balance == 0.3 ether, "a counterfactual vault takes ETH");
        bytes memory sig = _sig(ONE_TIME_SK, x, PQ_KEY);
        _commit(x, PQ_KEY, sig);
        vm.roll(block.number + 1);
        address got = f.deploy(x, PQ_KEY, sig);
        require(got == v, "deployed at vaultOf");
        require(v.balance == 0.3 ether, "the ETH is still there");
        require(f.vaultOf(vm.addr(OTHER_SK)) != v, "another one-time address, another vault");
    }

    function test_deployed_vault_is_owned_by_PQExecutor_alone_with_the_one_SLH_DSA_key() public fork {
        address x = vm.addr(ONE_TIME_SK);
        bytes memory sig = _sig(ONE_TIME_SK, x, PQ_KEY);
        _commit(x, PQ_KEY, sig);
        vm.roll(block.number + 1);
        address v = f.deploy(x, PQ_KEY, sig);
        address[] memory owners = IMultisig(v).getOwners();
        require(owners.length == 1 && owners[0] == PQEXEC, "PQExecutor is the only owner");
        require(IMultisig(v).executor() == PQEXEC && IMultisig(v).threshold() == 1, "PQExecutor is the executor");
        (uint16 th,,, uint16 ecdsaTh) = IPQExec(PQEXEC).configs(v);
        require(th == 1 && ecdsaTh == 0, "hash-only, one key");
        IPQExec.Key[] memory keys = IPQExec(PQEXEC).getKeys(v);
        require(keys.length == 1 && keys[0].verifier == SLHDSA && keccak256(keys[0].publicKey) == keccak256(PQ_KEY), "the SLH-DSA key the one-time key signed for");
    }

    function test_reveal_in_the_commit_block_reverts() public fork {
        address x = vm.addr(ONE_TIME_SK);
        bytes memory sig = _sig(ONE_TIME_SK, x, PQ_KEY);
        _commit(x, PQ_KEY, sig);
        vm.expectRevert(StealthVaultFactory.TooEarly.selector);
        f.deploy(x, PQ_KEY, sig);
    }

    function test_reveal_with_no_commit_reverts() public fork {
        address x = vm.addr(ONE_TIME_SK);
        bytes memory sig = _sig(ONE_TIME_SK, x, PQ_KEY);
        vm.expectRevert(StealthVaultFactory.NoCommit.selector);
        f.deploy(x, PQ_KEY, sig);
    }

    function test_a_signature_from_another_key_cannot_claim_the_vault() public fork {
        address x = vm.addr(ONE_TIME_SK);
        bytes memory bad = _sig(OTHER_SK, x, PQ_KEY_2);
        _commit(x, PQ_KEY_2, bad);
        vm.roll(block.number + 1);
        vm.expectRevert(StealthVaultFactory.BadSig.selector);
        f.deploy(x, PQ_KEY_2, bad);
    }

    function test_a_signature_for_one_key_cannot_set_another() public fork {
        address x = vm.addr(ONE_TIME_SK);
        bytes memory sig = _sig(ONE_TIME_SK, x, PQ_KEY);
        _commit(x, PQ_KEY_2, sig);
        vm.roll(block.number + 1);
        vm.expectRevert(StealthVaultFactory.BadSig.selector);
        f.deploy(x, PQ_KEY_2, sig);
    }

    function test_a_late_commitment_loses_to_the_recipients_earlier_one() public fork {
        // the attacker sees the reveal in the mempool and, say, forges a signature for their own key: their commitment lands after the recipient's
        address x = vm.addr(ONE_TIME_SK);
        bytes memory sig = _sig(ONE_TIME_SK, x, PQ_KEY);
        _commit(x, PQ_KEY, sig);
        vm.roll(block.number + 1);
        bytes memory forged = _sig(ONE_TIME_SK, x, PQ_KEY_2);   // what a key forger would send
        _commit(x, PQ_KEY_2, forged);
        address v = f.deploy(x, PQ_KEY, sig);                  // the recipient's reveal lands first
        vm.roll(block.number + 1);
        vm.expectRevert();                                      // the vault exists: the forger's reveal cannot replace the key
        f.deploy(x, PQ_KEY_2, forged);
        IPQExec.Key[] memory keys = IPQExec(PQEXEC).getKeys(v);
        require(keccak256(keys[0].publicKey) == keccak256(PQ_KEY), "still the recipient's key");
    }

    function test_high_s_and_bad_lengths_revert() public fork {
        address x = vm.addr(ONE_TIME_SK);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ONE_TIME_SK, f.configureDigest(x, PQ_KEY));
        bytes memory flipped = abi.encodePacked(r, bytes32(N - uint256(s)), v == 27 ? uint8(28) : uint8(27));
        _commit(x, PQ_KEY, flipped);
        vm.roll(block.number + 1);
        vm.expectRevert(StealthVaultFactory.BadSig.selector);
        f.deploy(x, PQ_KEY, flipped);
        vm.expectRevert(StealthVaultFactory.BadKey.selector);
        f.deploy(x, hex"1111", flipped);
    }

    function test_the_one_time_key_cannot_move_funds_from_its_vault() public fork {
        address x = vm.addr(ONE_TIME_SK);
        bytes memory sig = _sig(ONE_TIME_SK, x, PQ_KEY);
        _commit(x, PQ_KEY, sig);
        vm.roll(block.number + 1);
        address v = f.deploy(x, PQ_KEY, sig);
        vm.deal(v, 1 ether);
        vm.prank(x);
        vm.expectRevert();
        IMultisig(v).execute(x, 1 ether, "", "");
        require(v.balance == 1 ether, "nothing moved");
    }

    function test_commit_keeps_the_first_block() public fork {
        bytes32 c = keccak256("c");
        f.commit(c);
        uint256 b = f.commitBlock(c);
        vm.roll(block.number + 5);
        f.commit(c);
        require(f.commitBlock(c) == b && b != 0, "first block kept");
    }
}
