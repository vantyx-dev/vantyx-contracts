// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {VantyxVault} from "../src/VantyxVault.sol";
import {VantyxMLDSA65} from "../src/VantyxMLDSA65.sol";
import {MockUSDG} from "./mocks/MockUSDG.sol";

/// Every proof here is produced by the Rust signer the desktop app uses (via ffi), never by Solidity helpers.
contract VantyxVaultTest is Test {
    string constant SIGNER = "../core/target/release/vantyx-dev";
    string constant SEED = "0x00000000000000000000000000000000000000000000000000000000000000a1"; // test-only
    uint8 constant HEIGHT = 4;
    uint32 constant LEN = 64;

    MockUSDG usdg;
    address alice = address(0xA11CE);
    address agent = address(0xA9E7);
    address guardianEOA = address(0x6A7D);
    address cold = address(0xC01D);

    function setUp() public {
        vm.chainId(4663);
        usdg = new MockUSDG();
    }

    // ---------------------------------------------------------------- helpers

    /// Every signature and key comes from the Rust signer the app uses. In this repository the tests call it (ffi);
    /// with VANTYX_RECORD=true they also save each answer to test/vectors, keyed by the exact command. The public
    /// contracts repository has no signer, so it replays those saved answers (REPLAY = true there).
    bool internal constant REPLAY = true;

    function _ffi(string[] memory cmd) internal returns (string memory out) {
        string memory path = string.concat("test/vectors/", vm.toString(keccak256(abi.encode(cmd))), ".json");
        if (REPLAY) return vm.readFile(path);
        out = string(vm.ffi(cmd));
        if (vm.envOr("VANTYX_RECORD", false)) vm.writeFile(path, out);
    }

    function _deploy(uint8 mode) internal returns (VantyxVault v) {
        string[] memory c = new string[](6);
        (c[0], c[1], c[2], c[3], c[4], c[5]) = (SIGNER, "genesis", SEED, vm.toString(mode), vm.toString(HEIGHT), vm.toString(LEN));
        string memory g = _ffi(c);
        v = new VantyxVault(
            vm.parseJsonBytes32(g, ".identity"),
            mode,
            vm.parseJsonBytes32(g, ".chain_head"),
            LEN,
            vm.parseJsonBytes32(g, ".wots_root"),
            HEIGHT,
            address(this),
            address(0),
            address(0)
        );
        usdg.mint(address(v), 1_000e6);
    }

    function _sign(VantyxVault v, string memory actionJson) internal returns (string memory) {
        string[] memory c = new string[](12);
        c[0] = SIGNER;
        c[1] = "sign";
        c[2] = SEED;
        c[3] = vm.toString(v.mode());
        c[4] = vm.toString(HEIGHT);
        c[5] = vm.toString(LEN);
        c[6] = vm.toString(address(v));
        c[7] = vm.toString(v.nonce());
        c[8] = vm.toString(v.chainUsed());
        c[9] = vm.toString(v.nextLeaf());
        c[10] = vm.toString(v.epoch());
        c[11] = actionJson;
        return _ffi(c);
    }

    function _transferJson(address to, uint256 amount) internal view returns (string memory) {
        return string.concat('{"kind":"transfer","token":"', vm.toString(address(usdg)), '","to":"', vm.toString(to), '","amount":', vm.toString(amount), "}");
    }

    function _fast(VantyxVault v, string memory s) internal returns (bool ok) {
        v.commit(vm.parseJsonBytes32(s, ".commitment"));
        vm.roll(block.number + 1);
        ok = v.reveal(uint8(vm.parseJsonUint(s, ".kind")), vm.parseJsonBytes(s, ".data"), vm.parseJsonBytes32(s, ".preimage"));
    }

    function _strict(VantyxVault v, string memory s) internal returns (bool ok) {
        bytes32[] memory sigArr = vm.parseJsonBytes32Array(s, ".sig");
        bytes32[67] memory sig;
        for (uint256 i; i < 67; ++i) sig[i] = sigArr[i];
        ok = v.execute(uint8(vm.parseJsonUint(s, ".kind")), vm.parseJsonBytes(s, ".data"), uint32(vm.parseJsonUint(s, ".leaf")), sig, vm.parseJsonBytes32Array(s, ".path"));
    }

    function _nist(VantyxVault v, string memory s) internal returns (bool ok) {
        ok = v.executeDsa(uint8(vm.parseJsonUint(s, ".kind")), vm.parseJsonBytes(s, ".data"), vm.parseJsonBytes(s, ".identity_sig"));
    }

    function _run(VantyxVault v, string memory actionJson) internal returns (bool) {
        string memory s = _sign(v, actionJson);
        uint8 m = v.mode();
        return m == 0 ? _fast(v, s) : m == 1 ? _strict(v, s) : _nist(v, s);
    }

    // ---------------------------------------------------------------- NIST mode (ML-DSA-65 on chain)

    address constant CREATE2_DEPLOYER = 0x4e59b44847b379578588920cA78FbF26c0B4956C;

    /// Deploys VantyxMLDSA65 the way it is deployed on every network: through the CREATE2 deployer, salt 0.
    function _mldsa() internal returns (VantyxMLDSA65 m) {
        if (VANTYX_MLDSA.code.length == 0) {
            (bool ok, bytes memory r) = CREATE2_DEPLOYER.call(abi.encodePacked(bytes32(0), type(VantyxMLDSA65).creationCode));
            require(ok, "create2 deploy failed");
            require(address(bytes20(r)) == VANTYX_MLDSA, "the vault pins another address than this code gets");
        }
        m = VantyxMLDSA65(VANTYX_MLDSA);
    }

    address constant VANTYX_MLDSA = 0xC1680509D97f5BAc8e00b6C67391FF95334f0530;

    function _pk() internal returns (bytes memory) {
        string[] memory c = new string[](6);
        (c[0], c[1], c[2], c[3], c[4], c[5]) = (SIGNER, "genesis", SEED, "1", vm.toString(HEIGHT), vm.toString(LEN));
        return vm.parseJsonBytes(_ffi(c), ".ml_dsa_public");
    }

    /// The key data for `pk`, computed off chain (companion/src/mldsa.mjs), stored through the verifier.
    function _store(VantyxMLDSA65 m, bytes memory pk) internal returns (address a, address b) {
        string[] memory c = new string[](3);
        (c[0], c[1], c[2]) = ("node", "../companion/scripts/dsa-data.mjs", vm.toString(pk));
        string memory d = _ffi(c);
        a = m.store(vm.parseJsonBytes(d, ".A"));
        b = m.store(vm.parseJsonBytes(d, ".B"));
    }

    function _bindAll(VantyxMLDSA65 m, bytes memory pk, address a, address b) internal {
        for (uint8 i; i < 7; ++i) {
            uint256 g = gasleft();
            m.bind(pk, a, b, i);
            emit log_named_uint(string.concat("bind part ", vm.toString(i), " gas"), g - gasleft());
        }
    }

    /// A strict-mode vault whose key data is bound and set, switched to NIST mode by a signed action.
    function _nistVault() internal returns (VantyxVault v, VantyxMLDSA65 m) {
        m = _mldsa();
        v = _deploy(1);
        bytes memory pk = _pk();
        assertEq(keccak256(pk), v.identity(), "the genesis key is the vault's identity");
        (address a, address b) = _store(m, pk);
        _bindAll(m, pk, a, b);
        v.setDsaKey(a, b);
        assertTrue(_run(v, '{"kind":"set_mode","mode":2}'));
        assertEq(v.mode(), 2);
    }

    function test_mldsa_address_is_the_create2_address_of_its_code() public {
        VantyxVault v = _deploy(0);
        assertEq(v.MLDSA(), VANTYX_MLDSA);
        assertEq(address(_mldsa()), v.MLDSA());
        assertEq(_mldsa().algorithm(), "ML-DSA-65 (FIPS 204)");
    }

    function test_nist_transfer_verified_on_chain_and_gas() public {
        (VantyxVault v,) = _nistVault();
        string memory s = _sign(v, _transferJson(alice, 250e6));
        assertEq(vm.parseJsonString(s, ".mode"), "nist");
        uint256 g = gasleft();
        assertTrue(_nist(v, s));
        emit log_named_uint("executeDsa transfer gas", g - gasleft());
        emit log_named_uint("calldata bytes (signature)", vm.parseJsonBytes(s, ".identity_sig").length);
        assertEq(usdg.balanceOf(alice), 250e6);
        assertEq(v.nonce(), 2);
        // the same signature can't be used again: the nonce in the action hash moved on
        vm.expectRevert(VantyxVault.BadProof.selector);
        _nist(v, s);
        // and a second action goes through
        assertTrue(_run(v, _transferJson(alice, 1e6)));
        assertEq(usdg.balanceOf(alice), 251e6);
    }

    function test_nist_refuses_tampered_signature_data_and_other_modes() public {
        (VantyxVault v,) = _nistVault();
        string memory s = _sign(v, _transferJson(alice, 1e6));
        bytes memory sig = vm.parseJsonBytes(s, ".identity_sig");
        bytes memory data = vm.parseJsonBytes(s, ".data");
        for (uint256 i; i < 4; ++i) {
            bytes memory t = bytes.concat(sig);
            uint256 at = [uint256(0), 47, 1600, 3308][i];
            t[at] = t[at] ^ 0x04;
            vm.expectRevert(VantyxVault.BadProof.selector);
            v.executeDsa(1, data, t);
        }
        vm.expectRevert(VantyxVault.BadProof.selector);
        v.executeDsa(1, abi.encode(address(usdg), address(0xBAD), uint256(1e6)), sig);
        vm.expectRevert(VantyxVault.BadProof.selector);
        v.executeDsa(1, data, "");
        // strict and fast proofs are refused in NIST mode, and NIST proofs in the others
        bytes32[67] memory none;
        vm.expectRevert(VantyxVault.BadMode.selector);
        v.execute(1, data, 0, none, new bytes32[](HEIGHT));
        assertTrue(_nist(v, s));
        assertTrue(_run(v, '{"kind":"set_mode","mode":0}'));
        string memory s2 = _sign(VantyxVault(v), _transferJson(alice, 1e6));
        vm.expectRevert(VantyxVault.BadMode.selector);
        v.executeDsa(1, vm.parseJsonBytes(s2, ".data"), vm.parseJsonBytes(s2, ".identity_sig"));
    }

    function test_nist_key_data_must_be_bound_to_this_vault() public {
        VantyxMLDSA65 m = _mldsa();
        VantyxVault v = _deploy(1);
        bytes memory pk = _pk();
        (address a, address b) = _store(m, pk);
        // not bound yet
        vm.expectRevert(VantyxVault.BadProof.selector);
        v.setDsaKey(a, b);
        // switching to NIST before any key data is set fails as an action and leaves the mode alone
        assertFalse(_run(v, '{"kind":"set_mode","mode":2}'));
        assertEq(v.mode(), 1);
        // half bound is not bound
        m.bind(pk, a, b, 0);
        m.bind(pk, a, b, 6);
        vm.expectRevert(VantyxVault.BadProof.selector);
        v.setDsaKey(a, b);
        // data of another key never binds to this one, in any part
        string[] memory c = new string[](6);
        (c[0], c[1], c[2], c[3], c[4], c[5]) = (SIGNER, "genesis", "0x00000000000000000000000000000000000000000000000000000000000000b2", "1", vm.toString(HEIGHT), vm.toString(LEN));
        bytes memory otherPk = vm.parseJsonBytes(_ffi(c), ".ml_dsa_public");
        (address oa, address ob) = _store(m, otherPk);
        for (uint8 i; i < 7; ++i) assertFalse(m.checkPart(pk, oa, ob, i), "another key's data");
        vm.expectRevert("data does not match the key");
        m.bind(pk, oa, ob, 1);
        // fully bound to the other key: still not this vault's
        _bindAll(m, otherPk, oa, ob);
        vm.expectRevert(VantyxVault.BadProof.selector);
        v.setDsaKey(oa, ob);
        // its own data, fully bound, is accepted, by anyone
        _bindAll(m, pk, a, b);
        vm.prank(address(0xBEEF));
        v.setDsaKey(a, b);
        assertEq(v.dsaA(), a);
    }

    // ---------------------------------------------------------------- fast mode

    function test_fast_transfer() public {
        VantyxVault v = _deploy(0);
        string memory s = _sign(v, _transferJson(alice, 500e6));
        assertEq(vm.parseJsonBytes32(s, ".action_hash"), v.actionHash(1, vm.parseJsonBytes(s, ".data")), "Rust and Solidity hash the action the same way");
        assertTrue(_fast(v, s));
        assertEq(usdg.balanceOf(alice), 500e6);
        assertEq(v.nonce(), 1);
        assertEq(v.chainUsed(), 1);
        // a second action uses the next link
        assertTrue(_run(v, _transferJson(alice, 1e6)));
        assertEq(usdg.balanceOf(alice), 501e6);
    }

    function test_fast_reveal_needs_an_earlier_block() public {
        VantyxVault v = _deploy(0);
        string memory s = _sign(v, _transferJson(alice, 1e6));
        v.commit(vm.parseJsonBytes32(s, ".commitment"));
        vm.expectRevert(VantyxVault.NotCommitted.selector);
        v.reveal(1, vm.parseJsonBytes(s, ".data"), vm.parseJsonBytes32(s, ".preimage"));
    }

    function test_fast_preimage_cannot_be_moved_to_another_action() public {
        VantyxVault v = _deploy(0);
        string memory s = _sign(v, _transferJson(alice, 1e6));
        v.commit(vm.parseJsonBytes32(s, ".commitment"));
        vm.roll(block.number + 1);
        bytes memory evil = abi.encode(address(usdg), address(0xBAD), uint256(999e6));
        vm.expectRevert(VantyxVault.NotCommitted.selector);
        v.reveal(1, evil, vm.parseJsonBytes32(s, ".preimage"));
    }

    function test_fast_only_relayers_commit_and_links_do_not_replay() public {
        VantyxVault v = _deploy(0);
        vm.prank(address(0xBAD));
        vm.expectRevert(VantyxVault.NotRelayer.selector);
        v.commit(bytes32(uint256(1)));
        string memory s = _sign(v, _transferJson(alice, 1e6));
        _fast(v, s);
        vm.expectRevert(VantyxVault.BadProof.selector);
        v.reveal(1, vm.parseJsonBytes(s, ".data"), vm.parseJsonBytes32(s, ".preimage"));
    }

    function test_failed_action_still_spends_the_proof() public {
        VantyxVault v = _deploy(0);
        assertFalse(_run(v, _transferJson(alice, 5_000e6)), "more than the balance");
        assertEq(v.nonce(), 1);
        assertEq(usdg.balanceOf(alice), 0);
    }

    // ---------------------------------------------------------------- strict mode

    function test_strict_transfer_and_gas() public {
        VantyxVault v = _deploy(1);
        string memory s = _sign(v, _transferJson(alice, 250e6));
        uint256 g = gasleft();
        assertTrue(_strict(v, s));
        emit log_named_uint("strict execute gas (incl. test overhead)", g - gasleft());
        assertEq(usdg.balanceOf(alice), 250e6);
        assertEq(v.nextLeaf(), 1);
        assertTrue(v.leafUsed(0));
    }

    function test_strict_rejects_tampered_data_and_reused_leaf() public {
        VantyxVault v = _deploy(1);
        string memory s = _sign(v, _transferJson(alice, 1e6));
        bytes32[] memory sigArr = vm.parseJsonBytes32Array(s, ".sig");
        bytes32[67] memory sig;
        for (uint256 i; i < 67; ++i) sig[i] = sigArr[i];
        bytes32[] memory path = vm.parseJsonBytes32Array(s, ".path");
        vm.expectRevert(VantyxVault.BadProof.selector);
        v.execute(1, abi.encode(address(usdg), address(0xBAD), uint256(1e6)), 0, sig, path);
        assertTrue(v.execute(1, vm.parseJsonBytes(s, ".data"), 0, sig, path));
        vm.expectRevert(VantyxVault.LeafUsed.selector);
        v.execute(1, vm.parseJsonBytes(s, ".data"), 0, sig, path);
    }

    // ---------------------------------------------------------------- agents, guardian, mode, rotate

    function _allowanceJson(uint256 daily, uint256 total, uint256 expiry, address recipient) internal view returns (string memory) {
        return string.concat(
            '{"kind":"set_allowance","agent":"', vm.toString(agent), '","token":"', vm.toString(address(usdg)),
            '","daily_cap":', vm.toString(daily), ',"total_cap":', vm.toString(total), ',"expiry":', vm.toString(expiry),
            ',"recipient":"', vm.toString(recipient), '"}'
        );
    }

    function test_agent_spends_within_caps() public {
        VantyxVault v = _deploy(1);
        assertTrue(_run(v, _allowanceJson(100e6, 150e6, block.timestamp + 30 days, address(0))));
        vm.startPrank(agent);
        v.agentPay(alice, 60e6, "inv-1");
        vm.expectRevert(VantyxVault.OverLimit.selector);
        v.agentPay(alice, 41e6, "inv-2");
        vm.warp(block.timestamp + 1 days);
        v.agentPay(alice, 90e6, "inv-3");
        vm.expectRevert(VantyxVault.OverLimit.selector);
        v.agentPay(alice, 1e6, "inv-4"); // total cap 150 reached
        vm.stopPrank();
        assertEq(usdg.balanceOf(alice), 150e6);
        vm.prank(address(0xBAD));
        vm.expectRevert(VantyxVault.NotAgent.selector);
        v.agentPay(alice, 1, "");
    }

    function test_agent_recipient_lock_and_expiry() public {
        VantyxVault v = _deploy(0);
        _run(v, _allowanceJson(100e6, 100e6, block.timestamp + 1 days, alice));
        vm.prank(agent);
        vm.expectRevert(VantyxVault.NotAgent.selector);
        v.agentPay(address(0xBAD), 1e6, "");
        vm.warp(block.timestamp + 2 days);
        vm.prank(agent);
        vm.expectRevert(VantyxVault.NotAgent.selector);
        v.agentPay(alice, 1e6, "");
    }

    function test_guardian_evacuates_to_fixed_address_and_cancels_agents() public {
        VantyxVault v = _deploy(0);
        _run(v, _allowanceJson(100e6, 100e6, block.timestamp + 30 days, address(0)));
        _run(v, string.concat('{"kind":"set_guardian","guardian":"', vm.toString(guardianEOA), '","evacuate_to":"', vm.toString(cold), '"}'));
        address[] memory toks = new address[](1);
        toks[0] = address(usdg);
        vm.prank(address(0xBAD));
        vm.expectRevert(VantyxVault.NotGuardian.selector);
        v.evacuate(toks);
        vm.prank(guardianEOA);
        v.evacuate(toks);
        assertEq(usdg.balanceOf(cold), 1_000e6);
        vm.prank(agent);
        vm.expectRevert(VantyxVault.NotAgent.selector);
        v.agentPay(alice, 1, "");
    }

    function test_switch_mode_and_rotate() public {
        VantyxVault v = _deploy(0);
        assertTrue(_run(v, '{"kind":"set_mode","mode":1}'));
        assertEq(v.mode(), 1);
        assertTrue(_run(v, _transferJson(alice, 1e6)), "strict right after the switch");
        // rotate to fresh keys
        string[] memory c = new string[](11);
        c[0] = SIGNER; c[1] = "rotate"; c[2] = SEED; c[3] = "1"; c[4] = vm.toString(HEIGHT); c[5] = vm.toString(LEN);
        c[6] = vm.toString(address(v)); c[7] = vm.toString(v.nonce()); c[8] = vm.toString(v.chainUsed()); c[9] = vm.toString(v.nextLeaf()); c[10] = vm.toString(v.epoch());
        assertTrue(_strict(v, _ffi(c)));
        assertEq(v.epoch(), 1);
        assertEq(v.nextLeaf(), 0);
        assertTrue(_run(v, _transferJson(alice, 2e6)), "new epoch keys work");
        assertEq(usdg.balanceOf(alice), 3e6);
    }

    function test_run_is_only_internal() public {
        VantyxVault v = _deploy(0);
        vm.expectRevert(VantyxVault.OnlySelf.selector);
        v.run(1, _encodeTransfer(alice, 1));
    }

    function _encodeTransfer(address to, uint256 a) internal view returns (bytes memory) {
        return abi.encode(address(usdg), to, a);
    }

    // ---------------------------------------------------------------- every chain: native coin, other chain ids

    address constant NATIVE = 0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE;

    function _tokenTransferJson(address token, address to, uint256 amount) internal pure returns (string memory) {
        return string.concat('{"kind":"transfer","token":"', vm.toString(token), '","to":"', vm.toString(to), '","amount":', vm.toString(amount), "}");
    }

    function test_native_coin_transfer() public {
        VantyxVault v = _deploy(0);
        vm.deal(address(v), 3 ether);
        assertTrue(_run(v, _tokenTransferJson(NATIVE, alice, 1 ether)));
        assertEq(alice.balance, 1 ether);
        assertEq(address(v).balance, 2 ether);
    }

    function test_transfer_of_a_non_token_fails_and_moves_nothing() public {
        VantyxVault v = _deploy(1);
        vm.deal(address(v), 1 ether);
        assertFalse(_run(v, _tokenTransferJson(address(0), alice, 1)), "address(0) is not a token");
        assertFalse(_run(v, _tokenTransferJson(address(0xBEEF), alice, 1)), "an EOA is not a token");
        assertEq(alice.balance, 0);
        assertEq(v.nonce(), 2, "the proofs are still spent");
    }

    function test_agent_allowance_in_native_coin() public {
        VantyxVault v = _deploy(1);
        vm.deal(address(v), 5 ether);
        string memory j = string.concat('{"kind":"set_allowance","agent":"', vm.toString(agent), '","token":"', vm.toString(NATIVE),
            '","daily_cap":', vm.toString(uint256(1 ether)), ',"total_cap":', vm.toString(uint256(2 ether)), ',"expiry":', vm.toString(block.timestamp + 1 days),
            ',"recipient":"0x0000000000000000000000000000000000000000"}');
        assertTrue(_run(v, j));
        vm.startPrank(agent);
        v.agentPay(alice, 0.6 ether, "a");
        vm.expectRevert(VantyxVault.OverLimit.selector);
        v.agentPay(alice, 0.5 ether, "b");
        vm.stopPrank();
        assertEq(alice.balance, 0.6 ether);
    }

    /// Signs with the Rust signer for a given chain id, set only for that one call (tests run in parallel).
    function _signOn(VantyxVault v, string memory chainId, string memory actionJson) internal returns (string memory) {
        string[] memory c = new string[](14);
        (c[0], c[1], c[2], c[3], c[4], c[5]) = ("env", string.concat("VANTYX_CHAIN_ID=", chainId), SIGNER, "sign", SEED, vm.toString(v.mode()));
        (c[6], c[7], c[8], c[9]) = (vm.toString(HEIGHT), vm.toString(LEN), vm.toString(address(v)), vm.toString(v.nonce()));
        (c[10], c[11], c[12], c[13]) = (vm.toString(v.chainUsed()), vm.toString(v.nextLeaf()), vm.toString(v.epoch()), actionJson);
        return _ffi(c);
    }

    function test_works_on_another_chain_and_refuses_a_proof_signed_for_robinhood() public {
        vm.chainId(8453); // Base
        VantyxVault v = _deploy(0);
        string memory forRobinhood = _signOn(v, "4663", _transferJson(alice, 1e6));
        assertTrue(vm.parseJsonBytes32(forRobinhood, ".action_hash") != v.actionHash(1, vm.parseJsonBytes(forRobinhood, ".data")), "chain id is in the hash");
        string memory forBase = _signOn(v, "8453", _transferJson(alice, 7e6));
        assertEq(vm.parseJsonBytes32(forBase, ".action_hash"), v.actionHash(1, vm.parseJsonBytes(forBase, ".data")));
        assertTrue(_fast(v, forBase));
        assertEq(usdg.balanceOf(alice), 7e6);
    }

    function test_evacuation_skips_a_missing_or_broken_token() public {
        VantyxVault v = new VantyxVault(bytes32(uint256(1)), 0, bytes32(0), 1, bytes32(0), 1, address(this), guardianEOA, cold);
        usdg.mint(address(v), 7e6);
        vm.deal(address(v), 1 ether);
        Broken broken = new Broken();
        address[] memory list = new address[](4);
        (list[0], list[1], list[2], list[3]) = (address(0xBEEF), address(broken), NATIVE, address(usdg));
        vm.prank(guardianEOA);
        v.evacuate(list);
        assertEq(usdg.balanceOf(cold), 7e6, "the good token still moved");
        assertEq(cold.balance, 1 ether, "and the coin");
    }

    // ---------------------------------------------------------------- security review (see /proof/review.txt)

    /// F1: a caller can't make an action fail by sending too little gas and so burn the owner's proof. Matters for
    /// actions that need a lot of gas, like paying a smart wallet whose receive() does work. At every gas limit,
    /// either the whole transaction reverts (nothing spent) or the action ran.
    function test_low_gas_cannot_burn_a_proof() public {
        GasEater eater = new GasEater();
        VantyxVault v = _deploy(1);
        vm.deal(address(v), 1 ether);
        string memory s = _sign(v, string.concat('{"kind":"transfer","token":"', vm.toString(v.NATIVE()), '","to":"', vm.toString(address(eater)), '","amount":1000}'));
        bytes32[] memory sigArr = vm.parseJsonBytes32Array(s, ".sig");
        bytes32[67] memory sig;
        for (uint256 i; i < 67; ++i) sig[i] = sigArr[i];
        bytes memory data = vm.parseJsonBytes(s, ".data");
        bytes32[] memory path = vm.parseJsonBytes32Array(s, ".path");
        uint32 leaf = uint32(vm.parseJsonUint(s, ".leaf"));
        uint256 reverted;
        for (uint256 g = 200_000; g <= 1_800_000; g += 4_000) {
            uint256 snap = vm.snapshotState();
            try v.execute{gas: g}(1, data, leaf, sig, path) returns (bool ok) {
                assertTrue(ok, string.concat("proof spent on a failed action at gas ", vm.toString(g)));
                assertEq(address(eater).balance, 1000);
            } catch {
                reverted++;
                assertEq(v.nonce(), 0);
            }
            vm.revertToState(snap);
        }
        assertGt(reverted, 0, "some limits were too low");
        assertTrue(_strict(v, s), "with enough gas it goes through");
        assertEq(address(eater).balance, 1000);
    }

    /// F2: a cold address that refuses the coin doesn't stop the tokens from being evacuated.
    function test_evacuation_moves_tokens_even_if_the_cold_address_refuses_coin() public {
        Refuser r = new Refuser();
        VantyxVault v = _deploy(0);
        vm.deal(address(v), 1 ether);
        _run(v, string.concat('{"kind":"set_guardian","guardian":"', vm.toString(guardianEOA), '","evacuate_to":"', vm.toString(address(r)), '"}'));
        address[] memory toks = new address[](1);
        toks[0] = address(usdg);
        vm.expectEmit(true, false, false, false, address(v));
        emit VantyxVault.NotEvacuated(v.NATIVE());
        vm.prank(guardianEOA);
        v.evacuate(toks);
        assertEq(usdg.balanceOf(address(r)), 1_000e6);
        assertEq(address(v).balance, 1 ether);
    }

    /// F3: values that don't fit the stored types are refused, never cut down.
    function test_out_of_range_values_are_refused() public {
        VantyxVault v = _deploy(0);
        vm.startPrank(address(v));
        uint256 big = uint256(type(uint128).max) + 1;
        vm.expectRevert(VantyxVault.BadAction.selector);
        v.run(2, abi.encode(agent, address(usdg), big, uint256(1), uint256(1), address(0)));
        vm.expectRevert(VantyxVault.BadAction.selector);
        v.run(2, abi.encode(agent, address(usdg), uint256(1), big, uint256(1), address(0)));
        vm.expectRevert(VantyxVault.BadAction.selector);
        v.run(2, abi.encode(agent, address(usdg), uint256(1), uint256(1), uint256(type(uint64).max) + 1, address(0)));
        vm.expectRevert(VantyxVault.BadAction.selector);
        v.run(7, abi.encode(bytes32(0), uint256(type(uint32).max) + 1, bytes32(0)));
        vm.expectRevert(VantyxVault.BadAction.selector);
        v.run(7, abi.encode(bytes32(0), uint256(0), bytes32(0)));
        vm.stopPrank();
    }

    /// Invariant: an agent never spends more than its daily cap in a day or its total cap in all, whatever it tries.
    function testFuzz_agent_never_spends_past_its_caps(uint64 daily, uint64 total, uint64[12] calldata tries, uint8[12] calldata waits) public {
        VantyxVault v = _deploy(0);
        usdg.mint(address(v), type(uint128).max);
        vm.prank(address(v));
        v.run(2, abi.encode(agent, address(usdg), uint256(daily), uint256(total), block.timestamp + 365 days, address(0)));
        uint256 spentTotal;
        uint256 day = block.timestamp / 1 days;
        uint256 spentDay;
        for (uint256 i; i < 12; ++i) {
            vm.warp(block.timestamp + uint256(waits[i]) * 1 hours);
            if (block.timestamp / 1 days != day) { day = block.timestamp / 1 days; spentDay = 0; }
            (uint256 leftToday, uint256 leftTotal) = v.remaining(agent);
            vm.prank(agent);
            try v.agentPay(alice, tries[i], "") {
                spentTotal += tries[i];
                spentDay += tries[i];
                assertLe(uint256(tries[i]), leftToday);
            } catch {
                assertTrue(uint256(tries[i]) > leftToday || uint256(tries[i]) > leftTotal, "a payment within the allowance was refused");
            }
            assertLe(spentDay, daily);
            assertLe(spentTotal, total);
        }
        assertEq(usdg.balanceOf(alice), spentTotal);
    }

    /// Invariant: without the owner's proof nothing runs: a wrong preimage, random one-time signatures, random
    /// ML-DSA signatures and direct calls to run() are all refused.
    function testFuzz_no_action_without_the_owners_proof(bytes32 preimage, bytes32 junk, address caller) public {
        VantyxVault fast = _deploy(0);
        vm.assume(keccak256(abi.encodePacked(preimage)) != fast.chainHead());
        bytes memory data = abi.encode(address(usdg), alice, uint256(1e6));
        vm.expectRevert(VantyxVault.BadProof.selector);
        fast.reveal(1, data, preimage);
        VantyxVault strict = _deploy(1);
        bytes32[67] memory sig;
        for (uint256 i; i < 67; ++i) sig[i] = keccak256(abi.encode(junk, i));
        vm.expectRevert(VantyxVault.BadProof.selector);
        strict.execute(1, data, 0, sig, new bytes32[](HEIGHT));
        vm.assume(caller != address(strict));
        vm.prank(caller);
        vm.expectRevert(VantyxVault.OnlySelf.selector);
        strict.run(1, data);
        assertEq(usdg.balanceOf(alice), 0);
    }

    /// forge-config: default.fuzz.runs = 8
    function testFuzz_random_ml_dsa_signatures_are_refused(bytes32 seed) public {
        (VantyxVault v,) = _nistVault();
        bytes memory sig = new bytes(3309);
        for (uint256 i; i < 3309; i += 32) {
            bytes32 w = keccak256(abi.encode(seed, i));
            for (uint256 j; j < 32 && i + j < 3309; ++j) sig[i + j] = w[j];
        }
        vm.expectRevert(VantyxVault.BadProof.selector);
        v.executeDsa(1, abi.encode(address(usdg), alice, uint256(1e6)), sig);
    }

}

contract Broken {
    function balanceOf(address) external pure returns (uint256) {
        revert("paused");
    }
}

contract Refuser {
    receive() external payable { revert("no coin"); }
}

/// A smart wallet whose receive() does about 300k gas of work.
contract GasEater {
    uint256 public x;
    receive() external payable {
        uint256 end = gasleft() > 300_000 ? gasleft() - 300_000 : 0;
        require(end > 0, "need more gas");
        while (gasleft() > end) x = uint256(keccak256(abi.encode(x)));
    }
}
