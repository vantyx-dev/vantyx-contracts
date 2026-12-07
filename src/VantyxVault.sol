// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IVantyxMLDSA65 {
    function verify(bytes calldata m, bytes calldata ctx, bytes calldata sig, address dataA, address dataB) external view returns (bool);
    function bound(bytes32 identity, address dataA, address dataB) external view returns (bool);
}

/// @title VantyxVault
/// @notice Holds a user's funds. Its owner is an offline Vantyx Vault: every owner action is authorised with a
/// quantum-safe proof made on the offline machine, in one of three modes the owner picks:
///   FAST   (0) hash chain + commit-reveal: an approved relayer commits keccak(actionHash, preimage), then anyone
///              reveals the preimage in a later block. Cheap.
///   STRICT (1) Winternitz one-time signature (w=16, 67 chains) under a Merkle root, fully verified here.
///   NIST   (2) the vault's ML-DSA-65 signature (FIPS 204) over the action, verified on chain by VantyxMLDSA65 at a
///              fixed address against key data that contract has checked against this vault's identity.
/// No ECDSA key controls this contract. Online agents get scoped allowances; a guardian can only evacuate()
/// everything to an address the owner fixed.
contract VantyxVault {
    bytes32 public constant TAG = keccak256("VantyxAction(v1)");
    /// Stands for the chain's own coin (ETH, BNB, POL…) wherever a token address is expected.
    address public constant NATIVE = 0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE;
    uint8 internal constant W_MAX = 15;
    uint256 internal constant CHAINS = 67;
    /// VantyxMLDSA65, deployed through the standard CREATE2 deployer (0x4e59…956C) with salt 0, so it has this
    /// address on every network. The tests check it is the address of the code in src/VantyxMLDSA65.sol.
    address public constant MLDSA = 0xC1680509D97f5BAc8e00b6C67391FF95334f0530;
    bytes internal constant DSA_CTX = "vantyx/v1";
    /// The least gas an authorised action is run with (see _spendAndRun).
    uint256 public constant RUN_GAS = 1_000_000;

    enum Kind { None, Transfer, SetAllowance, Revoke, SetGuardian, SetMode, SetRelayer, Rotate }

    struct Allowance {
        address token;
        uint64 expiry;
        uint32 epoch;
        address recipient; // 0 = any
        uint128 dailyCap;
        uint128 totalCap;
        uint128 spentTotal;
        uint128 spentToday;
        uint64 day;
    }

    /// keccak256 of the vault's ML-DSA-65 public key. NIST mode verifies against it on chain; in the other modes
    /// it is the off-chain proof of who signed (the companion, agents and auditors check it).
    bytes32 public immutable identity;

    uint8 public mode;
    uint64 public nonce;
    uint32 public epoch; // key generation, bumped by Rotate

    // fast mode
    bytes32 public chainHead;
    uint32 public chainLen;
    uint32 public chainUsed;
    mapping(bytes32 => uint256) public commitBlock;
    mapping(address => bool) public relayer;

    // strict mode
    bytes32 public wotsRoot;
    uint8 public wotsHeight;
    uint32 public nextLeaf;
    mapping(uint256 => uint256) internal usedLeaves; // (epoch << 32 | leaf >> 8) => bitmap

    // NIST mode: the precomputed ML-DSA-65 key data (see VantyxMLDSA65), bound to `identity`
    address public dsaA;
    address public dsaB;

    // agents and guardian
    mapping(address => Allowance) public allowances;
    uint32 public agentEpoch;
    address public guardian;
    address public evacuateTo;

    event NotEvacuated(address indexed token);
    event Committed(bytes32 indexed commitment, address indexed relayer);
    event Executed(uint64 indexed nonce, uint8 kind, bool ok, bytes32 actionHash);
    event AllowanceSet(address indexed agent, address token, uint128 dailyCap, uint128 totalCap, uint64 expiry, address recipient);
    event AgentPaid(address indexed agent, address indexed token, address indexed to, uint256 amount, bytes32 memo);
    event Evacuated(address indexed guardian, address indexed to, uint256 tokens);
    event Rotated(uint32 epoch, bytes32 chainHead, bytes32 wotsRoot);
    event DsaKeySet(address dataA, address dataB);

    error BadMode();
    error BadProof();
    error NotCommitted();
    error NotRelayer();
    error AlreadyCommitted();
    error LeafUsed();
    error NotAgent();
    error OverLimit();
    error NotGuardian();
    error OnlySelf();
    error TransferFailed();
    error OutOfGas();
    error BadAction();

    constructor(
        bytes32 identity_,
        uint8 mode_,
        bytes32 chainHead_,
        uint32 chainLen_,
        bytes32 wotsRoot_,
        uint8 wotsHeight_,
        address relayer_,
        address guardian_,
        address evacuateTo_
    ) {
        if (mode_ > 1 || wotsHeight_ == 0 || wotsHeight_ > 20) revert BadMode();
        identity = identity_;
        mode = mode_;
        chainHead = chainHead_;
        chainLen = chainLen_;
        wotsRoot = wotsRoot_;
        wotsHeight = wotsHeight_;
        if (relayer_ != address(0)) relayer[relayer_] = true;
        guardian = guardian_;
        evacuateTo = evacuateTo_;
    }

    // ------------------------------------------------------------------ owner actions

    function actionHash(uint8 kind, bytes calldata data) public view returns (bytes32) {
        return _actionHash(nonce, kind, data);
    }

    function _actionHash(uint64 n, uint8 kind, bytes calldata data) internal view returns (bytes32) {
        return keccak256(abi.encode(TAG, block.chainid, address(this), uint256(n), uint256(kind), keccak256(data)));
    }

    /// FAST step 1: an approved relayer records keccak256(abi.encode(actionHash, preimage)).
    function commit(bytes32 commitment) external {
        if (!relayer[msg.sender]) revert NotRelayer();
        if (commitBlock[commitment] != 0) revert AlreadyCommitted();
        commitBlock[commitment] = block.number;
        emit Committed(commitment, msg.sender);
    }

    /// FAST step 2 (a later block): reveal the next hash-chain link. Once the proof checks, the link and nonce are
    /// spent even if the action itself fails, so a revealed link can never be reused for another action.
    function reveal(uint8 kind, bytes calldata data, bytes32 preimage) external returns (bool ok) {
        if (mode != 0) revert BadMode();
        if (keccak256(abi.encodePacked(preimage)) != chainHead || chainUsed >= chainLen) revert BadProof();
        bytes32 ah = _actionHash(nonce, kind, data);
        bytes32 c = keccak256(abi.encode(ah, preimage));
        uint256 cb = commitBlock[c];
        if (cb == 0 || cb >= block.number) revert NotCommitted();
        delete commitBlock[c];
        chainHead = preimage;
        chainUsed += 1;
        return _spendAndRun(ah, kind, data);
    }

    /// STRICT: one transaction, the Winternitz signature is checked here.
    function execute(uint8 kind, bytes calldata data, uint32 leaf, bytes32[67] calldata sig, bytes32[] calldata path)
        external
        returns (bool ok)
    {
        if (mode != 1) revert BadMode();
        if (path.length != wotsHeight || leaf >= (uint256(1) << wotsHeight)) revert BadProof();
        uint256 slot = (uint256(epoch) << 32) | (leaf >> 8);
        uint256 bit = uint256(1) << (leaf & 255);
        if (usedLeaves[slot] & bit != 0) revert LeafUsed();
        bytes32 ah = _actionHash(nonce, kind, data);
        if (_merkleRoot(_wotsLeaf(ah, leaf, sig), leaf, path) != wotsRoot) revert BadProof();
        usedLeaves[slot] |= bit;
        if (leaf + 1 > nextLeaf) nextLeaf = leaf + 1;
        return _spendAndRun(ah, kind, data);
    }

    /// NIST: one transaction, the ML-DSA-65 signature over the action hash is checked on chain. The nonce in the
    /// action hash makes every signature good for one action only.
    function executeDsa(uint8 kind, bytes calldata data, bytes calldata sig) external returns (bool ok) {
        if (mode != 2) revert BadMode();
        bytes32 ah = _actionHash(nonce, kind, data);
        if (!IVantyxMLDSA65(MLDSA).verify(abi.encodePacked(ah), DSA_CTX, sig, dsaA, dsaB)) revert BadProof();
        return _spendAndRun(ah, kind, data);
    }

    /// Points the vault at ML-DSA-65 key data. Anyone may call it: VantyxMLDSA65 must already have checked, part by
    /// part, that the data is the expansion of the public key whose hash is this vault's identity, and any data
    /// that passes that check verifies exactly the same signatures.
    function setDsaKey(address dataA, address dataB) external {
        if (!IVantyxMLDSA65(MLDSA).bound(identity, dataA, dataB)) revert BadProof();
        dsaA = dataA;
        dsaB = dataB;
        emit DsaKeySet(dataA, dataB);
    }

    function leafUsed(uint32 leaf) external view returns (bool) {
        return usedLeaves[(uint256(epoch) << 32) | (leaf >> 8)] & (uint256(1) << (leaf & 255)) != 0;
    }

    function _spendAndRun(bytes32 ah, uint8 kind, bytes calldata data) internal returns (bool ok) {
        uint64 n = nonce;
        nonce = n + 1;
        // Anyone may submit a proof, so nobody may make the action fail by sending too little gas and spend the proof
        // for nothing: the action always gets at least RUN_GAS, and if it runs out of all the gas it was given, the
        // whole transaction is undone (nothing spent). Gas a transaction doesn't use isn't charged.
        if (gasleft() < (RUN_GAS * 64) / 63 + 10_000) revert OutOfGas();
        uint256 g = gasleft();
        (ok,) = address(this).call(abi.encodeCall(this.run, (kind, data)));
        if (!ok && gasleft() <= g / 63) revert OutOfGas();
        emit Executed(n, kind, ok, ah);
    }

    /// Runs an authorised action. Only callable by this contract (from reveal / execute).
    function run(uint8 kind, bytes calldata data) external {
        if (msg.sender != address(this)) revert OnlySelf();
        if (kind == uint8(Kind.Transfer)) {
            (address token, address to, uint256 amount) = abi.decode(data, (address, address, uint256));
            _send(token, to, amount);
        } else if (kind == uint8(Kind.SetAllowance)) {
            (address agent, address token, uint256 daily, uint256 total, uint256 expiry, address recipient) =
                abi.decode(data, (address, address, uint256, uint256, uint256, address));
            if (daily > type(uint128).max || total > type(uint128).max || expiry > type(uint64).max) revert BadAction();
            allowances[agent] = Allowance({
                token: token,
                expiry: uint64(expiry),
                epoch: agentEpoch,
                recipient: recipient,
                dailyCap: uint128(daily),
                totalCap: uint128(total),
                spentTotal: 0,
                spentToday: 0,
                day: uint64(block.timestamp / 1 days)
            });
            emit AllowanceSet(agent, token, uint128(daily), uint128(total), uint64(expiry), recipient);
        } else if (kind == uint8(Kind.Revoke)) {
            delete allowances[abi.decode(data, (address))];
        } else if (kind == uint8(Kind.SetGuardian)) {
            (guardian, evacuateTo) = abi.decode(data, (address, address));
        } else if (kind == uint8(Kind.SetMode)) {
            uint256 m = abi.decode(data, (uint256));
            if (m > 2 || (m == 2 && dsaA == address(0))) revert BadMode();
            mode = uint8(m);
        } else if (kind == uint8(Kind.SetRelayer)) {
            (address r, uint256 allowed) = abi.decode(data, (address, uint256));
            relayer[r] = allowed != 0;
        } else if (kind == uint8(Kind.Rotate)) {
            (bytes32 head, uint256 len, bytes32 root) = abi.decode(data, (bytes32, uint256, bytes32));
            if (len == 0 || len > type(uint32).max) revert BadAction();
            epoch += 1;
            chainHead = head;
            chainLen = uint32(len);
            chainUsed = 0;
            wotsRoot = root;
            nextLeaf = 0;
            emit Rotated(epoch, head, root);
        } else {
            revert BadMode();
        }
    }

    // ------------------------------------------------------------------ agents

    /// An agent pays within its allowance (x402 invoices pass their id as `memo`).
    function agentPay(address to, uint256 amount, bytes32 memo) external {
        Allowance storage a = allowances[msg.sender];
        if (a.token == address(0) || a.epoch != agentEpoch || block.timestamp > a.expiry) revert NotAgent();
        if (a.recipient != address(0) && a.recipient != to) revert NotAgent();
        uint64 today = uint64(block.timestamp / 1 days);
        if (a.day != today) {
            a.day = today;
            a.spentToday = 0;
        }
        if (a.spentToday + amount > a.dailyCap || a.spentTotal + amount > a.totalCap) revert OverLimit();
        a.spentToday += uint128(amount);
        a.spentTotal += uint128(amount);
        _send(a.token, to, amount);
        emit AgentPaid(msg.sender, a.token, to, amount, memo);
    }

    /// What an agent may still spend right now.
    function remaining(address agent) external view returns (uint256 today, uint256 total) {
        Allowance storage a = allowances[agent];
        if (a.token == address(0) || a.epoch != agentEpoch || block.timestamp > a.expiry) return (0, 0);
        uint256 spent = a.day == block.timestamp / 1 days ? a.spentToday : 0;
        total = a.totalCap - a.spentTotal;
        today = a.dailyCap - spent;
        if (today > total) today = total;
    }

    // ------------------------------------------------------------------ guardian

    /// Sends the whole balance of each token (and any native coin) to the owner's fixed evacuation address and
    /// cancels every agent allowance. The guardian cannot choose where funds go.
    function evacuate(address[] calldata tokens) external {
        if (msg.sender != guardian || evacuateTo == address(0)) revert NotGuardian();
        agentEpoch += 1;
        // best effort per token: a token that isn't there, reverts or refuses never blocks the others or the coin
        for (uint256 i; i < tokens.length; ++i) {
            address t = tokens[i];
            if (t.code.length == 0) continue;
            (bool ok, bytes memory r) = t.staticcall(abi.encodeCall(IERC20.balanceOf, (address(this))));
            if (!ok || r.length < 32) {
                emit NotEvacuated(t);
                continue;
            }
            uint256 bal = abi.decode(r, (uint256));
            if (bal == 0) continue;
            (ok, r) = t.call(abi.encodeCall(IERC20.transfer, (evacuateTo, bal)));
            if (!ok || (r.length != 0 && (r.length < 32 || !abi.decode(r, (bool))))) emit NotEvacuated(t);
        }
        // the coin too; if the cold address refuses it, the tokens above still moved
        if (address(this).balance > 0) {
            (bool s,) = evacuateTo.call{value: address(this).balance}("");
            if (!s) emit NotEvacuated(NATIVE);
        }
        emit Evacuated(msg.sender, evacuateTo, tokens.length);
    }

    receive() external payable {}

    // ------------------------------------------------------------------ internals

    /// Sends the chain's coin (token == NATIVE) or an ERC-20. A "token" with no code (an EOA, address(0)) is refused,
    /// so a transfer can never report success without moving anything.
    function _send(address token, address to, uint256 amount) internal {
        if (token == NATIVE) {
            (bool ok,) = to.call{value: amount}("");
            if (!ok) revert TransferFailed();
            return;
        }
        if (token.code.length == 0) revert TransferFailed();
        (bool s, bytes memory r) = token.call(abi.encodeCall(IERC20.transfer, (to, amount)));
        if (!s || (r.length != 0 && !abi.decode(r, (bool)))) revert TransferFailed();
    }

    /// Recomputes the one-time public key (leaf) from a Winternitz signature on `msgHash`.
    function _wotsLeaf(bytes32 msgHash, uint32 leaf, bytes32[67] calldata sig) internal pure returns (bytes32) {
        bytes32[67] memory ends;
        uint256 sum;
        for (uint256 i; i < 64; ++i) {
            uint8 d = uint8(uint256(msgHash) >> (252 - 4 * i)) & 15;
            sum += W_MAX - d;
            ends[i] = _walk(sig[i], leaf, uint8(i), d);
        }
        ends[64] = _walk(sig[64], leaf, 64, uint8((sum >> 8) & 15));
        ends[65] = _walk(sig[65], leaf, 65, uint8((sum >> 4) & 15));
        ends[66] = _walk(sig[66], leaf, 66, uint8(sum & 15));
        return keccak256(abi.encodePacked(ends));
    }

    /// v <- keccak256(v ‖ uint32 leaf ‖ uint8 chain ‖ uint8 step) for step = from .. 14
    function _walk(bytes32 v, uint32 leaf, uint8 chain, uint8 from) internal pure returns (bytes32 r) {
        assembly ("memory-safe") {
            let p := mload(0x40)
            r := v
            for { let s := from } lt(s, 15) { s := add(s, 1) } {
                mstore(p, r)
                mstore(add(p, 32), shl(224, leaf))
                mstore8(add(p, 36), chain)
                mstore8(add(p, 37), s)
                r := keccak256(p, 38)
            }
        }
    }

    function _merkleRoot(bytes32 node, uint32 leaf, bytes32[] calldata path) internal pure returns (bytes32) {
        uint256 i = leaf;
        for (uint256 k; k < path.length; ++k) {
            node = (i & 1 == 0) ? keccak256(abi.encodePacked(node, path[k])) : keccak256(abi.encodePacked(path[k], node));
            i >>= 1;
        }
        return node;
    }
}
