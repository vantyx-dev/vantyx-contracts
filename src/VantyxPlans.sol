// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IERC20Like {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

/// @title VantyxPlans
/// @notice Pays for Vantyx hosted plans in USDG. Anyone can pay for any vault; the payment goes straight to a fixed
/// treasury and extends that vault's plan. There is no owner, no admin and no way to change prices or the treasury:
/// a new price list means a new contract. The hosted Guardian and relayer read `active` before serving a vault.
contract VantyxPlans {
    uint8 public constant PRO = 1;
    uint8 public constant TEAM = 2;
    uint256 public constant MONTH = 30 days;
    uint256 public constant YEAR = 365 days;

    IERC20Like public immutable usdg;
    address public immutable treasury;

    /// USDG amounts (6 decimals): Guardian Pro $19 / month or $190 / year, Team $79 / month or $790 / year.
    uint256 public constant PRO_MONTH = 19e6;
    uint256 public constant PRO_YEAR = 190e6;
    uint256 public constant TEAM_MONTH = 79e6;
    uint256 public constant TEAM_YEAR = 790e6;

    /// vault => plan => unix time the plan is paid until
    mapping(address => mapping(uint8 => uint64)) public paidUntil;

    event Subscribed(address indexed vault, address indexed payer, uint8 plan, bool yearly, uint256 periods, uint256 amount, uint64 until);

    error BadPlan();
    error BadPeriods();
    error PaymentFailed();

    constructor(address usdg_, address treasury_) {
        require(usdg_ != address(0) && treasury_ != address(0), "zero address");
        usdg = IERC20Like(usdg_);
        treasury = treasury_;
    }

    function price(uint8 plan, bool yearly) public pure returns (uint256) {
        if (plan == PRO) return yearly ? PRO_YEAR : PRO_MONTH;
        if (plan == TEAM) return yearly ? TEAM_YEAR : TEAM_MONTH;
        revert BadPlan();
    }

    /// Pays `periods` months (or years) of `plan` for `vault`. The payer must have approved this contract for the amount.
    /// Paying again before the plan ends adds to the remaining time.
    function subscribe(address vault, uint8 plan, bool yearly, uint256 periods) external returns (uint64 until) {
        if (periods == 0 || periods > 36) revert BadPeriods();
        uint256 amount = price(plan, yearly) * periods;
        (bool ok, bytes memory r) = address(usdg).call(abi.encodeCall(IERC20Like.transferFrom, (msg.sender, treasury, amount)));
        if (!ok || (r.length != 0 && !abi.decode(r, (bool)))) revert PaymentFailed();
        uint64 start = paidUntil[vault][plan] > block.timestamp ? paidUntil[vault][plan] : uint64(block.timestamp);
        until = start + uint64((yearly ? YEAR : MONTH) * periods);
        paidUntil[vault][plan] = until;
        emit Subscribed(vault, msg.sender, plan, yearly, periods, amount, until);
    }

    /// The highest active plan for a vault (0 = none, 1 = Pro, 2 = Team) and when it ends.
    function active(address vault) external view returns (uint8 plan, uint64 until) {
        uint64 t = paidUntil[vault][TEAM];
        if (t > block.timestamp) return (TEAM, t);
        t = paidUntil[vault][PRO];
        if (t > block.timestamp) return (PRO, t);
        return (0, 0);
    }
}
