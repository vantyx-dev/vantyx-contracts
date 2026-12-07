// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {VantyxPlans} from "../src/VantyxPlans.sol";

contract USDGWithAllowance {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 v) external { balanceOf[to] += v; }
    function approve(address s, uint256 v) external returns (bool) { allowance[msg.sender][s] = v; return true; }

    function transferFrom(address f, address t, uint256 v) external returns (bool) {
        require(balanceOf[f] >= v && allowance[f][msg.sender] >= v, "funds");
        allowance[f][msg.sender] -= v;
        balanceOf[f] -= v;
        balanceOf[t] += v;
        return true;
    }
}

contract VantyxPlansTest is Test {
    USDGWithAllowance usdg;
    VantyxPlans plans;
    address treasury = address(0x7EA5);
    address payer = address(0xBEEF);
    address vault = address(0x1529);

    function setUp() public {
        usdg = new USDGWithAllowance();
        plans = new VantyxPlans(address(usdg), treasury);
        usdg.mint(payer, 2_000e6);
        vm.prank(payer);
        usdg.approve(address(plans), type(uint256).max);
        vm.warp(1_800_000_000);
    }

    function test_pro_monthly_goes_to_treasury_and_activates() public {
        vm.prank(payer);
        uint64 until = plans.subscribe(vault, 1, false, 1);
        assertEq(usdg.balanceOf(treasury), 19e6);
        assertEq(until, block.timestamp + 30 days);
        (uint8 plan, uint64 u) = plans.active(vault);
        assertEq(plan, 1);
        assertEq(u, until);
    }

    function test_paying_again_extends_and_expiry_ends_plan() public {
        vm.startPrank(payer);
        plans.subscribe(vault, 1, false, 1);
        uint64 until = plans.subscribe(vault, 1, true, 1);
        vm.stopPrank();
        assertEq(until, block.timestamp + 30 days + 365 days);
        assertEq(usdg.balanceOf(treasury), 19e6 + 190e6);
        vm.warp(until + 1);
        (uint8 plan,) = plans.active(vault);
        assertEq(plan, 0);
    }

    function test_team_outranks_pro() public {
        vm.startPrank(payer);
        plans.subscribe(vault, 1, false, 3);
        plans.subscribe(vault, 2, false, 1);
        vm.stopPrank();
        (uint8 plan,) = plans.active(vault);
        assertEq(plan, 2);
        vm.warp(block.timestamp + 31 days);
        (plan,) = plans.active(vault);
        assertEq(plan, 1, "falls back to the Pro time still paid");
    }

    function test_rejects_bad_input_and_unpaid() public {
        vm.startPrank(payer);
        vm.expectRevert(VantyxPlans.BadPlan.selector);
        plans.subscribe(vault, 3, false, 1);
        vm.expectRevert(VantyxPlans.BadPeriods.selector);
        plans.subscribe(vault, 1, false, 0);
        vm.stopPrank();
        vm.prank(address(0xBAD));
        vm.expectRevert(VantyxPlans.PaymentFailed.selector);
        plans.subscribe(vault, 1, false, 1);
    }
}
