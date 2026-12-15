// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Test} from "forge-std/Test.sol";
import {PermissionedMulticall3} from "../PermissionedMulticall3.sol";
import {Multicall3} from "../Multicall3.sol";
import {MockCallee} from "./mocks/MockCallee.sol";
import {EtherSink} from "./mocks/EtherSink.sol";

import {IAccessControl} from "@openzeppelin-contracts/access/IAccessControl.sol";

contract PermissionedMulticall3Test is Test {
    PermissionedMulticall3 multicall;
    MockCallee callee;
    EtherSink etherSink;
    address admin;
    address approvedCaller;
    bytes32 approvedCallerRole;

    /// @notice Setups up the testing suite
    function setUp() public {
        admin = makeAddr("admin");
        approvedCaller = makeAddr("approvedCaller");
        multicall = new PermissionedMulticall3(admin);
        callee = new MockCallee();
        etherSink = new EtherSink();

        approvedCallerRole = multicall.APPROVED_CALLER();

        vm.prank(admin);
        multicall.grantRole(approvedCallerRole, approvedCaller);
    }

    /// >>>>>>>>>>>>>>>>>>>>>  AGGREGATE TESTS  <<<<<<<<<<<<<<<<<<<<< ///

    function testAggregation() public {
        // Test successful call
        PermissionedMulticall3.Call[] memory calls = new PermissionedMulticall3.Call[](1);
        calls[0] = Multicall3.Call(address(callee), abi.encodeWithSignature("getBlockHash(uint256)", block.number));
        vm.prank(approvedCaller);
        (uint256 blockNumber, bytes[] memory returnData) = multicall.aggregate(calls);
        assertEq(blockNumber, block.number);
        assertEq(keccak256(returnData[0]), keccak256(abi.encodePacked(blockhash(block.number))));
    }

    function testAggregation_revertWhenUnauthorized() public {
        PermissionedMulticall3.Call[] memory calls = new PermissionedMulticall3.Call[](1);
        calls[0] = Multicall3.Call(address(callee), abi.encodeWithSignature("getBlockHash(uint256)", block.number));

        vm.expectRevert(abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, address(this), approvedCallerRole));
        multicall.aggregate(calls);
    }

    function testUnsuccessfulAggregation() public {
        // Test unexpected revert
        PermissionedMulticall3.Call[] memory calls = new PermissionedMulticall3.Call[](2);
        calls[0] = Multicall3.Call(address(callee), abi.encodeWithSignature("getBlockHash(uint256)", block.number));
        calls[1] = Multicall3.Call(address(callee), abi.encodeWithSignature("thisMethodReverts()"));
        vm.expectRevert(bytes("Multicall3: call failed"));
        vm.prank(approvedCaller);
        multicall.aggregate(calls);
    }

    function testUnsuccessfulAggregation_revertWhenUnauthorized() public {
        // Test unexpected revert
        PermissionedMulticall3.Call[] memory calls = new PermissionedMulticall3.Call[](2);
        calls[0] = Multicall3.Call(address(callee), abi.encodeWithSignature("getBlockHash(uint256)", block.number));
        calls[1] = Multicall3.Call(address(callee), abi.encodeWithSignature("thisMethodReverts()"));
        vm.expectRevert(abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, address(this), approvedCallerRole));
        multicall.aggregate(calls);
    }

    /// >>>>>>>>>>>>>>>>>>>  TRY AGGREGATE TESTS  <<<<<<<<<<<<<<<<<<< ///

    function testTryAggregate() public {
        PermissionedMulticall3.Call[] memory calls = new PermissionedMulticall3.Call[](2);
        calls[0] = Multicall3.Call(address(callee), abi.encodeWithSignature("getBlockHash(uint256)", block.number));
        calls[1] = Multicall3.Call(address(callee), abi.encodeWithSignature("thisMethodReverts()"));
        vm.prank(approvedCaller);
        (PermissionedMulticall3.Result[] memory returnData) = multicall.tryAggregate(false, calls);
        assertTrue(returnData[0].success);
        assertEq(keccak256(returnData[0].returnData), keccak256(abi.encodePacked(blockhash(block.number))));
        assertTrue(!returnData[1].success);
    }

    function testTryAggregate_revertWhenUnauthorized() public {
        PermissionedMulticall3.Call[] memory calls = new PermissionedMulticall3.Call[](2);
        calls[0] = Multicall3.Call(address(callee), abi.encodeWithSignature("getBlockHash(uint256)", block.number));
        calls[1] = Multicall3.Call(address(callee), abi.encodeWithSignature("thisMethodReverts()"));
        vm.expectRevert(abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, address(this), approvedCallerRole));
        multicall.tryAggregate(false, calls);
    }

    function testTryAggregateUnsuccessful() public {
        PermissionedMulticall3.Call[] memory calls = new PermissionedMulticall3.Call[](2);
        calls[0] = Multicall3.Call(address(callee), abi.encodeWithSignature("getBlockHash(uint256)", block.number));
        calls[1] = Multicall3.Call(address(callee), abi.encodeWithSignature("thisMethodReverts()"));
        vm.expectRevert(bytes("Multicall3: call failed"));
        vm.prank(approvedCaller);
        multicall.tryAggregate(true, calls);
    }

    function testTryAggregateUnsuccessful_revertWhenUnauthorized() public {
        PermissionedMulticall3.Call[] memory calls = new PermissionedMulticall3.Call[](2);
        calls[0] = Multicall3.Call(address(callee), abi.encodeWithSignature("getBlockHash(uint256)", block.number));
        calls[1] = Multicall3.Call(address(callee), abi.encodeWithSignature("thisMethodReverts()"));
        vm.expectRevert(abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, address(this), approvedCallerRole));
        multicall.tryAggregate(true, calls);
    }

    /// >>>>>>>>>>>>>>  TRY BLOCK AND AGGREGATE TESTS  <<<<<<<<<<<<<< ///

    function testTryBlockAndAggregate() public {
        PermissionedMulticall3.Call[] memory calls = new PermissionedMulticall3.Call[](2);
        calls[0] = Multicall3.Call(address(callee), abi.encodeWithSignature("getBlockHash(uint256)", block.number));
        calls[1] = Multicall3.Call(address(callee), abi.encodeWithSignature("thisMethodReverts()"));
        vm.prank(approvedCaller);
        (uint256 blockNumber, bytes32 blockHash, PermissionedMulticall3.Result[] memory returnData) =
            multicall.tryBlockAndAggregate(false, calls);
        assertEq(blockNumber, block.number);
        assertEq(blockHash, blockhash(block.number));
        assertTrue(returnData[0].success);
        assertEq(keccak256(returnData[0].returnData), keccak256(abi.encodePacked(blockhash(block.number))));
        assertTrue(!returnData[1].success);
    }

    function testTryBlockAndAggregate_revertWhenUnauthorized() public {
        PermissionedMulticall3.Call[] memory calls = new PermissionedMulticall3.Call[](2);
        calls[0] = Multicall3.Call(address(callee), abi.encodeWithSignature("getBlockHash(uint256)", block.number));
        calls[1] = Multicall3.Call(address(callee), abi.encodeWithSignature("thisMethodReverts()"));
        vm.expectRevert(abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, address(this), approvedCallerRole));
        multicall.tryBlockAndAggregate(false, calls);
    }

    function testTryBlockAndAggregateUnsuccessful() public {
        PermissionedMulticall3.Call[] memory calls = new PermissionedMulticall3.Call[](2);
        calls[0] = Multicall3.Call(address(callee), abi.encodeWithSignature("getBlockHash(uint256)", block.number));
        calls[1] = Multicall3.Call(address(callee), abi.encodeWithSignature("thisMethodReverts()"));
        vm.expectRevert(bytes("Multicall3: call failed"));
        vm.prank(approvedCaller);
        multicall.tryBlockAndAggregate(true, calls);
    }

    function testTryBlockAndAggregateUnsuccessful_revertWhenUnauthorized() public {
        PermissionedMulticall3.Call[] memory calls = new PermissionedMulticall3.Call[](2);
        calls[0] = Multicall3.Call(address(callee), abi.encodeWithSignature("getBlockHash(uint256)", block.number));
        calls[1] = Multicall3.Call(address(callee), abi.encodeWithSignature("thisMethodReverts()"));
        vm.expectRevert(abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, address(this), approvedCallerRole));
        multicall.tryBlockAndAggregate(true, calls);
    }

    function testBlockAndAggregateUnsuccessful() public {
        PermissionedMulticall3.Call[] memory calls = new PermissionedMulticall3.Call[](2);
        calls[0] = Multicall3.Call(address(callee), abi.encodeWithSignature("getBlockHash(uint256)", block.number));
        calls[1] = Multicall3.Call(address(callee), abi.encodeWithSignature("thisMethodReverts()"));
        vm.expectRevert(bytes("Multicall3: call failed"));
        vm.prank(approvedCaller);
        multicall.blockAndAggregate(calls);
    }
    
    function testBlockAndAggregateUnsuccessful_revertWhenUnauthorized() public {
        PermissionedMulticall3.Call[] memory calls = new PermissionedMulticall3.Call[](2);
        calls[0] = Multicall3.Call(address(callee), abi.encodeWithSignature("getBlockHash(uint256)", block.number));
        calls[1] = Multicall3.Call(address(callee), abi.encodeWithSignature("thisMethodReverts()"));
        vm.expectRevert(abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, address(this), approvedCallerRole));
        multicall.blockAndAggregate(calls);
    }

    /// >>>>>>>>>>>>>>>>>>>  AGGREGATE3 TESTS  <<<<<<<<<<<<<<<<<<<<<< ///

    function testAggregate3() public {
        PermissionedMulticall3.Call3[] memory calls = new PermissionedMulticall3.Call3[](3);
        calls[0] =
            Multicall3.Call3(address(callee), false, abi.encodeWithSignature("getBlockHash(uint256)", block.number));
        calls[1] = Multicall3.Call3(address(callee), true, abi.encodeWithSignature("thisMethodReverts()"));
        calls[2] = Multicall3.Call3(address(multicall), true, abi.encodeWithSignature("getCurrentBlockTimestamp()"));
        vm.prank(approvedCaller);
        (PermissionedMulticall3.Result[] memory returnData) = multicall.aggregate3(calls);

        // Call 1.
        assertTrue(returnData[0].success);
        assertEq(blockhash(block.number), abi.decode(returnData[0].returnData, (bytes32)));
        assertEq(keccak256(returnData[0].returnData), keccak256(abi.encodePacked(blockhash(block.number))));

        // Call 2.
        assertTrue(!returnData[1].success);
        assertEq(returnData[1].returnData.length, 4);
        assertEq(bytes4(returnData[1].returnData), bytes4(keccak256("Unsuccessful()")));

        // Call 3.
        assertTrue(returnData[2].success);
        assertEq(abi.decode(returnData[2].returnData, (uint256)), block.timestamp);
    }

    function testAggregate3_revertWhenUnauthorized() public {
        PermissionedMulticall3.Call3[] memory calls = new PermissionedMulticall3.Call3[](3);
        calls[0] =
            Multicall3.Call3(address(callee), false, abi.encodeWithSignature("getBlockHash(uint256)", block.number));
        calls[1] = Multicall3.Call3(address(callee), true, abi.encodeWithSignature("thisMethodReverts()"));
        calls[2] = Multicall3.Call3(address(multicall), true, abi.encodeWithSignature("getCurrentBlockTimestamp()"));
        vm.expectRevert(abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, address(this), approvedCallerRole));
        multicall.aggregate3(calls);
    }

    function testAggregate3Unsuccessful() public {
        PermissionedMulticall3.Call3[] memory calls = new PermissionedMulticall3.Call3[](2);
        calls[0] =
            Multicall3.Call3(address(callee), false, abi.encodeWithSignature("getBlockHash(uint256)", block.number));
        calls[1] = Multicall3.Call3(address(callee), false, abi.encodeWithSignature("thisMethodReverts()"));
        vm.expectRevert(bytes("Multicall3: call failed"));
        vm.prank(approvedCaller);
        multicall.aggregate3(calls);
    }

    function testAggregate3Unsuccessful_revertWhenUnauthorized() public {
        PermissionedMulticall3.Call3[] memory calls = new PermissionedMulticall3.Call3[](2);
        calls[0] =
            Multicall3.Call3(address(callee), false, abi.encodeWithSignature("getBlockHash(uint256)", block.number));
        calls[1] = Multicall3.Call3(address(callee), false, abi.encodeWithSignature("thisMethodReverts()"));
        vm.expectRevert(abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, address(this), approvedCallerRole));
        multicall.aggregate3(calls);
    }

    /// >>>>>>>>>>>>>>>>>  AGGREGATE3VALUE TESTS  <<<<<<<<<<<<<<<<<<< ///

    function testAggregate3Value() public {
        PermissionedMulticall3.Call3Value[] memory calls = new PermissionedMulticall3.Call3Value[](3);
        calls[0] = Multicall3.Call3Value(
            address(callee), false, 0, abi.encodeWithSignature("getBlockHash(uint256)", block.number)
        );
        calls[1] = Multicall3.Call3Value(address(callee), true, 0, abi.encodeWithSignature("thisMethodReverts()"));
        calls[2] = Multicall3.Call3Value(
            address(callee), true, 1, abi.encodeWithSignature("sendBackValue(address)", address(etherSink))
        );
        vm.deal(approvedCaller, 1 ether);
        vm.prank(approvedCaller);
        (PermissionedMulticall3.Result[] memory returnData) = multicall.aggregate3Value{value: 1}(calls);
        assertTrue(returnData[0].success);
        assertEq(keccak256(returnData[0].returnData), keccak256(abi.encodePacked(blockhash(block.number))));
        assertTrue(!returnData[1].success);
        assertTrue(returnData[2].success);
    }

    function testAggregate3Value_revertWhenUnauthorized() public {
        PermissionedMulticall3.Call3Value[] memory calls = new PermissionedMulticall3.Call3Value[](3);
        calls[0] = Multicall3.Call3Value(
            address(callee), false, 0, abi.encodeWithSignature("getBlockHash(uint256)", block.number)
        );
        calls[1] = Multicall3.Call3Value(address(callee), true, 0, abi.encodeWithSignature("thisMethodReverts()"));
        calls[2] = Multicall3.Call3Value(
            address(callee), true, 1, abi.encodeWithSignature("sendBackValue(address)", address(etherSink))
        );
        vm.expectRevert(abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, address(this), approvedCallerRole));
        multicall.aggregate3Value{value: 1}(calls);
    }

    function testAggregate3ValueUnsuccessful() public {
        PermissionedMulticall3.Call3Value[] memory calls = new PermissionedMulticall3.Call3Value[](3);
        calls[0] = Multicall3.Call3Value(
            address(callee), false, 0, abi.encodeWithSignature("getBlockHash(uint256)", block.number)
        );
        calls[1] = Multicall3.Call3Value(address(callee), false, 0, abi.encodeWithSignature("thisMethodReverts()"));
        calls[2] = Multicall3.Call3Value(
            address(callee), false, 1, abi.encodeWithSignature("sendBackValue(address)", address(etherSink))
        );
        vm.expectRevert(bytes("Multicall3: call failed"));
        vm.prank(approvedCaller);
        multicall.aggregate3Value(calls);

        // Should fail if we don't provide enough value
        PermissionedMulticall3.Call3Value[] memory calls2 = new PermissionedMulticall3.Call3Value[](3);
        calls2[0] = Multicall3.Call3Value(
            address(callee), true, 0, abi.encodeWithSignature("getBlockHash(uint256)", block.number)
        );
        calls2[1] = Multicall3.Call3Value(address(callee), true, 0, abi.encodeWithSignature("thisMethodReverts()"));
        calls2[2] = Multicall3.Call3Value(
            address(callee), true, 1, abi.encodeWithSignature("sendBackValue(address)", address(etherSink))
        );
        vm.expectRevert(bytes("Multicall3: value mismatch"));
        vm.prank(approvedCaller);
        multicall.aggregate3Value(calls2);

        // Works if we provide enough value
        PermissionedMulticall3.Call3Value[] memory calls3 = new PermissionedMulticall3.Call3Value[](3);
        calls3[0] = Multicall3.Call3Value(
            address(callee), false, 0, abi.encodeWithSignature("getBlockHash(uint256)", block.number)
        );
        calls3[1] = Multicall3.Call3Value(address(callee), true, 0, abi.encodeWithSignature("thisMethodReverts()"));
        calls3[2] = Multicall3.Call3Value(
            address(callee), false, 1, abi.encodeWithSignature("sendBackValue(address)", address(etherSink))
        );
        vm.deal(approvedCaller, 1 ether);
        vm.prank(approvedCaller);
        multicall.aggregate3Value{value: 1}(calls3);
    }

    function testAggregate3ValueUnsuccessful_revertWhenUnauthorized() public {
        PermissionedMulticall3.Call3Value[] memory calls = new PermissionedMulticall3.Call3Value[](3);
        calls[0] = Multicall3.Call3Value(
            address(callee), false, 0, abi.encodeWithSignature("getBlockHash(uint256)", block.number)
        );
        calls[1] = Multicall3.Call3Value(address(callee), false, 0, abi.encodeWithSignature("thisMethodReverts()"));
        calls[2] = Multicall3.Call3Value(
            address(callee), false, 1, abi.encodeWithSignature("sendBackValue(address)", address(etherSink))
        );
        vm.expectRevert(abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, address(this), approvedCallerRole));
        multicall.aggregate3Value(calls);

        // Should fail if we don't provide enough value
        PermissionedMulticall3.Call3Value[] memory calls2 = new PermissionedMulticall3.Call3Value[](3);
        calls2[0] = Multicall3.Call3Value(
            address(callee), true, 0, abi.encodeWithSignature("getBlockHash(uint256)", block.number)
        );
        calls2[1] = Multicall3.Call3Value(address(callee), true, 0, abi.encodeWithSignature("thisMethodReverts()"));
        calls2[2] = Multicall3.Call3Value(
            address(callee), true, 1, abi.encodeWithSignature("sendBackValue(address)", address(etherSink))
        );
        vm.expectRevert(abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, address(this), approvedCallerRole));
        multicall.aggregate3Value(calls2);

        // Works if we provide enough value
        PermissionedMulticall3.Call3Value[] memory calls3 = new PermissionedMulticall3.Call3Value[](3);
        calls3[0] = Multicall3.Call3Value(
            address(callee), false, 0, abi.encodeWithSignature("getBlockHash(uint256)", block.number)
        );
        calls3[1] = Multicall3.Call3Value(address(callee), true, 0, abi.encodeWithSignature("thisMethodReverts()"));
        calls3[2] = Multicall3.Call3Value(
            address(callee), false, 1, abi.encodeWithSignature("sendBackValue(address)", address(etherSink))
        );
        vm.expectRevert(abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, address(this), approvedCallerRole));
        multicall.aggregate3Value{value: 1}(calls3);
    }

    /// >>>>>>>>>>>>>>>>>>>>>>  HELPER TESTS  <<<<<<<<<<<<<<<<<<<<<<< ///

    function testGetBlockHash(uint256 blockNumber) public {
        assertEq(blockhash(blockNumber), multicall.getBlockHash(blockNumber));
    }

    function testGetBlockNumber() public {
        assertEq(block.number, multicall.getBlockNumber());
    }

    function testGetCurrentBlockCoinbase() public {
        assertEq(block.coinbase, multicall.getCurrentBlockCoinbase());
    }

    function testGetCurrentBlockDifficulty() public {
        assertEq(block.prevrandao, multicall.getCurrentBlockDifficulty());
    }

    function testGetCurrentBlockGasLimit() public {
        assertEq(block.gaslimit, multicall.getCurrentBlockGasLimit());
    }

    function testGetCurrentBlockTimestamp() public {
        assertEq(block.timestamp, multicall.getCurrentBlockTimestamp());
    }

    function testGetEthBalance(address addr) public {
        assertEq(addr.balance, multicall.getEthBalance(addr));
    }

    function testGetLastBlockHash() public {
        // Prevent arithmetic underflow on the genesis block
        if (block.number == 0) return;
        assertEq(blockhash(block.number - 1), multicall.getLastBlockHash());
    }

    function testGetBasefee() public {
        assertEq(block.basefee, multicall.getBasefee());
    }

    function testGetChainId() public {
        assertEq(block.chainid, multicall.getChainId());
    }
}
