// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Multicall3} from "./Multicall3.sol";
import {AccessControlEnumerable} from "@openzeppelin-contracts/access/extensions/AccessControlEnumerable.sol";

/// @title PermissionedMulticall3
/// @notice A variation of Multicall3 where all the functions are permissioned through AccessControl Roles
contract PermissionedMulticall3 is Multicall3, AccessControlEnumerable {
    bytes32 public constant APPROVED_CALLER = keccak256("APPROVED_CALLER");

    constructor(address _admin) {
        _grantRole(DEFAULT_ADMIN_ROLE, _admin);
    }

    function aggregate(Call[] calldata calls)
        public
        payable
        virtual
        override
        onlyRole(APPROVED_CALLER)
        returns (uint256 blockNumber, bytes[] memory returnData)
    {
        return super.aggregate(calls);
    }

    function tryAggregate(bool requireSuccess, Call[] calldata calls)
        public
        payable
        virtual
        override
        onlyRole(APPROVED_CALLER)
        returns (Result[] memory returnData)
    {
        return super.tryAggregate(requireSuccess, calls);
    }

    function tryBlockAndAggregate(bool requireSuccess, Call[] calldata calls)
        public
        payable
        virtual
        override
        onlyRole(APPROVED_CALLER)
        returns (uint256 blockNumber, bytes32 blockHash, Result[] memory returnData)
    {
        return super.tryBlockAndAggregate(requireSuccess, calls);
    }

    function blockAndAggregate(Call[] calldata calls)
        public
        payable
        virtual
        override
        onlyRole(APPROVED_CALLER)
        returns (uint256 blockNumber, bytes32 blockHash, Result[] memory returnData)
    {
        return super.blockAndAggregate(calls);
    }

    function aggregate3(Call3[] calldata calls)
        public
        payable
        virtual
        override
        onlyRole(APPROVED_CALLER)
        returns (Result[] memory returnData)
    {
        return super.aggregate3(calls);
    }

    function aggregate3Value(Call3Value[] calldata calls)
        public
        payable
        virtual
        override
        onlyRole(APPROVED_CALLER)
        returns (Result[] memory returnData)
    {
        return super.aggregate3Value(calls);
    }
}
