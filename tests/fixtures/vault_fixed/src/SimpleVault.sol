// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

/// @notice Minimal vault: 1 wei deposited = 1 share.
contract SimpleVault {
    mapping(address => uint256) public sharesOf;
    uint256 public totalShares;

    function deposit() external payable {
        sharesOf[msg.sender] += msg.value;
        totalShares += msg.value;
    }

    /// @notice Burn `shares` and send the same amount of ETH back.
    function withdraw(uint256 shares) external {
        require(sharesOf[msg.sender] >= shares, "insufficient shares");
        sharesOf[msg.sender] -= shares;
        totalShares -= shares;
        (bool ok,) = msg.sender.call{value: shares}("");
        require(ok, "transfer failed");
    }
}
