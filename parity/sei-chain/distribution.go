//go:build !g2

package main

import (
	"time"

	"github.com/ethereum/go-ethereum/common"
	ethtypes "github.com/ethereum/go-ethereum/core/types"

	"github.com/sei-protocol/sei-chain/giga/evmonly/precompiles"
	"github.com/sei-protocol/sei-chain/giga/evmonly/precompiles/distribution"
	"github.com/sei-protocol/sei-chain/giga/evmonly/precompiles/staking"
	"github.com/sei-protocol/sei-chain/sei-tendermint/libs/utils"
	"github.com/sei-protocol/sei-chain/sei-tendermint/types"
)

// Half the staking chains distribute fees. Alternate those between minting
// and tips alone, with a disabled withdraw-address change on the latter.
func configureDistribution(fc *autobahnFile, chain int, epochLength uint64, operators []stakingAccount, claimant common.Address) *distributionCase {
	if chain%2 != 0 {
		return nil
	}
	d := types.EVMDistribution{DAOAddress: common.HexToAddress("0xda0da")}
	if chain%4 == 0 {
		at := func(block int64) time.Time {
			return time.Unix(stakingStart+block*stakingBlockSeconds, 0).UTC()
		}
		d.TokenReleaseSchedule = []types.EVMReleasePeriod{
			{StartTime: at(1), EndTime: at(4), Amount: hexAmount(sei(17))},
			{StartTime: at(5), EndTime: at(13), Amount: hexAmount(sei(41))},
		}
	} else {
		d.WithdrawAddrEnabled = utils.Some(false)
	}
	fc.EVMDistribution = utils.Some(d)

	// Block 1 bonds the genesis validators. Stage the delegations in epoch
	// 0, apply them at the end of epoch 1 and earn rewards during epoch 2.
	txs := map[uint64][]*ethtypes.DynamicFeeTx{}
	call := func(block uint64, method string, args ...any) {
		data, err := distribution.ABI.Pack(method, args...)
		if err != nil {
			panic(err)
		}
		txs[block] = append(txs[block], &ethtypes.DynamicFeeTx{Gas: 2_000_000, To: &distribution.Address, Data: data})
	}
	call(1, distribution.SetWithdrawAddressMethod, common.HexToAddress("0xfeed"))
	validators := []common.Address{operators[0].addr, operators[1].addr}
	for _, op := range validators {
		data, err := staking.ABI.Pack(staking.DelegateMethod, op)
		if err != nil {
			panic(err)
		}
		txs[2] = append(txs[2], &ethtypes.DynamicFeeTx{Gas: 2_000_000, To: &staking.Address, Value: sei(10), Data: data})
	}
	call(2*epochLength+1, distribution.RewardsMethod, claimant)
	call(3*epochLength, distribution.DelegationRewardsMethod, claimant, validators[0])
	// Failure on a nonexistent second delegation must roll back the first
	// withdrawal. The next block must still pay both rewards.
	batch := distribution.WithdrawMultipleDelegationRewardsMethod
	call(3*epochLength+1, batch, []common.Address{validators[0], stakingContract})
	claimAt := 3*epochLength + 2
	call(claimAt, batch, validators)
	return &distributionCase{genesis: d, coinbase: precompiles.FeeCollector, txs: txs, claimAt: claimAt}
}
