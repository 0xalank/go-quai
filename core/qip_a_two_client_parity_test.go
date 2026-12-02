package core

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dominant-strategies/go-quai/common"
	"github.com/dominant-strategies/go-quai/core/rawdb"
	"github.com/dominant-strategies/go-quai/core/state"
	"github.com/dominant-strategies/go-quai/core/types"
	"github.com/dominant-strategies/go-quai/core/vm"
	"github.com/dominant-strategies/go-quai/log"
	"github.com/dominant-strategies/go-quai/params"
	"github.com/dominant-strategies/go-quai/trie"
	"google.golang.org/protobuf/proto"
)

type twoClientFixture struct {
	ChainID              uint64            `json:"chain_id"`
	Location             [2]byte           `json:"location"`
	ActivationHeight     uint64            `json:"activation_height"`
	GasLimit             uint64            `json:"gas_limit"`
	BaseFee              string            `json:"base_fee"`
	GasPrice             string            `json:"gas_price"`
	Coinbase             string            `json:"coinbase"`
	Genesis              twoClientGenesis  `json:"genesis"`
	Addresses            map[string]string `json:"addresses"`
	CommonPrefix         []twoClientBlock  `json:"common_prefix"`
	ReorgAnchorHeight    uint64            `json:"reorg_anchor_height"`
	ReorgAnchorEvmRoot   string            `json:"reorg_anchor_evm_root"`
	ReorgAnchorStateSize uint64            `json:"reorg_anchor_state_size"`
	ForkA                []twoClientBlock  `json:"fork_a"`
	ForkB                []twoClientBlock  `json:"fork_b"`
}

type twoClientGenesis struct {
	Deployer           string `json:"deployer"`
	DeployerBalanceWei string `json:"deployer_balance_wei"`
	EvmRoot            string `json:"evm_root"`
	StateSize          uint64 `json:"state_size"`
}

type twoClientBlock struct {
	Label               string        `json:"label"`
	Fork                string        `json:"fork"`
	Height              uint64        `json:"height"`
	Timestamp           uint64        `json:"timestamp"`
	ParentStateSize     uint64        `json:"parent_state_size"`
	PQPrecompilesActive bool          `json:"pq_precompiles_active"`
	ReceiptRoot         string        `json:"receipt_root"`
	EvmRoot             string        `json:"evm_root"`
	PostStateSize       uint64        `json:"post_state_size"`
	Transactions        []twoClientTx `json:"transactions"`
}

type twoClientTx struct {
	Label           string  `json:"label"`
	RawProtoHex     string  `json:"raw_proto_hex"`
	TxHash          string  `json:"tx_hash"`
	Status          uint64  `json:"status"`
	GasUsed         uint64  `json:"gas_used"`
	CumulativeGas   uint64  `json:"cumulative_gas"`
	ContractAddress *string `json:"contract_address"`
	OutputHex       string  `json:"output_hex"`
	ReceiptRlpHex   string  `json:"receipt_rlp_hex"`
}

func decodeHexFixture(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	if err != nil {
		t.Fatalf("decode hex %q: %v", s, err)
	}
	return b
}

func parseBigInt(t *testing.T, s string) *big.Int {
	t.Helper()
	v, ok := new(big.Int).SetString(s, 10)
	if !ok {
		t.Fatalf("parse big.Int %q failed", s)
	}
	return v
}

func TestQIPATwoClientActivationAndReorgParity(t *testing.T) {
	fixturePath := filepath.Join("..", "..", "quai-rust", "fixtures", "protocol", "qip_a_two_client_reorg.json")
	if root := os.Getenv("QIP_FIXTURE_ROOT"); root != "" {
		fixturePath = filepath.Join(root, "fixtures", "protocol", "qip_a_two_client_reorg.json")
	} else if _, statErr := os.Stat(fixturePath); statErr != nil {
		fixturePath = "/Users/comp/code/soap/quai-rust/fixtures/protocol/qip_a_two_client_reorg.json"
	}
	raw, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatalf("read two-client fixture %s: %v", fixturePath, err)
	}
	var fix twoClientFixture
	if err := json.Unmarshal(raw, &fix); err != nil {
		t.Fatalf("unmarshal two-client fixture: %v", err)
	}

	loc := common.Location{fix.Location[0], fix.Location[1]}
	vm.InitializePrecompiles(loc)

	chainCfg := &params.ChainConfig{
		ChainID:            new(big.Int).SetUint64(fix.ChainID),
		Location:           loc,
		PQPrecompilesBlock: new(big.Int).SetUint64(fix.ActivationHeight),
	}

	// Mainnet (nil PQPrecompilesBlock) must NEVER activate QIP-A precompiles.
	mainnetCfg := &params.ChainConfig{
		ChainID:            big.NewInt(9),
		Location:           loc,
		PQPrecompilesBlock: nil,
	}
	for _, h := range []uint64{0, 3, 4, 5, 1_000_000, 100_000_000} {
		if mainnetCfg.IsPQPrecompiles(new(big.Int).SetUint64(h)) {
			t.Fatalf("mainnet config unexpectedly activated PQ precompiles at height %d", h)
		}
	}

	// Real go-quai memory DB + trie DB supporting multi-branch state persistence & reorg rollback.
	memdb := rawdb.NewMemoryDatabase(log.Global)
	etxMemdb := rawdb.NewMemoryDatabase(log.Global)
	stateCache := state.NewDatabase(memdb)
	etxCache := state.NewDatabase(etxMemdb)

	deployerAddr := common.BytesToAddress(decodeHexFixture(t, fix.Genesis.Deployer), loc)
	deployerInternal, err := deployerAddr.InternalAndQuaiAddress()
	if err != nil {
		t.Fatalf("deployer internal address: %v", err)
	}
	coinbaseAddr := common.BytesToAddress(decodeHexFixture(t, fix.Coinbase), loc)
	baseFee := parseBigInt(t, fix.BaseFee)

	// Initialize genesis state and commit into trie DB.
	genState, err := state.New(types.EmptyRootHash, types.EmptyRootHash, big.NewInt(0), stateCache, etxCache, nil, loc, log.Global)
	if err != nil {
		t.Fatalf("create genesis state: %v", err)
	}
	genState.AddBalance(deployerInternal, parseBigInt(t, fix.Genesis.DeployerBalanceWei))
	genRoot, err := genState.Commit(true)
	if err != nil {
		t.Fatalf("commit genesis state: %v", err)
	}
	if err := stateCache.TrieDB().Commit(genRoot, false, nil); err != nil {
		t.Fatalf("flush genesis trie: %v", err)
	}

	wantGenRoot := common.HexToHash(fix.Genesis.EvmRoot)
	if genRoot != wantGenRoot {
		t.Fatalf("genesis evm_root mismatch: go=%s rust=%s", genRoot.Hex(), wantGenRoot.Hex())
	}
	if genState.GetQuaiTrieSize().Uint64() != fix.Genesis.StateSize {
		t.Fatalf("genesis state_size mismatch: go=%d rust=%d", genState.GetQuaiTrieSize().Uint64(), fix.Genesis.StateSize)
	}

	signer := types.NewSigner(chainCfg.ChainID, loc)

	replayBlock := func(parentRoot common.Hash, parentSize uint64, blk twoClientBlock) (common.Hash, uint64) {
		t.Helper()
		if blk.ParentStateSize != parentSize {
			t.Fatalf("[%s] parent state_size mismatch: go=%d rust=%d", blk.Label, parentSize, blk.ParentStateSize)
		}
		blockNum := new(big.Int).SetUint64(blk.Height)
		if gotActive := chainCfg.IsPQPrecompiles(blockNum); gotActive != blk.PQPrecompilesActive {
			t.Fatalf("[%s] height=%d IsPQPrecompiles mismatch: go=%v rust=%v", blk.Label, blk.Height, gotActive, blk.PQPrecompilesActive)
		}

		statedb, err := state.New(parentRoot, types.EmptyRootHash, new(big.Int).SetUint64(parentSize), stateCache, etxCache, nil, loc, log.Global)
		if err != nil {
			t.Fatalf("[%s] state.New(root=%s): %v", blk.Label, parentRoot.Hex(), err)
		}

		blockCtx := vm.BlockContext{
			CanTransfer:         CanTransfer,
			Transfer:            Transfer,
			GetHash:             func(uint64) common.Hash { return common.Hash{} },
			PrimaryCoinbase:     coinbaseAddr,
			BlockNumber:         blockNum,
			Time:                new(big.Int).SetUint64(blk.Timestamp),
			Difficulty:          big.NewInt(2),
			BaseFee:             new(big.Int).Set(baseFee),
			GasLimit:            fix.GasLimit,
			PrimeTerminusNumber: 0,
			QuaiStateSize:       new(big.Int).SetUint64(parentSize),
		}

		gp := new(types.GasPool).AddGas(fix.GasLimit)
		vmenv := vm.NewEVM(blockCtx, vm.TxContext{}, statedb, chainCfg, vm.Config{}, memdb.NewBatch())

		var (
			usedGas  uint64
			receipts types.Receipts
		)
		blockHash := common.Hash{}

		for i, txSpec := range blk.Transactions {
			var protoTx types.ProtoTransaction
			if err := proto.Unmarshal(decodeHexFixture(t, txSpec.RawProtoHex), &protoTx); err != nil {
				t.Fatalf("[%s] tx %d (%s) proto.Unmarshal: %v", blk.Label, i, txSpec.Label, err)
			}
			var tx types.Transaction
			if err := tx.ProtoDecode(&protoTx, loc); err != nil {
				t.Fatalf("[%s] tx %d (%s) ProtoDecode: %v", blk.Label, i, txSpec.Label, err)
			}

			wantTxHash := common.HexToHash(txSpec.TxHash)
			if tx.Hash() != wantTxHash {
				t.Fatalf("[%s] tx %d (%s) tx_hash mismatch: go=%s rust=%s", blk.Label, i, txSpec.Label, tx.Hash().Hex(), wantTxHash.Hex())
			}

			msg, err := tx.AsMessage(signer, baseFee)
			if err != nil {
				t.Fatalf("[%s] tx %d (%s) AsMessage: %v", blk.Label, i, txSpec.Label, err)
			}

			statedb.Prepare(tx.Hash(), i)
			vmenv.Reset(NewEVMTxContext(msg), statedb)

			res, err := ApplyMessage(vmenv, msg, gp)
			if err != nil {
				t.Fatalf("[%s] tx %d (%s) ApplyMessage consensus error: %v", blk.Label, i, txSpec.Label, err)
			}
			statedb.Finalize(true)

			usedGas += res.UsedGas
			receipt := &types.Receipt{
				Type:              tx.Type(),
				CumulativeGasUsed: usedGas,
				GasUsed:           res.UsedGas,
				TxHash:            tx.Hash(),
				Logs:              statedb.GetLogs(tx.Hash(), blockHash),
			}
			if res.Failed() {
				receipt.Status = types.ReceiptStatusFailed
			} else {
				receipt.Status = types.ReceiptStatusSuccessful
				if res.ContractAddr != nil {
					receipt.ContractAddress = *res.ContractAddr
				}
				receipt.OutboundEtxs = res.Etxs
			}
			receipt.Bloom = types.CreateBloom(types.Receipts{receipt})
			receipts = append(receipts, receipt)

			if receipt.Status != txSpec.Status {
				t.Fatalf("[%s] tx %d (%s) status mismatch: go=%d (err=%v) rust=%d",
					blk.Label, i, txSpec.Label, receipt.Status, res.Err, txSpec.Status)
			}
			if res.UsedGas != txSpec.GasUsed {
				t.Fatalf("[%s] tx %d (%s) gas_used mismatch: go=%d rust=%d",
					blk.Label, i, txSpec.Label, res.UsedGas, txSpec.GasUsed)
			}
			if receipt.CumulativeGasUsed != txSpec.CumulativeGas {
				t.Fatalf("[%s] tx %d (%s) cumulative_gas mismatch: go=%d rust=%d",
					blk.Label, i, txSpec.Label, receipt.CumulativeGasUsed, txSpec.CumulativeGas)
			}

			wantOut := decodeHexFixture(t, txSpec.OutputHex)
			if !bytes.Equal(res.ReturnData, wantOut) {
				t.Fatalf("[%s] tx %d (%s) output mismatch: go=0x%x rust=0x%x",
					blk.Label, i, txSpec.Label, res.ReturnData, wantOut)
			}

			if txSpec.ContractAddress != nil {
				wantAddr := common.BytesToAddress(decodeHexFixture(t, *txSpec.ContractAddress), loc)
				if !receipt.ContractAddress.Equal(wantAddr) {
					t.Fatalf("[%s] tx %d (%s) contract_address mismatch: go=%s rust=%s",
						blk.Label, i, txSpec.Label, receipt.ContractAddress.Hex(), wantAddr.Hex())
				}
			}

			var receiptBuf bytes.Buffer
			types.Receipts{receipt}.EncodeIndex(0, &receiptBuf)
			wantReceiptRlp := decodeHexFixture(t, txSpec.ReceiptRlpHex)
			if !bytes.Equal(receiptBuf.Bytes(), wantReceiptRlp) {
				t.Fatalf("[%s] tx %d (%s) receipt_rlp mismatch: go_len=%d rust_len=%d",
					blk.Label, i, txSpec.Label, receiptBuf.Len(), len(wantReceiptRlp))
			}
		}

		gotReceiptRoot := types.DeriveSha(receipts, trie.NewStackTrie(nil))
		wantReceiptRoot := common.HexToHash(blk.ReceiptRoot)
		if gotReceiptRoot != wantReceiptRoot {
			t.Fatalf("[%s] receipt_root mismatch: go=%s rust=%s", blk.Label, gotReceiptRoot.Hex(), wantReceiptRoot.Hex())
		}

		gotEvmRoot, err := statedb.Commit(true)
		if err != nil {
			t.Fatalf("[%s] statedb.Commit: %v", blk.Label, err)
		}
		if err := stateCache.TrieDB().Commit(gotEvmRoot, false, nil); err != nil {
			t.Fatalf("[%s] triedb.Commit: %v", blk.Label, err)
		}

		wantEvmRoot := common.HexToHash(blk.EvmRoot)
		if gotEvmRoot != wantEvmRoot {
			t.Fatalf("[%s] evm_root mismatch: go=%s rust=%s", blk.Label, gotEvmRoot.Hex(), wantEvmRoot.Hex())
		}

		gotSize := statedb.GetQuaiTrieSize().Uint64()
		if gotSize != blk.PostStateSize {
			t.Fatalf("[%s] post_state_size mismatch: go=%d rust=%d", blk.Label, gotSize, blk.PostStateSize)
		}

		t.Logf("MATCH [%6s] height=%d pq_active=%-5v evm_root=%s receipt_root=%s state_size=%d txs=%d",
			blk.Fork, blk.Height, blk.PQPrecompilesActive, gotEvmRoot.Hex(), gotReceiptRoot.Hex(), gotSize, len(blk.Transactions))
		return gotEvmRoot, gotSize
	}

	// 1. Replay common pre-activation prefix (Blocks 3 and 4).
	curRoot := genRoot
	curSize := fix.Genesis.StateSize
	for _, blk := range fix.CommonPrefix {
		curRoot, curSize = replayBlock(curRoot, curSize, blk)
	}

	// Save Block 4 pre-activation reorg anchor.
	anchorRoot := curRoot
	anchorSize := curSize
	if anchorRoot != common.HexToHash(fix.ReorgAnchorEvmRoot) {
		t.Fatalf("reorg anchor evm_root mismatch: go=%s rust=%s", anchorRoot.Hex(), fix.ReorgAnchorEvmRoot)
	}
	if anchorSize != fix.ReorgAnchorStateSize {
		t.Fatalf("reorg anchor state_size mismatch: go=%d rust=%d", anchorSize, fix.ReorgAnchorStateSize)
	}

	// 2. Replay Fork A across activation height 5 -> 8 (SSTORE2 vault, hybrid spend, forged revert, classical retirement, PQ-only spend, and dual-PQ ML-DSA-44 + SLH-DSA-128s policy/spend).
	forkARoot, forkASize := anchorRoot, anchorSize
	for _, blk := range fix.ForkA {
		forkARoot, forkASize = replayBlock(forkARoot, forkASize, blk)
	}

	// Verify Fork A live recipient balance (3 QUAI) and vault balance (2 QUAI).
	stateA, err := state.New(forkARoot, types.EmptyRootHash, new(big.Int).SetUint64(forkASize), stateCache, etxCache, nil, loc, log.Global)
	if err != nil {
		t.Fatalf("open Fork A state: %v", err)
	}
	recipA, _ := common.BytesToAddress(decodeHexFixture(t, fix.Addresses["recipient_a"]), loc).InternalAndQuaiAddress()
	vaultA, _ := common.BytesToAddress(decodeHexFixture(t, fix.Addresses["vault_a_sstore2"]), loc).InternalAndQuaiAddress()
	recip87, _ := common.BytesToAddress(decodeHexFixture(t, fix.Addresses["recipient_mldsa87"]), loc).InternalAndQuaiAddress()
	vault87, _ := common.BytesToAddress(decodeHexFixture(t, fix.Addresses["vault_mldsa87_sstore2"]), loc).InternalAndQuaiAddress()
	oneQuai := new(big.Int).Exp(big.NewInt(10), big.NewInt(18), nil)
	if got := stateA.GetBalance(recipA); got.Cmp(new(big.Int).Mul(big.NewInt(3), oneQuai)) != 0 {
		t.Fatalf("Fork A recipient_a balance mismatch: got=%s want=3 QUAI", got.String())
	}
	if got := stateA.GetBalance(vaultA); got.Cmp(new(big.Int).Mul(big.NewInt(2), oneQuai)) != 0 {
		t.Fatalf("Fork A vault_a balance mismatch: got=%s want=2 QUAI", got.String())
	}
	if got := stateA.GetBalance(recip87); got.Cmp(new(big.Int).Mul(big.NewInt(2), oneQuai)) != 0 {
		t.Fatalf("Fork A recipient_mldsa87 balance mismatch: got=%s want=2 QUAI", got.String())
	}
	if got := stateA.GetBalance(vault87); got.Cmp(new(big.Int).Mul(big.NewInt(2), oneQuai)) != 0 {
		t.Fatalf("Fork A vault_mldsa87 balance mismatch: got=%s want=2 QUAI", got.String())
	}

	// 3. Reorg back across activation boundary (height 10 -> height 4 pre-activation anchor) and replay Fork B!
	t.Logf("REORG height=10 -> height=%d (restoring persisted trie root %s)", fix.ReorgAnchorHeight, anchorRoot.Hex())
	rolledBack, err := state.New(anchorRoot, types.EmptyRootHash, new(big.Int).SetUint64(anchorSize), stateCache, etxCache, nil, loc, log.Global)
	if err != nil {
		t.Fatalf("reopen reorg anchor state: %v", err)
	}
	if rolledBack.Exist(vaultA) || rolledBack.Exist(recipA) || rolledBack.Exist(vault87) || rolledBack.Exist(recip87) {
		t.Fatalf("Fork A accounts must not exist after reorg back to pre-activation height %d", fix.ReorgAnchorHeight)
	}

	forkBRoot, forkBSize := anchorRoot, anchorSize
	for _, blk := range fix.ForkB {
		forkBRoot, forkBSize = replayBlock(forkBRoot, forkBSize, blk)
	}

	stateB, err := state.New(forkBRoot, types.EmptyRootHash, new(big.Int).SetUint64(forkBSize), stateCache, etxCache, nil, loc, log.Global)
	if err != nil {
		t.Fatalf("open Fork B state: %v", err)
	}
	recipB, _ := common.BytesToAddress(decodeHexFixture(t, fix.Addresses["recipient_b"]), loc).InternalAndQuaiAddress()
	vaultB, _ := common.BytesToAddress(decodeHexFixture(t, fix.Addresses["vault_b_calldata_pk"]), loc).InternalAndQuaiAddress()
	recipSlh, _ := common.BytesToAddress(decodeHexFixture(t, fix.Addresses["recipient_slh"]), loc).InternalAndQuaiAddress()
	vaultSlh, _ := common.BytesToAddress(decodeHexFixture(t, fix.Addresses["vault_slh_primary"]), loc).InternalAndQuaiAddress()
	if got := stateB.GetBalance(recipB); got.Cmp(new(big.Int).Mul(big.NewInt(2), oneQuai)) != 0 {
		t.Fatalf("Fork B recipient_b balance mismatch: got=%s want=2 QUAI", got.String())
	}
	if got := stateB.GetBalance(vaultB); got.Cmp(new(big.Int).Mul(big.NewInt(2), oneQuai)) != 0 {
		t.Fatalf("Fork B vault_b balance mismatch: got=%s want=2 QUAI", got.String())
	}
	if got := stateB.GetBalance(recipSlh); got.Cmp(new(big.Int).Mul(big.NewInt(2), oneQuai)) != 0 {
		t.Fatalf("Fork B recipient_slh balance mismatch: got=%s want=2 QUAI", got.String())
	}
	if got := stateB.GetBalance(vaultSlh); got.Cmp(new(big.Int).Mul(big.NewInt(2), oneQuai)) != 0 {
		t.Fatalf("Fork B vault_slh balance mismatch: got=%s want=2 QUAI", got.String())
	}
	if stateB.Exist(vaultA) {
		t.Fatalf("Fork A vault must not exist on canonical Fork B")
	}
}
