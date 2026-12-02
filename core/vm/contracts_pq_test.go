package vm

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/dominant-strategies/go-quai/common"
	"github.com/dominant-strategies/go-quai/params"
)

type qipAVectorFile struct {
	Vectors []struct {
		ID              string `json:"id"`
		Address         string `json:"address"`
		Input           string `json:"input"`
		SuppliedGas     uint64 `json:"gas"`
		RequiredGas     uint64 `json:"required_gas"`
		ExpectedGasLeft uint64 `json:"expected_gas_left"`
		ExpectedOOG     bool   `json:"out_of_gas"`
		ExpectedOutput  string `json:"expected_output"`
	} `json:"vectors"`
}

func decodeHex0x(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	if err != nil {
		t.Fatalf("hex decode %q: %v", s, err)
	}
	return b
}

func TestQIPAPrecompileVectorsAndForkGate(t *testing.T) {
	loc := common.Location{0, 0}
	InitializePrecompiles(loc)

	// 1. Fork gate checks: nil PQPrecompilesBlock (mainnet) MUST keep PQ precompiles disabled!
	mainnetCfg := &params.ChainConfig{
		ChainID:  big.NewInt(9),
		Location: loc,
	}
	if mainnetCfg.IsPQPrecompiles(big.NewInt(0)) || mainnetCfg.IsPQPrecompiles(big.NewInt(10_000_000)) {
		t.Fatalf("mainnet must never activate QIP-A precompiles when PQPrecompilesBlock is nil")
	}
	mainnetEVM := NewEVM(
		BlockContext{BlockNumber: big.NewInt(10_000_000)},
		TxContext{},
		nil,
		mainnetCfg,
		Config{},
		nil,
	)
	for _, suffix := range []string{"0100", "0101", "0102", "0103"} {
		addr := common.HexToAddress("0x000000000000000000000000000000000000"+suffix, loc)
		if _, ok, _ := mainnetEVM.precompile(addr); ok {
			t.Fatalf("precompile %s must be inactive on mainnet", suffix)
		}
	}

	// 2. Private activation height = 5: inactive at height 4, active at height 5!
	privateCfg := &params.ChainConfig{
		ChainID:            big.NewInt(1337),
		Location:           loc,
		PQPrecompilesBlock: big.NewInt(5),
	}
	preEVM := NewEVM(BlockContext{BlockNumber: big.NewInt(4)}, TxContext{}, nil, privateCfg, Config{}, nil)
	postEVM := NewEVM(BlockContext{BlockNumber: big.NewInt(5)}, TxContext{}, nil, privateCfg, Config{}, nil)

	if len(ActivePrecompiles(privateCfg.Rules(big.NewInt(4)), loc)) != 18 {
		t.Fatalf("expected 18 active precompile forms before activation, got %d", len(ActivePrecompiles(privateCfg.Rules(big.NewInt(4)), loc)))
	}
	if len(ActivePrecompiles(privateCfg.Rules(big.NewInt(5)), loc)) != 26 {
		t.Fatalf("expected 26 active precompile forms at activation, got %d", len(ActivePrecompiles(privateCfg.Rules(big.NewInt(5)), loc)))
	}

	for _, suffix := range []string{"0100", "0101", "0102", "0103"} {
		addr := common.HexToAddress("0x000000000000000000000000000000000000"+suffix, loc)
		if _, ok, _ := preEVM.precompile(addr); ok {
			t.Fatalf("precompile %s must be inactive at height 4 (before fork 5)", suffix)
		}
		if _, ok, _ := postEVM.precompile(addr); !ok {
			t.Fatalf("precompile %s must be active at height 5", suffix)
		}
	}

	// 3. Verify all 36 cross-client JSON vectors from quai-rust against go-quai's real EVM precompiles!
	vectorPath := "/Users/comp/code/soap/quai-rust/fixtures/protocol/pq_precompiles.json"
	if root := os.Getenv("QIP_FIXTURE_ROOT"); root != "" {
		vectorPath = root + "/fixtures/protocol/pq_precompiles.json"
	} else if _, statErr := os.Stat("../../../quai-rust/fixtures/protocol/pq_precompiles.json"); statErr == nil {
		vectorPath = "../../../quai-rust/fixtures/protocol/pq_precompiles.json"
	}
	raw, err := os.ReadFile(vectorPath)
	if err != nil {
		t.Skipf("cross-client vectors not present at %s: %v", vectorPath, err)
	}
	var vf qipAVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("unmarshal vectors: %v", err)
	}
	if len(vf.Vectors) != 36 {
		t.Fatalf("expected 36 vectors, got %d", len(vf.Vectors))
	}

	for _, v := range vf.Vectors {
		addr := common.HexToAddress(v.Address, loc)
		p, ok, _ := postEVM.precompile(addr)
		if !ok {
			t.Fatalf("%s: precompile %s not active", v.ID, v.Address)
		}
		input := decodeHex0x(t, v.Input)
		out, remGas, runErr := RunPrecompiledContract(p, input, v.SuppliedGas)
		if v.ExpectedOOG {
			if runErr != ErrOutOfGas {
				t.Fatalf("%s: expected ErrOutOfGas, got err=%v remGas=%d", v.ID, runErr, remGas)
			}
			continue
		}
		if runErr != nil {
			t.Fatalf("%s: unexpected err: %v", v.ID, runErr)
		}
		if remGas != v.ExpectedGasLeft {
			t.Fatalf("%s: gas_left mismatch: got %d want %d", v.ID, remGas, v.ExpectedGasLeft)
		}
		if v.SuppliedGas-remGas != v.RequiredGas {
			t.Fatalf("%s: gas_used mismatch: got %d want %d", v.ID, v.SuppliedGas-remGas, v.RequiredGas)
		}
		wantOut := decodeHex0x(t, v.ExpectedOutput)
		if !bytes.Equal(out, wantOut) {
			t.Fatalf("%s: output mismatch: got %x want %x", v.ID, out, wantOut)
		}
	}
	t.Logf("go-quai EVM verified all %d QIP-A cross-client vectors + fork gating (height 4 inactive / height 5 active)", len(vf.Vectors))
}
