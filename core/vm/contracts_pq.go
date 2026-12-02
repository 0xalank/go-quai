// QIP-20 fork-gated post-quantum signature verification precompiles:
//   - 0x0100 VERIFY_MLDSA44    (NIST FIPS 204 ML-DSA-44, 12,000 gas)
//   - 0x0101 VERIFY_MLDSA65    (NIST FIPS 204 ML-DSA-65, 18,000 gas)
//   - 0x0102 VERIFY_SLHDSA128S (NIST FIPS 205 SLH-DSA-SHAKE-128s, 85,000 gas)
//   - 0x0103 VERIFY_MLDSA87    (NIST FIPS 204 ML-DSA-87 CNSA 2.0 Level 5, 24,000 gas)
//
// Input ABI (EIP-8051 tightly packed, empty context string):
//   msg (32 B) || pk || sig
// Output ABI:
//   32-byte big-endian boolean word (0x00..01 if valid, 0x00..00 otherwise; never reverts).
package vm

import (
	"fmt"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/dominant-strategies/go-quai/common"
	"github.com/dominant-strategies/go-quai/params"
)

const (
	qipAMsgLen        = 32
	qipAMLDSA44PKLen  = 1312
	qipAMLDSA44SigLen = 2420
	qipAMLDSA44InLen  = qipAMsgLen + qipAMLDSA44PKLen + qipAMLDSA44SigLen // 3,764 B

	qipAMLDSA65PKLen  = 1952
	qipAMLDSA65SigLen = 3309
	qipAMLDSA65InLen  = qipAMsgLen + qipAMLDSA65PKLen + qipAMLDSA65SigLen // 5,293 B

	qipASLHDSA128SPKLen  = 32
	qipASLHDSA128SSigLen = 7856
	qipASLHDSA128SInLen  = qipAMsgLen + qipASLHDSA128SPKLen + qipASLHDSA128SSigLen // 7,920 B

	qipAMLDSA87PKLen  = 2592
	qipAMLDSA87SigLen = 4627
	qipAMLDSA87InLen  = qipAMsgLen + qipAMLDSA87PKLen + qipAMLDSA87SigLen // 7,251 B
)

func pqBoolWord(valid bool) []byte {
	out := make([]byte, 32)
	if valid {
		out[31] = 1
	}
	return out
}

func initializePQPrecompiles(nodeLocation common.Location) {
	prefix := nodeLocation.BytePrefix()
	entries := []struct {
		suffix   byte
		contract PrecompiledContract
	}{
		{0x00, &verifyMLDSA44{}},
		{0x01, &verifyMLDSA65{}},
		{0x02, &verifySLHDSA128S{}},
		{0x03, &verifyMLDSA87{}},
	}
	addrs := make([]common.Address, 0, len(entries)*2)
	for _, e := range entries {
		localBytes := common.HexToAddressBytes(
			fmt.Sprintf("0x%02x000000000000000000000000000000000001%02x", prefix, e.suffix),
		)
		PQPrecompiledContracts[localBytes] = e.contract
		addrs = append(addrs, common.BytesToAddress(localBytes[:], nodeLocation))
		addrs = append(addrs, common.HexToAddress(
			fmt.Sprintf("0x00000000000000000000000000000000000001%02x", e.suffix),
			nodeLocation,
		))
	}
	PQPrecompiledAddresses[nodeLocation.Name()] = addrs
}

// 0x0100: VERIFY_MLDSA44 (NIST FIPS 204 ML-DSA-44, 12,000 gas).
type verifyMLDSA44 struct{}

func (c *verifyMLDSA44) RequiredGas(input []byte) uint64 {
	return params.VerifyMLDSA44Gas
}

func (c *verifyMLDSA44) Run(input []byte) ([]byte, error) {
	if len(input) != qipAMLDSA44InLen {
		return pqBoolWord(false), nil
	}
	msg := input[:qipAMsgLen]
	pkBytes := input[qipAMsgLen : qipAMsgLen+qipAMLDSA44PKLen]
	sigBytes := input[qipAMsgLen+qipAMLDSA44PKLen:]

	var pk mldsa44.PublicKey
	if err := pk.UnmarshalBinary(pkBytes); err != nil {
		return pqBoolWord(false), nil
	}
	return pqBoolWord(mldsa44.Verify(&pk, msg, nil, sigBytes)), nil
}

// 0x0101: VERIFY_MLDSA65 (NIST FIPS 204 ML-DSA-65, 18,000 gas).
type verifyMLDSA65 struct{}

func (c *verifyMLDSA65) RequiredGas(input []byte) uint64 {
	return params.VerifyMLDSA65Gas
}

func (c *verifyMLDSA65) Run(input []byte) ([]byte, error) {
	if len(input) != qipAMLDSA65InLen {
		return pqBoolWord(false), nil
	}
	msg := input[:qipAMsgLen]
	pkBytes := input[qipAMsgLen : qipAMsgLen+qipAMLDSA65PKLen]
	sigBytes := input[qipAMsgLen+qipAMLDSA65PKLen:]

	var pk mldsa65.PublicKey
	if err := pk.UnmarshalBinary(pkBytes); err != nil {
		return pqBoolWord(false), nil
	}
	return pqBoolWord(mldsa65.Verify(&pk, msg, nil, sigBytes)), nil
}

// 0x0102: VERIFY_SLHDSA128S (NIST FIPS 205 SLH-DSA-SHAKE-128s, 85,000 gas).
type verifySLHDSA128S struct{}

func (c *verifySLHDSA128S) RequiredGas(input []byte) uint64 {
	return params.VerifySLHDSA128SGas
}

func (c *verifySLHDSA128S) Run(input []byte) ([]byte, error) {
	if len(input) != qipASLHDSA128SInLen {
		return pqBoolWord(false), nil
	}
	msg := input[:qipAMsgLen]
	pkBytes := input[qipAMsgLen : qipAMsgLen+qipASLHDSA128SPKLen]
	sigBytes := input[qipAMsgLen+qipASLHDSA128SPKLen:]

	pk := slhdsa.PublicKey{ID: slhdsa.SHAKE_128s}
	if err := pk.UnmarshalBinary(pkBytes); err != nil {
		return pqBoolWord(false), nil
	}
	return pqBoolWord(slhdsa.Verify(&pk, slhdsa.NewMessage(msg), sigBytes, nil)), nil
}

// 0x0103: VERIFY_MLDSA87 (NIST FIPS 204 ML-DSA-87 CNSA 2.0 Level 5, 24,000 gas).
type verifyMLDSA87 struct{}

func (c *verifyMLDSA87) RequiredGas(input []byte) uint64 {
	return params.VerifyMLDSA87Gas
}

func (c *verifyMLDSA87) Run(input []byte) ([]byte, error) {
	if len(input) != qipAMLDSA87InLen {
		return pqBoolWord(false), nil
	}
	msg := input[:qipAMsgLen]
	pkBytes := input[qipAMsgLen : qipAMsgLen+qipAMLDSA87PKLen]
	sigBytes := input[qipAMsgLen+qipAMLDSA87PKLen:]

	var pk mldsa87.PublicKey
	if err := pk.UnmarshalBinary(pkBytes); err != nil {
		return pqBoolWord(false), nil
	}
	return pqBoolWord(mldsa87.Verify(&pk, msg, nil, sigBytes)), nil
}
