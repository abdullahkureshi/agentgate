// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"

	"github.com/abdullahkureshi/agentgate/internal/config"
)

// keyBytes is the size of the random part of a key: 256 bits.
const keyBytes = 32

// keyEncoding has only lower case letters and digits, so a key needs no quoting
// and does not look like a hash.
var keyEncoding = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// GenerateKey returns a new random agent key, config.AgentKeyPrefix and 52
// characters, and its hash for agents[].key_sha256.
func GenerateKey() (key, hash string) {
	b := make([]byte, keyBytes)
	_, _ = rand.Read(b) // never fails: it ends the process instead
	key = config.AgentKeyPrefix + keyEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(key))
	return key, hex.EncodeToString(sum[:])
}
