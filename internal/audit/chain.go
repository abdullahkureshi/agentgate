// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
)

// A line ends with hashPrefix, 64 hex digits and hashEnd. The hash covers
// everything before hashPrefix, followed by "}": the line without its last
// member.
const (
	hashPrefix = `,"hash":"sha256:`
	hashEnd    = `"}`
	hashTail   = len(hashPrefix) + 2*sha256.Size + len(hashEnd)
)

// genesisTag separates these hashes from any other use and carries the version
// of the format.
const genesisTag = "agentgate-audit-v1\n"

var (
	validChainID = regexp.MustCompile(`^c-[0-9a-f]{32}$`)
	validHash    = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// ValidHash reports whether s has the form of an event hash.
func ValidHash(s string) bool { return validHash.MatchString(s) }

// newChainID returns 128 random bits, so two processes never share a chain.
func newChainID() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // never fails: crypto/rand ends the process instead
	return "c-" + hex.EncodeToString(b[:])
}

func formatHash(sum [sha256.Size]byte) string { return "sha256:" + hex.EncodeToString(sum[:]) }

// genesis is the prev_hash of the first event of a chain.
func genesis(chainID string) string { return formatHash(sha256.Sum256([]byte(genesisTag + chainID))) }

// chain is the end of a chain that is being written.
type chain struct {
	id   string
	seq  uint64 // of the last event, 0 before the first
	hash string // of the last event
}

func newChain() chain {
	id := newChainID()
	return chain{id: id, hash: genesis(id)}
}

// line returns the next line, with its line feed, and the chain after it. body
// is a non-empty JSON object. lost is how many events could not be written since
// the last one.
func (c chain) line(body []byte, lost uint64) ([]byte, chain) {
	c.seq++
	b := make([]byte, 0, len(body)+384)
	b = fmt.Appendf(b, `{"chain_id":"%s","seq":%d,`, c.id, c.seq)
	if lost > 0 {
		b = append(b, `"events_lost":`...)
		b = strconv.AppendUint(b, lost, 10)
		b = append(b, ',')
	}
	b = append(b, body[1:len(body)-1]...)
	b = append(b, `,"prev_hash":"`...)
	b = append(b, c.hash...)
	b = append(b, `"}`...)
	sum := sha256.Sum256(b)
	b = append(b[:len(b)-1], hashPrefix...)
	b = hex.AppendEncode(b, sum[:])
	b = append(b, hashEnd+"\n"...)
	c.hash = formatHash(sum)
	return b, c
}
