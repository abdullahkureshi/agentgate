// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"crypto/rand"
	"encoding/hex"
	"path/filepath"
	"time"

	"github.com/abdullahkureshi/agentgate/internal/audit"
	"github.com/abdullahkureshi/agentgate/internal/config"
)

// openAudit opens the audit file and returns its path. With audit.file.dir every
// process gets a file of its own, because only one can write to a file.
func openAudit(f *config.AuditFile, server string, o audit.Options) (*audit.Recorder, string, error) {
	path := f.Path
	if path == "" {
		var id [8]byte
		_, _ = rand.Read(id[:]) // never fails, see crypto/rand
		path = filepath.Join(f.Dir, "agentgate-"+server+"-"+time.Now().UTC().Format("20060102T150405Z")+"-"+hex.EncodeToString(id[:])+".log")
	}
	r, err := audit.OpenFile(path, o)
	return r, path, err
}
