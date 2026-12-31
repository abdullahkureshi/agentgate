// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"github.com/abdullahkureshi/agentgate/internal/config"
)

const maxKeyFile = 4 << 10

// SetupError is a start that cannot work before the user changes the command line,
// the key or the configuration.
type SetupError struct{ reason string }

func (e *SetupError) Error() string { return e.reason }

func setupErrorf(format string, args ...any) error {
	return &SetupError{reason: fmt.Sprintf(format, args...)}
}

// readKey returns the key of the agent from the environment or from a file. The
// key is used exactly as it is, except that one line end is removed from a file. No
// error holds any part of it.
func readKey(environ []string, file string) (string, error) {
	var key string
	for _, e := range environ {
		if name, value, _ := strings.Cut(e, "="); sameVariable(name, config.AgentKeyVariable) {
			key = value
		}
	}
	source := config.AgentKeyVariable
	switch {
	case key != "" && file != "":
		return "", setupErrorf("the agent key is given twice: use %s or --key-file, not both", config.AgentKeyVariable)
	case key == "" && file == "":
		return "", setupErrorf("no agent key: set %s to the key of this agent, or use --key-file", config.AgentKeyVariable)
	case file != "":
		source = file
		var err error
		if key, err = readKeyFile(file); err != nil {
			return "", err
		}
	}
	if strings.HasPrefix(key, "${") {
		return "", setupErrorf("%s holds a reference like ${NAME} instead of a key: the client did not replace it, probably because the variable is not set where the client runs", source)
	}
	return key, nil
}

func readKeyFile(path string) (string, error) {
	f, err := os.Open(path) // #nosec G304 -- the user chooses the file.
	if err != nil {
		return "", fmt.Errorf("agent key: %w", err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("agent key: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return "", setupErrorf("agent key: %s is not a regular file", path)
	}
	// The mode says nothing on Windows.
	if mode := fi.Mode().Perm(); runtime.GOOS != "windows" && mode&0o077 != 0 {
		return "", setupErrorf("agent key: the group or others have access to %s (mode %04o); use mode 0600", path, mode)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxKeyFile+1))
	if err != nil {
		return "", errors.New("agent key: the file cannot be read")
	}
	if len(b) > maxKeyFile {
		return "", setupErrorf("agent key: %s has more than %d bytes", path, maxKeyFile)
	}
	key, ended := strings.CutSuffix(string(b), "\n")
	if ended {
		key = strings.TrimSuffix(key, "\r")
	}
	if key == "" {
		return "", setupErrorf("agent key: %s is empty", path)
	}
	return key, nil
}

// sameVariable compares names of environment variables as the system does.
func sameVariable(a, b string) bool {
	return a == b || runtime.GOOS == "windows" && strings.EqualFold(a, b)
}
