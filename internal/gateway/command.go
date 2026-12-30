// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/abdullahkureshi/agentgate/internal/config"
	"github.com/abdullahkureshi/agentgate/internal/proxy/stdio"
)

// passedOn are the variables that an MCP server gets from the environment of the
// gateway. Keep in sync with docs/configuration.md.
var passedOn = map[bool][]string{
	false: {"HOME", "LOGNAME", "USER", "PATH", "TMPDIR", "TZ", "LANG", "LC_ALL", "LC_CTYPE"},
	true: {
		"APPDATA", "HOMEDRIVE", "HOMEPATH", "LOCALAPPDATA", "PATH", "PATHEXT", "PROCESSOR_ARCHITECTURE", "SYSTEMDRIVE",
		"SYSTEMROOT", "TEMP", "TMP", "USERNAME", "USERPROFILE", "WINDIR",
	},
}[runtime.GOOS == "windows"]

// child is an MCP server that can be started.
type child struct {
	command   stdio.Command
	variables []string // names in command.Env, for the log
	secrets   []string // values that must not be in the log
}

// newChild finds the program of upstream i and builds its environment. The client
// chooses the current directory of the gateway, so nothing is taken from there.
// Every problem names its field and holds no value.
func newChild(cfg *config.Config, i int, configDir string, environ []string, key string) (*child, []config.FieldError) {
	u := cfg.Upstreams[i]
	var problems []config.FieldError
	refuse := func(name, reason string) {
		problems = append(problems, config.FieldError{Path: field(i, name), Reason: reason})
	}

	path, reason := findProgram(u.Command[0])
	if reason != "" {
		refuse("command[0]", reason)
	}
	dir := u.Cwd
	if dir == "" {
		dir = configDir
	}
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() || !filepath.IsAbs(dir) {
		refuse("cwd", "is not an existing directory with an absolute path")
	}
	for n, arg := range u.Command {
		if strings.Contains(arg, key) {
			refuse(fmt.Sprintf("command[%d]", n), "holds the agent key, which the MCP server must not get")
		}
	}

	c := &child{command: stdio.Command{Path: path, Args: u.Command[1:], Dir: dir}, secrets: []string{key}}
	for _, e := range environ {
		name, value, _ := strings.Cut(e, "=")
		if !slices.ContainsFunc(passedOn, func(p string) bool { return sameVariable(p, name) }) {
			continue
		}
		if slices.ContainsFunc(slices.Collect(maps.Keys(u.Env)), func(own string) bool { return sameVariable(own, name) }) {
			continue // the configuration wins
		}
		if strings.Contains(value, key) {
			refuse("env", "the variable "+name+" of the gateway holds the agent key, which the MCP server must not get")
		}
		c.command.Env, c.variables = append(c.command.Env, e), append(c.variables, name)
	}
	for _, name := range slices.Sorted(maps.Keys(u.Env)) {
		value := u.Env[name].Value()
		if strings.Contains(value, key) {
			refuse("env."+name, "holds the agent key, which the MCP server must not get")
		}
		c.command.Env, c.variables = append(c.command.Env, name+"="+value), append(c.variables, name)
		c.secrets = append(c.secrets, value)
	}
	return c, problems
}

// findProgram returns the absolute path of a program, or the reason why it cannot
// be used.
func findProgram(name string) (path, reason string) {
	if !filepath.IsAbs(name) && (filepath.Base(name) != name || filepath.VolumeName(name) != "") {
		return "", "must be an absolute path or the name of a program in PATH, because the client chooses the current directory"
	}
	path, err := exec.LookPath(name)
	switch {
	case errors.Is(err, exec.ErrDot):
		return "", "was found through the current directory, which the client chooses; use an absolute path"
	case err != nil:
		return "", "no such program, or it cannot be run"
	case !filepath.IsAbs(path):
		return "", "was found through a relative entry of PATH; use an absolute path"
	case stdio.IsBatchFile(path):
		return "", "is a batch file, which Windows runs in a shell; use the program itself, for example node with the path of the script (docs/clients/claude-code.md, \"Windows\")"
	}
	return path, ""
}
