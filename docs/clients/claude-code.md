# Claude Code

Claude Code starts `agentgate stdio` in place of an MCP server, and AgentGate starts the real server. Every call between them goes through the gateway: it checks the key of the agent and the [access rules](../agents-and-access.md), looks for [prompt injection](../detection.md) in arguments, results, tool definitions and server instructions, and writes an [audit event](../audit.md).

> **What is not checked yet.** This version has no detectors for secrets and personal data and no ML classifier. A token in a result reaches the agent, and a token in an argument reaches the MCP server. A configuration that has such a detector switched on does not start, unless the detector is marked as optional. The prompt injection rules find known phrasing and [miss paraphrases](../detection.md#what-is-not-detected).

Only MCP servers on stdio work today, not servers with a URL.

## Set up

1. Make a key for the agent. The command prints the key and its hash:

   ```bash
   agentgate key generate
   ```

2. Copy [`examples/stdio.yaml`](../../examples/stdio.yaml) to a place outside your repositories, for example `/home/you/.config/agentgate/gateway.yaml`, because an agent that can write to it can change the rules. On Unix, `chmod 600` keeps other users out. The gateway does not start with a file that everyone can write to, because it names the program to run. Put in:
   - the hash of the key,
   - the command of your MCP server. The program is a name in `PATH` or an absolute path,
   - the tools that the agent may call,
   - a directory for the audit files. It must exist and be an absolute path.

3. Check the file:

   ```bash
   agentgate config validate /home/you/.config/agentgate/gateway.yaml
   ```

   "Valid" does not mean that this version has everything the file asks for. That is checked when the gateway starts.

4. Set the variable `AGENTGATE_KEY` to the key in the environment in which you start Claude Code.

5. Add the gateway to `.mcp.json` in the root of your project:

   ```json
   {
     "mcpServers": {
       "filesystem": {
         "command": "agentgate",
         "args": ["stdio", "--config", "/home/you/.config/agentgate/gateway.yaml", "--server", "filesystem"],
         "env": { "AGENTGATE_KEY": "${AGENTGATE_KEY}" }
       }
     }
   }
   ```

   Claude Code replaces `${AGENTGATE_KEY}` by the value of the variable. Never write the key itself in this file: it is usually in version control. If `agentgate` is not in `PATH`, use its full path.

6. **Remove the direct entry of the same MCP server** from every Claude Code configuration. Otherwise the agent can go around the gateway.

7. Start Claude Code in the project and approve the server. `/mcp` shows the connection and its tools. Tools that the agent may not call are not in the list.

One gateway runs one MCP server. For three servers, add three entries with different values for `--server`. They can share one `gateway.yaml`.

### The key in a file

Without a variable, use `--key-file <path>` and leave out `env`. The file holds only the key. On Unix it must have the mode `0600`. On Windows, AgentGate cannot check who may read the file, so keep it in your own profile directory (`%USERPROFILE%`).

## Windows

`npx`, `uvx` and similar commands are often batch files there. Windows runs batch files in a shell, which gives some characters in arguments another meaning, so AgentGate does not start them:

```text
upstreams[0].command[0]: is a batch file, which Windows runs in a shell; ...
```

Start `node` itself. Both of these ways were tried with Node.js 24 and `@modelcontextprotocol/server-filesystem` 2.6.0:

- **The installed script.** This is the better way: it starts faster, and the version changes only when you change it. Install the package in a directory of its own with `npm install @modelcontextprotocol/server-filesystem`, then:

  ```yaml
  command:
    - 'C:\Program Files\nodejs\node.exe'
    - 'C:\mcp\node_modules\@modelcontextprotocol\server-filesystem\dist\index.js'
    - 'C:\Users\you\work'
  ```

- **`npx` without its batch file.** It downloads the package when it is missing. Name the version, or you run whatever is newest:

  ```yaml
  command:
    - 'C:\Program Files\nodejs\node.exe'
    - 'C:\Program Files\nodejs\node_modules\npm\bin\npx-cli.js'
    - '-y'
    - '@modelcontextprotocol/server-filesystem@2.6.0'
    - 'C:\Users\you\work'
  ```

Write paths in single quotes, because `\` starts an escape in double quotes.

## When it does not work

Run the command from `.mcp.json` in a terminal, with `AGENTGATE_KEY` set. The reason is on standard error. End it with Ctrl+C.

| Message | What to do |
| --- | --- |
| `no agent key` | Set `AGENTGATE_KEY`, or use `--key-file` |
| `holds a reference like ${NAME} instead of a key` | The variable is not set where Claude Code runs |
| `this version has no secrets detector` | Set `enabled: false`, and know that nothing is checked for secrets |
| `standard output carries MCP messages` | Set `audit.sinks: [file]` and `audit.file.dir` |
| `no such program, or it cannot be run` | Use the absolute path of the MCP server. Its `PATH` is that of Claude Code |
| `in use by another process` | Two gateways write to one `audit.file.path`. Use `audit.file.dir` |
| Every call is refused with `identity.unauthenticated` | The hash in `gateway.yaml` does not belong to this key |
| A call is refused with `tools.unlisted` | No access rule allows this tool |
| A call is refused with a rule that starts with `inj-` | Its content looks like prompt injection. If it is harmless, see [known false positives](../detection.md#known-false-positives); `mode: shadow` or `action: allow` only records |
| No tools, and the error names the tool definitions and a rule `inj-...` | A definition of the MCP server looks like an attack. Check the server before you change a setting |
| A call is refused with `detect.too_large` | The content is over a limit of the scanner, for example arguments or a result over 1 MiB |
| A call is refused with `detect.timeout` | The scan took longer than `detectors.injection.timeout_ms` |
| A call is refused with `gateway.too_many_calls` | More than `limits.max_concurrent_calls` run at once |

Exit codes: 0 when the client or a signal ended the gateway, 2 when the command line, the key or the configuration has to be changed, 1 for everything else.

Good to know:

- **The gateway ends when the MCP server ends**, or when the server takes no more messages, with exit code 1. It never starts the server again. Reconnect with `/mcp`.
- **The MCP server does not get your whole environment.** It gets a [short list of variables](../configuration.md#upstreams) and what `upstreams[].env` names. The key of the agent is never passed on.
- **It runs in the directory of `gateway.yaml`**, not in your project. Set `upstreams[].cwd` to change that.
- **Audit files stay.** Each start makes a new file in `audit.file.dir`, and the gateway never deletes one.
- **Calls end after `request_timeout_seconds`**, 60 by default, also when the server reports progress.
- **Closing the input ends the calls.** A script that writes requests into `agentgate stdio` has to keep the input open until it has read the answers. When the input ends, running calls have 100 ms and then get `request cancelled`.

## What this does not protect

The MCP server, Claude Code and the gateway run as the same user. The gateway controls the MCP messages between them, not the operating system. A malicious MCP server can read files of that user, such as `gateway.yaml`, the audit files or a key file, and on Linux the environment of Claude Code. It can also change them. An agent that can run commands can start an MCP server without the gateway. Run a server that you do not trust as another user or in a container.

If the gateway is killed by force, Windows ends the MCP server with everything it started. Linux ends only the MCP server itself. On macOS nothing is ended by force; a server notices that its input was closed.

## Protocol versions

AgentGate speaks MCP 2025-06-18, 2025-11-25 and 2026-07-28 and does not translate between the older two and the new one ([ADR-005](../adr/ADR-005-mcp-protocol-eras.md)). The tests cover a client that tries the new version first and falls back, as Claude Code does since v2.1.323 according to [its documentation](https://code.claude.com/docs/en/mcp).

> **Not verified yet:** a session with Claude Code itself. The steps above follow its documentation and were tried with a test client.

To check it, follow the steps above and then:

1. Look at `/mcp`: the server is connected and lists only the allowed tools.
2. Ask for something that needs an allowed tool, and for something that needs another one. The second fails with `blocked:`.
3. Close Claude Code. No process of `agentgate` or of the MCP server is left.
4. Run `agentgate audit verify` on the new file in `audit.file.dir`. The events in it show the methods in their order: `server/discover` first means that Claude Code tried the new version, `initialize` that it uses an older one.
