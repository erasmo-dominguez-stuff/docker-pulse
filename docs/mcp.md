# MCP Server

DockerPulse exposes its three core operations as [Model Context Protocol](https://modelcontextprotocol.io/) tools. Any MCP-capable client — Claude Desktop, Cursor, Copilot, a custom agent — can call them without a terminal.

---

## Available tools

| Tool | Description |
|---|---|
| `scan_image(image)` | Runs Trivy against `image` and returns a `ScanResult` dict |
| `heal_image(image, severity?, fix_only?, output_format?)` | Scans + generates an AI remediation plan |
| `get_image_history(image)` | Returns `docker history --no-trunc` output |

### `scan_image`

```json
{
  "name": "scan_image",
  "arguments": {
    "image": "python:3.8-slim"
  }
}
```

Returns a dict matching `ScanResult`: `target`, `scanner`, `vulnerabilities` (list), `digest` (or null).

### `heal_image`

```json
{
  "name": "heal_image",
  "arguments": {
    "image": "python:3.8-slim",
    "severity": "critical,high",
    "fix_only": true,
    "output_format": "dockerfile"
  }
}
```

`output_format` accepts: `plan` (default), `dockerfile`, `commands`.

### `get_image_history`

```json
{
  "name": "get_image_history",
  "arguments": {
    "image": "python:3.8-slim"
  }
}
```

Returns the raw `docker history` string — useful for layer analysis prompts.

---

## Transport modes

### `stdio` — Claude Desktop (native install)

The default transport. The MCP client starts DockerPulse as a subprocess and communicates over stdin/stdout using JSON-RPC. **stdout is the protocol channel** — no non-JSON bytes may arrive before `mcp.run()`.

```bash
dockerpulse serve              # stdio transport (default)
dockerpulse serve --transport stdio
```

Claude Desktop config (`~/Library/Application Support/Claude/claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "dockerpulse": {
      "command": "dockerpulse",
      "args": ["serve"]
    }
  }
}
```

If `dockerpulse` is not in your PATH, use the full path:

```json
{
  "mcpServers": {
    "dockerpulse": {
      "command": "/usr/local/bin/dockerpulse",
      "args": ["serve"]
    }
  }
}
```

### `sse` — HTTP Server-Sent Events

Exposes the tools as an HTTP endpoint. Used by the Docker Compose stack and any client that prefers HTTP over subprocess.

```bash
dockerpulse serve --transport sse --port 8000
```

Claude Desktop config for SSE (with `make stack-up` running):

```json
{
  "mcpServers": {
    "dockerpulse": {
      "url": "http://localhost:8000/sse"
    }
  }
}
```

---

## Docker Compose stack

`make stack-up` starts Ollama + DockerPulse with the SSE endpoint pre-configured:

```bash
make stack-up
# MCP server ready at http://localhost:8000/sse
```

The `DOCKERPULSE_PORT` env var controls the port (default `8000`). Override in `.env`:

```bash
DOCKERPULSE_PORT=9000 make stack-up
```

---

## Using with Claude Desktop

Once configured, you can ask Claude naturally:

- _"Scan nginx:latest for vulnerabilities"_
- _"Generate a hardened Dockerfile for python:3.8-slim, focusing on critical issues only"_
- _"What layers does redis:7 have?"_
- _"Find all CVEs in my docker image with a known fix and give me shell commands to apply them"_

Claude calls `scan_image` and `heal_image` transparently, streams the remediation back into the conversation, and lets you follow up.

---

## Technical note — stdio stdout purity

In stdio mode, `stdout` is a raw JSON-RPC channel. Any non-JSON byte (a startup banner, a Rich progress spinner, a Python warning) arriving before `mcp.run()` will break the MCP handshake. DockerPulse routes all startup messages to `stderr`:

```python
Console(stderr=True).print("[dim]DockerPulse MCP server (stdio) ready[/]")
mcp.run(transport="stdio")   # takes over stdout from here
```

If you add new startup logic in the `serve` command, keep it on `stderr`.
