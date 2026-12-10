# Connect the Gemini macOS app to a local GemBridge

Use this example if the Gemini macOS app offers **Local MCP** with a command field. Gemini starts the adapter over stdio. The adapter connects to GemBridge at `http://127.0.0.1:<port>/mcp`. This setup needs no public URL or tunnel.

## Install the adapter

From the root of a GemBridge checkout, use Python 3.12 to install the example under your user account. Keep the adapter and its Python environment outside the workspace you share with Gemini.

```sh
adapter="$HOME/.local/share/gembridge-gemini"
mkdir -p "$adapter"
python3.12 -m venv --copies "$adapter/venv"
"$adapter/venv/bin/python" -m pip install 'gembridge==0.9.6' 'mcp-proxy==0.13.0'
install -m 755 examples/gemini-macos/connect-gemini "$adapter/"
install -m 644 examples/gemini-macos/connect_gemini.py "$adapter/"
printf '%s\n' "$adapter/connect-gemini"
```

## Choose a workspace

For a first run, choose a folder containing only a test file. In the same terminal, replace the example path with that folder's absolute path and leave GemBridge running.

```sh
"$adapter/venv/bin/gembridge" up --workspace "/path/to/your/test-folder" --read-only --tunnel none
```

If GemBridge is already running, reuse that instance. In its local console (default `http://127.0.0.1:8787/ui`), check the workspace and select the read-only profile for this test. Workspace and permission changes there apply to every client using that instance.

The adapter reads the port and bearer from the gateway's configuration (default `~/.local-agent-gateway/gateway.env`). If you started GemBridge with a custom `--home`, add `export LAGK_HOME="/absolute/path/to/that/home"` directly after `set -eu` in your installed `connect-gemini` launcher. The desktop app may not inherit settings from your terminal.

## Connect and check the result

1. In Gemini's **Task** mode, open **Customize → Connectors**, add a custom **Local MCP** connector, and name it **GemBridge Local**.
2. Paste the absolute launcher path printed by the install step into the command field. Leave arguments empty and approve the connection in Gemini. The launcher supplies the bearer. No full disk access is needed for this test.
3. In the selected workspace, create `gembridge-check.txt` yourself and write a word of your choice in it. Open a new Gemini task, select `@GemBridge Local`, and ask it to read that file and quote its contents. Compare the reply to what you wrote.

If the wrong folder appears, ask the connector to call `workspace_spec` and check the workspace in the local console. If Gemini cannot start the connector, check that the command is an absolute path and the launcher and Python are accessible to the app. After rotating the gateway token, reconnect so the launcher reads the new value.
