"""Connect a local stdio client to GemBridge on this Mac."""

import os
import sys

from gateway.config import parse_env_file, resolve_env_file


def main() -> None:
    env_file = resolve_env_file()
    settings = parse_env_file(env_file)
    token = settings.get("TASK_GATEWAY_TOKEN", "").strip()
    if not token:
        sys.exit(f"No GemBridge token in {env_file}. Start GemBridge or check LAGK_HOME.")

    port = settings.get("TASK_GATEWAY_PORT", "8787").strip()
    if not port.isascii() or not port.isdecimal() or len(port) > 5 or not 1 <= int(port) <= 65535:
        sys.exit(f"Invalid TASK_GATEWAY_PORT in {env_file}.")

    # Keep the bearer off the command line and the loopback request out of HTTP proxies.
    env = dict(os.environ, API_ACCESS_TOKEN=token, NO_PROXY="127.0.0.1", no_proxy="127.0.0.1")
    args = [
        sys.executable, "-I", "-m", "mcp_proxy", "--log-level", "WARNING",
        "--transport", "streamablehttp", f"http://127.0.0.1:{port}/mcp",
    ]
    os.execve(sys.executable, args, env)


if __name__ == "__main__":
    main()
