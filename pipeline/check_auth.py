"""Step 1: prove the Claude Agent SDK can authenticate (via Claude Code login or API key).

    python pipeline/check_auth.py

Prints the model's reply on success. Everything else in the project depends on this working.
"""
import asyncio
import os
import sys

from claude_agent_sdk import query, ClaudeAgentOptions, AssistantMessage, TextBlock, ResultMessage


async def main() -> int:
    got_text = False
    async for message in query(
        prompt="Reply with exactly: OK",
        options=ClaudeAgentOptions(max_turns=1, model=os.environ.get("AGENT_MODEL") or None),
    ):
        if isinstance(message, AssistantMessage):
            for block in message.content:
                if isinstance(block, TextBlock):
                    print(f"model: {block.text.strip()}")
                    got_text = True
        elif isinstance(message, ResultMessage) and message.is_error:
            print(f"auth/run failed: {message.subtype}", file=sys.stderr)
            return 1
    if not got_text:
        print("No text came back — check your Claude login / ANTHROPIC_API_KEY.", file=sys.stderr)
        return 1
    print("Auth OK.")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
