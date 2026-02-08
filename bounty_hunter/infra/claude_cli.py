"""
Claude Code CLI Utility — BYOK Support

Shared utility for calling LLMs. Supports multiple backends:
- Ollama (local, default): deepseek-r1:7b — reasoning model, free, private
- Claude CLI (fallback): uses Pro subscription — no per-token cost

Usage:
    from bounty_hunter.infra.claude_cli import call_claude_cli, is_claude_cli_available

    if is_claude_cli_available():
        response = await call_claude_cli(system_prompt, user_prompt)

    # Or specify provider explicitly:
    response = await call_claude_cli(prompt, provider="ollama")
"""

from __future__ import annotations

import asyncio
import logging
import os
import shutil
from typing import Optional

logger = logging.getLogger(__name__)

# Default timeout for CLI calls (5 minutes)
DEFAULT_TIMEOUT = 300

# Global provider override (set by CLI --llm flag)
_global_provider: Optional[str] = None
_global_model: Optional[str] = None


def set_llm_provider(provider: Optional[str], model: Optional[str] = None) -> None:
    """
    Set the global LLM provider for all calls.

    Called by CLI --llm flag to override auto-detection.
    """
    global _global_provider, _global_model
    _global_provider = provider
    _global_model = model
    if provider:
        logger.info("LLM provider set to: %s (model: %s)", provider, model or "default")


def get_llm_provider_name() -> Optional[str]:
    """Get the currently configured provider name."""
    return _global_provider


def is_claude_cli_available() -> bool:
    """
    Check if any LLM provider is available.

    Checks in order:
    1. Ollama (if running locally)
    2. Claude CLI (if installed)

    Returns True if any provider is available.
    """
    try:
        from bounty_hunter.infra.llm_provider import get_available_providers
        return len(get_available_providers()) > 0
    except ImportError:
        # Fallback to old behavior if llm_provider not available
        return shutil.which("claude") is not None


def is_ollama_available() -> bool:
    """Check if Ollama is available and running."""
    try:
        from bounty_hunter.infra.llm_provider import OllamaProvider
        return OllamaProvider().is_available()
    except Exception:
        return False


async def call_claude_cli(
    prompt: str,
    system_prompt: Optional[str] = None,
    timeout: int = DEFAULT_TIMEOUT,
    max_retries: int = 3,
    retry_delay: float = 2.0,
    provider: Optional[str] = None,
    model: Optional[str] = None,
) -> str:
    """
    Call LLM via the configured provider.

    Args:
        prompt: The user prompt to send
        system_prompt: Optional system prompt
        timeout: Timeout in seconds (default 5 minutes)
        max_retries: Number of retries on failure (default 3)
        retry_delay: Initial delay between retries in seconds (exponential backoff)
        provider: LLM provider ("ollama", "claude"). Default: auto-detect
        model: Model name (provider-specific). Default: provider's default

    Returns:
        Response text from LLM, or empty string on failure

    Provider detection order:
        1. Explicit `provider` parameter
        2. Global provider (set by CLI --llm flag)
        3. Auto-detect: Ollama → Claude CLI
    """
    # Determine provider
    use_provider = provider or _global_provider
    use_model = model or _global_model

    try:
        from bounty_hunter.infra.llm_provider import get_llm_provider, LLMProvider
    except ImportError:
        # Fallback to legacy Claude CLI behavior
        return await _legacy_claude_cli(prompt, system_prompt, timeout, max_retries, retry_delay)

    last_error = ""

    for attempt in range(max_retries):
        try:
            # Get provider instance
            try:
                llm = get_llm_provider(use_provider, use_model)
            except RuntimeError as e:
                logger.warning("No LLM provider available: %s", e)
                return ""

            # Log which provider was selected (important for debugging)
            if attempt == 0:
                logger.info("Using LLM: %s (%s)", llm.name, llm.model)

            # Call the provider
            result = await asyncio.wait_for(
                llm.complete(
                    prompt=prompt,
                    system_prompt=system_prompt,
                    max_tokens=4096,
                ),
                timeout=timeout,
            )

            if result.content.strip():
                return result.content

            # Empty response - retry
            if attempt < max_retries - 1:
                logger.warning("Empty response on attempt %d, retrying...", attempt + 1)
                delay = retry_delay * (2 ** attempt)
                await asyncio.sleep(delay)
                continue

            return result.content

        except asyncio.TimeoutError:
            last_error = f"timed out after {timeout}s"
            logger.warning("LLM attempt %d/%d: %s", attempt + 1, max_retries, last_error)
            if attempt < max_retries - 1:
                delay = retry_delay * (2 ** attempt)
                await asyncio.sleep(delay)
                continue

        except Exception as e:
            last_error = str(e)
            logger.warning("LLM attempt %d/%d exception: %s", attempt + 1, max_retries, e)
            if attempt < max_retries - 1:
                delay = retry_delay * (2 ** attempt)
                await asyncio.sleep(delay)
                continue

    logger.error("LLM call failed after %d attempts: %s", max_retries, last_error)
    return ""


async def _legacy_claude_cli(
    prompt: str,
    system_prompt: Optional[str] = None,
    timeout: int = DEFAULT_TIMEOUT,
    max_retries: int = 3,
    retry_delay: float = 2.0,
) -> str:
    """
    Legacy Claude CLI implementation (fallback if llm_provider not available).
    """
    if not shutil.which("claude"):
        logger.warning("Claude CLI not found - install Claude Code")
        return ""

    # Build combined prompt (CLI doesn't have separate system prompt)
    if system_prompt:
        full_prompt = f"{system_prompt}\n\n{prompt}"
    else:
        full_prompt = prompt

    import tempfile

    last_error = ""

    for attempt in range(max_retries):
        try:
            # For large prompts, write to a temp file to avoid command line limits
            with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
                f.write(full_prompt)
                prompt_file = f.name

            try:
                # Read prompt from file using shell redirection
                proc = await asyncio.create_subprocess_shell(
                    f'claude --print --dangerously-skip-permissions < "{prompt_file}"',
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )

                stdout, stderr = await asyncio.wait_for(
                    proc.communicate(),
                    timeout=timeout
                )
                response_text = stdout.decode() if stdout else ""
                stderr_text = stderr.decode() if stderr else ""

                # Check for success
                if proc.returncode == 0 and response_text.strip():
                    return response_text

                # Check for retriable errors
                if proc.returncode != 0:
                    last_error = stderr_text or "unknown error"
                    logger.warning(f"Claude CLI attempt {attempt + 1}/{max_retries} failed: {last_error}")

                    # Don't retry on certain errors
                    if "permission" in last_error.lower() or "not found" in last_error.lower():
                        return response_text

                    # Retry with exponential backoff
                    if attempt < max_retries - 1:
                        delay = retry_delay * (2 ** attempt)
                        logger.info(f"Retrying in {delay:.1f}s...")
                        await asyncio.sleep(delay)
                        continue

                # Empty response - might be truncated, retry
                if not response_text.strip() and attempt < max_retries - 1:
                    logger.warning(f"Empty response on attempt {attempt + 1}, retrying...")
                    delay = retry_delay * (2 ** attempt)
                    await asyncio.sleep(delay)
                    continue

                return response_text

            finally:
                # Clean up temp file
                try:
                    os.unlink(prompt_file)
                except OSError:
                    pass

        except asyncio.TimeoutError:
            last_error = f"timed out after {timeout}s"
            logger.warning(f"Claude CLI attempt {attempt + 1}/{max_retries}: {last_error}")
            if attempt < max_retries - 1:
                delay = retry_delay * (2 ** attempt)
                await asyncio.sleep(delay)
                continue
        except Exception as e:
            last_error = str(e)
            logger.error(f"Claude CLI attempt {attempt + 1}/{max_retries} exception: {e}")
            if attempt < max_retries - 1:
                delay = retry_delay * (2 ** attempt)
                await asyncio.sleep(delay)
                continue

    logger.error(f"Claude CLI failed after {max_retries} attempts: {last_error}")
    return ""


async def call_claude_cli_json(
    prompt: str,
    system_prompt: Optional[str] = None,
    timeout: int = DEFAULT_TIMEOUT,
    provider: Optional[str] = None,
    model: Optional[str] = None,
) -> Optional[dict | list]:
    """
    Call LLM and parse response as JSON.

    Args:
        prompt: The user prompt
        system_prompt: Optional system prompt
        timeout: Timeout in seconds
        provider: LLM provider (optional)
        model: Model name (optional)

    Returns:
        Parsed JSON (dict or list), or None on failure
    """
    import json
    import re

    response = await call_claude_cli(prompt, system_prompt, timeout, provider=provider, model=model)
    if not response:
        return None

    response = response.strip()

    # Try direct parse
    if response.startswith("{") or response.startswith("["):
        try:
            return json.loads(response)
        except json.JSONDecodeError:
            pass

    # Try to find JSON in response (handles markdown code blocks etc)
    # Look for JSON object
    obj_match = re.search(r"\{[\s\S]*\}", response)
    if obj_match:
        try:
            return json.loads(obj_match.group())
        except json.JSONDecodeError:
            pass

    # Look for JSON array
    arr_match = re.search(r"\[[\s\S]*\]", response)
    if arr_match:
        try:
            return json.loads(arr_match.group())
        except json.JSONDecodeError:
            pass

    logger.warning("Could not parse JSON from LLM response")
    return None


# Alias for backward compatibility
run_claude_cli = call_claude_cli
