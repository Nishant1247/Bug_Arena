"""Markdown formatting and escaping primitives."""

from __future__ import annotations

import re


def escape_md_cell(value: object) -> str:
    """Normalize line breaks and escape Markdown table delimiters inside cells."""
    flattened = " ".join(str(value).replace("\r\n", "\n").replace("\r", "\n").splitlines())
    return flattened.replace("|", r"\|")


def fenced_markdown_block(content: str, lang: str = "") -> str:
    """Wrap content in a Markdown code fence longer than any internal backtick run."""
    longest = max((len(m.group(0)) for m in re.finditer(r"`+", content)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}{lang}\n{content.strip()}\n{fence}"
