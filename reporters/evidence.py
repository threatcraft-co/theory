"""Show the source text behind AI statements, next to the statements."""

from __future__ import annotations

import html
import re

_MARKDOWN = re.compile(r"([\\`*_\[\]<>|#!])")


def markdown(text: str) -> str:
    """Text from a feed or a model, unable to add links, images or HTML."""
    return _MARKDOWN.sub(r"\\\1", " ".join(str(text).split()))


def removed_note(count: int) -> str:
    if not count:
        return ""
    return ("1 AI statement was removed because the source did not back it up."
            if count == 1 else
            f"{count} AI statements were removed because the source did not back them up.")


def evidence_markdown(claims: list[dict], dropped: int = 0) -> list[str]:
    """Lines listing the quotes behind each statement, in the same order."""
    if not claims:
        return []
    lines = ["Source text behind each statement, in order:", ""]
    for number, claim in enumerate(claims, start=1):
        quotes = " … ".join(f"“{markdown(q)}”" for q in claim.get("quotes", []))
        lines.append(f"{number}. {quotes}")
    lines.append("")
    if note := removed_note(dropped):
        lines += [note, ""]
    return lines


def evidence_html(claims: list[dict], dropped: int = 0) -> str:
    if not claims:
        return ""
    rows = "".join(
        f"<li>{html.escape(claim.get('text', ''))}"
        + "".join(f"<blockquote>{html.escape(q)}</blockquote>" for q in claim.get("quotes", []))
        + "</li>"
        for claim in claims
    )
    note = removed_note(dropped)
    return (
        '<details class="evidence"><summary>Source text for each statement</summary>'
        f"<ol>{rows}</ol>{f'<p>{note}</p>' if note else ''}</details>"
    )


def exec_markdown(checked, suggestions: list[str]) -> str:
    """The executive summary: facts, then advice, then the proof."""
    parts = [markdown(checked.text), ""]
    if suggestions:
        parts += ["Suggested by AI, not taken from a source:", ""]
        parts += [f"- {markdown(s)}" for s in suggestions]
        parts.append("")
    parts += evidence_markdown(checked.claims, len(checked.dropped))
    return "\n".join(parts).rstrip()
