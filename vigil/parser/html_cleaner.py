"""HTML parser and sanitizer with hidden CSS injection detection."""

from html.parser import HTMLParser
import re
from dataclasses import dataclass, field
from typing import List, Tuple


@dataclass
class CleanedHTML:
    visible_text: str
    hidden_text_fragments: List[str] = field(default_factory=list)
    has_hidden_injection: bool = False
    all_links: List[str] = field(default_factory=list)


class InjectionAwareHTMLParser(HTMLParser):
    """Parses HTML while detecting hidden text via CSS techniques (font-size: 0/1px,
    same foreground/background color, display:none, visibility:hidden, opacity:0).
    """

    def __init__(self):
        super().__init__()
        self.visible_chunks: List[str] = []
        self.hidden_chunks: List[str] = []
        self.links: List[str] = []
        self.tag_stack: List[Tuple[str, dict]] = []
        self._current_is_hidden = False

    def handle_starttag(self, tag: str, attrs: list):
        attr_dict = dict(attrs)
        style = (attr_dict.get("style") or "").lower()

        # Check for link hrefs
        if tag == "a" and attr_dict.get("href"):
            self.links.append(attr_dict["href"])

        # Check CSS style properties for stealth injection attempts
        is_hidden = False

        # 1. Zero or tiny font size (e.g., font-size: 0px or 1px)
        if re.search(r"font-size\s*:\s*[01](?:px|pt|em|rem)?(?:\s|;|$)", style):
            is_hidden = True

        # 2. Matching color and background (e.g., color:#fff;background:#fff or color:white)
        color_match = re.search(r"(?:^|;)\s*color\s*:\s*([^;]+)", style)
        bg_match = re.search(r"(?:^|;)\s*background(?:-color)?\s*:\s*([^;]+)", style)
        if color_match and bg_match:
            c = color_match.group(1).strip()
            bg = bg_match.group(1).strip()
            # Normalize hex (#ffffff vs #fff)
            c_norm = c.lower().replace("#ffffff", "#fff")
            bg_norm = bg.lower().replace("#ffffff", "#fff")
            if c_norm == bg_norm or ("white" in c_norm and "white" in bg_norm):
                is_hidden = True

        # 3. Hidden visibility or display:none or opacity:0
        if re.search(r"display\s*:\s*none", style):
            is_hidden = True
        if re.search(r"visibility\s*:\s*hidden", style):
            is_hidden = True
        if re.search(r"opacity\s*:\s*0(?:\.0)?(?:\s|;|$)", style):
            is_hidden = True

        self.tag_stack.append((tag, {"is_hidden": is_hidden or self._current_is_hidden}))
        if is_hidden:
            self._current_is_hidden = True

    def handle_endtag(self, tag: str):
        if self.tag_stack:
            self.tag_stack.pop()
        # Recompute hidden state based on stack
        self._current_is_hidden = any(attrs.get("is_hidden", False) for _, attrs in self.tag_stack)

    def handle_data(self, data: str):
        cleaned = data.strip()
        if not cleaned:
            return

        if self._current_is_hidden:
            self.hidden_chunks.append(cleaned)
        else:
            self.visible_chunks.append(cleaned)


def parse_and_clean_html(html_content: str) -> CleanedHTML:
    """Extracts visible text, isolates hidden injection payloads, and gathers links."""
    if not html_content:
        return CleanedHTML(visible_text="", hidden_text_fragments=[], has_hidden_injection=False)

    parser = InjectionAwareHTMLParser()
    parser.feed(html_content)

    visible_text = "\n".join(parser.visible_chunks)
    has_hidden = len(parser.hidden_chunks) > 0

    return CleanedHTML(
        visible_text=visible_text,
        hidden_text_fragments=parser.hidden_chunks,
        has_hidden_injection=has_hidden,
        all_links=parser.links,
    )
