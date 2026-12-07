"""The maintained CodeQualityBench site header composition.

The homepage consumes the generated relative-asset form of this component. Offline
report pages consume the same markup and CSS with the exact local font bytes embedded
so a saved report remains standalone.
"""

from __future__ import annotations

import base64
import html
from importlib.resources import files
from urllib.parse import urlsplit

HEADER_MARK_SVG = files(__package__).joinpath("header_mark.svg").read_text().strip()

_MISSING = object()
_FONT_FILES = {
    "FFBHeaderSans": "source-sans-3-variable.woff2",
    "FFBHeaderCode": "source-code-pro-variable.woff2",
}
_FONT_ASSET_ROOT = files(__package__).joinpath("assets", "fonts")


def _escape(value: object) -> str:
    return html.escape(str(value), quote=True)


def safe_header_link(value: object) -> str:
    """Validate a navigation link without allowing local path traversal."""

    if not isinstance(value, str) or not value.strip():
        raise ValueError("unsafe header link: link must be a nonblank string")
    link = value.strip()
    if any(ord(char) < 0x20 for char in link) or "\\" in link:
        raise ValueError("unsafe header link: control character or backslash")
    parsed = urlsplit(link)
    if parsed.scheme:
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError("unsafe header link: only http and https URLs are allowed")
        if parsed.username or parsed.password:
            raise ValueError("unsafe header link: credentials in URL are not allowed")
        return link
    if link.startswith(("/", "//")):
        raise ValueError("unsafe header link: absolute paths are not allowed")
    if parsed.path and any(part in {"", ".", ".."} for part in parsed.path.split("/")):
        raise ValueError("unsafe header link: path traversal is not allowed")
    return link


def _font_faces(*, standalone: bool) -> str:
    lines = [
        "/* Source font files are distributed under OFL-1.1.txt and PROVENANCE.txt. */"
    ]
    for family, filename in _FONT_FILES.items():
        if standalone:
            encoded = base64.b64encode(
                _FONT_ASSET_ROOT.joinpath(filename).read_bytes()
            ).decode("ascii")
            source = f"url(data:font/woff2;base64,{encoded}) format('woff2')"
        else:
            source = f"url('../docs/assets/fonts/{filename}') format('woff2')"
        lines.extend(
            (
                "@font-face {",
                f"  font-family: {family};",
                f"  src: {source};",
                "  font-display: swap;",
                "}",
            )
        )
    return "\n".join(lines)


def _build_header_css(*, standalone: bool) -> str:
    return f"""{_font_faces(standalone=standalone)}

/* Homepage Field Notes geometry. Keep this component's font aliases scoped to the header. */
.site-header {{
  --site-header-bg: #101713;
  --site-header-ink: #e7e8dc;
  --site-header-muted: #a5b0a3;
  --site-header-line: #334236;
  --site-header-accent: #bdd49a;
  position: sticky;
  top: 0;
  z-index: 20;
  background: var(--site-header-bg);
  color: var(--site-header-ink);
  font-family: FFBHeaderSans, 'Trebuchet MS', sans-serif;
  font-size: 17px;
  line-height: 1.5;
}}
.site-header-wrap {{
  max-width: 1600px;
  margin: 0 auto;
  padding: 0 clamp(20px, 4vw, 64px);
}}
.site-header .site-nav {{
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 24px;
  min-height: 80px;
  border-bottom: 1px solid var(--site-header-line);
  line-height: 1.5;
}}
.site-header .brand {{
  display: flex;
  align-items: center;
  gap: 10px;
  color: var(--site-header-ink);
  font-family: FFBHeaderSans, 'Trebuchet MS', sans-serif;
  font-size: 22px;
  font-weight: 650;
  line-height: 1.5;
  letter-spacing: -.03em;
  text-decoration: none;
}}
.site-header .mark {{
  display: inline-grid;
  place-items: center;
  width: 32px;
  height: 32px;
  background: var(--site-header-accent);
  color: var(--site-header-bg);
  border-radius: 7px;
  font-family: FFBHeaderCode, Consolas, monospace;
  font-size: 19px;
  font-weight: 650;
}}
.site-header .mark svg {{ width: 100%; height: 100%; }}
.site-header .nav-links {{
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: normal;
  gap: 25px;
  font-family: FFBHeaderSans, 'Trebuchet MS', sans-serif;
  font-size: 17px;
  font-weight: 600;
  line-height: 1.5;
}}
.site-header .nav-links a {{
  min-height: auto;
  display: block;
  align-items: normal;
  padding: 12px 0;
  color: var(--site-header-ink);
  font-family: FFBHeaderSans, 'Trebuchet MS', sans-serif;
  line-height: 1.5;
  text-decoration: none;
}}
.site-header .nav-links a:hover {{
  color: var(--site-header-accent);
  text-decoration: underline;
  text-underline-offset: 5px;
}}
.site-header .nav-links a[aria-current="page"] {{
  color: var(--site-header-accent);
  font-weight: 700;
  text-decoration: underline;
  text-underline-offset: 5px;
}}
.site-header .nav-links a[hidden] {{ display: none !important; }}
.site-header .nav-tag {{
  display: inline-flex;
  align-items: center;
  gap: 7px;
  padding: 5px 10px;
  border: 1px solid var(--site-header-line);
  border-radius: 30px;
  color: var(--site-header-ink);
  font-family: FFBHeaderCode, Consolas, monospace;
  font-size: 13px;
  font-weight: 400;
  line-height: 1.5;
  white-space: nowrap;
}}
.site-header .dot {{
  display: inline-block;
  width: 6px;
  height: 6px;
  border-radius: 100%;
  background: var(--site-header-accent);
}}
.site-header .notice {{
  display: flex;
  justify-content: space-between;
  gap: 12px;
  padding: 10px 0;
  border-bottom: 1px solid var(--site-header-line);
  color: var(--site-header-muted);
  font-family: FFBHeaderSans, 'Trebuchet MS', sans-serif;
  font-size: 14px;
  line-height: 1.5;
}}
@media (max-width: 800px) {{
  .site-header .nav-tag {{ display: none; }}
  .site-header .notice > span:last-child {{ display: none; }}
}}
@media (max-width: 1050px) {{
  .site-header .nav-links {{ gap: 18px; }}
}}
@media (max-width: 480px) {{
  .site-header-wrap {{ padding-right: 16px; padding-left: 16px; }}
  .site-header .site-nav {{ min-height: 74px; gap: 10px; }}
  .site-header .brand {{ gap: 6px; font-size: 16px; }}
  .site-header .mark {{ width: 27px; height: 27px; font-size: 16px; }}
  .site-header .nav-links {{ gap: 14px; font-size: 16px; }}
  .site-header .nav-links a {{ min-height: 44px; display: inline-flex; align-items: center; }}
  .site-header .notice {{ font-size: 14px; line-height: 1.5; }}
}}
"""


STANDALONE_HEADER_CSS = _build_header_css(standalone=True)
HOMEPAGE_HEADER_CSS = _build_header_css(standalone=False)


def _header_fragment(href: str, fragment: str) -> str:
    return urlsplit(href)._replace(fragment=fragment).geturl()


def render_site_header(
    *,
    home_href: object = _MISSING,
    leaderboard_href: object = _MISSING,
    tasks_href: object = _MISSING,
    ledger_href: object = _MISSING,
    docs_href: object = _MISSING,
    current_page: str = "",
    notice_primary: str,
    notice_secondary: str,
    homepage: bool = False,
    trusted_local_routes: bool = False,
) -> str:
    """Render the shared static header with optional retained-data routes."""

    base: str | None = None
    links: list[str] = []

    def validated_link(value: object) -> str:
        if trusted_local_routes:
            if not isinstance(value, str) or not value.strip():
                raise ValueError("unsafe header link: link must be a nonblank string")
            return value.strip()
        return safe_header_link(value)

    if home_href is not _MISSING and home_href is not None:
        base = validated_link(home_href)
    if leaderboard_href is not _MISSING and leaderboard_href is not None:
        if base is None:
            base = validated_link(leaderboard_href)
        leaderboard = validated_link(leaderboard_href)
        links.extend(
            (
                f'<a href="{_escape(_header_fragment(leaderboard, "models"))}">Models</a>',
                f'<a href="{_escape(_header_fragment(leaderboard, "leaderboard"))}">Workflows</a>',
                f'<a href="{_escape(_header_fragment(leaderboard, "methodology"))}">Methodology</a>',
            )
        )
    if homepage:
        links.extend(
            (
                '<a id="header-tasks" hidden>Tasks</a>',
                '<a id="header-benchmarks" hidden>Benchmarks</a>',
            )
        )
    else:
        if tasks_href is not _MISSING and tasks_href is not None:
            href = _escape(validated_link(tasks_href))
            current = ' aria-current="page"' if current_page == "tasks" else ""
            links.append(f'<a href="{href}"{current}>Tasks</a>')
        if ledger_href is not _MISSING and ledger_href is not None:
            href = _escape(validated_link(ledger_href))
            current = ' aria-current="page"' if current_page == "benchmarks" else ""
            links.append(f'<a href="{href}"{current}>Benchmarks</a>')
        if docs_href is not _MISSING and docs_href is not None:
            href = _escape(validated_link(docs_href))
            current = ' aria-current="page"' if current_page == "docs" else ""
            links.append(f'<a href="{href}"{current}>Docs</a>')
    links.append(
        '<span class="nav-tag"><i class="dot" aria-hidden="true"></i>Experimental</span>'
    )
    brand = (
        f'<a class="brand" href="{_escape(base)}" aria-label="CodeQualityBench home">'
        f'<span class="mark" aria-hidden="true">{HEADER_MARK_SVG}</span>CodeQualityBench</a>'
        if base is not None
        else f'<span class="brand"><span class="mark" aria-hidden="true">{HEADER_MARK_SVG}</span>CodeQualityBench</span>'
    )
    return (
        '<div class="site-header"><div class="site-header-wrap">'
        '<header class="site-nav">'
        + brand
        + f'<nav class="nav-links" aria-label="Main navigation">{"".join(links)}</nav>'
        + "</header>"
        + '<div class="notice">'
        + f"<span>{_escape(notice_primary)}</span><span>{_escape(notice_secondary)}</span>"
        + "</div></div></div>"
    )


def render_homepage_header() -> str:
    """Render the generated homepage header fragment."""

    return render_site_header(
        leaderboard_href="#main",
        notice_primary="ILLUSTRATIVE DATA ONLY · not observed model performance",
        notice_secondary="LOCAL RESEARCH PREVIEW / SAMPLE COMPARISON ONLY",
        homepage=True,
    )


__all__ = [
    "HEADER_MARK_SVG",
    "HOMEPAGE_HEADER_CSS",
    "STANDALONE_HEADER_CSS",
    "render_homepage_header",
    "render_site_header",
    "safe_header_link",
]
