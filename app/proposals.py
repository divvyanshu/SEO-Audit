"""Fix proposals, and the diff a human approves (milestone 8).

Three rules decide everything in this module. Each exists because the obvious
alternative is a product that quietly damages a customer's site.

**1. Nothing here applies anything.** There is no code path that writes to a
customer's site, and no credential that would let one exist. A proposal is a
diff plus a rationale; applying it is a human action taken somewhere else. The
word "apply" therefore never appears as a verb on this model: a proposal is
`draft`, `approved`, `rejected` or `superseded`, and the only evidence we ever
have that a change landed is the next audit finding the problem gone. That is
recorded on the proposal as `verified_fixed_at`, written by the fingerprint
reconciliation rather than by anyone's assertion.

**2. A generator may not invent a fact.** Everything in an `after` is one of:
text the page already wrote, the page's own URL, syntax (tags, attributes,
JSON-LD keys), a small reviewable vocabulary of boilerplate, or an explicit
``{{placeholder}}`` for something only the customer knows. So a title proposal
truncates the existing title rather than writing a better one, and a
structured-data proposal leaves the ticker symbol as a placeholder instead of
guessing it. A tool that invents a company's legal name and a customer who
pastes it in have between them published a false statement about a listed
company. A test enforces this by reading every word of every generated
`after`.

**3. No proposal drafts compliance language.** The four compliance-adjacent
checks from milestone 7 are flags for human review, and the fix for them is a
decision about disclosure that depends on who published the page and what they
are registered as. Writing the disclaimer for them would convert a flag into
exactly the verdict the checks are forbidden to assert - worse, a verdict in
the customer's own voice. Those check ids are listed in `DECLINED` with the
reason, which is shown rather than hidden: "we are not drafting this for you,
and here is why" is a better answer than silence.

The second half of rule 2 is what `before_hash` is for. An approval is an
approval of a *specific* diff against a *specific* observed page. If the page
changed after the proposal was generated, the before no longer exists, and the
stored proposal is superseded by a freshly generated one rather than left to
be approved against a page that has moved on.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Optional

from app.findings import AuditResult, Finding

# Lengths. Not search-engine rules - Google truncates by pixel width, not
# characters - so these are display budgets, and the rationale says so.
TITLE_MAX_CHARS = 60
DESCRIPTION_MAX_CHARS = 155

# What a proposal touches. The kind is what a UI groups by and what an export
# orders by, so it is a closed vocabulary rather than free text.
PROPOSAL_KINDS = (
    "page_title",
    "meta_description",
    "canonical_link",
    "viewport_meta",
    "charset_meta",
    "heading",
    "open_graph",
    "structured_data",
    "as_of_timestamp",
    "publication_date",
    "byline",
)

# draft      -> waiting for a human
# approved   -> a human said yes; the diff is frozen on the row
# rejected   -> a human said no, and it stays said until the page changes
# superseded -> the page moved on, or the finding went away
STATUSES = ("draft", "approved", "rejected", "superseded")

PLACEHOLDER_RE = re.compile(r"\{\{[^{}]+\}\}")

# Words a generator is allowed to write that are not on the page. Kept as
# reviewable data for the same reason the check vocabularies are: this list is
# the whole of what this product puts into a customer's words, and it should be
# short enough to read in one glance.
BOILERPLATE = frozenset({"as", "of", "by", "prices", "and"})

# Checks we will not draft a fix for, and the reason, which is shown to the
# customer. A check absent from both this map and `GENERATORS` simply has no
# generator yet; these are refusals on principle, which is a different thing
# and worth saying out loud.
DECLINED: dict[str, str] = {
    "fin-promissory-return-language": (
        "Rewriting a promise about returns is an editorial and disclosure "
        "decision, not a formatting one. What the page should say instead "
        "depends on what is actually being offered and by whom."
    ),
    "fin-advice-without-disclaimer": (
        "We do not draft disclaimers. The wording depends on who published "
        "the page and what they are registered as, and a disclaimer written "
        "by a tool that cannot know either would read as a legal position "
        "taken in your voice."
    ),
    "fin-advisory-registration-not-stated": (
        "A registration number is a fact about you that only you hold. We "
        "will not put a placeholder registration number into a page where a "
        "copy-paste could publish it as real."
    ),
    "fin-mutual-fund-risk-statement-missing": (
        "The standard risk wording is prescribed, and which form applies "
        "depends on the scheme and on who is publishing. Take it from the "
        "scheme document rather than from us."
    ),
    "fin-content-date-stale": (
        "The fix is to re-check the content, not to change the date. "
        "Updating the timestamp on stale text is the one change here that "
        "makes the page worse."
    ),
    "images-missing-alt": (
        "Alt text describes an image we have not seen. We fetch the HTML, "
        "not the pictures, so anything we wrote here would be a guess "
        "presented to a screen-reader user as a description."
    ),
    "thin-content": (
        "Writing the missing content is the work itself, not a fix we can "
        "propose as a diff."
    ),
    "title-not-reflected-in-content": (
        "Either the title or the body is wrong, and which one is an "
        "editorial judgement about what the page is for."
    ),
    "description-not-reflected-in-content": (
        "Either the description or the body is wrong, and which one is an "
        "editorial judgement about what the page is for."
    ),
}


def declined_reason(check_id: str) -> Optional[str]:
    return DECLINED.get(check_id)


# ---------------------------------------------------------------------------
# Identity and rendering
# ---------------------------------------------------------------------------


def observed_hash(locator: str, before: str) -> str:
    """Identity of the page state this proposal was generated against.

    Includes the locator so that two proposals touching different parts of one
    page do not collide on identical (often empty) before text.
    """
    payload = "\x00".join((locator, before))
    return hashlib.sha256(payload.encode("utf-8", errors="replace")).hexdigest()


def render_diff(before: str, after: str, *, locator: str) -> str:
    """A unified diff of one element, labelled with where it lives.

    Unified rather than a before/after pair of boxes because this is the
    artefact a developer pastes into a template, and because a diff makes an
    accidental one-character change visible in a way two paragraphs of prose
    side by side do not.
    """
    return "\n".join(
        difflib.unified_diff(
            before.splitlines(),
            after.splitlines(),
            fromfile=f"a/{locator}",
            tofile=f"b/{locator}",
            lineterm="",
        )
    )


@dataclass(frozen=True)
class Candidate:
    """A proposal before it is persisted. Pure data, no database."""

    check_id: str
    fingerprint: str
    url: str
    kind: str
    locator: str
    before: str
    after: str
    rationale: str

    @property
    def placeholders(self) -> tuple[str, ...]:
        """Every ``{{...}}`` the customer has to fill in, in order.

        Derived rather than declared: a generator that adds a placeholder and
        forgets to list it would otherwise produce a proposal that looks ready
        to paste.
        """
        seen: list[str] = []
        for match in PLACEHOLDER_RE.findall(self.after):
            if match not in seen:
                seen.append(match)
        return tuple(seen)

    @property
    def needs_input(self) -> bool:
        return bool(self.placeholders)

    @property
    def before_hash(self) -> str:
        return observed_hash(self.locator, self.before)

    def diff(self) -> str:
        return render_diff(self.before, self.after, locator=self.locator)


# ---------------------------------------------------------------------------
# The page, as a generator sees it
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PageContext:
    """One page's observed state, read from an audit's facts.

    Built from `facts` rather than from the HTML on purpose: a proposal must
    be derived from the same reading of the page that produced the finding it
    answers, and facts are that reading.
    """

    url: str
    facts: dict[str, Any]

    @classmethod
    def from_result(cls, result: AuditResult) -> "PageContext":
        return cls(url=result.final_url or result.url, facts=result.facts or {})

    def _text(self, key: str) -> str:
        value = self.facts.get(key)
        return value.strip() if isinstance(value, str) else ""

    @property
    def title(self) -> str:
        return self._text("title")

    @property
    def description(self) -> str:
        return self._text("meta_description")

    @property
    def lead(self) -> str:
        return self._text("ext_lead_paragraph")

    @property
    def page_kind(self) -> str:
        return self._text("ext_page_kind") or "other"

    @property
    def header_charset(self) -> str:
        return self._text("header_charset")

    @property
    def first_h1(self) -> str:
        headings = self.facts.get("h1")
        if isinstance(headings, list):
            for heading in headings:
                if isinstance(heading, str) and heading.strip():
                    return heading.strip()
        return ""

    def words(self) -> frozenset[str]:
        """Every word this page wrote, for the invents-no-facts check."""
        parts = [self.title, self.description, self.lead, self.first_h1]
        headings = self.facts.get("h1")
        if isinstance(headings, list):
            parts.extend(h for h in headings if isinstance(h, str))
        return frozenset(_tokens(" ".join(parts)))


_WORD_RE = re.compile(r"[^\W\d_][\w'-]*", re.UNICODE)


def _tokens(text: str) -> list[str]:
    return [match.group(0).lower() for match in _WORD_RE.finditer(text)]


def _truncate_at_word(text: str, limit: int) -> str:
    """Shorten to `limit` characters without cutting a word in half.

    Returns "" when even the first word does not fit, which the caller reads
    as "no proposal" rather than shipping a one-letter title.
    """
    text = " ".join(text.split())
    if len(text) <= limit:
        return text
    cut = text[: limit + 1]
    space = cut.rfind(" ")
    if space <= 0:
        return ""
    return cut[:space].rstrip(" ,;:-–—")


def _escape(value: str) -> str:
    return (
        value.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


# ---------------------------------------------------------------------------
# The generators
# ---------------------------------------------------------------------------

Generator = Callable[[PageContext, Finding], Optional[Candidate]]


def _candidate(
    ctx: PageContext,
    finding: Finding,
    *,
    kind: str,
    locator: str,
    before: str,
    after: str,
    rationale: str,
) -> Optional[Candidate]:
    if not after or after == before:
        return None
    return Candidate(
        check_id=finding.check_id,
        fingerprint=finding.fingerprint,
        url=ctx.url,
        kind=kind,
        locator=locator,
        before=before,
        after=after,
        rationale=rationale,
    )


def _title_element(value: str) -> str:
    return f"<title>{_escape(value)}</title>"


def propose_missing_title(ctx: PageContext, finding: Finding) -> Optional[Candidate]:
    source = ctx.first_h1
    if not source:
        return None
    shortened = _truncate_at_word(source, TITLE_MAX_CHARS)
    return _candidate(
        ctx,
        finding,
        kind="page_title",
        locator="head > title",
        before="",
        after=_title_element(shortened or source),
        rationale=(
            "Built from this page's own <h1>, which is the only statement of "
            "what the page is about that the page itself makes. Read it before "
            "applying: an <h1> written for a reader who has already arrived is "
            "not always the right thing to show in a result list."
        ),
    )


def propose_shorter_title(ctx: PageContext, finding: Finding) -> Optional[Candidate]:
    title = ctx.title
    if not title:
        return None
    shortened = _truncate_at_word(title, TITLE_MAX_CHARS)
    if not shortened:
        return None
    return _candidate(
        ctx,
        finding,
        kind="page_title",
        locator="head > title",
        before=_title_element(title),
        after=_title_element(shortened),
        rationale=(
            f"The existing title cut at a word boundary, to {TITLE_MAX_CHARS} "
            "characters. Nothing is reworded. Note that Google truncates by "
            "pixel width rather than character count, so this is a display "
            "budget and not a rule: the aim is that the part that matters "
            "survives, which here means checking that what was dropped did "
            "not include the distinguishing word."
        ),
    )


def propose_longer_title(ctx: PageContext, finding: Finding) -> Optional[Candidate]:
    """Lengthen a short title only when the page already wrote something longer.

    If the <h1> is no better than the title, there is no proposal. Padding a
    title means inventing the words to pad it with.
    """
    title = ctx.title
    heading = ctx.first_h1
    if not heading or heading == title or len(heading) <= len(title):
        return None
    shortened = _truncate_at_word(heading, TITLE_MAX_CHARS) or heading
    if len(shortened) <= len(title):
        return None
    return _candidate(
        ctx,
        finding,
        kind="page_title",
        locator="head > title",
        before=_title_element(title),
        after=_title_element(shortened),
        rationale=(
            "This page's <h1> says more than its <title> does, so the title is "
            "replaced with the heading rather than padded with words the page "
            "never wrote."
        ),
    )


def _description_element(value: str) -> str:
    return f'<meta name="description" content="{_escape(value)}">'


def propose_missing_description(ctx: PageContext, finding: Finding) -> Optional[Candidate]:
    lead = ctx.lead
    if not lead:
        return None
    shortened = _truncate_at_word(lead, DESCRIPTION_MAX_CHARS)
    if not shortened:
        return None
    return _candidate(
        ctx,
        finding,
        kind="meta_description",
        locator='head > meta[name="description"]',
        before="",
        after=_description_element(shortened),
        rationale=(
            "The page's own opening paragraph, trimmed at a word boundary. A "
            "description taken from the body is at least true of the page; "
            "whether it is the most persuasive sentence available is a "
            "judgement we are not making for you."
        ),
    )


def propose_shorter_description(ctx: PageContext, finding: Finding) -> Optional[Candidate]:
    description = ctx.description
    if not description:
        return None
    shortened = _truncate_at_word(description, DESCRIPTION_MAX_CHARS)
    if not shortened:
        return None
    return _candidate(
        ctx,
        finding,
        kind="meta_description",
        locator='head > meta[name="description"]',
        before=_description_element(description),
        after=_description_element(shortened),
        rationale=(
            f"The existing description cut at a word boundary, to "
            f"{DESCRIPTION_MAX_CHARS} characters. Nothing is reworded."
        ),
    )


def propose_canonical(ctx: PageContext, finding: Finding) -> Optional[Candidate]:
    return _candidate(
        ctx,
        finding,
        kind="canonical_link",
        locator='head > link[rel="canonical"]',
        before="",
        after=f'<link rel="canonical" href="{_escape(ctx.url)}">',
        rationale=(
            "Points at the URL this page was served from. Confirm that it is "
            "the address you want indexed: if this page is also reachable "
            "with tracking parameters or at a second path, the canonical "
            "should name the preferred one, which we cannot know."
        ),
    )


def propose_viewport(ctx: PageContext, finding: Finding) -> Optional[Candidate]:
    return _candidate(
        ctx,
        finding,
        kind="viewport_meta",
        locator='head > meta[name="viewport"]',
        before="",
        after='<meta name="viewport" content="width=device-width, initial-scale=1">',
        rationale=(
            "The standard declaration, identical on every mobile-friendly "
            "page. This one is boilerplate rather than a judgement."
        ),
    )


def propose_charset(ctx: PageContext, finding: Finding) -> Optional[Candidate]:
    """Declare the charset the server already said the page is in.

    Only when the HTTP header gave one. Assuming UTF-8 is right nearly always
    and silently mangles every rupee sign on a page when it is wrong.
    """
    charset = ctx.header_charset
    if not charset:
        return None
    return _candidate(
        ctx,
        finding,
        kind="charset_meta",
        locator="head > meta[charset]",
        before="",
        after=f'<meta charset="{_escape(charset)}">',
        rationale=(
            f"The HTTP response already declares {charset}; this says the same "
            "thing in the document, so the encoding survives being saved, "
            "proxied or served without the header. It must be the first "
            "element in <head>."
        ),
    )


def propose_h1(ctx: PageContext, finding: Finding) -> Optional[Candidate]:
    title = ctx.title
    if not title:
        return None
    return _candidate(
        ctx,
        finding,
        kind="heading",
        locator="body h1",
        before="",
        after=f"<h1>{_escape(title)}</h1>",
        rationale=(
            "The page's own <title>, as a visible heading. Check the wording "
            "reads naturally on the page itself - a title written for a "
            "result list often carries a brand suffix that a heading should "
            "not - and put it above the content it names."
        ),
    )


def propose_open_graph(ctx: PageContext, finding: Finding) -> Optional[Candidate]:
    title = ctx.title or ctx.first_h1
    if not title:
        return None
    summary = ctx.description or _truncate_at_word(ctx.lead, DESCRIPTION_MAX_CHARS)
    lines = [
        f'<meta property="og:title" content="{_escape(title)}">',
        f'<meta property="og:url" content="{_escape(ctx.url)}">',
    ]
    if summary:
        lines.append(f'<meta property="og:description" content="{_escape(summary)}">')
    lines.append(
        '<meta property="og:image" content="{{absolute URL of a 1200x630 image}}">'
    )
    return _candidate(
        ctx,
        finding,
        kind="open_graph",
        locator="head > meta[property^=og:]",
        before="",
        after="\n".join(lines),
        rationale=(
            "Title, URL and description reuse what the page already says. The "
            "image is left as a placeholder: picking it is a design decision, "
            "and a broken or missing image URL here is worse than no tag."
        ),
    )


def propose_og_image(ctx: PageContext, finding: Finding) -> Optional[Candidate]:
    return _candidate(
        ctx,
        finding,
        kind="open_graph",
        locator='head > meta[property="og:image"]',
        before="",
        after='<meta property="og:image" content="{{absolute URL of a 1200x630 image}}">',
        rationale=(
            "A placeholder on purpose. The URL must be absolute and the image "
            "must exist; we cannot supply either."
        ),
    )


def propose_as_of(ctx: PageContext, finding: Finding) -> Optional[Candidate]:
    if ctx.page_kind != "quote":
        return None
    return _candidate(
        ctx,
        finding,
        kind="as_of_timestamp",
        locator="near the quoted price",
        before="",
        after=(
            '<p class="as-of">As of '
            '<time datetime="{{ISO 8601 timestamp, e.g. 2026-12-09T15:30:00+05:30}}">'
            "{{the same moment, written for a reader}}</time></p>"
        ),
        rationale=(
            "A price with no timestamp is a number a reader cannot evaluate "
            "and a machine cannot date. The timestamp must come from whatever "
            "renders the price, so it is a placeholder here rather than a "
            "value: a hardcoded time that never changes is worse than none, "
            "because it looks current."
        ),
    )


def propose_publication_date(ctx: PageContext, finding: Finding) -> Optional[Candidate]:
    if ctx.page_kind != "editorial":
        return None
    return _candidate(
        ctx,
        finding,
        kind="publication_date",
        locator="near the headline",
        before="",
        after=(
            '<time datetime="{{YYYY-MM-DD}}">{{the publication date, written '
            "for a reader}}</time>"
        ),
        rationale=(
            "A machine-readable publication date, visible to readers as well. "
            "The date is a placeholder because we would otherwise be dating "
            "your article from when we happened to crawl it."
        ),
    )


def propose_byline(ctx: PageContext, finding: Finding) -> Optional[Candidate]:
    if ctx.page_kind != "editorial":
        return None
    return _candidate(
        ctx,
        finding,
        kind="byline",
        locator="near the headline",
        before="",
        after=(
            '<p class="byline">By <a rel="author" '
            'href="{{URL of the author\'s profile page}}">{{author name}}</a></p>'
        ),
        rationale=(
            "Who wrote this is a fact about your newsroom, so both parts are "
            "placeholders. A profile page the link can point at is worth more "
            "than a name alone, for readers and for anything assessing the "
            "page's expertise."
        ),
    )


def propose_instrument_structured_data(
    ctx: PageContext, finding: Finding
) -> Optional[Candidate]:
    if ctx.page_kind != "quote":
        return None
    payload = {
        "@context": "https://schema.org",
        "@type": "Corporation",
        "name": "{{the registered name of the company}}",
        "url": ctx.url,
        "tickerSymbol": "{{exchange ticker, e.g. NSE:RELIANCE}}",
    }
    block = json.dumps(payload, indent=2, ensure_ascii=False)
    return _candidate(
        ctx,
        finding,
        kind="structured_data",
        locator='head > script[type="application/ld+json"]',
        before="",
        after=f'<script type="application/ld+json">\n{block}\n</script>',
        rationale=(
            "Identifies which instrument this page is about. Google publishes "
            "no rich result for share prices, so this earns no special "
            "display; what it does is make the page's subject unambiguous to "
            "anything reading it. The name and ticker are placeholders "
            "because getting either wrong attaches your page to the wrong "
            "listed company."
        ),
    )


# One generator per check id. A check absent here gets no proposal; one in
# `DECLINED` gets a stated refusal instead.
GENERATORS: dict[str, Generator] = {
    "missing-title": propose_missing_title,
    "title-too-long": propose_shorter_title,
    "title-too-short": propose_longer_title,
    "missing-meta-description": propose_missing_description,
    "meta-description-too-long": propose_shorter_description,
    "missing-canonical": propose_canonical,
    "missing-viewport": propose_viewport,
    "missing-charset": propose_charset,
    "missing-h1": propose_h1,
    "missing-open-graph": propose_open_graph,
    "missing-og-image": propose_og_image,
    "fin-quote-without-as-of-timestamp": propose_as_of,
    "fin-no-content-date": propose_publication_date,
    "fin-no-author-attribution": propose_byline,
    "fin-instrument-without-structured-data": propose_instrument_structured_data,
}

# Belt and braces on rule 3: a generator for a declined check is a programming
# error, not a configuration choice, and it should fail at import.
_overlap = sorted(set(GENERATORS) & set(DECLINED))
if _overlap:  # pragma: no cover - import-time assertion
    raise RuntimeError(
        "these checks are declined on principle and must have no generator: "
        + ", ".join(_overlap)
    )


def propose(ctx: PageContext, finding: Finding) -> Optional[Candidate]:
    generator = GENERATORS.get(finding.check_id)
    if generator is None:
        return None
    candidate = generator(ctx, finding)
    if candidate is None:
        return None
    if candidate.kind not in PROPOSAL_KINDS:  # pragma: no cover - guard
        raise RuntimeError(f"unknown proposal kind {candidate.kind!r}")
    return candidate


def propose_all(result: AuditResult) -> list[Candidate]:
    """Every proposal this page's findings support, one per fingerprint."""
    ctx = PageContext.from_result(result)
    out: list[Candidate] = []
    seen: set[str] = set()
    for finding in result.findings:
        if finding.fingerprint in seen:
            continue
        candidate = propose(ctx, finding)
        if candidate is None:
            continue
        seen.add(finding.fingerprint)
        out.append(candidate)
    return out


# ---------------------------------------------------------------------------
# The export
# ---------------------------------------------------------------------------


def render_changeset(rows: Iterable[Any], *, title: str = "Approved changes") -> str:
    """The approved diffs as one document, grouped by page.

    This is the deliverable of the whole milestone, and it is text rather than
    an integration on purpose. We hold no write credential for a customer's
    site and are not asking for one: a change that goes through their own
    review and deploy is a change their team can see, revert and own.
    """
    grouped: dict[str, list[Any]] = {}
    for row in rows:
        grouped.setdefault(row.url, []).append(row)

    lines = [f"# {title}", ""]
    if not grouped:
        lines.append("Nothing is approved.")
        return "\n".join(lines) + "\n"

    total = sum(len(items) for items in grouped.values())
    lines += [
        f"{total} change(s) across {len(grouped)} page(s). Nothing here has been "
        "applied: this tool has no write access to your site, by design.",
        "",
        "A change marked NEEDS INPUT contains a {{placeholder}} only you can "
        "fill in. Do not paste it as it stands.",
        "",
    ]

    for url in sorted(grouped):
        lines += [f"## {url}", ""]
        for row in grouped[url]:
            flag = " — NEEDS INPUT" if _row_needs_input(row) else ""
            lines += [
                f"### {row.kind} ({row.check_id}){flag}",
                "",
                f"Where: {row.locator}",
                "",
                row.rationale,
                "",
                "```diff",
                _row_diff(row),
                "```",
                "",
            ]
    return "\n".join(lines).rstrip() + "\n"


def _row_diff(row: Any) -> str:
    """The frozen diff if the row has one, else one rendered now.

    A persisted proposal stores the diff it was approved against, and that
    stored text is what an export must show: regenerating it would let an
    export disagree with what somebody actually said yes to.
    """
    stored = getattr(row, "diff", None)
    if isinstance(stored, str) and stored:
        return stored
    if callable(stored):
        return stored()
    return render_diff(row.before, row.after, locator=row.locator)


def _row_needs_input(row: Any) -> bool:
    value = getattr(row, "needs_input", None)
    if isinstance(value, bool):
        return value
    return bool(PLACEHOLDER_RE.search(getattr(row, "after", "") or ""))
