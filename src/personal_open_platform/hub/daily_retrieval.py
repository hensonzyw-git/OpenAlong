"""Rank authorized deliveries only. No conversation, network or external index."""

import re
from dataclasses import dataclass
from unicodedata import normalize

# Only remove intent at phrase boundaries. Internal words can be part of a name.
_START = (
    "请帮我",
    "麻烦你",
    "帮我",
    "请",
    "查找",
    "搜索",
    "找一下",
    "找找",
    "找回",
    "找",
    "看看",
    "调出",
    "给我",
    "我写的",
    "我做的",
    "我的",
    "我那篇",
    "我那份",
    "那篇",
    "那份",
    "之前的",
    "刚才的",
    "上次的",
    "之前",
    "上次",
    "最近的",
    "最近",
    "最新的",
    "最新",
    "这篇",
)
_END = (
    "写到哪了",
    "写到哪儿了",
    "写得怎么样了",
    "在哪里",
    "在哪儿",
    "在哪",
    "找出来",
    "最新版本",
    "最新稿件",
    "最新稿",
    "最新版",
    "最新",
    "参考",
    "上次",
    "最近",
    "之前",
    "资料",
    "素材",
    "文稿",
    "稿件",
    "相关",
    "那篇",
    "那份",
    "的",
    "呢",
    "吗",
)
_GENRES = ("年度总结", "年终总结", "年度复盘", "总结", "复盘", "回顾")
_GROUPS = re.compile(r"[a-z]+|[0-9]+|[\u3400-\u9fff]+|[^\W_a-z0-9\u3400-\u9fff]+")
_WORDS = re.compile(r"[a-z]+|[0-9]+")
# A filename is only a weak presentation hint for unlabelled, older material.
_DRAFT = re.compile(
    r"试读版|可编辑稿|工作稿|(?:^|[._ -])(?:manuscript|preview|draft)(?:[._ -]|$)"
)
_AUX = re.compile(
    r"审阅清单|批注|删减|标注|参考资料|(?:^|[._ -])(?:marked|checklist|annotations?|references?)(?:[._ -]|$)"
)


def folded(text):
    return normalize("NFKC", text).casefold()


def _strip_intent(part):
    while part:
        for prefix in _START:
            if part.startswith(prefix):
                part = part[len(prefix) :]
                break
        else:
            for suffix in _END:
                if part.endswith(suffix):
                    part = part[: -len(suffix)]
                    break
            else:
                return part
    return ""


@dataclass(frozen=True)
class Query:
    literal: tuple[str, ...]
    anchors: tuple[str, ...]
    review: bool


def parse(text):
    text = folded(text).strip()
    parts = _GROUPS.findall(text)
    anchors = []
    review = False
    for i, part in enumerate(parts):
        if i and parts[i - 1].isdigit():
            part = part.removeprefix("年度").removeprefix("年")
        part = _strip_intent(part)
        if part == "我" and i + 1 < len(parts):
            continue
        for genre in _GENRES:
            if part.endswith(genre):
                review = True
                part = _strip_intent(part[: -len(genre)])
                break
        if part and part != "年度":
            anchors.append(part)
    # A year plus only genre words must not fan out into every file that year.
    if (not review and not any(not p.isdecimal() for p in anchors)) or len(
        anchors
    ) > 12:
        anchors = []
    return Query(tuple(text.split()), tuple(dict.fromkeys(anchors)), review)


def _contains(tokens, text):
    words = None
    for term in tokens:
        if term not in text:
            return False
        if term.isascii() and (term.isdecimal() or (term.isalpha() and len(term) <= 3)):
            if words is None:
                words = set(_WORDS.findall(text))
            if term not in words:
                return False
    return True


def rank(query, row, role):
    """Return (relevance, evidence) or None. Neither a score nor a name picks a version."""
    if not query.literal:
        return 0, "listing"
    title = folded(row["title"])
    filename = folded(row["filename"] or "")
    heading = title + " " + filename
    text = heading + " " + folded(row["body"])
    literal = _contains(query.literal, text)
    expanded = query.anchors and _contains(query.anchors, text)
    if expanded and all(p.isdecimal() for p in query.anchors):
        expanded = any(g in text for g in _GENRES)
    if not (literal or expanded):
        return None
    if filename and " ".join(query.literal) == filename:
        return 200, "filename"
    terms = query.anchors if expanded else query.literal
    if _contains(terms, title):
        score, evidence = 100, "title"
    elif _contains(terms, heading):
        score, evidence = 90, "heading"
    elif any(not t.isdecimal() and _contains((t,), heading) for t in terms):
        score, evidence = 55, "mixed"
    else:
        score, evidence = 10, "body"
    if role == "main":
        score += 24
    elif role in {"reference", "annotation", "checklist"} or (
        not role and _AUX.search(heading)
    ):
        score -= 18
    elif not role and _DRAFT.search(heading):
        score += 8
    if " ".join(query.literal) == title:
        score += 6
    if literal:
        score += 4
    if query.review and any(g in heading for g in _GENRES):
        score += 3
    return score, evidence
