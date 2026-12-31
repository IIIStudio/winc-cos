"""gitignore-style exclusion rules for workspace relative paths."""

from __future__ import annotations

import re
from dataclasses import dataclass

from .errors import ConfigError

DEFAULT_EXCLUDE_TEXT = ".git/\n.DS_Store\nThumbs.db"


@dataclass(frozen=True)
class _Rule:
    line: int
    source: str
    negated: bool
    dir_only: bool
    full_path: bool
    regex: re.Pattern


def _strip_unescaped_trailing_spaces(text):
    end = len(text)
    while end > 0 and text[end - 1] == " ":
        backslashes = 0
        index = end - 2
        while index >= 0 and text[index] == "\\":
            backslashes += 1
            index -= 1
        if backslashes % 2 == 1:
            break
        end -= 1
    return text[:end]


def _translate(pattern, line):
    """Translate a gitignore-style glob into an anchored regular expression."""
    out = []
    index = 0
    length = len(pattern)
    while index < length:
        char = pattern[index]
        if char == "\\":
            if index + 1 >= length:
                raise ConfigError(f"排除规则第 {line} 行以未转义的反斜杠结尾")
            out.append(re.escape(pattern[index + 1]))
            index += 2
            continue
        if char == "*":
            if index + 1 < length and pattern[index + 1] == "*":
                end = index + 2
                while end < length and pattern[end] == "*":
                    end += 1
                before_segment = index == 0 or pattern[index - 1] == "/"
                followed_by_slash = end < length and pattern[end] == "/"
                at_end = end == length
                if followed_by_slash and (before_segment or index == 0):
                    out.append("(?:.*/)?")
                    index = end + 1
                    continue
                if before_segment and at_end:
                    out.append(".*")
                    index = end
                    continue
                out.append(".*")
                index = end
                continue
            out.append("[^/]*")
            index += 1
            continue
        if char == "?":
            out.append("[^/]")
            index += 1
            continue
        if char == "[":
            cursor = index + 1
            negate = False
            if cursor < length and pattern[cursor] in "!^":
                negate = True
                cursor += 1
            members = []
            if cursor < length and pattern[cursor] == "]":
                members.append(r"\]")
                cursor += 1
            closed = False
            while cursor < length:
                member = pattern[cursor]
                if member == "\\" and cursor + 1 < length:
                    members.append(re.escape(pattern[cursor + 1]))
                    cursor += 2
                    continue
                if member == "]":
                    closed = True
                    cursor += 1
                    break
                if member == "/":
                    raise ConfigError(f"排除规则第 {line} 行的字符类不能包含 /：{pattern}")
                if member in "\\[" :
                    members.append("\\" + member)
                elif member == "^" and not members:
                    members.append(r"\^")
                else:
                    members.append(member)
                cursor += 1
            if not closed:
                raise ConfigError(f"排除规则第 {line} 行的字符类未闭合：{pattern}")
            out.append("[" + ("^" if negate else "") + "".join(members) + "]")
            index = cursor
            continue
        out.append(re.escape(char))
        index += 1
    try:
        return re.compile("(?s:" + "".join(out) + r")\Z")
    except re.error as error:
        raise ConfigError(f"排除规则第 {line} 行无效：{pattern}（{error}）") from None


def _parse_rule(text, line):
    raw = text.rstrip("\r")
    stripped = _strip_unescaped_trailing_spaces(raw)
    if not stripped:
        return None
    if stripped.startswith("#"):
        return None
    negated = False
    if stripped.startswith(r"\#"):
        stripped = stripped[1:]
    elif stripped.startswith(r"\!"):
        stripped = stripped[1:]
    elif stripped.startswith("!"):
        negated = True
        stripped = stripped[1:]
    if not stripped.strip():
        raise ConfigError(f"排除规则第 {line} 行为空")
    dir_only = False
    if stripped.endswith("/"):
        dir_only = True
        stripped = stripped.rstrip("/")
        if not stripped:
            raise ConfigError(f"排除规则第 {line} 行缺少目录名")
    anchored = stripped.startswith("/")
    if anchored:
        stripped = stripped.lstrip("/")
        if not stripped:
            raise ConfigError(f"排除规则第 {line} 行缺少模式")
    full_path = anchored or "/" in stripped
    regex = _translate(stripped, line)
    return _Rule(
        line=line,
        source=text,
        negated=negated,
        dir_only=dir_only,
        full_path=full_path,
        regex=regex,
    )


class ExcludeMatcher:
    """Evaluates exclusion rules against workspace relative paths."""

    def __init__(self, rules):
        self._rules = tuple(rules)
        self.has_negations = any(rule.negated for rule in self._rules)

    def __len__(self):
        return len(self._rules)

    @staticmethod
    def _match_full_or_name(rule, path):
        if rule.full_path:
            return rule.regex.fullmatch(path) is not None
        return rule.regex.fullmatch(path.rsplit("/", 1)[-1]) is not None

    def is_excluded(self, rel_path, is_dir=False):
        """Return True when the last matching rule excludes ``rel_path``.

        ``rel_path`` is relative to the workspace root, uses ``/`` separators
        and has already been Unicode NFC normalized.  A rule always applies
        to the matching directory and everything below it; later rules
        override earlier ones.
        """
        if not rel_path:
            return False
        parts = rel_path.split("/")
        excluded = False
        for rule in self._rules:
            matched = False
            if not is_dir and not rule.dir_only:
                if self._match_full_or_name(rule, rel_path):
                    matched = True
            if not matched:
                last_ancestor = len(parts) if is_dir else len(parts) - 1
                for index in range(1, last_ancestor + 1):
                    ancestor = "/".join(parts[:index])
                    if self._match_full_or_name(rule, ancestor):
                        matched = True
                        break
            if matched:
                excluded = not rule.negated
        return excluded


def parse_excludes(text):
    """Compile exclusion rules. Blank lines and ``#`` comments are ignored."""
    if text is None:
        text = DEFAULT_EXCLUDE_TEXT
    if not isinstance(text, str):
        raise ConfigError("排除规则必须是多行文本")
    if "\x00" in text:
        raise ConfigError("排除规则不能包含空字符")
    rules = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        rule = _parse_rule(line, line_number)
        if rule is not None:
            rules.append(rule)
    return ExcludeMatcher(rules)


# Keep a reference alive for tests that construct the empty matcher.
EMPTY_EXCLUDES = ExcludeMatcher(())
