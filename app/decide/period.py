"""The period a cost or usage question names, as whole UTC days.

"last 7 days", "October", "from 1 Nov to 15 Nov", "since Monday", "this month". A question that names none gives
None, and the caller uses its own default. A rolling period ends yesterday, because today is still being billed.
A period that is named but cannot be used (05/11/2026 is two dates, January 2027 has not begun) is asked about, never
replaced by the default: see unclear_period.
"""

from __future__ import annotations

import re
from datetime import date, datetime, timedelta, timezone
from typing import Any, Callable, Iterator, NamedTuple, Optional

DEFAULT_DAYS = 90
# One Cost Management query covers about a year (a leap year is still one year).
MAX_DAYS = 365

_WORDS = {
    "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10, "eleven": 11, "twelve": 12,
    "fourteen": 14, "fifteen": 15, "twenty": 20, "thirty": 30, "forty": 40, "sixty": 60, "ninety": 90,
    "a couple of": 2, "couple of": 2, "a few": 3, "few": 3,
}
_MONTHS = {
    "january": 1, "jan": 1, "february": 2, "feb": 2, "march": 3, "mar": 3, "april": 4, "apr": 4, "may": 5, "june": 6, "jun": 6, "july": 7, "jul": 7,
    "august": 8, "aug": 8, "september": 9, "sept": 9, "sep": 9, "october": 10, "oct": 10, "november": 11, "nov": 11, "december": 12, "dec": 12,
}
_LABELS = ("January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December")


def _any(words) -> str:
    return "|".join(sorted(words, key=len, reverse=True))


_NUM = rf"(?P<n>\d{{1,4}}(?:\.\d+)?|{_any(_WORDS)})"
_UNIT = r"(?P<unit>hours?|hrs?|days?|d|fortnights?|weeks?|wks?|months?|mos?|quarters?|years?|yrs?)"
_M = rf"(?:{_any(_MONTHS)})"
_Y = r"(?:19|20)\d\d"
_D = r"(?:3[01]|[12]\d|0?[1-9])"
_DAY_NAMES = {"monday": 0, "mon": 0, "tuesday": 1, "tues": 1, "tue": 1, "wednesday": 2, "wed": 2, "thursday": 3, "thurs": 3, "thur": 3, "thu": 3, "friday": 4, "fri": 4, "saturday": 5, "sat": 5, "sunday": 6, "sun": 6}
_W = rf"(?:{_any(_DAY_NAMES)})"
_NTH = {"first": 1, "1st": 1, "second": 2, "2nd": 2, "third": 3, "3rd": 3, "fourth": 4, "4th": 4}
_ORD = r"(?:st|nd|rd|th)?"
# One date or month, as people write it.
_DATE = (
    rf"(?:{_Y}[-/]\d{{1,2}}[-/]\d{{1,2}}|{_Y}[-/]\d{{2}}(?![\d/-])|\d{{1,2}}[-/.]\d{{1,2}}[-/.]{_Y}|\d{{1,2}}/\d{{1,2}}/\d{{2}}(?!\d)|(?:1[0-2]|0?[1-9])[-/]{_Y}"
    rf"|{_D}{_ORD}\s+(?:of\s+)?{_M}(?:,?\s+{_Y})?|{_M}\s+{_D}{_ORD}(?!\d)(?:,?\s+{_Y})?|{_M}(?:,?\s+{_Y})?)"
)
_EDGE = r"(?<![\w./-])"
_END = r"(?![\w/]|-\w|\.\w)"
_NOW = r"(?:today|now|yesterday|date)"

_RANGE = re.compile(
    rf"{_EDGE}(?:(?P<lead>from|between|since)\s+)?(?:the\s+)?(?P<a>{_DATE})\s*(?P<join>to|till|until|through|thru|and|vs\.?|versus|up to|-|–|—)\s*(?:the\s+)?(?P<b>{_DATE}|{_NOW}){_END}"
)
_DAYS_FIRST = re.compile(rf"{_EDGE}(?P<d1>\d{{1,2}}){_ORD}\s*(?:to|till|until|through|and|-|–|—)\s*(?P<d2>\d{{1,2}}){_ORD}\s+(?:of\s+)?(?P<m>{_M})(?:,?\s+(?P<y>{_Y}))?{_END}")
_DAYS_LAST = re.compile(rf"{_EDGE}(?P<m>{_M})\s+(?P<d1>\d{{1,2}}){_ORD}\s*(?:to|till|until|through|and|-|–|—)\s*(?P<d2>\d{{1,2}}){_ORD}(?!\d)(?:,?\s+(?P<y>{_Y}))?{_END}")
_SINCE = re.compile(rf"{_EDGE}since\s+(?:the\s+)?(?:(?:start|beginning)\s+of\s+)?(?P<a>{_DATE}){_END}|{_EDGE}(?:from|starting)\s+(?P<b>{_DATE})\s+(?:onwards?|on){_END}")
_SINCE_WHOLE = re.compile(r"\bsince\s+(?:the\s+)?(?:(?:start|beginning)\s+of\s+)?(?:(?P<which>last|previous|this|the)\s+)?(?P<unit>week|month|quarter|year|yesterday)\b")
_LONG_AGO = rf"(?:\d{{1,4}}|an?|{_any(_WORDS)})[\s-]*(?:days?|fortnights?|weeks?|wks?|months?|quarters?|years?|yrs?)\s+ago"
_AGO_RANGE = re.compile(rf"\b(?P<a>{_LONG_AGO})\s*(?:to|till|until|and|-|–)\s*(?P<b>{_LONG_AGO}|{_NOW})\b")
_SINCE_AGO = re.compile(rf"\b(?:since|from)\s+(?P<a>{_LONG_AGO})\b")
_AGO = re.compile(rf"(?<![\w.,$/])(?P<a>{_LONG_AGO})\b")
# "a VM created 60 days ago" tells the age of a thing, not the period of the report.
_AGE_BEFORE = re.compile(r"\b(?:creat|modif|delet|remov|made|bought|add|start|deploy|access|us|read|chang|updat|install|expir)\w*\s+(?:about\s+)?$")
_WEEKDAYS = re.compile(rf"\b(?:from|between)\s+(?:last\s+)?(?P<a>{_W})\s*(?:to|till|until|through|and|-|–)\s*(?P<b>{_W}|{_NOW})\b")
_SINCE_WEEKDAY = re.compile(rf"\b(?:since|from)\s+(?:last\s+|this\s+)?(?P<a>{_W})\b")
_WEEKDAY = re.compile(rf"\b(?:on|last|for|of|in)\s+(?:last\s+)?(?P<a>{_W})\b|\b(?P<b>{_W})'s\b")
_WEEKEND = re.compile(r"\b(?P<since>since\s+)?(?P<which>last|past|previous|this|the)\s+weekend\b")
_PART = re.compile(
    rf"\b(?P<side>{_any(_NTH)}|last)\s+(?:{_NUM}[\s-]*)?(?P<size>days?|weeks?|half)\s+(?:of|in)\s+(?:the\s+month\s+of\s+)?(?P<m>{_DATE}|(?:last|this|previous)\s+month){_END}"
)
_ROLLING = re.compile(rf"\b(?:last|past|previous|prior|preceding|trailing)\s+(?:full\s+|whole\s+)?{_NUM}[\s-]*(?:full\s+|whole\s+|calendar\s+)?{_UNIT}\b")
_WHOLE = re.compile(r"\b(?P<which>last|past|previous|prior|this|current)\s+(?P<unit>day|fortnight|week|month|quarter|year)\b")
_TO_DATE = re.compile(r"\b(?:(?P<unit>week|month|quarter|year)[\s-]to[\s-]date|(?P<short>[wmqy]td))\b")
_BARE = re.compile(rf"(?<![\w.,$/]){_NUM}[\s-]*{_UNIT}\b")
_A_WEEK = re.compile(r"\ban?\s+(?P<unit>fortnight|week|quarter|year)\b")
_ONE_DATE = re.compile(rf"{_EDGE}(?P<a>{_DATE}){_END}")
_QUARTER = re.compile(rf"\bq(?P<q>[1-4])(?:[\s-]*(?:of\s+)?(?P<y>{_Y}))?\b|\b(?P<y2>{_Y})[\s-]*q(?P<q2>[1-4])\b")
_YEAR = re.compile(rf"\b(?:in|for|during|of|over|year)\s+(?P<y>{_Y})(?![-/\d])")
_HALF = re.compile(rf"\bh(?P<h>[12])[\s-]*(?:of\s+)?(?P<y>{_Y})\b|\b(?P<side>first|second|1st|2nd)\s+half\s+of\s+(?P<y2>{_Y})\b")
# Named, but without exact days: the person is asked which days they mean.
_VAGUE = re.compile(
    rf"\b(?:(?:early|mid|late)[\s-]+(?:in\s+)?{_M}(?:\s+{_Y})?|(?:the\s+)?(?:beginning|start|middle|end)\s+of\s+{_M}(?:\s+{_Y})?"
    rf"|(?:last\s+|this\s+)?(?:financial|fiscal)\s+year(?:\s+{_Y})?|(?:last|past|previous)\s+{_NUM}\s+(?:working|business|week)\s*days|this\s+{_W})\b"
    rf"|\b(?:on|for|since|from)\s+\d{{1,2}}/\d{{1,2}}(?![\d/])"
)
_NEAR = re.compile(r"\b(?P<day>today|yesterday)\b")

# "next 30 days", "per 30 days", "older than 30 days", "30 days ago", "a one-year reservation" are not the period of a report.
_NOT_BEFORE = re.compile(r"(?:\b(?:next|coming|upcoming|following|another|per|every|each|older than|newer than|more than|less than|(?:reserv\w*|commit\w*|keep|retain)\s+(?:\w+\s+)?for)|/)\s*(?:the\s+)?$")
_NOT_AFTER = re.compile(r"^[\s-]*(?:ago|old|older|from now|ahead|reserv\w*|commit\w*|term|retention|plans?|savings plans?|contracts?|warranty)\b")
_FUTURE = re.compile(r"\b(?:forecast\w*|predict\w*|project(?:ed|ion|ions)|expect\w*|next|coming|upcoming|will)\b[^.;?!]*$")
_PAST_BASIS = re.compile(r"\b(?:from|based on|using|since|last|past|previous)\s*(?:the\s+)?(?:month of\s+)?$")
_DEADLINE = re.compile(r"\b(?:by|before|ends?|ends? on|expires?|expires? on|renews?|renews? on|until|till|end of|due|due on|up to|as of|after)\s+(?:the\s+)?(?:end of\s+)?$")
_TIED = re.compile(r"\b(?:for|over|during|within|in|of|from|between|since)\s+(?:the\s+)?$")
_RATE = re.compile(r"\b(?:how much|how many|sav\w*|spend\w*|pay\w*|costs?|price|once|twice|times|reduc\w*|cut)\b[^.;,]*$")


# A future period is a forecast when any of these words is there; it is then left to the default period.
_FORECAST = re.compile(r"\b(?:forecast\w*|predict\w*|project(?:ed|ion|ions)|expect\w*|next|coming|upcoming|will|estimat\w*|budget\w*|plan|planned)\b")
_FORECAST_AFTER = re.compile(r"^(?:'s)?\s+(?:(?:azure|cost|costs|bill|spend|usage)\s+)*(?:forecast|prediction|projection)")

Span = tuple[date, date]


class _Hit(NamedTuple):
    """One period in the text: every way to read it. None of them usable means it is asked about."""

    rank: int
    at: int
    text: str
    spans: list[Span]
    swapped: list[Span] = []


def _utc_today() -> date:
    return datetime.now(timezone.utc).date()


def _make(year: int, month: int, day: int) -> Optional[date]:
    try:
        return date(year, month, day)
    except ValueError:
        return None


def _month_end(year: int, month: int) -> date:
    return (date(year + month // 12, month % 12 + 1, 1)) - timedelta(days=1)


def _year_before(day: date) -> date:
    return _make(day.year - 1, day.month, day.day) or date(day.year - 1, 2, 28)


def _start_of(unit: str, day: date) -> date:
    if unit == "week":
        return day - timedelta(days=day.weekday())
    if unit == "month":
        return day.replace(day=1)
    if unit == "quarter":
        return date(day.year, (day.month - 1) // 3 * 3 + 1, 1)
    return date(day.year, 1, 1)


def _parts(text: str, order: str) -> Optional[tuple[Optional[int], int, Optional[int]]]:
    """(year, month, day) of a written date; year or day is None when it is not written. None when it is not a date.
    `order` is how 05/11/2026 is read: "dmy" as 5 November, "mdy" as 11 May."""
    text = text.strip().lower()
    hit = re.fullmatch(r"(\d{4})[-/](\d{1,2})(?:[-/](\d{1,2}))?", text)
    if hit:
        year, month, day = int(hit[1]), int(hit[2]), int(hit[3]) if hit[3] else None
        return (year, month, day) if 1 <= month <= 12 and (day is None or _make(year, month, day)) else None
    hit = re.fullmatch(r"(\d{1,2})[-/.](\d{1,2})[-/.](\d{4}|\d{2})", text)
    if hit:
        year = int(hit[3]) + (2000 if len(hit[3]) == 2 else 0)
        day, month = (int(hit[1]), int(hit[2])) if order == "dmy" else (int(hit[2]), int(hit[1]))
        return (year, month, day) if _make(year, month, day) else None
    hit = re.fullmatch(r"(\d{1,2})[-/](\d{4})", text)
    if hit:
        return int(hit[2]), int(hit[1]), None
    word = re.search(rf"\b({_M})\b", text)
    if not word:
        return None
    year = re.search(rf"\b({_Y})\b", text)
    rest = text.replace(year[1], " ") if year else text
    day = re.search(r"\d{1,2}", rest)
    out = (int(year[1]) if year else None, _MONTHS[word[1]], int(day[0]) if day else None)
    return out if out[2] is None or _make(out[0] or 2024, out[1], out[2]) else None


def _span(parts: tuple[Optional[int], int, Optional[int]], year: int) -> Optional[tuple[date, date]]:
    _, month, day = parts
    if day is None:
        return date(year, month, 1), _month_end(year, month)
    one = _make(year, month, day)
    return (one, one) if one else None


def _latest(parts: tuple[Optional[int], int, Optional[int]], today: date) -> Optional[tuple[date, date]]:
    """The days a date or month stands for; without a year, the latest one that has begun."""
    if parts[0]:
        return _span(parts, parts[0])
    for year in range(today.year, today.year - 5, -1):
        span = _span(parts, year)
        if span and span[0] <= today:
            return span
    return None


def _range(a: str, b: str, today: date, order: str) -> Optional[Span]:
    """The days from a to b. The last day comes first when it is written the wrong way round."""
    first = _parts(a, order)
    if not first:
        return None
    if b in {"today", "now", "date", "yesterday"}:
        start = _latest(first, today)
        return (start[0], today if b == "today" else today - timedelta(days=1)) if start else None
    second = _parts(b, order)
    if not second:
        return None
    if first[0] is None and second[0] is not None:
        end = _span(second, second[0])
        start = _span(first, second[0])
        if start and end and start[0] > end[1]:
            # "Nov to Jan 2026" began the year before; "15 Nov to 1 Nov 2026" is the wrong way round.
            start = start if first[1] == second[1] else _span(first, second[0] - 1)
        return (start[0], end[1]) if start and end else None
    start = _latest(first, today)
    if not start:
        return None
    if second[0] is not None:
        end = _span(second, second[0])
        return (start[0], end[1]) if end else None
    end = _span(second, start[0].year)
    if end and end[1] >= start[0]:
        return start[0], end[1]
    if end and first[1] == second[1]:
        return start[0], end[1]
    end = _span(second, start[0].year + 1)
    if not end:
        return None
    # "from November to January": the last time all of it had begun, when no year says otherwise.
    if first[0] is None and end[0] > today:
        return _year_before(start[0]), _span(second, start[0].year)[1]  # type: ignore[index]
    return start[0], end[1]


def _length(n: str, unit: str) -> int:
    count = float(_WORDS.get(n, 0) or n)
    if unit.startswith("h"):
        return max(1, -(-int(count) // 24)) if count else 0
    if unit.startswith("d"):
        return round(count)
    if unit.startswith("f"):
        return round(count * 14)
    if unit.startswith("w"):
        return round(count * 7)
    if unit.startswith("y"):
        return round(count * 365)
    months = count * 3 if unit.startswith("q") else count
    return round(months / 12 * 365) if months and months % 12 == 0 else round(months * 30)


def _day_ago(text: str, today: date) -> Span:
    """ "3 days ago" is that day, "2 months ago" that calendar month."""
    n, unit = re.fullmatch(r"(.+?)[\s-]*([a-z]+)\s+ago", text).groups()  # type: ignore[union-attr]
    count = 1 if n in {"a", "an"} else _WORDS.get(n) or int(n)
    if unit[0] in "dfw":
        day = today - timedelta(days=count * {"d": 1, "f": 14, "w": 7}[unit[0]])
        return day, day
    unit = {"m": "month", "q": "quarter", "y": "year"}[unit[0]]
    start = _start_of(unit, today)
    end = start
    for _ in range(min(count, 200)):
        end = start - timedelta(days=1)
        start = _start_of(unit, end)
    return start, end


def _written(text: str) -> str:
    """The period as the person wrote it, without the word before it, and with month and day names in capitals."""
    text = re.sub(r"^(?:from|between|since|on|in|for|of)\s+", "", text.strip())
    return re.sub(rf"\b(?:{_any(_MONTHS)}|{_any(_DAY_NAMES)})\b", lambda m: m[0].capitalize(), text)


def _last_weekday(name: str, before: date) -> date:
    """The latest such day before the given one."""
    return before - timedelta(days=(before.weekday() - _DAY_NAMES[name] - 1) % 7 + 1)


def _both(read: Callable[[str], Optional[Span]]) -> list[Span]:
    """Every different way to read a numeric date: day first, then month first. Most texts have one."""
    return list(dict.fromkeys(span for span in (read("dmy"), read("mdy")) if span))


def _found(q: str, today: date) -> Iterator[_Hit]:
    """Every period in the text. A stronger wording has the higher rank."""
    yesterday = today - timedelta(days=1)
    text = q

    def rolling(days: int) -> list[Span]:
        return [(today - timedelta(days=days), yesterday)] if days > 0 else []

    def take(rank: int, hit: re.Match[str], spans: list[Span], swapped: Optional[list[Span]] = None) -> _Hit:
        # What one pattern has read is not read again by a weaker one: "from 15 Nov to 1 Nov" is not "15 Nov".
        nonlocal text
        text = text[: hit.start()] + "#" * (hit.end() - hit.start()) + text[hit.end() :]
        return _Hit(rank, hit.start(), _written(hit[0]), spans, swapped or [])

    def to_date(start: date) -> Span:
        # One that has not begun stays in the future, so that it is asked about.
        return (start, start) if start > today else (start, today if start == today else yesterday)

    def refused(hit: re.Match[str]) -> bool:
        return bool(_NOT_BEFORE.search(text[: hit.start()]) or _NOT_AFTER.search(text[hit.end() :]))

    def latest(written: str) -> Callable[[str], Optional[Span]]:
        def read(order: str) -> Optional[Span]:
            parts = _parts(written, order)
            return _latest(parts, today) if parts else None

        return read

    for hit in _HALF.finditer(text):
        half, year = int(hit["h"] or _NTH[hit["side"]]), int(hit["y"] or hit["y2"])
        yield take(6, hit, [(date(year, half * 6 - 5, 1), _month_end(year, half * 6))])
    for hit in _VAGUE.finditer(text):
        # "since the start of November" is exact, and "by the end of December" is a deadline.
        before = text[: hit.start()]
        if not re.search(r"\b(?:since|from|by|before|until|till|to)\s+$", before) and not _FORECAST.search(text):
            yield take(6, hit, [])
    for hit in _PART.finditer(text):
        if hit["m"].endswith(" month"):
            this = _start_of("month", today)
            begun = this if hit["m"].startswith("this") else _start_of("month", this - timedelta(days=1))
            months = [(begun, _month_end(begun.year, begun.month))]
        else:
            months = [span for span in _both(latest(hit["m"])) if span[0] != span[1]]
        spans = []
        for start, end in months:
            nth, size = _NTH.get(hit["side"], 0), hit["size"]
            if size == "half":
                spans.append((start, start.replace(day=15)) if nth == 1 else (start.replace(day=16), end))
            elif hit["n"] or size.startswith("day") or not nth:
                long = _length(hit["n"] or "one", size)
                spans.append((max(start, end - timedelta(days=long - 1)), end) if not nth else (start, min(end, start + timedelta(days=long - 1))))
            else:
                spans.append((start + timedelta(days=7 * nth - 7), start + timedelta(days=7 * nth - 1)))
        if spans:
            yield take(6, hit, spans)
    for hit in _RANGE.finditer(text):
        # "and" joins two dates only: "costs in May and June" is a range, "may and march" are verbs.
        if not hit["lead"] and any(_ambiguous(hit[k], text[: hit.start()] if k == "a" else "") for k in ("a", "b")):
            continue
        first, last = hit["a"], hit["b"]
        yield take(6, hit, _both(lambda o: _range(first, last, today, o)), [] if re.fullmatch(_NOW, last) else _both(lambda o: _range(last, first, today, o)))
    for pattern in (_DAYS_FIRST, _DAYS_LAST):
        for hit in pattern.finditer(text):
            year = f" {hit['y']}" if hit["y"] else ""
            first, last = f"{hit['d1']} {hit['m']}{year}", f"{hit['d2']} {hit['m']}{year}"
            yield take(6, hit, _both(lambda o: _range(first, last, today, o)), _both(lambda o: _range(last, first, today, o)))
    for hit in _AGO_RANGE.finditer(text):
        end = today if hit["b"] == "today" else yesterday if re.fullmatch(_NOW, hit["b"]) else _day_ago(hit["b"], today)[1]
        yield take(6, hit, [(_day_ago(hit["a"], today)[0], end)])
    for hit in _WEEKDAYS.finditer(text):
        end = today if hit["b"] == "today" else yesterday if re.fullmatch(_NOW, hit["b"]) else _last_weekday(hit["b"], today)
        yield take(6, hit, [(_last_weekday(hit["a"], end + timedelta(days=1)), end)])
    for hit in _SINCE_AGO.finditer(text):
        yield take(5, hit, [to_date(_day_ago(hit["a"], today)[0])])
    for hit in _SINCE.finditer(text):
        read = latest(hit["a"] or hit["b"])
        yield take(5, hit, [to_date(span[0]) for span in _both(read)])
    for hit in _SINCE_WEEKDAY.finditer(text):
        yield take(5, hit, [to_date(_last_weekday(hit["a"], today))])
    for hit in _WEEKEND.finditer(text):
        sunday = _last_weekday("sunday", today)
        if hit["which"] == "this":
            saturday = _start_of("week", today) + timedelta(days=5)
            yield take(5, hit, [(saturday, saturday + timedelta(days=1)) if saturday > today else to_date(saturday)])
        else:
            saturday = sunday - timedelta(days=1)
            yield take(5, hit, [to_date(saturday) if hit["since"] else (saturday, sunday)])
    for hit in _SINCE_WHOLE.finditer(text):
        if hit["unit"] == "yesterday":
            yield take(5, hit, [(yesterday, yesterday)])
        elif hit["which"] in {"last", "previous"}:
            yield take(5, hit, [to_date(_start_of(hit["unit"], _start_of(hit["unit"], today) - timedelta(days=1)))])
        else:
            yield take(5, hit, [to_date(_start_of(hit["unit"], today))])
    for hit in _ROLLING.finditer(text):
        # Cost comes in whole days, so "the last 3 hours" is today.
        short = hit["unit"].startswith("h") and 0 < float(_WORDS.get(hit["n"], 0) or hit["n"]) < 24
        spans = [(today, today)] if short else rolling(_length(hit["n"], hit["unit"]))
        if spans:
            yield take(5, hit, spans)
    for hit in _WHOLE.finditer(text):
        which, unit = hit["which"], hit["unit"]
        if which in {"this", "current"}:
            if unit == "fortnight":
                continue
            yield take(4, hit, [(today, today) if unit == "day" else to_date(_start_of(unit, today))])
        elif unit in {"day", "week", "fortnight"} or which == "past":
            # "the past month" is the last 30 days; "last month" is the calendar month before this one.
            yield take(4, hit, rolling({"day": 1, "week": 7, "fortnight": 14, "month": 30, "quarter": 90, "year": 365}[unit]))
        else:
            end = _start_of(unit, today) - timedelta(days=1)
            yield take(4, hit, [(_start_of(unit, end), end)])
    for hit in _TO_DATE.finditer(text):
        unit = hit["unit"] or {"w": "week", "m": "month", "q": "quarter", "y": "year"}[hit["short"][0]]
        yield take(4, hit, [to_date(_start_of(unit, today))])
    for hit in _QUARTER.finditer(text):
        quarter, year = int(hit["q"] or hit["q2"]), hit["y"] or hit["y2"]
        before = text[: hit.start()]
        if not (_DEADLINE.search(before) or (_FUTURE.search(before) and not _PAST_BASIS.search(before))):
            month = quarter * 3 - 2
            begun = date(int(year), month, 1) if year else date(today.year if date(today.year, month, 1) <= today else today.year - 1, month, 1)
            yield take(4, hit, [(begun, _month_end(begun.year, month + 2))])
    for hit in _WEEKDAY.finditer(text):
        day = _last_weekday(hit["a"] or hit["b"], today)
        yield take(4, hit, [(day, day)])
    for hit in _ONE_DATE.finditer(text):
        before = text[: hit.start()]
        if _ambiguous(hit["a"], before) or _DEADLINE.search(before) or (_FUTURE.search(before) and not _PAST_BASIS.search(before)) or _FORECAST_AFTER.search(text[hit.end() :]):
            continue
        yield take(4, hit, _both(latest(hit["a"])))
    for hit in _YEAR.finditer(text):
        yield take(4, hit, [(date(int(hit["y"]), 1, 1), date(int(hit["y"]), 12, 31))])
    for hit in _AGO.finditer(text):
        before = text[: hit.start()]
        if not _AGE_BEFORE.search(before):
            yield take(3 if _TIED.search(before) else 2, hit, [_day_ago(hit["a"], today)])
    for hit in _BARE.finditer(text):
        spans = rolling(_length(hit["n"], hit["unit"]))
        if spans and not refused(hit):
            yield take(3 if _TIED.search(text[: hit.start()]) else 2, hit, spans)
    for hit in _A_WEEK.finditer(text):
        before = text[: hit.start()]
        tied = bool(_TIED.search(before))
        # "how much can we save a week" asks for a rate, not for a period.
        if not refused(hit) and (tied or not _RATE.search(before)):
            yield take(3 if tied else 2, hit, rolling({"fortnight": 14, "week": 7, "quarter": 90, "year": 365}[hit["unit"]]))
    for hit in _NEAR.finditer(text):
        if not _DEADLINE.search(text[: hit.start()]):
            day = today if hit["day"] == "today" else yesterday
            yield take(1, hit, [(day, day)])


def _ambiguous(word: str, before: str) -> bool:
    """"may", "march" and "mar" are months only after in/for/during/of/since/from, or with a day or a year."""
    return word.strip() in {"may", "march", "mar"} and not re.search(r"\b(?:in|for|during|of|since|from|between|last|month of)\s+(?:the\s+)?$", before)


def _text(start: date, end: date) -> str:
    """1 to 30 November 2026, with the year or month written once when both days share it."""
    last = f"{end.day} {_LABELS[end.month - 1]} {end.year}"
    if start == end:
        return last
    if start.year != end.year:
        return f"{start.day} {_LABELS[start.month - 1]} {start.year} to {last}"
    return f"{start.day} to {last}" if start.month == end.month else f"{start.day} {_LABELS[start.month - 1]} to {last}"


def _period(start: date, end: date, today: date) -> Optional[dict[str, Any]]:
    """One checked period: not in the future, not reversed, and no longer than Azure answers in one query."""
    if start > today or end < start:
        return None
    end = min(end, today if start == today else max(start, today - timedelta(days=1))) if end > today else end
    note = ""
    if start <= _year_before(end):
        start = end - timedelta(days=MAX_DAYS - 1)
        note = f"Azure answers for about one year at a time, so only the last {MAX_DAYS} days of it are covered"
    days = (end - start).days + 1
    label = f"the last {days} days" if end == today - timedelta(days=1) and days > 1 else _text(start, end)
    return {"days": days, "from": start.isoformat(), "to": end.isoformat(), "label": label, "note": note}


def _unclear(hit: _Hit, today: date, usable: list[dict[str, Any]]) -> dict[str, Any]:
    """What to ask about a period that is named but cannot be used: {reply, question, suggestions}."""

    def texts(spans: list[Span]) -> list[str]:
        periods = [_period(start, end, today) for start, end in spans]
        return [_text(date.fromisoformat(p["from"]), date.fromisoformat(p["to"])) for p in periods if p]

    none_yet = "so no cost report was made yet."
    if len(usable) > 1:
        names = [_text(date.fromisoformat(p["from"]), date.fromisoformat(p["to"])) for p in usable]
        return {"reply": f"{hit.text} can be read in two ways, {none_yet}", "question": f"Did you mean {' or '.join(names)}?", "suggestions": names}
    if not hit.spans:
        return {"reply": f"{hit.text} does not tell me the exact days, {none_yet}", "question": "Which days should the report cover? For example 1 to 15 November 2026.", "suggestions": []}
    if all(end < start for start, end in hit.spans):
        names = texts(hit.swapped)
        return {
            "reply": f"The period {hit.text} ends before it starts, {none_yet}",
            "question": f"Did you mean {' or '.join(names)}?" if names else "Which days should the report cover?",
            "suggestions": names,
        }
    names = texts([(_year_before(start), _year_before(end)) for start, end in hit.spans])
    return {
        "reply": f"The period {hit.text} has not begun yet, {none_yet}",
        "question": f"Did you mean {' or '.join(names)}, or another past period?" if names else "Which past period should the report cover?",
        "suggestions": [*names, "the last 30 days"],
    }


def _said(question: str) -> list[str]:
    """What the person wrote, newest first. The service adds an answer to the open question after it, and its own notes."""
    text = re.split(r"\n\n\(earlier in this chat|\n\nyou already asked|\nattached file:", question or "", maxsplit=1, flags=re.I)[0]
    parts = re.split(r"\n\nmore context from the person:", text, flags=re.I)
    return [re.sub(r"\s+", " ", part.lower()).strip() for part in reversed(parts)]


def read_period(question: str, today: Optional[date] = None) -> tuple[Optional[dict[str, Any]], Optional[dict[str, Any]]]:
    """(period, unclear). The period the question names, or what to ask when it names one that cannot be used.
    Both are None when it names none. An answer to an earlier question counts before that question."""
    today = today or _utc_today()
    for text in _said(question):
        for hit in sorted(_found(text, today), key=lambda h: (-h.rank, h.at)):
            usable = [p for p in (_period(start, end, today) for start, end in hit.spans) if p]
            if len(usable) == 1:
                return usable[0], None
            # "estimate for January 2027" asks for a forecast, which is made from the default period.
            if not usable and hit.spans and all(start > today for start, _ in hit.spans) and _FORECAST.search(text):
                continue
            return None, _unclear(hit, today, usable)
    return None, None


def review_period(question: str, today: Optional[date] = None) -> Optional[dict[str, Any]]:
    """The period the question names as {days, from, to, label, note}, inclusive ISO dates (UTC); None when it names none.

    With several, the one tied to last/past/since/from wins over a bare one: "90 days usage, and move blobs older than
    30 days" is 90. `note` says when the period was cut to a year.
    """
    return read_period(question, today)[0]


def unclear_period(question: str, today: Optional[date] = None) -> Optional[dict[str, Any]]:
    """{reply, question, suggestions} when the question names a period that has two readings, is reversed, or is ahead."""
    return read_period(question, today)[1]


def drafted_period(args: dict[str, Any], today: Optional[date] = None) -> Optional[dict[str, Any]]:
    """The period a model drafted from the chat as from/to or days, checked the same way. None when it is not usable."""
    today = today or _utc_today()
    try:
        ends = [date.fromisoformat(str(args.get(key) or "").strip()) for key in ("from", "to")]
        return _period(ends[0], ends[1], today)
    except ValueError:
        pass
    days = str(args.get("days") or "").strip()
    if not re.fullmatch(r"\d{1,4}", days) or int(days) < 1:
        return None
    return _period(today - timedelta(days=int(days)), today - timedelta(days=1), today)


def period_args(period: Optional[dict[str, Any]], today: Optional[date] = None) -> dict[str, str]:
    """Tool args: days always, from and to only when the period does not simply end yesterday."""
    if not period:
        return {"days": str(DEFAULT_DAYS)}
    args = {"days": str(period["days"])}
    if period["to"] != ((today or _utc_today()) - timedelta(days=1)).isoformat():
        args |= {"from": period["from"], "to": period["to"]}
    return args


def is_month_to_date(period: dict[str, Any], today: Optional[date] = None) -> bool:
    today = today or _utc_today()
    return period["from"] == today.replace(day=1).isoformat() and period["to"] >= (today - timedelta(days=1)).isoformat()
