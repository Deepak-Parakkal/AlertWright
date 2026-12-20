"""Best-effort redaction of sensitive values before text reaches an AI model."""

import re

OCTET = r"(?:25[0-5]|2[0-4]\d|1?\d?\d)"
IPV4 = re.compile(rf"\b(?:{OCTET}\.){{3}}{OCTET}\b")
EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


class Redactor:
    """Replace sensitive values with stable placeholders such as <IP_1>.

    The same value always gets the same placeholder within one Redactor, so
    relationships survive ("same IP twice") without revealing the value.
    The mapping stays local and is never sent to an AI.

    Known limits: IPv6 addresses and usernames are not detected yet.
    """

    def __init__(self, known_names=()):
        self.mapping = {}  # placeholder -> original value
        self._by_value = {}  # (kind, original) -> placeholder
        self._counters = {}
        self._known = sorted((n for n in known_names if n), key=len, reverse=True)

    def _placeholder(self, kind, value):
        key = (kind, value)
        if key not in self._by_value:
            number = self._counters.get(kind, 0) + 1
            self._counters[kind] = number
            placeholder = f"<{kind}_{number}>"
            self._by_value[key] = placeholder
            self.mapping[placeholder] = value
        return self._by_value[key]

    def redact(self, text):
        for name in self._known:
            text = text.replace(name, self._placeholder("HOST", name))
        text = EMAIL.sub(lambda m: self._placeholder("EMAIL", m.group(0)), text)
        text = IPV4.sub(lambda m: self._placeholder("IP", m.group(0)), text)
        return text
