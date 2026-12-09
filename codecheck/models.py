from dataclasses import dataclass, asdict
from enum import IntEnum


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, name: str) -> "Severity":
        try:
            return cls[name.strip().upper()]
        except KeyError:
            raise ValueError(f"unknown severity: {name!r}")


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Severity
    title: str
    message: str
    path: str
    line: int = 0
    fix: str = ""
    category: str = "security"  # security | best-practice | completeness
    snippet: str = ""  # the offending source line (omitted for secret-related rules)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.name
        from .fixes import guide_for  # local import: fixes has no dependencies, this just avoids load-order issues
        d["how_to_fix"] = guide_for(self.rule_id)
        return d
