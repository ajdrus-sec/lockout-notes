"""Summarise the bad-password checks leading up to each Windows account lockout."""

import argparse
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import xml.etree.ElementTree as ET


@dataclass(frozen=True)
class Event:
    time: datetime
    user: str
    computer: str
    record: int
    kind: int
    workstation: str


def parse(path):
    root = ET.parse(path).getroot()
    if root.tag.split("}")[-1] not in {"Event", "Events"}:
        raise ValueError(f"{path}: expected Event or Events XML")
    nodes = [root] if root.tag.split("}")[-1] == "Event" else list(root)
    for index, node in enumerate(nodes, 1):
        system = node.find("{*}System")
        if system is None:
            raise ValueError(f"{path}: missing System in event {index}")
        provider = system.find("{*}Provider")
        if provider is None or provider.get("Name") != "Microsoft-Windows-Security-Auditing":
            continue
        kind = system.findtext("{*}EventID")
        if kind not in {"4776", "4740"}:
            continue
        data = {d.get("Name"): (d.text or "").strip()
                for d in node.findall("{*}EventData/{*}Data")}
        if kind == "4776" and data.get("Status", "").lower() != "0xc000006a":
            continue

        try:
            user = data["TargetUserName"]
            computer = system.findtext("{*}Computer", "").strip()
            record = int(system.findtext("{*}EventRecordID", ""))
            stamp = system.find("{*}TimeCreated")
            if not user or not computer or stamp is None:
                raise ValueError("missing user, computer or time")
            time = datetime.fromisoformat(stamp.attrib["SystemTime"].replace("Z", "+00:00"))
            if time.tzinfo is None:
                raise ValueError("timestamp needs an offset")
        except (ValueError, KeyError) as err:
            raise ValueError(f"{path}: event {index}: {err}") from err

        source = data.get("Workstation", "")
        yield Event(time.astimezone(timezone.utc), user, computer, record, int(kind),
                    source.upper() if source not in ("", "-") else "(unknown)")


def correlate(events, minutes):
    # A second export often overlaps the first. Record numbers are local to a host.
    unique = {}
    for event in events:
        key = event.computer.casefold(), event.record
        if key in unique and unique[key] != event:
            raise ValueError(f"conflicting record {event.record} on {event.computer}")
        unique[key] = event

    history = defaultdict(deque)
    for event in sorted(unique.values(), key=lambda e: (e.time, e.record, e.computer)):
        attempts = history[event.user.casefold()]
        cutoff = event.time - timedelta(minutes=minutes)
        while attempts and attempts[0].time < cutoff:
            attempts.popleft()
        if event.kind == 4776:
            attempts.append(event)
        else:
            yield event, Counter(a.workstation for a in attempts)
            attempts.clear()


def report(events, minutes):
    lines = []
    for lock, sources in correlate(events, minutes):
        stamp = lock.time.strftime("%Y-%m-%d %H:%M:%S UTC")
        lines.append(f"{stamp}  {lock.user}  {lock.computer} #{lock.record}")
        if sources:
            for name, count in sources.most_common():
                lines.append(f"  {name}  4776 bad password: {count}")
        else:
            lines.append("  No matching 4776 bad-password checks in this window.")
    return "\n".join(lines) or "No 4740 lockouts in the supplied export."


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exports", type=Path, nargs="+", help="Security XML from one domain")
    parser.add_argument("--minutes", type=int, default=10, help="look back per lockout (default: 10)")
    args = parser.parse_args()
    if not 1 <= args.minutes <= 1440:
        parser.error("--minutes must be between 1 and 1440")
    try:
        print(report((e for path in args.exports for e in parse(path)), args.minutes))
    except (OSError, ET.ParseError, ValueError) as err:
        print(f"lockout: {err}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
