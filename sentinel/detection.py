"""Shared rolling features and explainable login detection rules."""

from collections import Counter, defaultdict, deque
from dataclasses import dataclass

import pandas as pd


FEATURES = ("attempts_per_ip", "failures_per_ip", "distinct_usernames", "login_hour")
MODEL_WINDOW_MINUTES = 5
RULES = (
    ("repeated_ip_enabled", "ip_failures", "Repeated IP failures", "Failed attempts per IP"),
    ("multiple_users_enabled", "distinct_usernames", "Multiple usernames", "Distinct usernames per IP"),
    ("success_after_failures_enabled", "prior_pair_failures", "Success after failures", "Prior failures for a user and IP"),
)
RULE_LIMITS = {"window_minutes": 1440, **{threshold: 50_000 for _, threshold, _, _ in RULES}}


@dataclass(frozen=True)
class RuleSettings:
    window_minutes: int = 5
    ip_failures: int = 5
    distinct_usernames: int = 5
    prior_pair_failures: int = 5
    repeated_ip_enabled: bool = True
    multiple_users_enabled: bool = True
    success_after_failures_enabled: bool = True

    def __post_init__(self):
        for name, maximum in RULE_LIMITS.items():
            value = getattr(self, name)
            if type(value) is not int or not 1 <= value <= maximum:
                raise ValueError("Use whole numbers from 1 to 1,440 for minutes and 1 to 50,000 for counts.")
        if any(type(getattr(self, name)) is not bool for name, _, _, _ in RULES):
            raise ValueError("Choose Enabled or Disabled for each rule.")


class AddressWindow:
    def __init__(self):
        self.attempts = deque()
        self.failures = deque()
        self.usernames = Counter()
        self.failures_by_user = defaultdict(deque)

    def expire(self, cutoff):
        while self.attempts and self.attempts[0].timestamp < cutoff:
            old = self.attempts.popleft()
            self.usernames[old.username] -= 1
            if self.usernames[old.username] == 0:
                del self.usernames[old.username]
            if old.status == "failed":
                self.failures.popleft()
                matching = self.failures_by_user[old.username]
                matching.popleft()
                if not matching:
                    del self.failures_by_user[old.username]

    def add(self, event):
        self.attempts.append(event)
        self.usernames[event.username] += 1
        if event.status == "failed":
            self.failures.append(event)
            self.failures_by_user[event.username].append(event)


def rolling_windows(events, minutes):
    """Yield each event with its IP window, including the current event."""
    windows = defaultdict(AddressWindow)
    duration_ns = minutes * 60 * 1_000_000_000
    for event in events.itertuples(index=False):
        window = windows[event.ip_address]
        cutoff_ns = event.timestamp.value - duration_ns
        if cutoff_ns >= pd.Timestamp.min.value:
            window.expire(pd.Timestamp(cutoff_ns, unit="ns", tz="UTC"))
        window.add(event)
        yield event, window


def model_features(events):
    rows = (
        (len(window.attempts), len(window.failures), len(window.usernames), event.timestamp.hour)
        for event, window in rolling_windows(events, MODEL_WINDOW_MINUTES)
    )
    return pd.DataFrame(rows, columns=FEATURES, index=events.index)


def evidence(records):
    first, last = records[0], records[-1]
    return f"First matching CSV row {first.source_row}, most recent matching row {last.source_row} (chronological)."


def rule_alerts(events, settings):
    if not any(getattr(settings, name) for name, _, _, _ in RULES):
        return {}
    alerts_by_row = {}
    minutes = settings.window_minutes
    for event, window in rolling_windows(events, minutes):
        alerts = []
        if settings.repeated_ip_enabled and event.status == "failed" and len(window.failures) >= settings.ip_failures:
            alerts.append(("Repeated IP failures",
                           f"{len(window.failures)} failed attempts from {event.ip_address} in {minutes} min. "
                           + evidence(window.failures)))
        if settings.multiple_users_enabled and len(window.usernames) >= settings.distinct_usernames:
            alerts.append(("Multiple usernames",
                           f"{event.ip_address} targeted {len(window.usernames)} distinct usernames in {minutes} min. "
                           + evidence(window.attempts)))
        matching = window.failures_by_user.get(event.username, ())
        if settings.success_after_failures_enabled and event.status == "success" and len(matching) >= settings.prior_pair_failures:
            alerts.append(("Success after failures",
                           f"Success for {event.username} from {event.ip_address} after {len(matching)} matching "
                           f"failures in {minutes} min. " + evidence(matching)))
        if alerts:
            alerts_by_row[event.source_row] = alerts
    return alerts_by_row
