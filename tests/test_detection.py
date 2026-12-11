from sentinel.detection import RuleSettings, model_features, rule_alerts
from sentinel.ingest import parse_csv


def log(*records):
    header = "timestamp,username,ip_address,status\n"
    rows = [f"2025-01-06T09:{time}Z,{name},{ip},{status}\n" for time, name, ip, status in records]
    return parse_csv((header + "".join(rows)).encode())


IP = "198.51.100.42"


def test_repeated_ip_failures_threshold_crosses_minute_boundary():
    events = log(*[(time, "a", IP, "failed") for time in ["00:58", "01:00", "03:00", "04:00", "05:58"]])
    alerts = rule_alerts(events, RuleSettings())
    assert list(alerts) == [6]
    assert alerts[6][0][0] == "Repeated IP failures"
    assert "CSV row 2" in alerts[6][0][1]


def test_just_outside_window_by_one_nanosecond():
    events = log(*[(time, "a", IP, "failed") for time in ["00:58", "01:00", "03:00", "04:00", "05:58.000000001"]])
    assert rule_alerts(events, RuleSettings()) == {}
    assert model_features(events).iloc[-1]["failures_per_ip"] == 4


def test_five_unique_users_in_a_window():
    events = log(*[("01:00", user, IP, "success") for user in ["a", "b", "b", "c", "d", "e"]])
    assert [name for name, _ in rule_alerts(events, RuleSettings())[7]] == ["Multiple usernames"]
    assert list(rule_alerts(events, RuleSettings())) == [7]


def test_success_after_failures_uses_username_ip_and_original_tie_order():
    events = log(*[("00:00", "a", IP, "failed")] * 4, ("05:00", "a", IP, "failed"),
                 ("05:00", "different", IP, "success"), ("05:00", "a", "192.0.2.2", "success"),
                 ("05:00", "a", IP, "success"), ("05:00", "a", IP, "failed"))
    settings = RuleSettings(ip_failures=30)
    alerts = rule_alerts(events, settings)
    assert list(alerts) == [9]
    assert alerts[9][0][0] == "Success after failures"
    assert "5 matching failures" in alerts[9][0][1]


def test_success_excludes_later_rows_at_same_timestamp():
    events = log(("00:00", "a", IP, "success"), *[("00:00", "a", IP, "failed")] * 5)
    assert 2 not in rule_alerts(events, RuleSettings())


def test_windows_expire_distinct_users_and_keep_ips_separate():
    events = log(("00:00", "a", IP, "success"), ("04:00", "b", IP, "success"),
                 ("06:00", "a", IP, "failed"), ("06:00", "c", "192.0.2.2", "failed"))
    features = model_features(events)
    assert features.values.tolist() == [[1, 0, 1, 9], [2, 0, 2, 9], [2, 1, 2, 9], [1, 1, 1, 9]]


def test_configurable_rule_window_does_not_change_ml_features():
    events = log(("00:00", "a", IP, "failed"), ("06:00", "a", IP, "failed"))
    assert rule_alerts(events, RuleSettings(ip_failures=2)) == {}
    assert 3 in rule_alerts(events, RuleSettings(window_minutes=6, ip_failures=2))
    assert model_features(events).iloc[-1]["failures_per_ip"] == 1


def test_rule_switches_disable_only_their_own_detection():
    events = log(("00:00", "a", IP, "failed"), ("01:00", "b", IP, "failed"), ("02:00", "a", IP, "success"))
    thresholds = {"ip_failures": 2, "distinct_usernames": 2, "prior_pair_failures": 1}
    expected = {"Repeated IP failures", "Multiple usernames", "Success after failures"}
    switches = {
        "repeated_ip_enabled": "Repeated IP failures",
        "multiple_users_enabled": "Multiple usernames",
        "success_after_failures_enabled": "Success after failures",
    }
    for switch, name in switches.items():
        alerts = rule_alerts(events, RuleSettings(**thresholds, **{switch: False}))
        assert {rule for reasons in alerts.values() for rule, _ in reasons} == expected - {name}
