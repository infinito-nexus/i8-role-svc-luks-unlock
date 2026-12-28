from dataclasses import replace

from luks_unlock.policy import history

A = history.Entry("a" * 64, 60)
B = history.Entry("b" * 64, 300)
C = history.Entry("c" * 64, 30)


def exported(*entries):
    current = history.EMPTY
    for entry in entries:
        current, _ = history.export(current, entry, entry.sha256[:1])
    return current


def test_unconfirmed_server_keeps_every_export_and_raises_to_longest_retry():
    current = exported(A, B)
    assert current.entries == (A, B)
    assert history.timing(current, 600, 300) == (600, 600)


def test_repeated_latest_export_is_unchanged():
    current = exported(A)
    again, changed = history.export(current, A, "later")
    assert not changed
    assert again == current


def test_confirmation_of_latest_lowers_to_configured_values():
    confirmed = history.confirm(exported(B, C), C.sha256)
    assert confirmed == replace(history.EMPTY, entries=(C,), active=True, export="c")
    assert history.timing(confirmed, 600, 300) == (600, 300)


def test_confirmation_of_older_entry_drops_entries_before_it():
    confirmed = history.confirm(exported(A, B, C), B.sha256)
    assert confirmed.entries == (B, C)
    assert history.timing(confirmed, 120, 120) == (600, 600)


def test_revert_export_with_repeated_sha256_confirms_the_newest_match():
    reverted = exported(A, B, history.Entry(A.sha256, 60))
    confirmed = history.confirm(reverted, A.sha256)
    assert confirmed.entries == (history.Entry(A.sha256, 60),)
    assert history.timing(confirmed, 600, 300) == (600, 300)


def test_unknown_confirmation_changes_nothing():
    assert history.confirm(exported(A, B), C.sha256) is None


def test_round_trip_through_state_dict():
    current = history.confirm(exported(A, B), A.sha256)
    assert history.from_dict(history.to_dict(current)) == current
