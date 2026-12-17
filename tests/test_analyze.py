from analyze import summarize

def test_unknown_is_not_low_and_fixes_are_split():
    rows = [{"score": None, "vulns": [{"fix": True}]},
            {"score": 3, "vulns": [{"fix": True}, {"fix": False}]}]
    s = summarize(rows)
    assert (s["unknown_score"], s["low_score"]) == (1, 1)
    assert (s["all_fixes_listed"], s["some_without_fix"]) == (1, 1)
