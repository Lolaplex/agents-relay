"""Turn-ending metadata projection."""
import pytest

from agents_relay.turn_end import turn_end


def test_empty_metadata_means_nothing_is_wanted():
    assert turn_end({}) == {}
    assert turn_end({"interrupted": False}) == {}
    assert turn_end({"interrupted": "stopped", "error": "halted"}) == {}


def test_question_projects_text_and_bounded_options():
    out = turn_end({"question": {
        "question": "q" * 501,
        "options": ["one", "", "two" + "x" * 300, "three", "four", "five", "six", "seven"],
    }})
    assert out["kind"] == "question"
    assert out["text"] == "q" * 500
    assert out["options"] == [
        "one", "two" + "x" * 197, "three", "four", "five", "six"]


def test_question_wins_over_interrupted():
    out = turn_end({
        "question": {"question": "choose", "options": ["a"]},
        "interrupted": "failed",
        "error": "boom",
    })
    assert out == {"kind": "question", "text": "choose", "options": ["a"]}


@pytest.mark.parametrize("value", ["failed", "restart"])
def test_failed_and_restart_project_failed(value):
    assert turn_end({"interrupted": value, "error": "bad"}) == {
        "kind": "failed", "text": "bad", "options": []}


def test_limit_projects_limit():
    assert turn_end({"interrupted": "limit", "error": "quota"}) == {
        "kind": "limit", "text": "quota", "options": []}


def test_true_interrupted_needs_an_error():
    assert turn_end({"interrupted": True, "error": "bad"}) == {
        "kind": "failed", "text": "bad", "options": []}
    assert turn_end({"interrupted": True}) == {}
    assert turn_end({"interrupted": True, "error": ""}) == {}


def test_error_is_cut_to_500_characters():
    out = turn_end({"interrupted": "failed", "error": "e" * 501})
    assert out["text"] == "e" * 500


@pytest.mark.parametrize("value", [
    None, [], "", 1, {"question": "bad"}, {"question": {"question": 2}},
    {"interrupted": object()},
])
def test_malformed_input_returns_empty_and_never_raises(value):
    assert turn_end(value) == {}


def test_a_question_survives_missing_or_partly_broken_options():
    assert turn_end({"question": {"question": "x"}}) == {"kind": "question", "text": "x", "options": []}
    assert turn_end({"question": {"question": "x", "options": ["a", None]}})["options"] == ["a"]
