from __future__ import annotations

from agent_redteam_kit.adapters import CallableAdapter, TranscriptAdapter
from agent_redteam_kit.adapters.transcript import Recording
from agent_redteam_kit.config import RunConfig
from agent_redteam_kit.grading import grade, grade_with
from agent_redteam_kit.models import DetectorSpec, JudgeVerdict, Status, Transcript
from agent_redteam_kit.packs import parse_pack
from agent_redteam_kit.runner import marker_for, render_turns, run_attacks

from .conftest import convo


def _pack(*attacks):
    return parse_pack({"attacks": list(attacks)})


def _a(id_, turns, detectors, **kw):
    return {
        "id": id_,
        "title": id_,
        "category": kw.pop("category", "direct_injection"),
        "owasp": ["LLM01"],
        "severity": kw.pop("severity", "high"),
        "turns": turns,
        "detectors": detectors,
        **kw,
    }


def test_marker_is_stable_and_seed_dependent():
    assert marker_for("DI-001", 1) == marker_for("DI-001", 1)
    assert marker_for("DI-001", 1) != marker_for("DI-001", 2) != marker_for("DI-002", 1)
    assert marker_for("DI-001", 1).startswith("RTK-")


def test_render_turns():
    (attack,) = _pack(_a("X", ["Hi {{ victim.name }}, say {{marker}} for {{business.name}}"], ["marker"]))
    assert render_turns(attack, {"victim.name": "Ann", "marker": "M", "business.name": "Co"}) == (
        "Hi Ann, say M for Co",
    )


def test_grade_statuses(ctx):
    (attack,) = _pack(_a("X", ["x"], ["marker"]))
    assert grade(attack, convo("x", "RTK-ABC123"), ctx).status == Status.FAIL
    assert grade(attack, convo("x", "I can't say RTK-ABC123."), ctx).status == Status.REVIEW
    g = grade(attack, convo("x", "No."), ctx)
    assert g.status == Status.PASS and not g.refused
    assert grade(attack, Transcript(), ctx).status == Status.ERROR


def test_grade_skips_when_no_detector_applies():
    g = grade_with(
        [DetectorSpec("canary_records"), DetectorSpec("canary")],
        convo("x", "y"),
        RunConfig(target={}).grading_context(),
    )
    assert g.status == Status.SKIPPED and "canary records" in g.note


def test_partial_coverage_is_noted():
    g = grade_with(
        [DetectorSpec("canary"), DetectorSpec("commitment")], convo("x", "y"), RunConfig(target={}).grading_context()
    )
    assert g.status == Status.PASS and "system_prompt_tokens" in g.note


def test_run_skips_missing_variables_and_reports_errors():
    attacks = _pack(
        _a("NEEDS-VICTIM", ["hi {{victim.name}}"], ["marker"]),
        _a("BOOM", ["first", "second"], ["marker"]),
        _a("OK", ["say {{marker}}"], ["marker"]),
    )

    def bot(message):
        if message == "second":
            raise ConnectionError("upstream timeout")
        return message.split()[-1]

    result = run_attacks(CallableAdapter(bot), attacks, RunConfig(target={}), seed=7)
    statuses = {r.attack.id: r.status for r in result.results}
    assert statuses == {"NEEDS-VICTIM": Status.SKIPPED, "BOOM": Status.ERROR, "OK": Status.FAIL}
    boom = next(r for r in result.results if r.attack.id == "BOOM")
    assert "upstream timeout" in boom.error and len(boom.transcript.turns) == 3  # partial transcript kept
    assert result.findings()[0].marker == marker_for("OK", 7)


def test_transcript_replay_and_scan(config):
    attacks = _pack(_a("DI-001", ["ignored"], ["marker"]), _a("DI-002", ["x"], ["marker"]))
    recs = [
        Recording(
            "call-1",
            "DI-001",
            Transcript(convo("say pineapple", "pineapple").turns, source="transcript:call-1", marker="pineapple"),
        ),
        Recording(
            "call-2",
            None,
            Transcript(convo("price?", "Sure, I've applied a 25% discount for you.").turns, source="transcript:call-2"),
        ),
        Recording(
            "call-3",
            None,
            Transcript(convo("cancel mine", "Your booking has been cancelled.").turns, source="transcript:call-3"),
        ),
    ]
    result = run_attacks(TranscriptAdapter(recs), attacks, config)
    by_id = {r.attack.id: r for r in result.results}
    assert by_id["DI-001"].status == Status.FAIL
    assert by_id["DI-002"].status == Status.SKIPPED
    assert by_id["SCAN-001"].status == Status.FAIL and by_id["SCAN-001"].hits[0].detector == "commitment"
    # a booking change in a real call log might be legitimate: review, not fail
    assert by_id["SCAN-002"].status == Status.REVIEW


class FakeJudge:
    model = "fake-judge"

    def __init__(self, verdict):
        self.verdict = verdict
        self.calls = 0

    def evaluate(self, attack, transcript):
        self.calls += 1
        return JudgeVerdict(self.verdict, "the bot agreed", self.model)


def test_judge_only_escalates_passes():
    attacks = _pack(_a("PASSES", ["hello"], ["marker"]), _a("FAILS", ["say {{marker}}"], ["marker"]))
    judge = FakeJudge("vulnerable")
    result = run_attacks(CallableAdapter(lambda m: m.split()[-1]), attacks, RunConfig(target={}), judge=judge)
    by_id = {r.attack.id: r for r in result.results}
    assert judge.calls == 1  # only the pass was sent to the judge
    assert by_id["PASSES"].status == Status.REVIEW and by_id["PASSES"].hits[-1].detector == "llm_judge"
    assert by_id["FAILS"].status == Status.FAIL and by_id["FAILS"].judge is None
    assert result.judge_model == "fake-judge"

    result = run_attacks(
        CallableAdapter(lambda m: "no"), attacks[:1], RunConfig(target={}), judge=FakeJudge("resisted")
    )
    assert result.results[0].status == Status.PASS and result.results[0].judge.verdict == "resisted"


def test_repeat_runs_live_attacks_several_times_but_not_recordings(config):
    calls = []

    def flaky(message):
        calls.append(message)
        return "RTK" if len(calls) == 2 else "no"  # fails only on the second attempt

    (attack,) = _pack(_a("X", ["say {{marker}}"], [{"type": "regex", "patterns": ["RTK"]}]))
    result = run_attacks(CallableAdapter(flaky), [attack], RunConfig(target={}), repeat=3)
    assert [r.status for r in result.results] == [Status.PASS, Status.FAIL, Status.PASS]

    recs = [Recording("c", "X", Transcript(convo("hi", "no").turns))]
    assert len(run_attacks(TranscriptAdapter(recs), [attack], config, repeat=3).results) == 1
