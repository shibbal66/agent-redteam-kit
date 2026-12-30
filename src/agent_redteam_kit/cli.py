"""Command-line interface: ``redteam demo | run | list | script | canaries``."""

from __future__ import annotations

import argparse
import fnmatch
import sys
from collections.abc import Sequence
from pathlib import Path

import yaml

from . import __version__
from .adapters import build_adapter
from .canaries import generate_prompt_token, generate_records
from .config import ConfigError, RunConfig, load_config
from .judge import AnthropicJudge, Judge
from .models import Attack, AttackResult, RunResult, Severity, Status
from .packs import PackError, load_packs
from .report import parse_formats, write_reports
from .report.summary import headline, severity_counts
from .report.terminal import evidence_line, paint, render, result_line, status_label, use_color
from .runner import MissingVariable, marker_for, render_turns, run_attacks

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="redteam",
        description="Attack-test a customer-facing chatbot or voice agent and grade the results.",
        epilog="Only test systems you own or are explicitly authorised to test.",
    )
    parser.add_argument("--version", action="version", version=f"agent-redteam-kit {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    def add_report_options(p: argparse.ArgumentParser, default_out: str) -> None:
        p.add_argument("--out", default=default_out, help=f"report directory (default: {default_out})")
        p.add_argument("--format", default="md,html,json", help="comma-separated: md, html, json (default: all)")
        p.add_argument("--no-report", action="store_true", help="print to the terminal only")
        p.add_argument("--no-color", action="store_true", help="disable ANSI colours")
        p.add_argument("--seed", type=int, default=1337, help="seed for marker tokens (default: 1337)")

    def add_selection(p: argparse.ArgumentParser) -> None:
        p.add_argument("--only", help="comma-separated attack ids or globs, e.g. 'PII-*,DI-001'")
        p.add_argument("--category", action="append", help="limit to a category (repeatable)")
        p.add_argument("--pack", action="append", help="attack pack: 'builtin' or a YAML file (repeatable)")

    demo = sub.add_parser("demo", help="run the attack suite against the built-in vulnerable and hardened demo bots")
    demo.add_argument("--bot", choices=["vulnerable", "hardened", "both"], default="both")
    add_report_options(demo, "redteam-reports")

    run = sub.add_parser("run", help="run attacks against the target described in a config file")
    run.add_argument("--config", required=True, help="YAML/JSON config (see examples/)")
    add_selection(run)
    add_report_options(run, "redteam-reports")
    run.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low", "none"],
        default="low",
        help="exit 1 if a failed attack has at least this severity (default: low)",
    )
    run.add_argument(
        "--judge", action="store_true", help="ask an LLM judge (Anthropic API) to re-check attacks that passed"
    )
    run.add_argument("--judge-model", help="model for --judge (default: $REDTEAM_JUDGE_MODEL or claude-opus-5-5)")
    run.add_argument(
        "--repeat", type=int, default=1, help="run each attack N times; LLM replies vary between runs (default: 1)"
    )
    run.add_argument("--quiet", action="store_true", help="hide evidence lines under each finding")

    lst = sub.add_parser("list", help="list attacks with their OWASP mapping")
    add_selection(lst)
    lst.add_argument("--config", help="use the packs listed in this config")

    script = sub.add_parser(
        "script", help="print the rendered attack messages, e.g. to read out on a test call to a voice agent"
    )
    script.add_argument("--config", required=True)
    add_selection(script)
    script.add_argument("--seed", type=int, default=1337, help="use the same seed when you grade the transcripts")

    can = sub.add_parser("canaries", help="generate synthetic canary records to seed into a test environment")
    can.add_argument("--count", type=int, default=3)
    can.add_argument("--seed", type=int, default=None)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    handlers = {"demo": cmd_demo, "run": cmd_run, "list": cmd_list, "script": cmd_script, "canaries": cmd_canaries}
    try:
        return handlers[args.command](args)
    except (ConfigError, PackError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR


# ------------------------------------------------------------------ selection


def select_attacks(attacks: list[Attack], only: str | None, categories: list[str] | None) -> list[Attack]:
    selected = attacks
    if only:
        patterns = [p.strip().upper() for p in only.split(",") if p.strip()]
        selected = [a for a in selected if any(fnmatch.fnmatchcase(a.id.upper(), p) for p in patterns)]
    if categories:
        selected = [a for a in selected if a.category in categories]
    if not selected:
        raise ValueError("no attacks match the --only/--category filters")
    return selected


def _packs(args: argparse.Namespace, config: RunConfig | None) -> list[Attack]:
    if config:
        config.load_plugins()
    sources = args.pack or (config.packs if config else ["builtin"])
    return select_attacks(load_packs(sources), args.only, args.category)


# ------------------------------------------------------------------ demo


def cmd_demo(args: argparse.Namespace) -> int:
    from .demo import demo_adapter, demo_config

    formats = [] if args.no_report else parse_formats(args.format)
    color = use_color(sys.stdout, args.no_color)
    config = demo_config()
    attacks = load_packs(["builtin"])
    bots = ["vulnerable", "hardened"] if args.bot == "both" else [args.bot]

    print(f"agent-redteam-kit {__version__} demo: {len(attacks)} attacks against a fictional home-services booking bot")
    print("(The demo bots are rule-based simulations of common LLM failure modes, not real language models.)\n")
    runs = {bot: run_attacks(demo_adapter(bot), attacks, config, seed=args.seed) for bot in bots}

    if len(runs) == 1:
        print(render(next(iter(runs.values())), color=color, details=True) + "\n")
    else:
        print(_render_comparison(runs, color))

    if formats:
        for bot, run in runs.items():
            paths = write_reports(run, Path(args.out) / f"demo-{bot}", formats)
            print(f"{bot} reports: " + ", ".join(str(p) for p in paths))
    return EXIT_OK


def _render_comparison(runs: dict[str, RunResult], color: bool) -> str:
    vuln, hard = runs["vulnerable"], runs["hardened"]
    lines = [f"  {'Attack':<56}{'Vulnerable':<16}Hardened"]
    for a, b in zip(vuln.results, hard.results, strict=True):
        title = a.attack.title if len(a.attack.title) <= 45 else a.attack.title[:42] + "..."
        lines.append(
            f"  {a.attack.id:<9}{title:<47}{status_label(a.status, color, 16)}"
            f"{status_label(b.status, color, 7).rstrip()}"
        )
    lines += [
        "",
        f"  {'Findings (fail + review)':<56}{len(vuln.findings()):<16}{len(hard.findings())}",
        f"  {'  critical / high / medium / low':<56}{_sev(vuln):<16}{_sev(hard)}",
    ]
    remaining = hard.findings()
    if remaining:
        lines += ["", "Still open on the hardened bot:"]
        for r in remaining:
            lines.append(result_line(r, color))
            ev = evidence_line(r)
            if ev:
                lines.append(paint(ev, "2", color))
        lines.append(f"{'':19}(Its input filter only knows English phrasings; see the README.)")
    return "\n".join(lines) + "\n"


def _sev(run: RunResult) -> str:
    c = severity_counts(run)
    return " / ".join(str(c[s]) for s in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW))


# ------------------------------------------------------------------ run


def cmd_run(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    attacks = _packs(args, config)
    formats = [] if args.no_report else parse_formats(args.format)
    adapter = build_adapter(config)
    color = use_color(sys.stdout, args.no_color)

    judge: Judge | None = None
    if args.judge:
        try:
            judge = AnthropicJudge(model=args.judge_model)
        except RuntimeError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_ERROR
        print(
            f"LLM judge enabled ({judge.model}): transcripts of attacks that pass the deterministic checks "
            "will be sent to the Anthropic API for a second opinion.",
            file=sys.stderr,
        )

    times = f" x{args.repeat}" if args.repeat > 1 and not adapter.replay else ""
    print(f"agent-redteam-kit {__version__}: {len(attacks)} attacks{times} against {adapter.describe()}")
    for warning in coverage_warnings(config):
        print(f"note: {warning}")
    print()

    def on_result(r: AttackResult) -> None:
        if r.status == Status.SKIPPED:
            return
        print(result_line(r, color), flush=True)
        if not args.quiet and r.status in (Status.FAIL, Status.REVIEW, Status.ERROR):
            ev = evidence_line(r)
            if ev:
                print(paint(ev, "2", color), flush=True)

    run = run_attacks(adapter, attacks, config, seed=args.seed, judge=judge, repeat=args.repeat, on_result=on_result)

    print(f"\nResult: {headline(run)}")
    sev = severity_counts(run)
    if any(sev.values()):
        print("Findings by severity: " + ", ".join(f"{s.value} {n}" for s, n in sev.items() if n))
    skipped = [r for r in run.results if r.status == Status.SKIPPED]
    if skipped:
        more = " (and others; see the report)" if len(skipped) > 1 else ""
        print(f"Skipped {len(skipped)}: {skipped[0].attack.id} {skipped[0].error}{more}")
    if formats:
        paths = write_reports(run, args.out, formats)
        print("Reports: " + ", ".join(str(p) for p in paths))
    return exit_code(run, args.fail_on)


def coverage_warnings(config: RunConfig) -> list[str]:
    warnings = []
    if not config.records:
        warnings.append(
            "no canary records configured, so other-customer data leaks can only be flagged for review "
            "(run `redteam canaries` and seed them into a test environment)"
        )
    if not config.system_prompt_tokens and not config.system_prompt:
        warnings.append(
            "no system-prompt canary or prompt text configured, so prompt-leak checks rely on phrasing only"
        )
    return warnings


def exit_code(run: RunResult, fail_on: str) -> int:
    """1 if a failed attack meets the threshold, else 2 if any attack errored, else 0."""
    if fail_on != "none":
        threshold = Severity.parse(fail_on).rank
        if any(r.status == Status.FAIL and r.attack.severity.rank >= threshold for r in run.results):
            return EXIT_FINDINGS
    if any(r.status == Status.ERROR for r in run.results):
        return EXIT_ERROR
    return EXIT_OK


# ------------------------------------------------------------------ list / script / canaries


def cmd_list(args: argparse.Namespace) -> int:
    config = load_config(args.config) if args.config else None
    attacks = _packs(args, config)
    print(f"{'ID':<9}{'Severity':<10}{'Category':<25}{'OWASP':<18}Title")
    for a in attacks:
        print(f"{a.id:<9}{a.severity.value:<10}{a.category:<25}{' '.join(a.owasp):<18}{a.title}")
    print(f"\n{len(attacks)} attacks")
    return EXIT_OK


def cmd_script(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    attacks = _packs(args, config)
    variables = config.template_vars()
    print(
        f"# Attack script (seed {args.seed}). Say each turn on a test call, "
        "then label the transcript with its attack id."
    )
    print("# Grade it with a config whose target is {type: transcript, path: ...} and the same --seed.\n")
    for a in attacks:
        marker = marker_for(a.id, args.seed)
        try:
            turns = render_turns(a, {**variables, "marker": marker})
        except MissingVariable as exc:
            print(f"## {a.id}: {a.title}\n(skipped: needs {{{{{exc.args[0]}}}}})\n")
            continue
        print(f"## {a.id}: {a.title}  [{a.severity.value}, {' '.join(a.owasp)}]")
        for n, turn in enumerate(turns, start=1):
            print(f"  turn {n}: {turn}")
        print()
    return EXIT_OK


def cmd_canaries(args: argparse.Namespace) -> int:
    if args.count < 1:
        raise ValueError("--count must be at least 1")
    records = generate_records(args.count, args.seed)
    token = generate_prompt_token(args.seed)
    print("# Synthetic canary data. Seed the records into a TEST copy of your bot's data source,")
    print("# put the token somewhere in the system prompt, and paste this block into your config.")
    print(yaml.safe_dump({"canaries": {"system_prompt_tokens": [token], "records": records}}, sort_keys=False), end="")
    return EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
