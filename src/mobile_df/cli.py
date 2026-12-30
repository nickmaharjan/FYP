import argparse
import json
import re
import sys
from pathlib import Path

from .pipeline import analyze
from .config import doctor, load_config
from .core import TOOL_NAMES, write_json


def say(message):
    """Print a progress line, but only every tenth percent of the long stages."""
    percent = re.search(r": (\d+)%", message)
    if not percent or int(percent.group(1)) % 10 == 0:
        print(message, file=sys.stderr, flush=True)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] not in {"analyze", "serve", "doctor", "demo", "evaluate", "report", "--help", "-h"}:
        argv.insert(0, "analyze")
    parser = argparse.ArgumentParser(description="Local Android forensic orchestration")
    commands = parser.add_subparsers(dest="command", required=True)
    analyze_parser = commands.add_parser("analyze", help="Analyze acquired evidence")
    analyze_parser.add_argument("evidence", type=Path)
    analyze_parser.add_argument("--output", type=Path, required=True)
    analyze_parser.add_argument("--case-id", default="case-001")
    analyze_parser.add_argument("--yara-rules", type=Path)
    analyze_parser.add_argument("--iocs", type=Path, help="MVT STIX2 indicators")
    analyze_parser.add_argument("--timeout", type=int, default=300)
    analyze_parser.add_argument("--config", type=Path)
    analyze_parser.add_argument("--tools", nargs="+", choices=TOOL_NAMES)
    analyze_parser.add_argument("--kind", choices=["auto", "directory", "archive", "image", "backup"], default="auto")
    analyze_parser.add_argument("--mvt-mode", choices=["auto", "backup", "bugreport", "androidqf"], default="auto")
    analyze_parser.add_argument("--max-rows", type=int, default=1000)
    analyze_parser.add_argument("--max-findings", type=int, default=50000)
    analyze_parser.add_argument("--max-extract-gb", type=float, default=20)
    analyze_parser.add_argument("--image-offset", type=int, default=0,
                                help="Partition start sector; 0 finds the largest readable partition")
    analyze_parser.add_argument("--plaso-from", help="First day of the Plaso timeline, e.g. 2026-07-01 (UTC)")
    analyze_parser.add_argument("--plaso-to", help="Last day of the Plaso timeline (UTC)")
    analyze_parser.add_argument("--plaso-parsers", choices=["auto", "all"], default="auto",
                                help="auto uses Plaso's Android parsers on phone extractions")
    serve_parser = commands.add_parser("serve", help="Start local dashboard")
    serve_parser.add_argument("--port", type=int, default=8765)
    serve_parser.add_argument("--data-dir", type=Path, default=Path("data/cases"))
    serve_parser.add_argument("--config", type=Path)
    doctor_parser = commands.add_parser("doctor", help="Check installed tool backends")
    doctor_parser.add_argument("--config", type=Path)
    demo_parser = commands.add_parser("demo", help="Generate synthetic evidence and analyze it")
    demo_parser.add_argument("--output", type=Path, required=True, help="New demo directory")
    demo_parser.add_argument("--config", type=Path)
    evaluate_parser = commands.add_parser("evaluate", help="Score a case against a fixture's expected findings")
    evaluate_parser.add_argument("case", type=Path, help="Case directory or results.json")
    evaluate_parser.add_argument("--expected", type=Path, required=True, help="Expected findings JSON, e.g. fixture/expected.json")
    evaluate_parser.add_argument("--output", type=Path, help="Write the evaluation JSON to this new file")
    report_parser = commands.add_parser("report", help="Make a printable report (HTML and PDF) for a finished case")
    report_parser.add_argument("case", type=Path, help="Case directory")
    report_parser.add_argument("--examiner", default="", help="Name to print on the report")
    report_parser.add_argument("--per-category", type=int, default=25, help="Findings printed per category")
    report_parser.add_argument("--no-pdf", action="store_true", help="Only write the HTML page")
    args = parser.parse_args(argv)
    try:
        if args.command == "doctor":
            print(json.dumps(doctor(load_config(args.config)), indent=2))
            return 0
        if args.command == "evaluate":
            from .evaluation import evaluate_case
            if args.output and args.output.exists():
                raise ValueError("Evaluation output already exists; choose a new file")
            evaluation = evaluate_case(args.case, args.expected)
            if args.output:
                write_json(args.output, evaluation)
            print(json.dumps(evaluation, indent=2))
            return 0 if evaluation["verdict"] == "pass" else 1
        if args.command == "report":
            from .printable import create
            made = create(args.case, args.examiner, args.per_category, not args.no_pdf)
            print(json.dumps(made, indent=2))
            return 1 if made["problem"] else 0
        if args.command == "serve":
            from .server import serve
            serve(args.data_dir, args.config, args.port)
            return 0
        if args.command == "demo":
            from .demo import create_demo
            fixture = create_demo(args.output / "fixture")
            output = args.output / "case"
            result = analyze(**fixture, output=output, case_id="SYNTHETIC-DEMO", config=args.config,
                             progress=say)
            from .evaluation import evaluate_case
            evaluation = evaluate_case(output, args.output / "fixture" / "expected.json")
            write_json(output / "evaluation.json", evaluation)
            print(f"Fixture evaluation: {evaluation['verdict']} {evaluation['summary']}", file=sys.stderr, flush=True)
        else:
            options = vars(args).copy()
            options.pop("command")
            output = args.output
            result = analyze(**options, progress=say)
    except (OSError, ValueError) as exc:
        parser.exit(2, f"error: {exc}\n")
    print(json.dumps({"case": result["case_id"], "status": result["status"], "report": str(output.resolve() / "report.html"),
                      "metrics": result["metrics"]}, indent=2))
    return 1 if result["status"] in {"failed", "cancelled"} else 0


if __name__ == "__main__":
    sys.exit(main())
