import argparse
import json
from .core import analyze_events, load_jsonl

def main():
    parser = argparse.ArgumentParser(description="OpenSOC Africa local defensive event triage")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("analyze")
    p.add_argument("input")
    p.add_argument("--out", default="-")
    p.add_argument("--threshold", type=int, default=5)
    args = parser.parse_args()
    report = analyze_events(load_jsonl(args.input), args.threshold)
    rendered = json.dumps(report, indent=2, ensure_ascii=False)
    if args.out == "-": print(rendered)
    else:
        with open(args.out, "w", encoding="utf-8") as f: f.write(rendered + "\n")
        print(f"Report written to {args.out}")
    return 0

if __name__ == "__main__": raise SystemExit(main())
