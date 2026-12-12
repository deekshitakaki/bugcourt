"""
python -m bugcourt.cli victim_app/app.py            # full trial transcript, live
python -m bugcourt.cli victim_app/app.py --eval     # also score against victim_app/ground_truth.json
"""
import argparse
import json
from pathlib import Path

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from . import llm
from .court import build_court
from .detective import investigate

console = Console()
STYLE = {"PROSECUTOR": "bold red", "DEFENSE": "bold blue", "JUDGE": "bold yellow", "FORENSICS": "bold green"}
ICON = {"PROSECUTOR": "⚔️ ", "DEFENSE": "🛡️ ", "JUDGE": "⚖️ ", "FORENSICS": "🔬"}
BADGE = {"CONFIRMED": "[bold white on red] CONFIRMED [/]", "UNPROVEN": "[bold black on yellow] UNPROVEN [/]",
         "ACQUITTED": "[bold white on blue] ACQUITTED [/]"}


def run(target: str) -> list[dict]:
    court = build_court()
    console.rule("[bold]🕵️  The Detective investigates")
    cases = investigate(target)
    for c in cases:
        console.print(f"  {c.case_id}  [bold]{c.charge:<13}[/] {c.route:<34} [dim]{escape(c.evidence[:70])}[/]")

    results = []
    for c in cases:
        console.rule(f"[bold]{c.case_id}: The People v. {c.route}  (charge: {c.charge})")
        llm._FAKE_CTX["case"] = c
        final: dict = {}
        for update in court.stream({"case": c}, stream_mode="updates"):
            for node_out in update.values():
                for who, words in node_out.get("transcript", []):
                    console.print(f"{ICON[who]} [{STYLE[who]}]{who}[/]: {escape(words)}")
                final.update(node_out)
        outcome = final.get("outcome", "UNPROVEN")
        console.print(Panel(BADGE[outcome], expand=False))
        results.append({"route": c.route, "charge": c.charge, "outcome": outcome,
                        "severity": final["verdict"].severity if "verdict" in final else "none"})
    return results


def score(results: list[dict], truth_path: Path):
    truth = json.loads(truth_path.read_text())
    real = {(r, k) for r, k in truth.items() if k != "SAFE"}

    def prf(flagged: set):
        tp = len(flagged & real)
        p = tp / len(flagged) if flagged else 0.0
        r = tp / len(real) if real else 0.0
        return tp, len(flagged) - tp, len(real) - tp, p, r

    modes = {
        "Detective only (static)": {(x["route"], x["charge"]) for x in results},
        "+ Court (judge says guilty)": {(x["route"], x["charge"]) for x in results if x["outcome"] != "ACQUITTED"},
        "+ Forensics (exploit proven)": {(x["route"], x["charge"]) for x in results if x["outcome"] == "CONFIRMED"},
    }
    t = Table(title=f"Scoreboard vs {truth_path.name} ({len(real)} real bugs)")
    for col in ["Mode", "TP", "FP", "FN", "Precision", "Recall"]:
        t.add_column(col)
    for name, flagged in modes.items():
        tp, fp, fn, p, r = prf(flagged)
        t.add_row(name, str(tp), str(fp), str(fn), f"{p:.0%}", f"{r:.0%}")
    console.print(t)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("target", nargs="?", default="victim_app/app.py")
    ap.add_argument("--eval", action="store_true")
    args = ap.parse_args()
    results = run(args.target)
    Path("verdicts.json").write_text(json.dumps(results, indent=2))
    if args.eval:
        score(results, Path(args.target).with_name("ground_truth.json"))


if __name__ == "__main__":
    main()
