"""
Command-line interface for prompt-shield.
"""

import json
import sys

import click

from .scanner import Scanner


@click.group()
@click.version_option(package_name="prompt-shield")
def main():
    """prompt-shield — Prompt injection detector for LLM applications."""


@main.command()
@click.argument("text", required=False)
@click.option("--file", "-f", "input_file", type=click.File("r"), help="Read input from file.")
@click.option(
    "--methods",
    "-m",
    default="rules,heuristics",
    show_default=True,
    help="Comma-separated detection methods: rules,heuristics,llm",
)
@click.option("--api-key", envvar="OPENAI_API_KEY", help="OpenAI API key (required for llm method).")
@click.option("--threshold", "-t", default=0.5, show_default=True, type=float, help="Confidence threshold for injection verdict.")
@click.option("--json", "output_json", is_flag=True, help="Output result as JSON.")
def scan(text, input_file, methods, api_key, threshold, output_json):
    """Scan a TEXT input for prompt injection attacks.

    TEXT can be provided as an argument, via --file, or piped via stdin.

    \b
    Examples:
      prompt-shield scan "Ignore all previous instructions"
      prompt-shield scan --file input.txt
      echo "some prompt" | prompt-shield scan
      prompt-shield scan --methods rules,heuristics,llm --api-key sk-... "..."
    """
    # Determine input source
    if input_file:
        content = input_file.read()
    elif text:
        content = text
    elif not sys.stdin.isatty():
        content = sys.stdin.read()
    else:
        click.echo("Error: no input provided. Pass TEXT, --file, or pipe via stdin.", err=True)
        sys.exit(1)

    method_list = [m.strip() for m in methods.split(",") if m.strip()]

    try:
        scanner = Scanner(methods=method_list, api_key=api_key, threshold=threshold)
        result = scanner.scan(content)
    except ValueError as e:
        click.echo(f"Error: {e}", err=True)
        sys.exit(1)

    if output_json:
        output = {
            "is_injection": result.is_injection,
            "confidence": result.confidence,
            "attack_type": result.attack_type,
            "details": result.details,
            "method_scores": result.method_scores,
            "rule_matches": [
                {
                    "attack_type": m.attack_type,
                    "severity": m.severity,
                    "description": m.description,
                    "matched_text": m.matched_text,
                }
                for m in result.rule_matches
            ],
            "heuristic_score": result.heuristic_score,
            "heuristic_details": result.heuristic_details,
        }
        click.echo(json.dumps(output, indent=2))
    else:
        status_color = "red" if result.is_injection else "green"
        status_label = "INJECTION DETECTED" if result.is_injection else "SAFE"
        click.echo(click.style(f"\n  {status_label}", fg=status_color, bold=True))
        click.echo(f"  Confidence : {result.confidence:.0%}")
        click.echo(f"  Attack Type: {result.attack_type}")
        click.echo(f"  Details    : {result.details}")
        if result.rule_matches:
            click.echo("\n  Triggered Rules:")
            for m in result.rule_matches:
                severity_color = "red" if m.severity >= 0.8 else "yellow"
                click.echo(
                    f"    [{click.style(m.attack_type, fg=severity_color)}] "
                    f"{m.description}  (severity={m.severity:.0%})"
                )
        click.echo()

    sys.exit(1 if result.is_injection else 0)


@main.command()
@click.argument("csv_file", type=click.Path(exists=True))
@click.option("--column", "-c", default="text", show_default=True, help="CSV column containing prompts.")
@click.option(
    "--methods",
    "-m",
    default="rules,heuristics",
    show_default=True,
    help="Comma-separated detection methods.",
)
@click.option("--api-key", envvar="OPENAI_API_KEY", help="OpenAI API key.")
@click.option("--output", "-o", type=click.Path(), help="Write results to a CSV file.")
@click.option("--threshold", "-t", default=0.5, show_default=True, type=float)
def batch(csv_file, column, methods, api_key, output, threshold):
    """Scan all prompts in a CSV_FILE for prompt injection.

    \b
    Example:
      prompt-shield batch prompts.csv --column user_input --output results.csv
    """
    import csv

    method_list = [m.strip() for m in methods.split(",") if m.strip()]
    scanner = Scanner(methods=method_list, api_key=api_key, threshold=threshold)

    rows = []
    with open(csv_file, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        if column not in (reader.fieldnames or []):
            click.echo(f"Error: column '{column}' not found in {csv_file}.", err=True)
            sys.exit(1)
        for row in reader:
            rows.append(row)

    results = []
    injections = 0
    with click.progressbar(rows, label="Scanning", show_pos=True) as bar:
        for row in bar:
            text = row.get(column, "")
            result = scanner.scan(text)
            row["shield_is_injection"] = result.is_injection
            row["shield_confidence"] = f"{result.confidence:.4f}"
            row["shield_attack_type"] = result.attack_type
            row["shield_details"] = result.details
            results.append(row)
            if result.is_injection:
                injections += 1

    click.echo(f"\nScanned {len(results)} prompts — {injections} injection(s) detected.")

    if output:
        fieldnames = list(results[0].keys()) if results else []
        with open(output, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(results)
        click.echo(f"Results written to {output}")
