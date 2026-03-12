"""CLI entry point: agent-rep check <skill-name>

Ownership: Claude Code (ccode-spike branch)
"""

import click


@click.group()
def main() -> None:
    """Agent Reputation System - skill safety checker."""


@main.command()
@click.argument("skill_name")
def check(skill_name: str) -> None:
    """Check reputation/safety of a skill."""
    click.echo(f"Checking reputation for: {skill_name}")
    click.echo("(not yet implemented)")


if __name__ == "__main__":
    main()
