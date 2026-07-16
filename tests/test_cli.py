from click.testing import CliRunner

from phishguard.cli import cli


def test_cli_help():
    result = CliRunner().invoke(cli, ["--help"])
    assert result.exit_code == 0
    assert "url" in result.output
