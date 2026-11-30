from click.testing import CliRunner

from icanhazmtls import __version__
from icanhazmtls.cli import main


def test_version_option_prints_the_package_version():
    result = CliRunner().invoke(main, ["--version"])
    assert result.exit_code == 0
    assert __version__ in result.output


def test_running_without_a_command_shows_help():
    result = CliRunner().invoke(main, [])
    assert "Usage:" in result.output
