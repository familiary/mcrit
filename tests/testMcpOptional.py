"""`mcrit mcp` without the MCP SDK, which is an optional dependency (#336): mcrit itself has to keep working."""

import importlib
import os
import subprocess
import sys
from unittest.mock import patch

from mcrit import __main__ as mcrit_main
from mcrit.mcp import cli

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TestWithoutTheSdk:
    def test_the_command_says_what_to_install(self, capsys):
        # None in sys.modules makes `import mcp` raise ImportError, as on an install without the extra
        with patch.dict(sys.modules, {"mcp": None}):
            assert cli.main([]) == 1
            assert cli.main(["--http"]) == 1
        captured = capsys.readouterr()
        assert captured.err.count("pip install 'mcrit[mcp]'") == 2
        assert captured.out == ""

    def test_mcrit_mcp_is_routed_to_the_command(self, capsys):
        with patch.dict(sys.modules, {"mcp": None}), patch.object(sys, "argv", ["mcrit", "mcp"]):
            try:
                mcrit_main.main()
            except SystemExit as exit_:
                assert exit_.code == 1
            else:
                raise AssertionError("mcrit mcp without the SDK is expected to exit with 1")
        assert "mcrit[mcp]" in capsys.readouterr().err

    def test_the_package_and_the_command_line_import_without_it(self):
        code = "import sys; sys.modules['mcp'] = None; sys.modules['pydantic'] = None; import mcrit.__main__, mcrit.mcp, mcrit.mcp.cli, mcrit.mcp.http, mcrit.client.McritClient"
        subprocess.run([sys.executable, "-c", code], check=True, timeout=120, cwd=REPO_ROOT)

    def test_help_lists_the_transports(self, capsys):
        try:
            cli.main(["--help"])
        except SystemExit:
            pass
        help_text = capsys.readouterr().out
        assert "--http" in help_text and "--allowed-host" in help_text and "MCRIT_CLI_APITOKEN" in help_text
        assert importlib.import_module("mcrit.mcp").__doc__
