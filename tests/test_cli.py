import pytest

from oidome import __version__
from oidome.cli import EXIT_NOT_IMPLEMENTED, main


def test_version(capsys):
    with pytest.raises(SystemExit) as exit_info:
        main(["--version"])
    assert exit_info.value.code == 0
    assert capsys.readouterr().out.strip() == f"oidome {__version__}"


def test_no_command_is_an_error():
    with pytest.raises(SystemExit) as exit_info:
        main([])
    assert exit_info.value.code != 0


def test_scan_requires_project():
    with pytest.raises(SystemExit) as exit_info:
        main(["scan"])
    assert exit_info.value.code != 0


def test_scan_does_not_pretend_to_work(capsys):
    assert main(["scan", "--project", "example-project"]) == EXIT_NOT_IMPLEMENTED
    output = capsys.readouterr()
    assert output.out == ""
    assert "not implemented" in output.err
