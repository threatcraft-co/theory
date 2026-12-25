"""Without the [detect] extra the commands explain what to install."""

import sys

from theory import detection_cli


def test_missing_extra_is_explained(monkeypatch, capsys, tmp_path):
    monkeypatch.setitem(sys.modules, "sigma", None)
    assert detection_cli.main(["test-rules", str(tmp_path)]) == 2
    assert ".[detect]" in capsys.readouterr().err
