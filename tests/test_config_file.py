"""A folder mounted over config can lack the files. The copy in the image is read then."""

from app import config


def test_the_shipped_copy_is_used_only_when_the_folder_lacks_the_file(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "ROOT", tmp_path)
    for folder in ("config", "config-default"):
        (tmp_path / folder).mkdir()
    (tmp_path / "config-default" / "machines.json").write_text("{}")
    assert config.config_file("machines.json").parent.name == "config-default"
    (tmp_path / "config" / "machines.json").write_text("{}")
    assert config.config_file("machines.json").parent.name == "config"
    # Missing in both places: the usual path, so the reader says which file it wanted.
    assert config.config_file("services.yaml").parent.name == "config"
