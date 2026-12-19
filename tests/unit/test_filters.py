import luks_unlock_filters
import pytest
from ansible.errors import AnsibleFilterError


def test_missing_setting_fails_the_deploy_naming_the_key(raw):
    del raw["probes"]["home"]["endpoint"]
    with pytest.raises(AnsibleFilterError, match=r"probes\.home\.endpoint"):
        luks_unlock_filters.luks_unlock_settings(raw)


def test_validated_settings_reach_the_templates(raw):
    parsed = luks_unlock_filters.luks_unlock_settings(raw)
    assert parsed["servers"]["alpha"]["mac"] == "aa:bb:cc:dd:ee:01"
