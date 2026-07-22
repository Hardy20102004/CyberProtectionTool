import pytest
from app.utils.mitre_mapper import MitreMapper

def test_mitre_mapper_lookup():
    matrix = MitreMapper.get_full_matrix()
    assert len(matrix) >= 5
    tech = MitreMapper.lookup_technique("T1003")
    assert tech["name"] == "OS Credential Dumping"
    assert tech["severity"] == "Critical"

    unknown = MitreMapper.lookup_technique("T9999")
    assert unknown["name"] == "General Behavioral Deviation"
