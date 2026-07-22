import pytest
from app.utils.yara_scanner import YaraScanner
from app.utils.pcap_analyzer import PcapAnalyzer

def test_yara_scanner_clean_and_signatures():
    clean_bytes = b"Hello, this is a clean log file with benign text."
    rule_clean, strings_clean = YaraScanner.scan_content(clean_bytes)
    assert "CLEAN" in rule_clean

    malicious_bytes = b"Running procdump -ma lsass.exe PROCESS_VM_READ SeDebugPrivilege MiniDumpWriteDump to dump credentials."
    rule_mal, strings_mal = YaraScanner.scan_content(malicious_bytes)
    assert "Trojan.LSASS.MemoryDump" in rule_mal
    assert len(strings_mal) > 0

def test_pcap_analyzer_magic_header_and_strings():
    fake_pcap = b"\xa1\xb2\xc3\xd4\x00\x02\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\x00\x01\x00\x00"
    iocs = PcapAnalyzer.analyze_pcap_bytes(fake_pcap)
    assert len(iocs) > 0
    assert any("TCP" in i["protocol"] or "DNS" in i["protocol"] or "INFO" in i["protocol"] for i in iocs)
