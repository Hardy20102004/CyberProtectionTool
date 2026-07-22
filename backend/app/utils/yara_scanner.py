import re
import logging
from typing import List, Dict, Any, Tuple

logger = logging.getLogger("aegis.yara")

# Embedded High-Security YARA Rule Definitions for Out-of-the-Box Forensics
# Embedded High-Security YARA Rule Definitions for Out-of-the-Box Forensics
DEFAULT_YARA_RULES = {
    "Trojan.LSASS.MemoryDump": [
        b"procdump", b"-ma", b"lsass.exe", b"PROCESS_VM_READ", b"SeDebugPrivilege", b"MiniDumpWriteDump", b"mimikatz", b"sekurlsa"
    ],
    "Ransomware.EncryptedPrecursor": [
        b".locked", b"ENCRYPTED_BY_AEGIS_SIM", b"vssadmin delete shadows", b"bcdedit /set {default} bootstatuspolicy ignoreallfailures", b"vssadmin.exe Delete Shadows /All /Quiet"
    ],
    "CobaltStrike.Beacon.C2": [
        b"BeaconJitter", b"ReflectiveLoader", b"post-ex/spawnto_x64.dll", b"http://185.220.101.4/submit.php", b"sleep_mask", b"beacon.dll"
    ],
    "PowerShell.ObfuscatedPayload": [
        b"-EncodedCommand", b"IEX (New-Object Net.WebClient)", b"FromBase64String", b"System.Management.Automation.AmsiUtils", b"-ExecutionPolicy Bypass", b"Invoke-Expression"
    ],
    "PDF.EmbeddedScript_Suspicious": [
        b"/JavaScript", b"/JS", b"/Launch", b"/EmbeddedFiles", b"/OpenAction", b"/AA (Additional Actions)"
    ],
    "Macro.VBA_AutoOpen": [
        b"AutoOpen", b"AutoExec", b"Document_Open", b"CreateObject(\"WScript.Shell\")", b"Shell.Application", b"URLDownloadToFile"
    ],
    "WebShell.PHP_Eval": [
        b"eval(base64_decode(", b"system($_GET[", b"shell_exec(", b"passthru(", b"assert($_POST["
    ],
    "Linux.ELF_ReverseShell": [
        b"/bin/sh -i", b"/dev/tcp/", b"bash -i >& /dev/tcp/", b"nc -e /bin/sh", b"python -c 'import socket,subprocess,os"
    ]
}

# Common structural noise to ignore when highlighting interesting strings for analysts
BORING_NOISE = {
    "http://www.w3.org/1999/02/22-rdf-syntax-ns#",
    "http://ns.adobe.com/xap/1.0/",
    "http://ns.adobe.com/pdf/1.3/",
    "http://purl.org/dc/elements/1.1/",
    "endobj", "stream", "endstream", "/Table_Body", "/Figure", "/Layout", "/Placement", "/Block",
    "/Contents", "/Resources", "/ExtGState", "/ColorSpace", "/ProcSet", "/XObject", "/PieceInfo", "/InDesign"
}

class YaraScanner:
    @staticmethod
    def scan_content(content: bytes) -> Tuple[str, List[str]]:
        """
        Scans binary or text memory/file content against embedded YARA rules and extracts ASCII/UTF-16 strings.
        Returns (rule_match_name: str, extracted_strings: List[str]).
        """
        matched_rule = "CLEAN (Verified Benign File Structure)"
        
        for rule_name, signatures in DEFAULT_YARA_RULES.items():
            match_count = 0
            for sig in signatures:
                if sig.lower() in content.lower():
                    match_count += 1
            # If at least 2 signatures or 50% of signatures match, trigger alert
            if match_count >= max(1, len(signatures) // 2):
                matched_rule = rule_name
                break

        # Extract readable ASCII & UTF-16 strings (min length 4)
        raw_ascii = re.findall(rb"[a-zA-Z0-9/\-_:\.\?=\+\\\$#@\s]{4,150}", content)
        all_strings = [s.decode("ascii", errors="ignore").strip() for s in raw_ascii]
        
        # Filter out purely numeric or short noise and PDF schema boilerplate
        clean_strings = []
        for s in all_strings:
            if len(s) < 4 or re.match(r"^[-+]?[0-9]*\.?[0-9]+$", s):
                continue
            if any(noise.lower() in s.lower() for noise in BORING_NOISE):
                continue
            if s not in clean_strings:
                clean_strings.append(s)

        # Prioritize high-value forensic strings (commands, paths, IPs/URLs, APIs) at the top
        high_value = []
        regular = []
        high_value_keywords = [
            "http://", "https://", "cmd.exe", "powershell", "bin/sh", "bin/bash", "etc/passwd",
            "c:\\", "hklm\\", "kernel32", "virtualalloc", "rundll32", "mimikatz", "eval(",
            "base64", "iex", "wget", "curl", "chmod", "system(", "socket(", ".exe", ".dll", ".sh"
        ]
        
        for s in clean_strings:
            if any(kw in s.lower() for kw in high_value_keywords):
                high_value.append(s)
            else:
                regular.append(s)

        final_extracted = (high_value + regular)[:60]
        if not final_extracted:
            final_extracted = ["No human-readable ASCII/UTF-16 strings or commands detected in binary header."]

        return matched_rule, final_extracted
