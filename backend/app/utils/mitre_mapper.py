from typing import Dict, Any, List

MITRE_MATRIX = [
    {
        "tactic": "Credential Access",
        "tactic_id": "TA0006",
        "techniques": [
            {"id": "T1003", "name": "OS Credential Dumping", "severity": "Critical"},
            {"id": "T1110", "name": "Brute Force", "severity": "High"},
            {"id": "T1555", "name": "Credentials from Password Stores", "severity": "High"}
        ]
    },
    {
        "tactic": "Execution",
        "tactic_id": "TA0002",
        "techniques": [
            {"id": "T1059", "name": "Command and Scripting Interpreter", "severity": "High"},
            {"id": "T1204", "name": "User Execution", "severity": "Medium"},
            {"id": "T1047", "name": "Windows Management Instrumentation", "severity": "High"}
        ]
    },
    {
        "tactic": "Lateral Movement",
        "tactic_id": "TA0008",
        "techniques": [
            {"id": "T1021", "name": "Remote Services", "severity": "High"},
            {"id": "T1091", "name": "Replication Through Removable Media", "severity": "Medium"}
        ]
    },
    {
        "tactic": "Defense Evasion",
        "tactic_id": "TA0005",
        "techniques": [
            {"id": "T1546", "name": "Event Triggered Execution", "severity": "High"},
            {"id": "T1070", "name": "Indicator Removal", "severity": "Critical"},
            {"id": "T1140", "name": "Deobfuscate/Decode Files or Information", "severity": "High"}
        ]
    },
    {
        "tactic": "Impact",
        "tactic_id": "TA0040",
        "techniques": [
            {"id": "T1486", "name": "Data Destruction for Impact (Ransomware)", "severity": "Critical"},
            {"id": "T1498", "name": "Network Denial of Service", "severity": "High"}
        ]
    }
]

class MitreMapper:
    @staticmethod
    def get_full_matrix() -> List[Dict[str, Any]]:
        return MITRE_MATRIX

    @staticmethod
    def lookup_technique(technique_id: str) -> Dict[str, Any]:
        for tactic in MITRE_MATRIX:
            for tech in tactic["techniques"]:
                if tech["id"].upper() == technique_id.upper():
                    return {
                        "id": tech["id"],
                        "name": tech["name"],
                        "tactic": tactic["tactic"],
                        "tactic_id": tactic["tactic_id"],
                        "severity": tech["severity"]
                    }
        return {
            "id": technique_id,
            "name": "General Behavioral Deviation",
            "tactic": "Defense Evasion",
            "tactic_id": "TA0005",
            "severity": "Medium"
        }
