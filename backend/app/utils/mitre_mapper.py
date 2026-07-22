from typing import Dict, Any, List
import logging

logger = logging.getLogger("aegis.utils.mitre")

LIVE_MITRE_AVAILABLE = False
try:
    from attackcti import attack_client
    lift = attack_client()
    LIVE_MITRE_AVAILABLE = True
    logger.info("attackcti successfully loaded. Live MITRE data enabled.")
except Exception as e:
    logger.warning(f"attackcti not available or failed to load: {e}. Using fallback offline MITRE matrix.")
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
        if LIVE_MITRE_AVAILABLE:
            try:
                techs = lift.get_object_by_attack_id('technique', technique_id.upper())
                if techs and len(techs) > 0:
                    tech = techs[0]
                    return {
                        "id": technique_id.upper(),
                        "name": tech.get("name", "Unknown (Live Intel)"),
                        "tactic": "Dynamic Live Intel",
                        "tactic_id": "Live",
                        "severity": "High"
                    }
            except Exception as e:
                logger.warning(f"Live MITRE fetch failed for {technique_id}: {e}")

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
