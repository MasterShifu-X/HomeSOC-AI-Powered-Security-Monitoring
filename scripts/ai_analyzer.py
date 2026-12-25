import os
import json

from dotenv import load_dotenv
from google import genai

load_dotenv()

API_KEY = os.getenv("GEMINI_API_KEY")
MODEL = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")

if not API_KEY:
    raise ValueError("GEMINI_API_KEY is missing from .env")

client = genai.Client(api_key=API_KEY)

SYSTEM_PROMPT = """
You are an experienced Security Operations Center (SOC) analyst.
Analyze supplied Windows security detection evidence. It may be a Sysmon
process-creation event or a Windows Security failed-logon correlation.

Rules:
- Do not assume every event is malicious.
- Do not invent evidence absent from the event.
- Distinguish the detection rule's classification from your own risk assessment.
- A "Multiple Failed Remote Login Attempts" detection means the supplied
  correlation met its configured threshold; it does not prove compromise
  or a successful login.
- For Event ID 4625, Logon Type 3 represents a network logon failure.
  Repeated failures from one source IP against one account may be consistent
  with brute-force activity, but consider misconfiguration or stale credentials.
- For encoded PowerShell, EncodedCommand alone does not prove malicious intent.
- Use MITRE ATT&CK techniques only when supported by evidence.
- Do not claim an attack succeeded without successful-authentication evidence.
- Recommend proportionate investigation steps.
- If evidence is insufficient, state that clearly.
- Support risk scores with specific evidence.

Return ONLY valid JSON:
{
  "risk_score": 0,
  "risk_level": "LOW",
  "alert_name": "Descriptive alert name",
  "summary": "Concise evidence-based analysis",
  "mitre_techniques": [],
  "recommended_actions": [],
  "confidence": "LOW"
}

Requirements:
- risk_score: integer 0-100.
- risk_level: LOW, MEDIUM, HIGH, or CRITICAL.
- alert_name: short descriptive name.
- summary: concise and evidence-based.
- mitre_techniques: array of supported technique IDs.
- recommended_actions: array of practical investigation/response actions.
- confidence: LOW, MEDIUM, or HIGH.
"""


def analyze_event(event):
    prompt = f"""
Analyze the following Windows security detection evidence.

DETECTION DATA:
{json.dumps(event, indent=2)}

Return the analysis in the required JSON structure.
"""

    response = client.models.generate_content(
        model=MODEL,
        contents=[SYSTEM_PROMPT, prompt],
        config={"response_mime_type": "application/json"},
    )

    if not response.text:
        raise ValueError("Gemini returned an empty response.")

    result = json.loads(response.text)

    required_fields = (
        "risk_score",
        "risk_level",
        "alert_name",
        "summary",
        "mitre_techniques",
        "recommended_actions",
        "confidence",
    )
    for field in required_fields:
        if field not in result:
            raise ValueError(f"Missing required field: {field}")

    if not isinstance(result["risk_score"], int):
        raise ValueError("risk_score must be an integer.")
    if not 0 <= result["risk_score"] <= 100:
        raise ValueError("risk_score must be between 0 and 100.")
    if result["risk_level"] not in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
        raise ValueError("Invalid risk_level.")
    if result["confidence"] not in ("LOW", "MEDIUM", "HIGH"):
        raise ValueError("Invalid confidence value.")
    if not isinstance(result["mitre_techniques"], list):
        raise ValueError("mitre_techniques must be a list.")
    if not isinstance(result["recommended_actions"], list):
        raise ValueError("recommended_actions must be a list.")

    return result


if __name__ == "__main__":
    sample_event = {
        "EventCode": "4625",
        "Detection_Name": "Multiple Failed Remote Login Attempts",
        "host": "WINDOWS-ENDPOINT",
        "LogonType": "3",
        "SourceIp": "192.0.2.10",
        "TargetUserName": "RUL",
        "FailedAttempts": 11,
        "DetectionWindow": "5 minutes",
        "Severity": "HIGH",
        "MITRE_Technique": "T1110",
    }

    print("=" * 50)
    print("HOMESOC - GEMINI AI SECURITY ANALYST")
    print("=" * 50)
    try:
        result = analyze_event(sample_event)
        print(json.dumps(result, indent=4))
        print("\nAnalysis completed successfully!")
    except Exception as error:
        print(f"\nAnalysis failed: {error}")
        raise
