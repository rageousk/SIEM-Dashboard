import os
from typing import Optional
from dotenv import load_dotenv
from groq import Groq

# Load environment variables from .env file
load_dotenv()

GROQ_API_KEY = os.getenv("GROQ_API_KEY")

if not GROQ_API_KEY:
    raise ValueError("GROQ_API_KEY not found in environment variables. Please set it in a .env file.")

# Initialize the Groq Client with API key
client = Groq(api_key=GROQ_API_KEY)

def _detect_relevant_context(user_message: str) -> set:
    message_lower = user_message.lower()
    relevant = set()
    
    # Pattern matching for context relevance
    if any(word in message_lower for word in ["anomal", "unusual", "abnormal"]):
        relevant.add("anomalies")
    if any(word in message_lower for word in ["attack", "threat", "malicious", "exploit", "pattern"]):
        relevant.add("attacks")
    if any(word in message_lower for word in ["severe", "critical", "high risk", "priority"]):
        relevant.add("severity")
    if any(word in message_lower for word in ["ip", "block", "reputation", "blacklist"]):
        relevant.add("threat_intel")
    if any(word in message_lower for word in ["user", "source", "who", "actor"]):
        relevant.add("users_and_ips")
    if any(word in message_lower for word in ["time", "period", "when", "range"]):
        relevant.add("time_period")
    if any(word in message_lower for word in ["summary", "overview", "total", "dashboard"]):
        relevant.add("dashboard")
    
    # If no specific context detected, include most relevant defaults
    if not relevant:
        relevant = {"dashboard", "severity", "attacks"}
    
    return relevant


def format_context_for_ai(context_data: dict, relevant_sections: Optional[set[str]] = None) -> str:
    if relevant_sections is None:
        relevant_sections = set(context_data.keys())
    
    lines = []

    # Always inject specific incident context at the very top if present
    if "incident" in context_data:
        inc = context_data["incident"]
        flags = []
        if inc.get("flag_brute_force"): flags.append("Brute Force")
        if inc.get("flag_impossible_travel"): flags.append("Impossible Travel")
        if inc.get("flag_data_exfiltration"): flags.append("Data Exfiltration")
        if inc.get("flag_port_scan"): flags.append("Port Scan")
        if inc.get("flag_after_hours"): flags.append("After Hours")
        lines.append(
            f"INCIDENT UNDER ANALYSIS: ID={inc.get('incident_id','N/A')}, "
            f"Severity={inc.get('severity','N/A')}, Attack={inc.get('label','N/A')}, "
            f"Status={inc.get('status','N/A')}, Source IP={inc.get('source_ip','N/A')}, "
            f"Dest IP={inc.get('dest_ip','N/A')}, User={inc.get('user','N/A')}, "
            f"Privilege={inc.get('privilege','N/A')}, Risk Score={inc.get('anomaly_score','N/A')}, "
            f"Priority={inc.get('priority_score','N/A')}, "
            f"Failed Logins(1min)={inc.get('failed_login_count_1min','N/A')}, "
            f"Bytes Out(10min)={inc.get('bytes_out_sum_10min','N/A')}, "
            f"Connections(1min)={inc.get('connection_count_1min','N/A')}, "
            f"Travel Speed={inc.get('travel_speed_mph','N/A')} mph, "
            f"Hour of Day={inc.get('hour_of_day','N/A')}, "
            f"Location={inc.get('ip_city','N/A')}/{inc.get('ip_country','N/A')}, "
            f"Detection Flags=[{', '.join(flags) if flags else 'None'}]"
        )
        # Include analyst resolution notes if present — gives AI full investigative context
        resolution_parts = []
        if inc.get("incident_name"):
            resolution_parts.append(f"Incident Name: {inc['incident_name']}")
        if inc.get("classification"):
            resolution_parts.append(f"Classification: {inc['classification']}")
        if inc.get("resolution"):
            resolution_parts.append(f"Resolution: {inc['resolution']}")
        if inc.get("resolved_by"):
            resolution_parts.append(f"Resolved By: {inc['resolved_by']}")
        if inc.get("comment"):
            resolution_parts.append(f"Analyst Comment: {inc['comment']}")
        if resolution_parts:
            lines.append("ANALYST RESOLUTION NOTES: " + " | ".join(resolution_parts))
    if "anomalies" in relevant_sections and "anomalies" in context_data:
        lines.append(f"Anomalies: {context_data['anomalies'].get('count', 0)} high-risk incidents")
    
    if "attacks" in relevant_sections and "attacks" in context_data:
        attack_types = context_data["attacks"].get("by_type", [])
        if attack_types:
            attacks_str = ", ".join([f"{a.get('_id')}: {a.get('count')} events" for a in attack_types[:3]])
            lines.append(f"Top attacks: {attacks_str}")
    
    if "severity" in relevant_sections and "severity" in context_data:
        breakdown = context_data["severity"].get("breakdown", {})
        severity_str = ", ".join([f"{k}: {v}" for k, v in breakdown.items()])
        lines.append(f"Severity: {severity_str}")
    
    if "threat_intel" in relevant_sections and "threat_intel" in context_data:
        lines.append(f"Blocked IPs: {context_data['threat_intel'].get('blocked_count', 0)}")
    
    if "users_and_ips" in relevant_sections and "users_and_ips" in context_data:
        top_users = context_data["users_and_ips"].get("top_users", [])
        if top_users:
            users_str = ", ".join([f"{u.get('_id')}: {u.get('incident_count')}" for u in top_users[:2]])
            lines.append(f"Top users: {users_str}")
    
    if "time_period" in relevant_sections and "time_period" in context_data:
        lines.append(f"Period incidents: {context_data['time_period'].get('incident_count', 0)}")
    
    if "dashboard" in relevant_sections and "dashboard" in context_data:
        total = context_data['dashboard'].get('total_incidents', 0)
        blocked = context_data['dashboard'].get('blocked_ips', 0)
        lines.append(f"Summary: {total} incidents, {blocked} blocked IPs")
    
    return "\n".join(lines) if lines else ""


def get_ai_response(user_message: str, context_data: dict) -> str:
    has_incident = "incident" in context_data
    system_prompt = (
        """You are a SIEM security analyst assistant analyzing a specific security incident. """
        """Provide detailed, actionable analysis about this incident: what happened, why it matters, """
        """what the attacker may have done, and what the analyst should do next. """
        """Reference specific values from the incident data provided."""
        if has_incident else
        """You are a SIEM security analyst. Analyze security data and provide actionable insights. """
        """Be concise, professional, and focus on threats, severity, patterns, and recommendations. """
        """Reference specific numbers from the data provided."""
    )
    
    # Detect relevant context for this specific query
    relevant_sections = _detect_relevant_context(user_message)
    context_str = format_context_for_ai(context_data, relevant_sections)
    
    # Only include context if it exists
    context_section = f"\nContext:\n{context_str}" if context_str else ""
    
    full_prompt = f"""{system_prompt}{context_section}

Query: {user_message}"""
    
    try:
        response = client.chat.completions.create(
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": full_prompt}
            ],
            model="llama-3.1-8b-instant",
            temperature=0.7,
            max_tokens=1024,
            timeout=30.0
        )
        
        ai_response = response.choices[0].message.content
        if ai_response and ai_response.strip():
            return ai_response
        raise ValueError("Groq returned empty response")
    except ValueError:
        raise
    except Exception as e:
        error_str = str(e)
        # Check for rate limit (429)
        if "429" in error_str or "rate_limit" in error_str.lower() or "quota" in error_str.lower():
            raise ValueError(f"QUOTA_EXHAUSTED: Groq API rate limit exceeded. Please try again in a moment.")
        # Check for timeout or connection errors
        if "timeout" in error_str.lower() or "connection" in error_str.lower():
            raise ValueError(f"TIMEOUT: Failed to connect to AI service. Please try again.")
        raise ValueError(f"Error calling Groq API: {error_str}")
