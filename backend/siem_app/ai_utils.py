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
    system_prompt = """You are a SIEM security analyst. Analyze security data and provide actionable insights.
Be concise, professional, and focus on threats, severity, patterns, and recommendations.
Reference specific numbers from the data provided."""
    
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
