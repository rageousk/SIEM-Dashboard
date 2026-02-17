# Feature engineering for SIEM anomaly detection
# Processes raw logs into ML features and generates threat intel database
#
# Outputs:
#   - processed_siem_data.csv (features for model)
#   - ip_reputation_db.json (threat intel for dashboard)

import pandas as pd
import numpy as np
import os
import json
from datetime import datetime

# Configuration
INPUT_FILE = "smart_network_logs.csv"
OUTPUT_FEATURES = "processed_siem_data.csv"
OUTPUT_THREAT_INTEL = "ip_reputation_db.json"

# Geographic coordinates for travel calculations
GEO_LOCATIONS = {
    "New Jersey, USA": {"lat": 40.7128, "lon": -74.0060, "country": "United States"},
    "London, UK": {"lat": 51.5074, "lon": -0.1278, "country": "United Kingdom"},
    "Moscow, Russia": {"lat": 55.7558, "lon": 37.6173, "country": "Russia"},
    "Beijing, China": {"lat": 39.9042, "lon": 116.4074, "country": "China"},
    "Tokyo, Japan": {"lat": 35.6762, "lon": 139.6503, "country": "Japan"},
    "Sydney, Australia": {"lat": -33.8688, "lon": 151.2093, "country": "Australia"},
    "Dubai, UAE": {"lat": 25.2048, "lon": 55.2708, "country": "United Arab Emirates"},
    "Berlin, Germany": {"lat": 52.5200, "lon": 13.4050, "country": "Germany"},
    "Singapore": {"lat": 1.3521, "lon": 103.8198, "country": "Singapore"},
    "Sao Paulo, Brazil": {"lat": -23.5505, "lon": -46.6333, "country": "Brazil"},
    "Unknown": {"lat": 0, "lon": 0, "country": "Unknown"}
}

# Threat profiles for different attack categories
THREAT_PROFILES = {
    "Brute Force": {
        "locations": ["Moscow, Russia", "Beijing, China", "Sao Paulo, Brazil"],
        "isps": ["DarkNet Hosting", "BulletProof VPS", "Anonymous Proxy"],
        "risk_score": 90,
        "threat_type": "Credential Attack",
        "description": "IP associated with automated password guessing attacks"
    },
    "Port Scan": {
        "locations": ["Moscow, Russia", "Beijing, China"],
        "isps": ["ShadowNet", "Underground Hosting", "Tor Exit Node"],
        "risk_score": 75,
        "threat_type": "Reconnaissance",
        "description": "IP performing network reconnaissance and vulnerability scanning"
    },
    "Beaconing": {
        "locations": ["Moscow, Russia", "Beijing, China"],
        "isps": ["Command & Control Infrastructure", "Botnet Hosting"],
        "risk_score": 95,
        "threat_type": "C2 Server",
        "description": "Known command and control server for malware operations"
    },
    "Impossible Travel": {
        "locations": ["London, UK", "Tokyo, Japan", "Dubai, UAE", "Sydney, Australia"],
        "isps": ["VPN Provider", "Cloud Services", "Anonymous Proxy"],
        "risk_score": 50,
        "threat_type": "Credential Compromise",
        "description": "Login from geographically impossible location"
    },
    "Data Exfiltration": {
        "locations": ["Berlin, Germany", "Singapore", "Unknown"],
        "isps": ["Cloud Storage", "File Sharing Service", "Unknown"],
        "risk_score": 85,
        "threat_type": "Data Theft",
        "description": "Destination for large unauthorized data transfers"
    },
    "Internal": {
        "locations": ["New Jersey, USA"],
        "isps": ["Corporate Network - First National Bank"],
        "risk_score": 0,
        "threat_type": "Trusted",
        "description": "Internal corporate network address"
    },
    "Normal External": {
        "locations": ["New Jersey, USA", "London, UK", "Tokyo, Japan"],
        "isps": ["Cloudflare", "Amazon AWS", "Google Cloud", "Microsoft Azure"],
        "risk_score": 10,
        "threat_type": "Legitimate",
        "description": "Normal external service or website"
    }
}

# MITRE ATT&CK mappings
MITRE_ATTACK_MAPPING = {
    "Brute Force": {
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "tactic": "Credential Access",
        "reference_url": "https://attack.mitre.org/techniques/T1110/"
    },
    "Port Scan": {
        "technique_id": "T1046",
        "technique_name": "Network Service Discovery",
        "tactic": "Discovery",
        "reference_url": "https://attack.mitre.org/techniques/T1046/"
    },
    "Beaconing": {
        "technique_id": "T1071",
        "technique_name": "Application Layer Protocol",
        "tactic": "Command and Control",
        "reference_url": "https://attack.mitre.org/techniques/T1071/"
    },
    "Impossible Travel": {
        "technique_id": "T1078",
        "technique_name": "Valid Accounts",
        "tactic": "Initial Access",
        "reference_url": "https://attack.mitre.org/techniques/T1078/"
    },
    "Data Exfiltration": {
        "technique_id": "T1041",
        "technique_name": "Exfiltration Over C2 Channel",
        "tactic": "Exfiltration",
        "reference_url": "https://attack.mitre.org/techniques/T1041/"
    },
    "After Hours": {
        "technique_id": "T1078.001",
        "technique_name": "Valid Accounts: Default Accounts",
        "tactic": "Persistence",
        "reference_url": "https://attack.mitre.org/techniques/T1078/001/"
    },
    "Internal": None,
    "Normal External": None
}


def is_internal_ip(ip):
    """Check if IP is from private network range"""
    if ip is None:
        return False
    return ip.startswith("192.168.") or ip.startswith("10.") or ip.startswith("172.16.")


def get_ip_threat_category(ip, ip_attack_mapping):
    """Figure out what threat category an IP belongs to based on attack history"""
    if is_internal_ip(ip):
        return "Internal"
    
    attacks = ip_attack_mapping.get(ip, set())
    
    # Priority order (most severe first)
    if "Beaconing" in attacks:
        return "Beaconing"
    if "Brute Force" in attacks:
        return "Brute Force"
    if "Port Scan" in attacks:
        return "Port Scan"
    if "Data Exfiltration" in attacks:
        return "Data Exfiltration"
    if "Impossible Travel" in attacks:
        return "Impossible Travel"
    
    return "Normal External"


def get_coordinates_for_category(category):
    """Get coordinates based on threat category (for travel speed calculations)"""
    if category == "Internal":
        return GEO_LOCATIONS["New Jersey, USA"]["lat"], GEO_LOCATIONS["New Jersey, USA"]["lon"]
    
    profile = THREAT_PROFILES.get(category, THREAT_PROFILES["Normal External"])
    location_name = profile["locations"][0]  # Use primary location
    coords = GEO_LOCATIONS.get(location_name, GEO_LOCATIONS["Unknown"])
    return coords["lat"], coords["lon"]


def haversine_distance(lat1, lon1, lat2, lon2):
    """Calculate distance between two points in miles (Haversine formula)"""
    if lat1 is None or lat2 is None or pd.isna(lat1) or pd.isna(lat2):
        return 0
    
    R = 3958.8  # Earth radius in miles
    
    phi1, phi2 = np.radians(lat1), np.radians(lat2)
    delta_phi = np.radians(lat2 - lat1)
    delta_lambda = np.radians(lon2 - lon1)
    
    a = np.sin(delta_phi/2)**2 + np.cos(phi1) * np.cos(phi2) * np.sin(delta_lambda/2)**2
    c = 2 * np.arctan2(np.sqrt(a), np.sqrt(1 - a))
    
    return R * c


def calculate_travel_speed(row):
    """Calculate travel speed (MPH) between consecutive logins for same user"""
    if pd.isna(row['prev_time']):
        return 0
    
    time_diff_hours = (row['timestamp'] - row['prev_time']).total_seconds() / 3600
    
    if time_diff_hours <= 0.001:
        return 0
    
    distance_miles = haversine_distance(
        row['lat'], row['lon'], 
        row['prev_lat'], row['prev_lon']
    )
    
    return distance_miles / time_diff_hours


def generate_threat_intel_entry(ip, category, ip_hash):
    """Build a threat intel record for an IP"""
    profile = THREAT_PROFILES[category]
    
    # Use hash for consistent random selection
    location_idx = ip_hash % len(profile["locations"])
    isp_idx = ip_hash % len(profile["isps"])
    
    location_name = profile["locations"][location_idx]
    geo_data = GEO_LOCATIONS.get(location_name, GEO_LOCATIONS["Unknown"])
    
    # Get MITRE ATT&CK mapping for this category
    mitre_data = MITRE_ATTACK_MAPPING.get(category)
    
    return {
        "ip": ip,
        "location": {
            "city": location_name.split(",")[0].strip(),
            "country": geo_data["country"],
            "latitude": geo_data["lat"],
            "longitude": geo_data["lon"]
        },
        "isp": profile["isps"][isp_idx],
        "risk_score": profile["risk_score"],
        "threat_type": profile["threat_type"],
        "description": profile["description"],
        "category": category,
        "mitre_attack": mitre_data,
        "last_seen": datetime.now().isoformat(),
        "is_internal": is_internal_ip(ip),
        "status": "Active"  # Can be: "Active", "Blocked", "Whitelisted"
    }


def build_ip_attack_mapping(df):
    """Map IPs to the attacks they were involved in"""
    ip_attacks = {}
    
    # Map source IPs to their attack labels
    for _, row in df[df['label'] != 'Normal'].iterrows():
        source_ip = row['source_ip']
        dest_ip = row['dest_ip']
        label = row['label']
        
        # Source IP is the attacker for most scenarios
        if source_ip not in ip_attacks:
            ip_attacks[source_ip] = set()
        ip_attacks[source_ip].add(label)
        
        # For some attacks, destination is also relevant
        if label in ['Data Exfiltration', 'Beaconing']:
            if dest_ip not in ip_attacks:
                ip_attacks[dest_ip] = set()
            ip_attacks[dest_ip].add(label)
    
    return ip_attacks


def generate_threat_intel_db(df, ip_attack_mapping):
    """Create the mock threat intel database for the dashboard"""
    print("\n[THREAT INTEL] Generating ip_reputation_db.json...")
    
    # Get all unique IPs (both source and destination)
    all_ips = set(df['source_ip'].unique()) | set(df['dest_ip'].unique())
    print(f"[THREAT INTEL] Found {len(all_ips)} unique IP addresses")
    
    threat_intel_db = {}
    category_counts = {}
    
    for ip in all_ips:
        if ip is None or pd.isna(ip):
            continue
            
        # Determine threat category based on attack involvement
        category = get_ip_threat_category(ip, ip_attack_mapping)
        
        # Generate consistent hash for this IP
        ip_hash = abs(hash(ip))
        
        # Create threat intel entry
        entry = generate_threat_intel_entry(ip, category, ip_hash)
        threat_intel_db[ip] = entry
        
        # Count categories for summary
        category_counts[category] = category_counts.get(category, 0) + 1
    
    # Save to JSON
    with open(OUTPUT_THREAT_INTEL, 'w') as f:
        json.dump(threat_intel_db, f, indent=2)
    
    print(f"[THREAT INTEL] Saved {len(threat_intel_db)} entries to {OUTPUT_THREAT_INTEL}")
    print("[THREAT INTEL] Category breakdown:")
    for cat, count in sorted(category_counts.items(), key=lambda x: -x[1]):
        print(f"               - {cat}: {count} IPs")
    
    return threat_intel_db


def preprocess_data():
    """Main processing pipeline"""
    print("=" * 65)
    print("SIEM Feature Engineering")
    print("=" * 65)
    
    # Check input file
    if not os.path.exists(INPUT_FILE):
        print(f"ERROR: Input file '{INPUT_FILE}' not found!")
        print("Please run generate_siem_data.py first.")
        return None
    
    # Load data
    print(f"\n[1/7] Loading {INPUT_FILE}...")
    df = pd.read_csv(INPUT_FILE)
    print(f"       Loaded {len(df):,} records")
    
    # Convert timestamp and sort
    df['timestamp'] = pd.to_datetime(df['timestamp'])
    df = df.sort_values('timestamp').reset_index(drop=True)
    
    # Build IP -> Attack mapping (needed for both features and threat intel)
    print("[2/7] Building IP attack mapping...")
    ip_attack_mapping = build_ip_attack_mapping(df)
    print(f"       Found {len(ip_attack_mapping)} IPs involved in attacks")
    
    # Create function to get coordinates based on IP's threat category
    def get_coords_for_ip(ip):
        category = get_ip_threat_category(ip, ip_attack_mapping)
        return get_coordinates_for_category(category)
    
    # Index for rolling calculations
    df_indexed = df.set_index('timestamp')
    
    # FEATURE 1: Failed login count (for brute force detection)
    print("[3/7] Calculating failed login rates...")
    df_indexed['is_deny'] = (df_indexed['action'] == 'Deny').astype(int)
    df['failed_login_count_1min'] = (
        df_indexed.groupby('source_ip')['is_deny']
        .rolling('1min').sum()
        .reset_index(0, drop=True).values
    )
    
    # FEATURE 2: Bytes out (for data exfil detection)
    print("[4/7] Calculating outbound data volume...")
    df['bytes_out_sum_10min'] = (
        df_indexed.groupby('source_ip')['bytes_out']
        .rolling('10min').sum()
        .reset_index(0, drop=True).values
    )
    
    # FEATURE 3: Connection count (for port scan/beaconing)
    print("[5/7] Calculating connection velocity...")
    df['connection_count_1min'] = (
        df_indexed.groupby('source_ip')['dest_port']
        .rolling('1min').count()
        .reset_index(0, drop=True).values
    )
    
    # FEATURE 4: Travel speed (for impossible travel)
    print("[6/7] Calculating travel speeds...")
    
    # Get coordinates based on IP's threat category
    coords = df['source_ip'].apply(get_coords_for_ip)
    df['lat'] = coords.apply(lambda x: x[0])
    df['lon'] = coords.apply(lambda x: x[1])
    
    # Previous location for same user
    df['prev_lat'] = df.groupby('user')['lat'].shift(1)
    df['prev_lon'] = df.groupby('user')['lon'].shift(1)
    df['prev_time'] = df.groupby('user')['timestamp'].shift(1)
    
    df['travel_speed_mph'] = df.apply(calculate_travel_speed, axis=1)
    
    # FEATURE 5: Time of day (for after hours activity)
    print("[7/7] Extracting time features...")
    df['hour_of_day'] = df['timestamp'].dt.hour
    df['is_weekend'] = df['timestamp'].dt.dayofweek.isin([5, 6]).astype(int)
    
    # Clean up and save
    df['failed_login_count_1min'] = df['failed_login_count_1min'].fillna(0)
    df['bytes_out_sum_10min'] = df['bytes_out_sum_10min'].fillna(0)
    df['connection_count_1min'] = df['connection_count_1min'].fillna(0)
    df['travel_speed_mph'] = df['travel_speed_mph'].fillna(0)
    
    # Select features for output
    feature_columns = [
        'timestamp', 'source_ip', 'dest_ip', 'user', 'role', 'privilege',
        'failed_login_count_1min',
        'bytes_out_sum_10min',
        'connection_count_1min',
        'travel_speed_mph',
        'hour_of_day',
        'is_weekend',
        'label'
    ]
    
    available_columns = [col for col in feature_columns if col in df.columns]
    final_df = df[available_columns]
    
    # Save processed features
    final_df.to_csv(OUTPUT_FEATURES, index=False)
    
    # Generate threat intel
    threat_intel_db = generate_threat_intel_db(df, ip_attack_mapping)
    
    # Summary
    print("\n" + "=" * 65)
    print("PROCESSING COMPLETE")
    print("=" * 65)
    
    print(f"\nOUTPUT FILES:")
    print(f"   1. {OUTPUT_FEATURES} - ML features ({len(final_df):,} records)")
    print(f"   2. {OUTPUT_THREAT_INTEL} - Threat Intel ({len(threat_intel_db)} IPs)")
    
    print(f"\nFEATURE STATISTICS:")
    print(f"   Brute Force indicators (5+ failures/min):  {len(final_df[final_df['failed_login_count_1min'] >= 5]):,}")
    print(f"   Exfiltration indicators (>50MB/10min):     {len(final_df[final_df['bytes_out_sum_10min'] > 50_000_000]):,}")
    print(f"   Port Scan indicators (>5 conn/min):        {len(final_df[final_df['connection_count_1min'] > 5]):,}")
    print(f"   Impossible Travel (>500 MPH):              {len(final_df[final_df['travel_speed_mph'] > 500]):,}")
    print(f"   After Hours activity (0-6 AM):             {len(final_df[(final_df['hour_of_day'] >= 0) & (final_df['hour_of_day'] < 6)]):,}")
    
    print(f"\nLABEL DISTRIBUTION:")
    for label, count in final_df['label'].value_counts().items():
        pct = (count / len(final_df)) * 100
        print(f"   {label:<25} {count:>6,} ({pct:>5.2f}%)")
    
    print("\n" + "=" * 65)
    print("Done! Ready for model training.")
    print("=" * 65)
    
    return final_df, threat_intel_db


if __name__ == "__main__":
    preprocess_data()
