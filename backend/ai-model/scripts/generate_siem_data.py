# Generates synthetic network logs for SIEM anomaly detection training.
# Simulates 3 days of bank network traffic with various attack scenarios mixed in.

import pandas as pd
import random
from faker import Faker
from datetime import datetime, timedelta

# Fixed seed so we get consistent results each run
SEED = 42
random.seed(SEED)
Faker.seed(SEED)

fake = Faker()

NUM_USERS = 25
START_TIME = datetime.now() - timedelta(days=3)
DURATION_HOURS = 72  # 3 days

# Network config
INTERNAL_IP_RANGE = "192.168.1."
BANK_LOCATION = {"lat": 40.7128, "lon": -74.0060, "city": "New Jersey"}
OFFICE_HOURS = range(9, 17)

# Attack injection toggles
INJECT_BRUTE_FORCE = True
INJECT_IMPOSSIBLE_TRAVEL = True
INJECT_DATA_EXFIL = True
INJECT_AFTER_HOURS = True
INJECT_PORT_SCAN = True
INJECT_BEACONING = True

# Attack probabilities (kept low to be realistic)
PROB_BRUTE_FORCE = 0.003       # ~13 attacks x 20 logs each
PROB_IMPOSSIBLE_TRAVEL = 0.025 # ~108 events
PROB_DATA_EXFIL = 0.025        # ~108 events
PROB_AFTER_HOURS = 0.08        # ~86 events (only during 00:00-06:00)
PROB_PORT_SCAN = 0.003         # ~13 scans x 8 ports each
PROB_BEACONING = 0.002         # ~9 infections x 10 beacons each

# Bank employee roles with different privilege levels
BANK_ROLES = {
    "Teller": {"count": 10, "privilege": "Low"},
    "Analyst": {"count": 6, "privilege": "Medium"},
    "Manager": {"count": 4, "privilege": "High"},
    "IT_Admin": {"count": 3, "privilege": "Critical"},  # high-value target
    "Executive": {"count": 2, "privilege": "VIP"}       # high-value target
}

# Generate employee profiles
users = []
for role, config in BANK_ROLES.items():
    for i in range(config["count"]):
        employee_ip = f"{INTERNAL_IP_RANGE}{random.randint(10, 250)}"
        employee = {
            "username": fake.user_name(),
            "full_name": fake.name(),
            "ip": employee_ip,
            "role": role,
            "privilege": config["privilege"],
            "department": role,
            "home_city": "New Jersey"
        }
        users.append(employee)

# Print summary
print("=" * 60)
print("Bank Network Traffic Simulator")
print("=" * 60)
print(f"\nGenerated {len(users)} Bank Employees:")
for role in BANK_ROLES.keys():
    count = len([u for u in users if u['role'] == role])
    privilege = BANK_ROLES[role]['privilege']
    print(f"   {role:<12} : {count:>2} employees (Privilege: {privilege})")
print("-" * 40)

# State tracking for chronological consistency
user_last_location = {u['username']: "New Jersey" for u in users}
user_last_activity = {u['username']: None for u in users}

logs = []

def generate_log(timestamp, user, action="Allow", bytes_out=None, dest_port=443, dest_ip=None, label="Normal"):
    """Create a single log entry"""
    if not bytes_out:
        bytes_out = random.randint(100, 5000)
    if not dest_ip:
        dest_ip = fake.ipv4_public()
    
    return {
        "timestamp": timestamp,
        "source_ip": user['ip'],
        "dest_ip": dest_ip,
        "source_port": random.randint(1024, 65535),
        "dest_port": dest_port,
        "protocol": "TCP",
        "user": user['username'],
        "role": user['role'],
        "privilege": user['privilege'],
        "action": action,
        "bytes_out": bytes_out,
        "bytes_in": random.randint(100, 10000),
        "label": label
    }

print(f"\nSimulating {DURATION_HOURS} hours (3 days) of network traffic...")
print(f"Start: {START_TIME.strftime('%Y-%m-%d %H:%M')}")
print(f"End:   {(START_TIME + timedelta(hours=DURATION_HOURS)).strftime('%Y-%m-%d %H:%M')}")
print("-" * 60)

current_time = START_TIME

while current_time < START_TIME + timedelta(hours=DURATION_HOURS):
    
    # More traffic during office hours, less at night
    if 9 <= current_time.hour < 17:
        activity_level = 5
    else:
        activity_level = 1
    
    for _ in range(random.randint(0, activity_level)):
        u = random.choice(users)
        
        logs.append(generate_log(current_time, u))
        user_last_activity[u['username']] = current_time

    # Brute Force - burst of 20 failed SSH logins
    if INJECT_BRUTE_FORCE and random.random() < PROB_BRUTE_FORCE:
        # 70% chance to target high-privilege accounts
        high_value_targets = [u for u in users if u['privilege'] in ['Critical', 'VIP']]
        if high_value_targets and random.random() < 0.7:
            target = random.choice(high_value_targets)
        else:
            target = random.choice(users)
        
        attacker_ip = fake.ipv4_public()
        print(f"[BRUTE FORCE] Target: {target['username']} ({target['role']}) at {current_time}")
        
        for _ in range(20):
            attack_time = current_time + timedelta(seconds=random.randint(0, 59))
            logs.append({
                "timestamp": attack_time,
                "source_ip": attacker_ip,
                "dest_ip": target['ip'],
                "source_port": random.randint(1024, 65535),
                "dest_port": 22,
                "protocol": "TCP",
                "user": target['username'],
                "role": target['role'],
                "privilege": target['privilege'],
                "action": "Deny",
                "bytes_out": 0,
                "bytes_in": 0,
                "label": "Brute Force"
            })

    # Impossible Travel - login from NJ then from overseas 30 mins later
    if INJECT_IMPOSSIBLE_TRAVEL and random.random() < PROB_IMPOSSIBLE_TRAVEL:
        traveler = random.choice(users)
        remote_cities = ["London", "Tokyo", "Sydney", "Dubai", "Berlin", "Moscow", "Singapore"]
        remote_city = random.choice(remote_cities)
        
        print(f"[IMPOSSIBLE TRAVEL] User: {traveler['username']} ({traveler['role']}) NJ -> {remote_city} at {current_time}")
        
        # first login looks normal
        logs.append(generate_log(current_time, traveler, label="Normal"))
        
        # second login 30 mins later from different continent
        logs.append({
            "timestamp": current_time + timedelta(minutes=30),
            "source_ip": fake.ipv4_public(),
            "dest_ip": "10.0.0.1",
            "source_port": 443,
            "dest_port": 443,
            "protocol": "TCP",
            "user": traveler['username'],
            "role": traveler['role'],
            "privilege": traveler['privilege'],
            "action": "Allow",
            "bytes_out": 500,
            "bytes_in": 500,
            "label": "Impossible Travel"
        })
        user_last_location[traveler['username']] = remote_city

    # Data Exfiltration - large outbound transfer (100-500 MB)
    if INJECT_DATA_EXFIL and random.random() < PROB_DATA_EXFIL:
        thief = random.choice(users)
        exfil_size = random.randint(100000000, 500000000)
        external_server = fake.ipv4_public()
        
        print(f"[DATA EXFIL] User: {thief['username']} ({thief['role']}) exfiltrating {exfil_size/1e6:.0f}MB at {current_time}")
        
        logs.append({
            "timestamp": current_time,
            "source_ip": thief['ip'],
            "dest_ip": external_server,
            "source_port": random.randint(1024, 65535),
            "dest_port": 443,
            "protocol": "TCP",
            "user": thief['username'],
            "role": thief['role'],
            "privilege": thief['privilege'],
            "action": "Allow",
            "bytes_out": exfil_size,
            "bytes_in": random.randint(100, 1000),
            "label": "Data Exfiltration"
        })

    # Port Scan - external attacker scanning common ports
    if INJECT_PORT_SCAN and random.random() < PROB_PORT_SCAN:
        scanner_ip = fake.ipv4_public()
        target_ip = f"192.168.1.{random.randint(10, 250)}"
        
        print(f"[PORT SCAN] Scanner: {scanner_ip} -> Target: {target_ip} at {current_time}")
        
        scan_ports = [21, 22, 23, 25, 80, 443, 3389, 8080]
        for port in scan_ports:
            scan_time = current_time + timedelta(milliseconds=random.randint(1, 100))
            logs.append({
                "timestamp": scan_time,
                "source_ip": scanner_ip,
                "dest_ip": target_ip,
                "source_port": random.randint(10000, 60000),
                "dest_port": port,
                "protocol": "TCP",
                "user": "unknown",
                "role": "External",
                "privilege": "None",
                "action": "Deny",
                "bytes_out": 0,
                "bytes_in": 0,
                "label": "Port Scan"
            })
            
    # After Hours - activity between midnight and 6 AM
    if INJECT_AFTER_HOURS and (0 <= current_time.hour < 6):
        if random.random() < PROB_AFTER_HOURS:
            insomniac = random.choice(users)
            print(f"[AFTER HOURS] User: {insomniac['username']} ({insomniac['role']}) active at {current_time.strftime('%H:%M')}")
            
            logs.append({
                "timestamp": current_time,
                "source_ip": insomniac['ip'],
                "dest_ip": fake.ipv4_public(),
                "source_port": random.randint(1024, 65535),
                "dest_port": 443,
                "protocol": "TCP",
                "user": insomniac['username'],
                "role": insomniac['role'],
                "privilege": insomniac['privilege'],
                "action": "Allow",
                "bytes_out": random.randint(100, 5000),
                "bytes_in": random.randint(100, 10000),
                "label": "After Hours"
            })

    # Beaconing - malware calling home at regular intervals
    if INJECT_BEACONING and random.random() < PROB_BEACONING:
        bot = random.choice(users)
        c2_server = f"145.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}"
        
        print(f"[BEACONING] Infected: {bot['username']} ({bot['role']}) -> C2: {c2_server} at {current_time}")
        
        # 10 beacons exactly 60 seconds apart (malware pattern)
        for i in range(10):
            beacon_time = current_time + timedelta(minutes=i)
            logs.append({
                "timestamp": beacon_time,
                "source_ip": bot['ip'],
                "dest_ip": c2_server,
                "source_port": 5000 + i,
                "dest_port": 443,
                "protocol": "UDP",
                "user": "SYSTEM",
                "role": bot['role'],
                "privilege": bot['privilege'],
                "action": "Allow",
                "bytes_out": 100,
                "bytes_in": 50,
                "label": "Beaconing"
            })

    current_time += timedelta(minutes=1)

# Save to CSV
df = pd.DataFrame(logs)
df.sort_values("timestamp", inplace=True)
df.reset_index(drop=True, inplace=True)

output_file = "smart_network_logs.csv"

try:
    df.to_csv(output_file, index=False)
except PermissionError:
    print(f"\nWARNING: Could not write to '{output_file}' - file may be open in another program.")
    output_file = f"smart_network_logs_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    df.to_csv(output_file, index=False)
    print(f"Saved to alternate file: {output_file}")

# Print summary
print("-" * 60)
print(f"\nGenerated {len(df):,} logs in '{output_file}'")
print(f"Time range: {df['timestamp'].min()} to {df['timestamp'].max()}")

print("\n" + "=" * 60)
print("LABEL DISTRIBUTION")
print("=" * 60)

label_counts = df['label'].value_counts()
print(f"{'Label':<25} {'Count':>10} {'Percentage':>12}")
print("-" * 50)

for label, count in label_counts.items():
    percentage = (count / len(df)) * 100
    print(f"  {label:<23} {count:>10,} ({percentage:>6.2f}%)")

print("-" * 50)
print(f"  {'TOTAL':<23} {len(df):>10,}")

# Anomaly summary
print("\n" + "=" * 60)
print("ANOMALY SUMMARY")
print("=" * 60)

anomaly_df = df[df['label'] != 'Normal']
anomaly_total = len(anomaly_df)
anomaly_percent = (anomaly_total / len(df)) * 100

print(f"  Total anomalies: {anomaly_total:,} ({anomaly_percent:.2f}% of all traffic)")

# Events by role
print("\n" + "=" * 60)
print("EVENTS BY EMPLOYEE ROLE")
print("=" * 60)

role_label_counts = df.groupby(['role', 'label']).size().unstack(fill_value=0)
print(role_label_counts)

# High privilege analysis
print("\n" + "=" * 60)
print("HIGH-VALUE TARGET ANALYSIS (IT_Admin & Executive)")
print("=" * 60)

high_priv_df = df[df['privilege'].isin(['Critical', 'VIP'])]
high_priv_anomalies = high_priv_df[high_priv_df['label'] != 'Normal']

print(f"  Total events involving high-privilege accounts: {len(high_priv_df):,}")
print(f"  Anomalies involving high-privilege accounts: {len(high_priv_anomalies):,}")

if len(high_priv_anomalies) > 0:
    print("\n  Attacks targeting high-privilege accounts:")
    for label, count in high_priv_anomalies['label'].value_counts().items():
        print(f"    - {label}: {count}")

print("\n" + "=" * 60)
print("Done! Data ready for model training.")
print("=" * 60)
