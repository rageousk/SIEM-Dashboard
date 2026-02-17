# Model testing script - interactive mode
# Run: python test_model.py

import pandas as pd
import numpy as np
import pickle
import json

# Load the trained model and scaler
print("Loading model and scaler...")
model = pickle.load(open('isolation_forest_model.pkl', 'rb'))
scaler = pickle.load(open('feature_scaler.pkl', 'rb'))
threat_intel = json.load(open('ip_reputation_db.json', 'r'))
print("✓ Model loaded successfully!\n")

# Features used by the model
FEATURES = [
    'failed_login_count_1min',
    'bytes_out_sum_10min',
    'connection_count_1min',
    'travel_speed_mph',
    'hour_of_day',
    'is_weekend'
]

def predict_single_event(failed_logins, bytes_out_mb, connections, travel_mph, hour, is_weekend):
    """Test a single event against the model"""
    # Convert MB to bytes
    bytes_out = bytes_out_mb * 1_000_000
    
    # Create feature array
    features = np.array([[failed_logins, bytes_out, connections, travel_mph, hour, is_weekend]])
    
    # Scale features
    features_scaled = scaler.transform(features)
    
    # Predict
    prediction = model.predict(features_scaled)[0]
    raw_score = model.score_samples(features_scaled)[0]
    
    # Determine threat flags
    flags = []
    if failed_logins >= 20:
        flags.append("BRUTE FORCE")
    if travel_mph > 500:
        flags.append("IMPOSSIBLE TRAVEL")
    if bytes_out > 100_000_000:
        flags.append("DATA EXFILTRATION")
    if connections > 5:
        flags.append("PORT SCAN")
    if 0 <= hour < 6:
        flags.append("AFTER HOURS")
    
    return {
        'prediction': 'ANOMALY' if prediction == -1 else 'NORMAL',
        'anomaly_score': raw_score,
        'flags': flags
    }


def lookup_ip(ip_address):
    """Look up an IP in threat intel"""
    if ip_address in threat_intel:
        info = threat_intel[ip_address]
        print(f"\n{'='*50}")
        print(f"IP: {ip_address}")
        print(f"{'='*50}")
        print(f"Location:    {info['location']['city']}, {info['location']['country']}")
        print(f"ISP:         {info['isp']}")
        print(f"Risk Score:  {info['risk_score']}/100")
        print(f"Threat Type: {info['threat_type']}")
        print(f"Category:    {info['category']}")
        print(f"Description: {info['description']}")
        print(f"Status:      {info['status']}")
        if info.get('mitre_attack'):
            print(f"\nMITRE ATT&CK:")
            print(f"  Technique: {info['mitre_attack']['technique_id']} - {info['mitre_attack']['technique_name']}")
            print(f"  Tactic:    {info['mitre_attack']['tactic']}")
        print(f"{'='*50}")
    else:
        print(f"IP {ip_address} not found in threat intelligence database.")


def interactive_test():
    """Interactive CLI for testing"""
    print("="*60)
    print("SIEM Model Testing")
    print("="*60)
    print("\nCommands:")
    print("  1 - Test with normal traffic")
    print("  2 - Test Brute Force attack")
    print("  3 - Test Impossible Travel")
    print("  4 - Test Data Exfiltration")
    print("  5 - Test Port Scan")
    print("  6 - Test After Hours activity")
    print("  7 - Custom test (enter your own values)")
    print("  8 - IP Lookup")
    print("  9 - View sample anomalies from data")
    print("  0 - Exit")
    print("="*60)
    
    while True:
        choice = input("\nEnter choice (0-9): ").strip()
        
        if choice == '0':
            print("Goodbye!")
            break
            
        elif choice == '1':
            print("\n[TEST] Normal traffic during work hours...")
            result = predict_single_event(
                failed_logins=0,
                bytes_out_mb=5,
                connections=2,
                travel_mph=0,
                hour=10,
                is_weekend=0
            )
            
        elif choice == '2':
            print("\n[TEST] Brute Force: 25 failed logins in 1 minute...")
            result = predict_single_event(
                failed_logins=25,
                bytes_out_mb=0,
                connections=25,
                travel_mph=0,
                hour=14,
                is_weekend=0
            )
            
        elif choice == '3':
            print("\n[TEST] Impossible Travel: Login from 6000 miles away in 30 min (12000 mph)...")
            result = predict_single_event(
                failed_logins=0,
                bytes_out_mb=1,
                connections=1,
                travel_mph=12000,
                hour=9,
                is_weekend=0
            )
            
        elif choice == '4':
            print("\n[TEST] Data Exfiltration: 250 MB transferred in 10 minutes...")
            result = predict_single_event(
                failed_logins=0,
                bytes_out_mb=250,
                connections=2,
                travel_mph=0,
                hour=15,
                is_weekend=0
            )
            
        elif choice == '5':
            print("\n[TEST] Port Scan: 15 connection attempts in 1 minute...")
            result = predict_single_event(
                failed_logins=0,
                bytes_out_mb=0,
                connections=15,
                travel_mph=0,
                hour=3,
                is_weekend=0
            )
            
        elif choice == '6':
            print("\n[TEST] After Hours: Activity at 3 AM on a weekday...")
            result = predict_single_event(
                failed_logins=1,
                bytes_out_mb=10,
                connections=3,
                travel_mph=0,
                hour=3,
                is_weekend=0
            )
            
        elif choice == '7':
            print("\n[CUSTOM TEST] Enter values:")
            try:
                failed = int(input("  Failed logins (1 min): "))
                bytes_mb = float(input("  Bytes out (MB, 10 min): "))
                conns = int(input("  Connections (1 min): "))
                speed = float(input("  Travel speed (MPH): "))
                hr = int(input("  Hour of day (0-23): "))
                weekend = int(input("  Weekend? (0/1): "))
                result = predict_single_event(failed, bytes_mb, conns, speed, hr, weekend)
            except ValueError:
                print("Invalid input. Please enter numbers only.")
                continue
                
        elif choice == '8':
            ip = input("  Enter IP address: ").strip()
            lookup_ip(ip)
            continue
            
        elif choice == '9':
            print("\n[SAMPLE ANOMALIES] Loading from anomaly_scores.csv...")
            df = pd.read_csv('anomaly_scores.csv')
            anomalies = df[df['anomaly_prediction'] == -1].head(10)
            print(f"\nTop 10 detected anomalies:")
            print("-" * 80)
            for _, row in anomalies.iterrows():
                print(f"  {row['label']:<20} | User: {row['user']:<15} | Score: {row['anomaly_score']:.2f}")
            continue
            
        else:
            print("Invalid choice. Enter 0-9.")
            continue
        
        # Display result
        print(f"\n  → Prediction: {result['prediction']}")
        print(f"  → Anomaly Score: {result['anomaly_score']:.4f}")
        if result['flags']:
            print(f"  → Threat Flags: {', '.join(result['flags'])}")
        else:
            print(f"  → Threat Flags: None")


if __name__ == "__main__":
    interactive_test()
