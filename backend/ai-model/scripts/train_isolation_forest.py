# Isolation Forest model for SIEM anomaly detection
# Trains on preprocessed network logs and outputs scored data
#
# Outputs:
#   - isolation_forest_model.pkl
#   - feature_scaler.pkl
#   - anomaly_scores.csv
#   - model_evaluation_report.txt

import pandas as pd
import numpy as np
import pickle
import os
from datetime import datetime
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score

# Config
INPUT_FILE = "processed_siem_data.csv"
OUTPUT_MODEL = "isolation_forest_model.pkl"
OUTPUT_SCALER = "feature_scaler.pkl"
OUTPUT_SCORES = "anomaly_scores.csv"
OUTPUT_REPORT = "model_evaluation_report.txt"

# Features for the model
FEATURE_COLUMNS = [
    'failed_login_count_1min',
    'bytes_out_sum_10min',
    'connection_count_1min',
    'travel_speed_mph',
    'hour_of_day',
    'is_weekend'
]

# Model params
CONTAMINATION = 0.14  # expected ~14% anomalies
N_ESTIMATORS = 100
RANDOM_STATE = 42

# Detection thresholds
THRESHOLDS = {
    'brute_force_failed_logins': 20,
    'impossible_travel_mph': 500,
    'data_exfil_bytes': 100_000_000,
    'port_scan_connections': 5,
    'after_hours_start': 0,
    'after_hours_end': 6
}


def load_data():
    """Load preprocessed data"""
    print(f"[1/6] Loading {INPUT_FILE}...")
    
    if not os.path.exists(INPUT_FILE):
        raise FileNotFoundError(f"ERROR: {INPUT_FILE} not found! Run preprocess_siem_data.py first.")
    
    df = pd.read_csv(INPUT_FILE)
    print(f"       Loaded {len(df):,} records")
    
    # Verify required columns exist
    missing_cols = [col for col in FEATURE_COLUMNS if col not in df.columns]
    if missing_cols:
        raise ValueError(f"Missing required columns: {missing_cols}")
    
    print(f"       Features: {', '.join(FEATURE_COLUMNS)}")
    return df


def prepare_features(df):
    """Scale features for training"""
    print("[2/6] Preparing features...")
    
    # Extract feature matrix
    X = df[FEATURE_COLUMNS].copy()
    
    # Handle any remaining NaN values
    X = X.fillna(0)
    
    # Scale features (important for Isolation Forest performance)
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)
    
    print(f"       Feature matrix shape: {X_scaled.shape}")
    print(f"       Scaling: StandardScaler applied")
    
    return X_scaled, scaler


def train_isolation_forest(X_scaled):
    """Train the model"""
    print("[3/6] Training Isolation Forest model...")
    print(f"       Contamination: {CONTAMINATION}")
    print(f"       Estimators: {N_ESTIMATORS}")
    
    model = IsolationForest(
        n_estimators=N_ESTIMATORS,
        contamination=CONTAMINATION,
        random_state=RANDOM_STATE,
        n_jobs=-1,  # Use all CPU cores
        verbose=0
    )
    
    model.fit(X_scaled)
    print("       Training complete!")
    
    return model


def predict_anomalies(model, X_scaled, df):
    """Generate predictions and anomaly scores"""
    print("[4/6] Generating anomaly predictions...")
    
    # Predictions: 1 = normal, -1 = anomaly
    predictions = model.predict(X_scaled)
    
    # Anomaly scores (lower = more anomalous)
    # score_samples returns negative values, more negative = more anomalous
    raw_scores = model.score_samples(X_scaled)
    
    # Convert to 0-100 scale for easier interpretation
    # 0 = most anomalous, 100 = most normal
    min_score, max_score = raw_scores.min(), raw_scores.max()
    normalized_scores = ((raw_scores - min_score) / (max_score - min_score)) * 100
    
    # Add to dataframe
    df['anomaly_prediction'] = predictions  # -1 = anomaly, 1 = normal
    df['anomaly_score_raw'] = raw_scores
    df['anomaly_score'] = normalized_scores.round(2)
    
    # Count results
    n_anomalies = (predictions == -1).sum()
    n_normal = (predictions == 1).sum()
    
    print(f"       Anomalies detected: {n_anomalies:,} ({n_anomalies/len(df)*100:.2f}%)")
    print(f"       Normal events: {n_normal:,} ({n_normal/len(df)*100:.2f}%)")
    
    return df


def apply_rule_based_flags(df):
    """Add threat flags based on detection thresholds"""
    print("[5/6] Applying rule-based threat detection...")
    
    # Brute Force
    df['flag_brute_force'] = (
        df['failed_login_count_1min'] >= THRESHOLDS['brute_force_failed_logins']
    ).astype(int)
    
    # Impossible Travel
    df['flag_impossible_travel'] = (
        df['travel_speed_mph'] > THRESHOLDS['impossible_travel_mph']
    ).astype(int)
    
    # Data Exfiltration
    df['flag_data_exfiltration'] = (
        df['bytes_out_sum_10min'] > THRESHOLDS['data_exfil_bytes']
    ).astype(int)
    
    # Port Scan
    df['flag_port_scan'] = (
        df['connection_count_1min'] > THRESHOLDS['port_scan_connections']
    ).astype(int)
    
    # After Hours
    df['flag_after_hours'] = (
        (df['hour_of_day'] >= THRESHOLDS['after_hours_start']) & 
        (df['hour_of_day'] < THRESHOLDS['after_hours_end'])
    ).astype(int)
    
    # Combined threat flags
    df['threat_flags'] = (
        df['flag_brute_force'] + 
        df['flag_impossible_travel'] + 
        df['flag_data_exfiltration'] + 
        df['flag_port_scan'] + 
        df['flag_after_hours']
    )
    
    # Summary
    print(f"       Brute Force flags:        {df['flag_brute_force'].sum():,}")
    print(f"       Impossible Travel flags:  {df['flag_impossible_travel'].sum():,}")
    print(f"       Data Exfiltration flags:  {df['flag_data_exfiltration'].sum():,}")
    print(f"       Port Scan flags:          {df['flag_port_scan'].sum():,}")
    print(f"       After Hours flags:        {df['flag_after_hours'].sum():,}")
    
    return df


def evaluate_model(df):
    """Check how well the model performs"""
    print("[6/6] Evaluating model performance...")
    
    # Create binary ground truth: 1 = attack (any non-Normal), 0 = normal
    df['ground_truth'] = (df['label'] != 'Normal').astype(int)
    
    # Convert predictions: -1 (anomaly) -> 1, 1 (normal) -> 0
    df['prediction_binary'] = (df['anomaly_prediction'] == -1).astype(int)
    
    # Calculate metrics
    y_true = df['ground_truth']
    y_pred = df['prediction_binary']
    
    accuracy = accuracy_score(y_true, y_pred)
    conf_matrix = confusion_matrix(y_true, y_pred)
    class_report = classification_report(y_true, y_pred, target_names=['Normal', 'Attack'])
    
    # Calculate detection rates per attack type
    attack_detection = {}
    for label in df['label'].unique():
        if label != 'Normal':
            subset = df[df['label'] == label]
            detected = (subset['anomaly_prediction'] == -1).sum()
            total = len(subset)
            rate = (detected / total * 100) if total > 0 else 0
            attack_detection[label] = {'detected': detected, 'total': total, 'rate': rate}
    
    return accuracy, conf_matrix, class_report, attack_detection


def save_outputs(model, scaler, df, accuracy, conf_matrix, class_report, attack_detection):
    """Save all output files"""
    print("\n" + "=" * 65)
    print("SAVING OUTPUTS")
    print("=" * 65)
    
    # Save trained model
    with open(OUTPUT_MODEL, 'wb') as f:
        pickle.dump(model, f)
    print(f"[✓] Model saved: {OUTPUT_MODEL}")
    
    # Save scaler (needed for production inference)
    with open(OUTPUT_SCALER, 'wb') as f:
        pickle.dump(scaler, f)
    print(f"[✓] Scaler saved: {OUTPUT_SCALER}")
    
    # Save anomaly scores
    df.to_csv(OUTPUT_SCORES, index=False)
    print(f"[✓] Scores saved: {OUTPUT_SCORES}")
    
    # Generate and save evaluation report
    report_content = f"""
================================================================================
ISOLATION FOREST MODEL EVALUATION REPORT
================================================================================
Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

MODEL CONFIGURATION
-------------------
Algorithm:      Isolation Forest
Estimators:     {N_ESTIMATORS}
Contamination:  {CONTAMINATION}
Features:       {', '.join(FEATURE_COLUMNS)}

DETECTION THRESHOLDS
--------------------
Brute Force:        >={THRESHOLDS['brute_force_failed_logins']} failed logins/min
Impossible Travel:  >{THRESHOLDS['impossible_travel_mph']} mph
Data Exfiltration:  >{THRESHOLDS['data_exfil_bytes']/1_000_000:.0f} MB in 10min
Port Scan:          >{THRESHOLDS['port_scan_connections']} connections/min
After Hours:        {THRESHOLDS['after_hours_start']}:00 - {THRESHOLDS['after_hours_end']}:00

OVERALL PERFORMANCE
-------------------
Accuracy: {accuracy:.2%}

CONFUSION MATRIX
----------------
                 Predicted Normal  Predicted Attack
Actual Normal         {conf_matrix[0][0]:>10,}       {conf_matrix[0][1]:>10,}
Actual Attack         {conf_matrix[1][0]:>10,}       {conf_matrix[1][1]:>10,}

True Positives (Attacks correctly identified):  {conf_matrix[1][1]:,}
True Negatives (Normal correctly identified):   {conf_matrix[0][0]:,}
False Positives (Normal flagged as attack):     {conf_matrix[0][1]:,}
False Negatives (Attacks missed):               {conf_matrix[1][0]:,}

CLASSIFICATION REPORT
---------------------
{class_report}

DETECTION RATE BY ATTACK TYPE
-----------------------------
"""
    
    for attack, stats in sorted(attack_detection.items(), key=lambda x: -x[1]['rate']):
        report_content += f"{attack:<25} {stats['detected']:>4}/{stats['total']:<4} ({stats['rate']:>6.2f}%)\n"
    
    report_content += f"""
================================================================================
MODEL READY FOR USE
================================================================================
Files generated:
  - {OUTPUT_MODEL}
  - {OUTPUT_SCALER}
  - {OUTPUT_SCORES}
  - {OUTPUT_REPORT}

Usage:
  model = pickle.load(open('{OUTPUT_MODEL}', 'rb'))
  scaler = pickle.load(open('{OUTPUT_SCALER}', 'rb'))
  X_scaled = scaler.transform(features)
  predictions = model.predict(X_scaled)
================================================================================
"""
    
    with open(OUTPUT_REPORT, 'w', encoding='utf-8') as f:
        f.write(report_content)
    print(f"[✓] Report saved: {OUTPUT_REPORT}")
    
    return report_content


def print_summary(df, accuracy, attack_detection):
    """Print results to console"""
    print("\n" + "=" * 65)
    print("MODEL TRAINING COMPLETE")
    print("=" * 65)
    
    print(f"\nOVERALL ACCURACY: {accuracy:.2%}")
    
    print(f"\nDETECTION RATES BY ATTACK TYPE:")
    print("-" * 45)
    for attack, stats in sorted(attack_detection.items(), key=lambda x: -x[1]['rate']):
        bar = "█" * int(stats['rate'] / 5) + "░" * (20 - int(stats['rate'] / 5))
        print(f"  {attack:<20} {bar} {stats['rate']:>6.2f}%")
    
    print(f"\nANOMALY SCORE DISTRIBUTION:")
    print("-" * 45)
    print(f"  Most anomalous score:  {df['anomaly_score'].min():.2f}")
    print(f"  Least anomalous score: {df['anomaly_score'].max():.2f}")
    print(f"  Mean score:            {df['anomaly_score'].mean():.2f}")
    
    print("\n" + "=" * 65)
    print("Done!")
    print("=" * 65)


def main():
    """Run the training pipeline"""
    print("=" * 65)
    print("SIEM Anomaly Detection - Model Training")
    print("=" * 65)
    print(f"Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
    
    # Step 1: Load data
    df = load_data()
    
    # Step 2: Prepare features
    X_scaled, scaler = prepare_features(df)
    
    # Step 3: Train model
    model = train_isolation_forest(X_scaled)
    
    # Step 4: Generate predictions
    df = predict_anomalies(model, X_scaled, df)
    
    # Step 5: Apply rule-based flags
    df = apply_rule_based_flags(df)
    
    # Step 6: Evaluate model
    accuracy, conf_matrix, class_report, attack_detection = evaluate_model(df)
    
    # Save all outputs
    report = save_outputs(model, scaler, df, accuracy, conf_matrix, class_report, attack_detection)
    
    # Print summary
    print_summary(df, accuracy, attack_detection)
    
    return model, scaler, df


if __name__ == "__main__":
    model, scaler, df = main()
