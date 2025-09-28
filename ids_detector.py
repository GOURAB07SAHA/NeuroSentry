import pandas as pd
from sklearn.ensemble import IsolationForest
import re # Regular Expressions for parsing

def parse_log_file(log_file_path='/var/log/auth.log'):
    """
    Parses a log file to extract IP addresses from failed SSH login attempts.
    """
    failed_login_ips = []
    # This regex will find IPv4 addresses in lines containing "Failed password"
    ip_pattern = re.compile(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})')
    
    try:
        with open(log_file_path, 'r') as f:
            for line in f:
                if "Failed password" in line:
                    match = ip_pattern.search(line)
                    if match:
                        failed_login_ips.append(match.group(1))
    except FileNotFoundError:
        print(f"Error: Log file not found at {log_file_path}")
        # For demonstration, let's create some fake data if the log isn't found
        print("Using sample data for demonstration.")
        # Normal traffic
        failed_login_ips.extend(['192.168.1.5'] * 5) 
        failed_login_ips.extend(['10.0.0.2'] * 3)
        # Attack traffic
        failed_login_ips.extend(['103.207.39.24'] * 150) 
        failed_login_ips.extend(['45.135.232.146'] * 95)

    return failed_login_ips

def detect_anomalies(ip_list):
    """
    Uses Isolation Forest to detect anomalies in login attempt frequencies.
    """
    if not ip_list:
        print("No failed login attempts found.")
        return

    # Feature Engineering: Count login attempts per IP
    ip_counts = pd.DataFrame(ip_list, columns=['ip_address']).value_counts().reset_index(name='login_attempts')
    print("--- Login Attempt Counts ---")
    print(ip_counts.head())

    # Reshape data for the model
    # The model expects a 2D array, so we use .values.reshape(-1, 1)
    X = ip_counts['login_attempts'].values.reshape(-1, 1)

    # Training the Anomaly Detection Model
    # Contamination='auto' is a good starting point. It tells the model to figure out
    # the percentage of outliers on its own.
    model = IsolationForest(contamination='auto', random_state=42)
    model.fit(X)

    # Predicting anomalies
    # The model predicts -1 for anomalies and 1 for inliers (normal points)
    ip_counts['anomaly_score'] = model.decision_function(X)
    ip_counts['is_anomaly'] = model.predict(X)

    print("\n--- Anomaly Detection Results ---")
    anomalies = ip_counts[ip_counts['is_anomaly'] == -1]
    
    if not anomalies.empty:
        print("🚨 Intrusion Alert! Potential brute force attack detected from the following IPs:")
        print(anomalies)
    else:
        print("✅ No anomalies detected. System appears secure.")

# --- Main Execution ---
if __name__ == "__main__":
    log_path = '/var/log/auth.log' # Change if your log file is elsewhere
    ips = parse_log_file(log_path)
    detect_anomalies(ips)
