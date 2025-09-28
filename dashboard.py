import streamlit as st
import time

st.set_page_config(layout="wide")
st.title("🛡️ Real-Time Intrusion Detection System Dashboard")

# This is a placeholder where your alerts would appear
st.header("Live Alerts")
alert_placeholder = st.empty()

# In a real app, your detection threads would update this section.
# For this example, we'll simulate new alerts appearing.
alerts = [
    "ALERT: Potential SYN Flood Detected from IP: 127.0.0.1"
]

# This loop simulates real-time updates
for alert in alerts:
    with alert_placeholder.container():
        st.write(f"**Last Update:** {time.strftime('%Y-%m-%d %H:%M:%S')}")
        if "ALERT" in alert:
            st.error(alert)
        else:
            st.info(alert)
    time.sleep(5) # Wait 5 seconds before showing the next alert

st.success("Monitoring complete.")

