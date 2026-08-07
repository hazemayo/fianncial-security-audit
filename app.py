import streamlit as st
import pandas as pd

st.set_page_config(page_title="Financial Security Audit", layout="wide")
st.title("🛡️ Financial System & Security Audit Dashboard")
st.write("Monitoring financial transactions and detecting suspicious system activities.")


@st.cache_data
def load_data(file_path):
    parsed_data = []
    
    with open(file_path, 'r') as file:
        for line in file:
            parts = [p.strip() for p in line.split('|')]
            if len(parts) >= 4:
                timestamp = parts[0]
                user = parts[1].replace("USER: ", "")
                action = parts[2].replace("ACTION: ", "")
                detail = parts[3]
                
                amount = 0
                ip_address = "N/A"
                
                
                if "AMOUNT:" in detail:
                    amount = float(detail.replace("AMOUNT: ", "").replace(" EUR", ""))
                elif "IP:" in detail:
                    ip_address = detail.replace("IP: ", "")
                    
                parsed_data.append([timestamp, user, action, ip_address, amount])
                
    
    return pd.DataFrame(parsed_data, columns=["Timestamp", "User", "Action", "IP Address", "Amount (EUR)"])


df = load_data("system_logs.txt")


st.subheader("⚠️ Security Alerts")

col1, col2 = st.columns(2)

with col1:
    st.error("**Brute-Force Login Attempts Detected**")
    
    failed_logins = df[df["Action"] == "LOGIN_FAILED"]
    if not failed_logins.empty:
        suspicious_ips = failed_logins.groupby("IP Address").size().reset_index(name='Failed Attempts')
        suspicious_ips = suspicious_ips[suspicious_ips['Failed Attempts'] >= 3]
        st.dataframe(suspicious_ips, use_container_width=True)
    else:
        st.success("No brute-force attempts detected.")

with col2:
    st.warning("**High-Value Financial Transfers (Over 10,000 EUR)**")
    
    high_value_transfers = df[(df["Action"] == "TRANSFER") & (df["Amount (EUR)"] > 10000)]
    if not high_value_transfers.empty:
        st.dataframe(high_value_transfers[["Timestamp", "User", "Amount (EUR)"]], use_container_width=True)
    else:
        st.success("No suspicious high-value transfers.")


st.markdown("---")
st.subheader("📄 Raw System Logs")
st.dataframe(df, use_container_width=True)