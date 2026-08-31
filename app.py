import streamlit as st
import streamlit.components.v1 as components
from password_checker import *
import plotly.graph_objects as go
from datetime import datetime
import html as _html
from fpdf import FPDF

st.set_page_config(page_title="Cyber Password Analyzer", layout="wide")

# Add Tawk.to live chat widget to the app (visible)
# Set a small positive height so the script injection runs and
# the floating Tawk widget becomes visible in the app.
components.html(
    """
    <script type="text/javascript">
    var Tawk_API=Tawk_API||{}, Tawk_LoadStart=new Date();
    (function(){
    var s1=document.createElement("script"),s0=document.getElementsByTagName("script")[0];
    s1.async=true;
    s1.src='https://embed.tawk.to/6a939aa8c3c46c3445875d5b/1k1898a0m';
    s1.charset='UTF-8';
    s1.setAttribute('crossorigin','*');
    s0.parentNode.insertBefore(s1,s0);
    })();
    </script>
    """,
    height=200,
)

if "report_payload" not in st.session_state:
    st.session_state.report_payload = None

# ---------------- CYBER UI CSS ----------------
st.markdown("""
<style>

.stApp{
background-color:#020617;
color:white;
}

h1{
color:#00ff9f;
text-shadow:0 0 10px #00ff9f;
}

h2,h3{
color:#22c55e;
}

.stButton>button{
background-color:#00ff9f;
color:black;
font-weight:bold;
border-radius:8px;
}

.stTextInput>div>div>input{
background-color:#111827;
color:#00ff9f;
border:1px solid #00ff9f;
}

.section-card{
background-color:#0f172a;
padding:20px;
border-radius:12px;
border:1px solid #1f2937;
margin-bottom:20px;
}

</style>
""", unsafe_allow_html=True)
# ------------------------------------------------


def build_password_report(password):
    chars = analyze_characters(password)
    length, status = analyze_length(password)
    entropy, ent_strength = calculate_entropy(password)
    common = check_common_password(password)
    score, final = calculate_final_score(password)
    suggestions = password_suggestions(password, chars, length, common)
    time_value, time_str = estimate_crack_time(entropy)

    if final == "Strong":
        strength_label = "Strong"
    elif final == "Medium":
        strength_label = "Medium"
    else:
        strength_label = "Weak"

    risk_message = (
        "Very safe - would take years or more to crack"
        if time_value >= 86400 else
        "Reasonably safe - but consider a stronger password"
        if time_value >= 3600 else
        "Weak - password can be cracked quickly"
    )

    return {
        "password": password,
        "length": length,
        "length_status": status,
        "entropy": entropy,
        "entropy_status": ent_strength,
        "common_password": common,
        "score": score,
        "strength": strength_label,
        "suggestions": suggestions,
        "crack_time": time_str,
        "risk_message": risk_message,
        "character_breakdown": chars,
    }


def generate_pdf_report(report_data):
    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    pdf.set_font("Helvetica", "B", 20)
    pdf.set_text_color(16, 185, 129)
    pdf.cell(0, 12, "Cyber Password Strength Report", ln=True)

    pdf.ln(4)
    pdf.set_font("Helvetica", "", 11)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(0, 8, f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", ln=True)

    pdf.set_font("Helvetica", "B", 13)
    pdf.set_text_color(30, 41, 59)
    pdf.cell(0, 10, "Security Summary", ln=True)

    pdf.set_font("Helvetica", "", 11)
    pdf.set_text_color(15, 23, 42)
    summary_lines = [
        f"Password Length: {report_data['length']} characters",
        f"Password Strength: {report_data['strength']}",
        f"Security Score: {report_data['score']} / 8",
        f"Entropy: {report_data['entropy']} bits",
        f"Common Password Match: {'Yes' if report_data['common_password'] else 'No'}",
        f"Estimated Crack Time: {report_data['crack_time']}",
        f"Risk Level: {report_data['risk_message']}",
    ]

    for line in summary_lines:
        pdf.cell(0, 8, line, ln=True)

    pdf.ln(3)
    pdf.set_font("Helvetica", "B", 13)
    pdf.cell(0, 10, "Character Analysis", ln=True)
    pdf.set_font("Helvetica", "", 11)
    for key, label in {
        "lowercase": "Lowercase",
        "uppercase": "Uppercase",
        "digits": "Numbers",
        "special": "Special Characters",
    }.items():
        status = "Present" if report_data["character_breakdown"][key] else "Missing"
        pdf.cell(0, 8, f"{label}: {status}", ln=True)

    pdf.ln(3)
    pdf.set_font("Helvetica", "B", 13)
    pdf.cell(0, 10, "Recommendations", ln=True)
    pdf.set_font("Helvetica", "", 11)
    if report_data["suggestions"]:
        for suggestion in report_data["suggestions"]:
            pdf.cell(0, 8, f"- {suggestion}", ln=True)
    else:
        pdf.cell(0, 8, "No major recommendations. The password is already strong.", ln=True)

    pdf.ln(3)
    pdf.set_font("Helvetica", "B", 13)
    pdf.cell(0, 10, "Final Assessment", ln=True)
    pdf.set_font("Helvetica", "", 11)
    pdf.multi_cell(0, 8, (
        "This password audit was generated from the user-entered password analysis and offers "
        "a practical security review, including strength indicators, entropy, crack time, and recommended improvements."
    ))

    pdf_out = pdf.output(dest="S")
    # PyFPDF may return a str or bytearray on some environments — ensure bytes
    if isinstance(pdf_out, str):
        pdf_out = pdf_out.encode("latin-1")
    elif isinstance(pdf_out, bytearray):
        pdf_out = bytes(pdf_out)
    return pdf_out


st.title("🔐 Cyber Password Strength Analyzer")

st.write("Complete password security analysis and generation toolkit.")

# Create tabs for different features

tab1, tab2, tab3, tab4 = st.tabs(["🔍 Analyze Password", "🎲 Generate Password", "⏱️ Crack Time Estimator", "💡 Security Tips"])

# ==================== TAB 1: ANALYZE PASSWORD ====================
with tab1:
    st.write("Analyze your password using cybersecurity rules.")

    password = st.text_input("Enter your password", type="password", key="analyze_password")

    def show_status(label, value):
        if value:
            st.markdown(f"{label}: :green[✔ Present]")
        else:
            st.markdown(f"{label}: :red[✖ Missing]")

    # ----------- SPEEDOMETER METER -----------
    def strength_meter(score):
        fig = go.Figure(go.Indicator(
            mode="gauge+number",
            value=score,
            title={'text': "Password Strength Score"},
            gauge={
                'axis': {'range': [0, 8]},
                'bar': {'color': "black"},
                'steps': [
                    {'range': [0, 3], 'color': "#ef4444"},
                    {'range': [3, 6], 'color': "#facc15"},
                    {'range': [6, 8], 'color': "#22c55e"},
                ]
            }
        ))
        st.plotly_chart(fig, use_container_width=True)

    # --------- SUGGESTIONS LOGIC ----------
    def password_suggestions(password, chars, length, common):
        suggestions = []

        if not chars["uppercase"]:
            suggestions.append("Add uppercase letters (A-Z)")

        if not chars["digits"]:
            suggestions.append("Add numbers (0-9)")

        if not chars["special"]:
            suggestions.append("Add special characters (!@#$%)")

        if length < 12:
            suggestions.append("Use at least 12 characters")

        if common:
            suggestions.append("Avoid common passwords")

        return suggestions
    # --------------------------------------

    if st.button("Check Strength", key="check_strength_btn"):

        if password:
            st.session_state.report_payload = build_password_report(password)

            # compute once
            chars = analyze_characters(password)
            length, status = analyze_length(password)
            entropy, estr = calculate_entropy(password)
            common = check_common_password(password)
            score, final = calculate_final_score(password)
            suggestions = password_suggestions(password, chars, length, common)

            # ----------- TOP DASHBOARD (2 COLUMN) -----------
            col1, col2 = st.columns([1, 1])

            with col1:
                st.markdown('<div class="section-card">', unsafe_allow_html=True)
                st.subheader("Character Analysis")

                show_status("Lowercase", chars["lowercase"])
                show_status("Uppercase", chars["uppercase"])
                show_status("Numbers", chars["digits"])
                show_status("Special Characters", chars["special"])

                # Suggestions moved here (left side under Character Analysis)
                if suggestions:
                    st.markdown("---")
                    st.subheader("Security Suggestions")
                    for s in suggestions:
                        st.write("•", s)

                st.markdown('</div>', unsafe_allow_html=True)

            with col2:
                st.markdown('<div class="section-card">', unsafe_allow_html=True)
                st.subheader("Password Strength Meter")

                strength_meter(score)

                if final == "Strong":
                    st.success("🟢 STRONG PASSWORD")
                elif final == "Medium":
                    st.warning("🟡 MEDIUM PASSWORD")
                else:
                    st.error("🔴 WEAK PASSWORD")

                st.write("Security Score:", score, "/ 8")
                st.markdown('</div>', unsafe_allow_html=True)

            # ----------- SECOND ROW -----------
            col3, col4 = st.columns(2)

            with col3:
                st.markdown('<div class="section-card">', unsafe_allow_html=True)
                st.subheader("Password Length")
                st.write("Length:", length)

                if status == "Strong":
                    st.success("Strong Length")
                elif status == "Medium":
                    st.warning("Medium Length")
                else:
                    st.error("Weak Length")

                st.markdown('</div>', unsafe_allow_html=True)

            with col4:
                st.markdown('<div class="section-card">', unsafe_allow_html=True)
                st.subheader("Entropy Analysis")
                st.write("Entropy:", entropy, "bits")

                if estr == "Strong":
                    st.success("Strong Entropy")
                elif estr == "Medium":
                    st.warning("Medium Entropy")
                else:
                    st.error("Weak Entropy")

                st.markdown('</div>', unsafe_allow_html=True)

            # ----------- COMMON PASSWORD (full width) -----------
            st.markdown('<div class="section-card">', unsafe_allow_html=True)
            st.subheader("Common Password Check")

            if common:
                st.error("Password exists in common password database")
            else:
                st.success("Password not found in common password database")

            st.markdown('</div>', unsafe_allow_html=True)

            # ----------- CRACK TIME ESTIMATION -----------
            st.markdown('<div class="section-card">', unsafe_allow_html=True)
            st.subheader("⏱️ Estimated Crack Time")

            time_value, time_str = estimate_crack_time(entropy)
            st.write(f"At 1 billion attempts/second: **{time_str}**")

            if time_value >= 31536000:  # Greater than 1 year
                st.success("🔒 Extremely safe - would take centuries to crack")
            elif time_value >= 86400:  # Greater than 1 day
                st.success("✅ Very safe - would take years or more to crack")
            elif time_value >= 3600:  # Greater than 1 hour
                st.warning("⚠️ Reasonably safe - but consider a stronger password")
            else:
                st.error("❌ Not safe - password can be cracked too quickly")

            st.markdown('</div>', unsafe_allow_html=True)

            if st.session_state.report_payload:
                pdf_bytes = generate_pdf_report(st.session_state.report_payload)
                st.download_button(
                    "Download Full PDF Report",
                    data=pdf_bytes,
                    file_name="cyber_password_strength_report.pdf",
                    mime="application/pdf",
                    key="download_analysis_pdf",
                )

        else:
            st.session_state.report_payload = None
            st.warning("Please enter a password.")

# ==================== TAB 2: GENERATE PASSWORD ====================
with tab2:
    st.write("Generate a strong, secure password with customizable options.")

    st.markdown('<div class="section-card">', unsafe_allow_html=True)

    col1, col2 = st.columns(2)

    with col1:
        pwd_length = st.slider("Password Length", min_value=8, max_value=32, value=16, step=1)

    with col2:
        pwd_strength = st.selectbox("Strength Preset", ["Custom", "Strong (16 chars)", "Very Strong (24 chars)", "Maximum (32 chars)"])

    if pwd_strength == "Strong (16 chars)":
        pwd_length = 16
    elif pwd_strength == "Very Strong (24 chars)":
        pwd_length = 24
    elif pwd_strength == "Maximum (32 chars)":
        pwd_length = 32

    col3, col4, col5 = st.columns(3)

    with col3:
        include_upper = st.checkbox("Include Uppercase (A-Z)", value=True)

    with col4:
        include_digits = st.checkbox("Include Numbers (0-9)", value=True)

    with col5:
        include_special = st.checkbox("Include Special (!@#$%)", value=True)

    st.markdown('</div>', unsafe_allow_html=True)

    if st.button("Generate Secure Password", key="gen_pwd_btn"):
        generated_pwd = generate_secure_password(
            length=pwd_length,
            include_upper=include_upper,
            include_digits=include_digits,
            include_special=include_special
        )

        st.markdown('<div class="section-card">', unsafe_allow_html=True)
        st.subheader("🔐 Your Generated Password")

        col_pwd, col_copy = st.columns([4, 1])
        with col_pwd:
            st.code(generated_pwd, language="text")

        with col_copy:
            st.write("")
            st.write("")
            st.write("(Copy from code block above)")

        # Analyze the generated password
        st.markdown("---")
        st.subheader("Password Analysis")

        gen_chars = analyze_characters(generated_pwd)
        gen_length, gen_length_status = analyze_length(generated_pwd)
        gen_entropy, gen_entropy_status = calculate_entropy(generated_pwd)
        gen_score, gen_strength = calculate_final_score(generated_pwd)

        col_gen1, col_gen2, col_gen3, col_gen4 = st.columns(4)

        with col_gen1:
            st.metric("Length", gen_length)
        with col_gen2:
            st.metric("Entropy", f"{gen_entropy} bits")
        with col_gen3:
            st.metric("Strength Score", f"{gen_score}/8")
        with col_gen4:
            if gen_strength == "Strong":
                st.success(f"✅ {gen_strength}")
            else:
                st.info(f"ℹ️ {gen_strength}")

        st.markdown('</div>', unsafe_allow_html=True)

        report = build_password_report(generated_pwd)
        pdf_bytes = generate_pdf_report(report)
        st.download_button(
            "Download Generated PDF Report",
            data=pdf_bytes,
            file_name="generated_password_strength_report.pdf",
            mime="application/pdf",
        )

# ==================== TAB 3: CRACK TIME ESTIMATOR ====================
with tab3:
    st.write("Estimate how long it would take to crack a password based on its entropy.")

    st.markdown('<div class="section-card">', unsafe_allow_html=True)

    # Option 1: Enter password
    st.subheader("Option 1: Analyze Existing Password")
    analyze_pwd = st.text_input("Enter password to analyze", type="password", key="analyze_crack_time_pwd")

    if st.button("Calculate Crack Time", key="calc_crack_btn"):
        if analyze_pwd:
            chars = analyze_characters(analyze_pwd)
            _, _ = analyze_length(analyze_pwd)
            entropy, _ = calculate_entropy(analyze_pwd)

            st.markdown("---")
            st.subheader("Crack Time Analysis")

            col_entropy, col_attempts = st.columns(2)

            with col_entropy:
                st.metric("Password Entropy", f"{entropy} bits")

            with col_attempts:
                attempts_per_sec = st.number_input("Attempts per second", value=1e9, format="%.0e")

            time_value, time_str = estimate_crack_time(entropy, attempts_per_sec)

            st.markdown("---")
            st.write(f"Average time to crack: **{time_str}**")

            # Risk level
            if time_value >= 31536000:  # More than 1 year
                st.success("🔒 **EXTREMELY SAFE** - Would take centuries or longer")
            elif time_value >= 86400:  # More than 1 day
                st.success("✅ **VERY SAFE** - Would take years or decades")
            elif time_value >= 3600:  # More than 1 hour
                st.warning("⚠️ **REASONABLY SAFE** - But consider strengthening")
            elif time_value >= 60:  # More than 1 minute
                st.error("❌ **WEAK** - Could be cracked in minutes to hours")
            else:
                st.error("❌❌ **CRITICAL** - Can be cracked in seconds")

        else:
            st.warning("Please enter a password")

    st.markdown('</div>', unsafe_allow_html=True)

    # Option 2: Manual entropy calculator
    st.markdown('<div class="section-card">', unsafe_allow_html=True)
    st.subheader("Option 2: Manual Entropy Calculator")

    manual_entropy = st.number_input("Enter entropy value (bits)", min_value=0, max_value=256, value=60)
    manual_attempts = st.number_input("Attempts per second", value=1e9, format="%.0e", key="manual_attempts")

    if st.button("Calculate Time", key="calc_manual_time"):
        time_value, time_str = estimate_crack_time(manual_entropy, manual_attempts)
        st.write(f"**{time_str}** to crack a password with {manual_entropy} bits of entropy")

    st.markdown('</div>', unsafe_allow_html=True)

# ==================== TAB 4: SECURITY TIPS ====================
with tab4:
    st.write("Essential cybersecurity tips for password management and online safety.")

    st.markdown('<div class="section-card">', unsafe_allow_html=True)
    st.subheader("🛡️ Password Security Best Practices")

    tips = [
        ("Use Long Passwords", "Aim for 16+ characters. Longer passwords are exponentially harder to crack."),
        ("Mix Character Types", "Combine uppercase, lowercase, numbers, and special characters for maximum complexity."),
        ("Avoid Common Patterns", "Don't use dictionary words, birthdays, or sequential numbers (123456, abcdef)."),
        ("Never Reuse Passwords", "Use unique passwords for each account. Reusing passwords risks all accounts if one is compromised."),
        ("Use a Password Manager", "Tools like Bitwarden, 1Password, or KeePass securely store and generate passwords."),
        ("Enable Two-Factor Authentication (2FA)", "Adds an extra security layer even if your password is compromised."),
        ("Update Regularly", "Change critical passwords (email, banking) every 3-6 months."),
        ("Be Aware of Phishing", "Never enter passwords on unsecured sites (look for https://). Be cautious of email links."),
        ("Don't Share Passwords", "Never share passwords via email, chat, or calls - not even with IT support."),
        ("Check for Breaches", "Visit haveibeenpwned.com to see if your email has been in known data breaches."),
    ]

    for title, description in tips:
        st.markdown(f'<div class="tip-card"><b>✓ {title}</b><br>{description}</div>', unsafe_allow_html=True)

    st.markdown('</div>', unsafe_allow_html=True)

    st.markdown('<div class="section-card">', unsafe_allow_html=True)
    st.subheader("⚠️ Red Flags - Avoid These!")

    red_flags = [
        "Using personal information (name, DOB, phone number)",
        "Repeating characters or simple patterns (111111, aaaaaa)",
        "Using dictionary words in any language",
        "Passwords shorter than 8 characters",
        "Using the same password for multiple accounts",
        "Writing passwords on paper or in unsecured files",
        "Clicking links in emails before entering credentials",
        "Using public WiFi without a VPN",
    ]

    for flag in red_flags:
        st.markdown(f'<div class="tip-card" style="border-left-color: #ef4444;"><b>✗ {flag}</b></div>', unsafe_allow_html=True)

    st.markdown('</div>', unsafe_allow_html=True)

    st.markdown('<div class="section-card">', unsafe_allow_html=True)
    st.subheader("🚀 Advanced Security Tips")

    advanced_tips = [
        ("Passphrase Method", "Instead of random chars, use memorable phrases: 'BlueSky-Flying@2K24!Journey'"),
        ("Challenge Questions", "Create unique answers to security questions rather than truthful ones."),
        ("Offline Storage", "Store critical passwords in encrypted files or hardware security keys like YubiKey."),
        ("Monitor Accounts", "Regularly review account activity and login history for unauthorized access."),
        ("Recovery Options", "Keep backup recovery emails and phone numbers up to date."),
    ]

    for title, description in advanced_tips:
        st.markdown(f'<div class="tip-card" style="border-left-color: #22c55e;"><b>🔑 {title}</b><br>{description}</div>', unsafe_allow_html=True)

    st.markdown('</div>', unsafe_allow_html=True)


# ---------------- Offline AI Chatbot (no API key) ----------------
st.divider()
st.subheader("Need Help? Chat with CyberGuard AI")
st.markdown('<div id="cyberguard-chat">', unsafe_allow_html=True)

if "chat" not in st.session_state:
    st.session_state["chat"] = []

# Render chat history
for msg in st.session_state["chat"]:
    role = msg.get("role", "user")
    content = msg.get("content", "")
    safe = _html.escape(content).replace("\n", "<br>")
    with st.chat_message(role):
        st.markdown(safe, unsafe_allow_html=True)

# Chat input
user_input = st.chat_input("Ask about passwords...")
if user_input:
    # store user message
    st.session_state["chat"].append({"role": "user", "content": user_input})

    text = user_input.lower()
    # Auto-reply logic (simple keyword rules)
    if "strong" in text or "create" in text:
        reply = (
            "To create a strong password, use at least 12 characters and mix: \n"
            "- Uppercase (A-Z)\n- Lowercase (a-z)\n- Numbers (0-9)\n- Special chars (!@#$% etc.)\n\n"
            "Example: G7$mK!9pL@2q"
        )
    elif "breach" in text or "hacked" in text:
        reply = (
            "A breach means your credentials were exposed in a data leak. "
            "We can check if an email/password appears in known breaches using HaveIBeenPwned (external service). "
            "If a breach is found, change that password everywhere and enable 2FA."
        )
    elif "report" in text or "pdf" in text:
        reply = (
            "To get a PDF report: run a password analysis (Check Strength or Generate Password), "
            "then click the 'Download Full PDF Report' or 'Download Generated PDF Report' button to save the report."
        )
    elif "hello" in text or "hi" in text:
        reply = "Hi — I'm CyberGuard AI. Ask me how to create strong passwords, check breaches, or get reports."
    else:
        reply = (
            "I can help with:\n"
            "- Creating strong passwords (say 'create' or 'strong')\n"
            "- Breach checks (say 'breach' or 'hacked')\n"
            "- Downloading reports (say 'report' or 'pdf')\n"
            "Ask one of those or type a question about passwords."
        )

    # store assistant reply
    st.session_state["chat"].append({"role": "assistant", "content": reply})

    # display the new messages immediately (escaped)
    safe_user = _html.escape(user_input).replace("\n", "<br>")
    safe_reply = _html.escape(reply).replace("\n", "<br>")
    with st.chat_message("user"):
        st.markdown(safe_user, unsafe_allow_html=True)
    with st.chat_message("assistant"):
        st.markdown(safe_reply, unsafe_allow_html=True)

st.markdown('</div>', unsafe_allow_html=True)

# -----------------------------------------------------------------