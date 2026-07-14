import re
import urllib.parse

SUSPICIOUS_TLD = {".xyz", ".top", ".club", ".gq", ".ml", ".cf", ".tk", ".ga", "men", ".loan", ".win", ".bid", ".download"}
KNOWN_SHORTENERS = {"bit.ly", "tinyurl.com", "tiny.cc", "t.co", "ow.ly", "is.gd", "buff.ly", "shorturl.at", "cutt.ly", "rb.gy", "bl.ink", "short.link"}

SCAM_KEYWORDS = {
    "upi": 15, "kyc": 20, "aadhaar": 15, "aadhar": 15, "otp": 15,
    "deactivate": 20, "blocked": 15, "suspended": 15, "freeze": 20, "limited": 10,
    "disconnected": 20, "disconnection": 20, "penalty": 15, "fine": 10,
    "lottery": 25, "won": 20, "cashback": 15, "refund": 10, "prize": 20,
    "work from home": 15, "part-time": 10, "data entry": 10, "registration fee": 20,
    "customs": 20, "clearance": 15, "release fee": 25, "illegal": 20,
    "subsidy": 15, "scheme": 10, "installment": 10, "pension": 10,
    "tneb": 15, "electricity": 5, "bill": 5,
    "urgent": 10, "immediately": 10, "expires": 10, "expiring": 10,
    "account will be": 15, "suspended": 15, "limited": 10,
    "click here": 10, "verify now": 15, "update now": 10,
    "free": 5, "guaranteed": 10, "earn": 10, "income": 5,
    "processing fee": 20, "registration fee": 20, "exam fee": 20,
}

def check_otp(text):
    t = text.lower()
    otp_patterns = [
        r"\botp\b", r"one[\s-]*time[\s-]*password", r"verification code",
        r"(?:otp|code)\s*[:\-]\s*\d{4,8}",
    ]
    score = 0
    reasons = []
    for p in otp_patterns:
        if re.search(p, t):
            if "share" in t or "send" in t or "forward" in t or "whatsapp" in t:
                score += 20
                reasons.append("Message asks you to share OTP with someone")
            else:
                score += 5
                reasons.append("Contains OTP-sensitive keywords")
            break
    return score, reasons

def check_urgent_money(text):
    t = text.lower()
    score = 0
    reasons = []

    urgency_words = ["urgent", "immediately", "asap", "right away", "now", "hurry", "limited time", "expires", "expiring", "today only", "final notice", "last warning"]
    for w in urgency_words:
        if re.search(r"\b" + re.escape(w) + r"\b", t):
            score += 5
            reasons.append(f"Urgency keyword: '{w}'")
            break

    money_phrases = [
        (r"(?:rs|inr|₹)\s*[\d,]+", "Mentions a monetary amount"),
        (r"pay(?:\s*now|\s*immediately|\s*the)", "Payment demand detected"),
        (r"transfer\s*(?:money|funds|amount)", "Money transfer request"),
        (r"(?:fee|fine|penalty|payment)\s*(?:of\s*)?(?:rs|inr|₹)?\s*[\d,]+", "Specific monetary demand"),
        (r"credit\s*(?:card|score|limit)", "Credit-related mention"),
        (r"(?:loan|emi)", "Loan or EMI mentioned"),
    ]
    for pat, reason in money_phrases:
        if re.search(pat, t):
            score += 8
            reasons.append(reason)
            break

    if re.search(r"(?:block|suspend|freeze|deactiv|disconnect|cancel)\s*(?:ed|ing)?\s*(?:within|in|after)", t):
        score += 15
        reasons.append("Threat of account suspension/disconnection")

    return score, reasons

def check_suspicious_links(text):
    score = 0
    reasons = []

    urls = re.findall(r"https?://(?:[-\w.]|%[\da-fA-F]{2})+[^\s]*", text)

    for url in urls:
        parsed = urllib.parse.urlparse(url)
        domain = parsed.netloc.lower()

        if any(s in domain for s in KNOWN_SHORTENERS):
            score += 15
            reasons.append(f"Use of URL shortener: {domain}")
            continue

        for tld in SUSPICIOUS_TLD:
            if domain.endswith(tld):
                score += 15
                reasons.append(f"Suspicious TLD in URL: {tld}")
                break
        else:
            suspicious_keywords_in_url = {"kyc", "update", "verify", "secure", "login", "account", "bank", "upi", "aadhaar", "aadhar", "otp", "confirm", "reset"}
            if any(kw in domain for kw in suspicious_keywords_in_url):
                score += 10
                reasons.append(f"URL contains suspicious keywords: {domain}")
                continue
            score += 5
            reasons.append("Contains a URL link")

    if len(urls) > 1:
        score += 5
        reasons.append("Multiple URLs in message")

    return score, reasons

def check_service_keywords(text):
    t = text.lower()
    score = 0
    reasons = []

    india_banks = ["sbi", "hdfc", "icici", "axis", "kotak", "pnb", "canara", "bob", "indusind", "rbi", "sebi"]
    for bank in india_banks:
        if re.search(r"\b" + re.escape(bank) + r"\b", t):
            score += 3
            reasons.append(f"Bank/financial institution mentioned: '{bank}'")
            break
    if re.search(r"\byes\s+bank\b", t) or re.search(r"\bunion\s+bank\b", t):
        score += 3
        reasons.append("Bank/financial institution mentioned")

    payment_apps = ["gpay", "phonepe", "paytm", "bhim", "upi", "amazon pay"]
    for app in payment_apps:
        if re.search(r"\b" + re.escape(app) + r"\b", t):
            score += 3
            reasons.append(f"Payment app mentioned: '{app}'")
            break

    matched = []
    for kw, pts in SCAM_KEYWORDS.items():
        pattern = r"\b" + re.escape(kw) + r"\b" if " " not in kw else re.escape(kw)
        if re.search(pattern, t):
            score += pts * 0.5
            matched.append(kw)
    if matched:
        reasons.append(f"Suspicious keywords: {', '.join(matched[:3])}")

    govt_refs = ["pm", "modi", "sarkari", "government of india", "central govt", "nrega", "ayushman"]
    for ref in govt_refs:
        if re.search(r"\b" + re.escape(ref) + r"\b", t):
            score += 5
            reasons.append(f"Government scheme reference: '{ref}'")
            break

    return score, reasons

def analyze_message(text):
    score = 0
    all_reasons = []

    for check_fn in [check_otp, check_urgent_money, check_suspicious_links, check_service_keywords]:
        s, reasons = check_fn(text)
        score += s
        all_reasons.extend(reasons)

    score = min(score, 100)

    if score >= 70:
        risk = "high"
    elif score >= 35:
        risk = "medium"
    else:
        risk = "low"

    return {
        "risk_score": round(score, 1),
        "risk_label": risk,
        "reasons": all_reasons[:5],
    }

def get_suggested_action(risk_label):
    actions = {
        "high": "This message appears highly suspicious. Do NOT click any links, reply, or share any personal information. Report to the Cyber Crime portal (https://cybercrime.gov.in) or forward to 1930.",
        "medium": "This message has several suspicious indicators. Verify the sender independently before taking any action. Do not share OTPs or banking details.",
        "low": "This message appears safe, but always exercise caution. Never share OTPs, passwords, or PINs with anyone.",
    }
    return actions.get(risk_label, actions["low"])
