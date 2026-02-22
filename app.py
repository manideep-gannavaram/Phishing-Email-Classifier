from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
import pandas as pd
import pickle
import os
import uuid
import re
import requests
from datetime import datetime

from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score

app = Flask(__name__, static_folder='.')
CORS(app)

# ─── Google Safe Browsing API Key ───
GOOGLE_API_KEY = "AIzaSyBoptT80xrhU6SMUSpDqKK5PcV29R5bDyY"
SAFE_BROWSING_URL = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={GOOGLE_API_KEY}"

# ─── ML Model globals ───
model = None
vectorizer = None
model_accuracy = None

MODEL_PATH = "phishing_model.pkl"
VECTORIZER_PATH = "phishing_vectorizer.pkl"

# ─── Users ───
USERS = {
    "alice@minimail.com": {"password": "password123", "name": "Alice"},
    "bob@minimail.com":   {"password": "password123", "name": "Bob"},
}

# ─── Email store ───
emails = {
    "alice@minimail.com": [],
    "bob@minimail.com": []
}

# ─── Sessions ───
sessions = {}


# ══════════════════════════════════════════
#   ML FUNCTIONS
# ══════════════════════════════════════════

def train_and_save_model():
    global model, vectorizer, model_accuracy
    print("📂 Loading dataset...")
    df = pd.read_csv("phishing_email.csv")
    X = df["text_combined"]
    y = df["label"]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42
    )

    print("🔤 Vectorizing with TF-IDF...")
    vectorizer = TfidfVectorizer(stop_words='english', max_features=5000)
    X_train_tfidf = vectorizer.fit_transform(X_train)
    X_test_tfidf = vectorizer.transform(X_test)

    print("🤖 Training Logistic Regression...")
    model = LogisticRegression(max_iter=1000)
    model.fit(X_train_tfidf, y_train)

    y_pred = model.predict(X_test_tfidf)
    model_accuracy = round(accuracy_score(y_test, y_pred) * 100, 2)
    print(f"✅ Accuracy: {model_accuracy}%")

    with open(MODEL_PATH, "wb") as f: pickle.dump(model, f)
    with open(VECTORIZER_PATH, "wb") as f: pickle.dump(vectorizer, f)
    print("💾 Model saved.")


def load_model():
    global model, vectorizer
    with open(MODEL_PATH, "rb") as f: model = pickle.load(f)
    with open(VECTORIZER_PATH, "rb") as f: vectorizer = pickle.load(f)
    print("✅ Model loaded from disk.")


# ══════════════════════════════════════════
#   URL FUNCTIONS
# ══════════════════════════════════════════

def extract_urls(text):
    """Find all URLs in email text automatically"""
    urls = re.findall(r'http[s]?://[^\s<>"{}|\\^`\[\]]+', text)
    www_urls = re.findall(r'www\.[^\s<>"{}|\\^`\[\]]+', text)
    all_urls = urls + ['http://' + u for u in www_urls if not u.startswith('http')]
    return list(set(all_urls))


def check_url_google(urls):
    """
    METHOD 1 - Google Safe Browsing API
    Checks URLs against Google blacklist of
    billions of known phishing websites!
    """
    if not urls:
        return [], False

    payload = {
        "client": {
            "clientId": "MiniMail-PhishGuard",
            "clientVersion": "3.0"
        },
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION"
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url} for url in urls]
        }
    }

    try:
        response = requests.post(
            SAFE_BROWSING_URL,
            json=payload,
            timeout=5
        )
        data = response.json()

        if "matches" in data and data["matches"]:
            dangerous = []
            for match in data["matches"]:
                dangerous.append({
                    "url": match["threat"]["url"],
                    "reason": "Google detected: " + match["threatType"].replace("_", " ").title()
                })
            return dangerous, True

        return [], False

    except requests.exceptions.ConnectionError:
        print("⚠ No internet - Google Safe Browsing unavailable")
        return [], False
    except Exception as e:
        print(f"⚠ Google API error: {e}")
        return [], False


def check_url_rules(url):
    """
    METHOD 2 - Our Own Rules
    Runs when Google doesnt know the URL!
    Catches NEW phishing sites Google hasnt seen yet!
    """
    score = 0
    reasons = []
    url_lower = url.lower()

    # Check 1 - http not https
    if url.startswith('http://') and not url.startswith('https://'):
        score += 2
        reasons.append("Not secure (http:// instead of https://)")

    # Check 2 - IP address used
    if re.search(r'\d+\.\d+\.\d+\.\d+', url):
        score += 3
        reasons.append("IP address used instead of domain name!")

    # Check 3 - suspicious words in URL
    bad_words = [
        'verify', 'verification', 'login', 'signin',
        'secure', 'security', 'update', 'urgent',
        'confirm', 'confirmation', 'suspended', 'blocked',
        'limited', 'restricted', 'account', 'password',
        'banking', 'payment', 'prize', 'winner',
        'free', 'claim', 'reward', 'immediately'
    ]
    found = [w for w in bad_words if w in url_lower]
    if found:
        score += len(found)
        reasons.append(f"Suspicious words in URL: {', '.join(found[:3])}")

    # Check 4 - suspicious cheap domain extensions
    bad_extensions = [
        '.xyz', '.tk', '.ml', '.ga', '.cf',
        '.gq', '.example', '.test', '.invalid'
    ]
    for ext in bad_extensions:
        if ext in url_lower:
            score += 2
            reasons.append(f"Suspicious domain extension: {ext}")
            break

    # Check 5 - very long URL
    if len(url) > 75:
        score += 1
        reasons.append(f"Very long URL ({len(url)} characters)")

    # Check 6 - too many subdomains
    domain = re.sub(r'http[s]?://', '', url).split('/')[0]
    if domain.count('.') > 3:
        score += 2
        reasons.append("Too many subdomains (fake domain trick!)")

    # Check 7 - fake brand names in URL
    brands = [
        'paypal', 'hdfc', 'sbi', 'icici', 'axis',
        'amazon', 'apple', 'microsoft', 'google',
        'netflix', 'facebook', 'instagram', 'whatsapp',
        'bank', 'wallet'
    ]
    for brand in brands:
        if brand in url_lower:
            is_real = (
                f'www.{brand}.com' in url_lower or
                f'://{brand}.com' in url_lower or
                f'://{brand}.in' in url_lower
            )
            if not is_real:
                score += 3
                reasons.append(f"Fake '{brand}' domain detected!")
                break

    # Check 8 - trusted domains reduce score
    trusted = [
        'google.com', 'gmail.com', 'youtube.com',
        'microsoft.com', 'apple.com', 'amazon.com',
        'facebook.com', 'instagram.com', 'twitter.com',
        'linkedin.com', 'github.com', 'wikipedia.org',
        'meet.google.com', 'docs.google.com',
        'zoom.us', 'teams.microsoft.com'
    ]
    if any(t in url_lower for t in trusted):
        score = max(0, score - 3)

    return score, reasons


def analyze_urls(text):
    """
    Analyze ALL URLs using BOTH methods:
    1. Google Safe Browsing (known sites)
    2. Our own rules (unknown/new sites)
    Even if URL is blank/unknown to Google
    our rules still check it!
    """
    urls = extract_urls(text)

    if not urls:
        return {
            "urls_found": 0,
            "has_phishing_url": False,
            "dangerous_url": None,
            "url_reasons": [],
            "all_urls": []
        }

    # Step 1 — Google Safe Browsing check
    dangerous, has_threat = check_url_google(urls)
    dangerous_list = [d["url"] for d in dangerous]
    all_reasons = [d["reason"] for d in dangerous]

    # Step 2 — Our own rules check
    # Runs for ALL URLs even ones Google said safe!
    for url in urls:
        if url not in dangerous_list:
            own_score, own_reasons = check_url_rules(url)
            if own_score >= 3:
                dangerous_list.append(url)
                all_reasons.extend(own_reasons)
                has_threat = True
                dangerous.append({
                    "url": url,
                    "reason": own_reasons[0] if own_reasons else "Suspicious URL pattern detected!"
                })

    dangerous_url = dangerous_list[0] if dangerous_list else None

    return {
        "urls_found": len(urls),
        "has_phishing_url": has_threat,
        "dangerous_url": dangerous_url[:80] + "..." if dangerous_url and len(dangerous_url) > 80 else dangerous_url,
        "url_reasons": all_reasons,
        "all_urls": [
            {
                "url": u[:80] + "..." if len(u) > 80 else u,
                "is_dangerous": u in dangerous_list,
                "reasons": [d["reason"] for d in dangerous if d["url"] == u]
            }
            for u in urls
        ]
    }


# ══════════════════════════════════════════
#   COMBINED DETECTION (TEXT + URL)
# ══════════════════════════════════════════

def full_detection(text):
    """
    COMPLETE detection using ALL 3 methods:
    1. ML Model checks email TEXT
    2. Google Safe Browsing checks KNOWN phishing URLs
    3. Our Own Rules checks UNKNOWN/NEW URLs
    If ANY ONE detects phishing → PHISHING!
    """

    # Step 1 — ML text analysis
    vector = vectorizer.transform([text])
    prediction = model.predict(vector)[0]
    proba = model.predict_proba(vector)[0]

    # 75% threshold to reduce false positives!
    phishing_score = float(proba[1])
    text_is_phishing = phishing_score > 0.75
    text_confidence = round(float(max(proba)) * 100, 2)
    phishing_prob = round(float(proba[1]) * 100, 2)
    legit_prob = round(float(proba[0]) * 100, 2)

    # Step 2 — URL analysis (Google + Our Rules)
    url_analysis = analyze_urls(text)

    # Step 3 — Combined verdict
    final_is_phishing = text_is_phishing or url_analysis["has_phishing_url"]

    # Detection reason
    if text_is_phishing and url_analysis["has_phishing_url"]:
        reason = "Both email text and URL are dangerous!"
    elif text_is_phishing:
        reason = "Suspicious email text detected by ML model!"
    elif url_analysis["has_phishing_url"]:
        reason = "Legitimate text BUT phishing URL detected!"
    else:
        reason = "Email text and all URLs checked — appears safe!"

    return {
        "is_phishing": final_is_phishing,
        "confidence": text_confidence,
        "detection_reason": reason,

        # Text results
        "text_is_phishing": text_is_phishing,
        "text_confidence": text_confidence,
        "phishing_probability": phishing_prob,
        "legitimate_probability": legit_prob,

        # URL results
        "urls_found": url_analysis["urls_found"],
        "has_phishing_url": url_analysis["has_phishing_url"],
        "dangerous_url": url_analysis["dangerous_url"],
        "url_reasons": url_analysis["url_reasons"],
        "all_urls": url_analysis["all_urls"]
    }


# ══════════════════════════════════════════
#   AUTH HELPERS
# ══════════════════════════════════════════

def get_user(req):
    token = req.headers.get("Authorization", "").replace("Bearer ", "")
    return sessions.get(token)


# ══════════════════════════════════════════
#   FLASK ROUTES
# ══════════════════════════════════════════

@app.route("/")
def index():
    return send_from_directory('.', 'index.html')


@app.route("/api/login", methods=["POST"])
def login():
    data = request.get_json()
    email = data.get("email", "").strip().lower()
    password = data.get("password", "")
    user = USERS.get(email)
    if not user or user["password"] != password:
        return jsonify({"error": "Invalid email or password"}), 401
    token = str(uuid.uuid4())
    sessions[token] = email
    return jsonify({"token": token, "email": email, "name": user["name"]})


@app.route("/api/logout", methods=["POST"])
def logout():
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    sessions.pop(token, None)
    return jsonify({"message": "Logged out"})


@app.route("/api/send", methods=["POST"])
def send_email():
    sender = get_user(request)
    if not sender:
        return jsonify({"error": "Unauthorized"}), 401

    data = request.get_json()
    recipient = data.get("to", "").strip().lower()
    subject = data.get("subject", "").strip()
    body = data.get("body", "").strip()

    if recipient not in USERS:
        return jsonify({"error": f"User '{recipient}' not found"}), 404
    if not subject or not body:
        return jsonify({"error": "Subject and body required"}), 400

    # Run FULL detection (ML + Google + Our Rules)!
    combined_text = subject + " " + body
    detection = full_detection(combined_text)

    email_obj = {
        "id": str(uuid.uuid4()),
        "from": sender,
        "from_name": USERS[sender]["name"],
        "to": recipient,
        "subject": subject,
        "body": body,
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "read": False,
        **detection
    }

    emails[recipient].insert(0, email_obj)

    return jsonify({
        "message": "Email sent!",
        "phishing_detected": detection["is_phishing"],
        "detection_reason": detection["detection_reason"],
        "confidence": detection["confidence"]
    })


@app.route("/api/inbox", methods=["GET"])
def inbox():
    user = get_user(request)
    if not user:
        return jsonify({"error": "Unauthorized"}), 401
    return jsonify({"emails": emails[user]})


@app.route("/api/mark-read/<email_id>", methods=["POST"])
def mark_read(email_id):
    user = get_user(request)
    if not user:
        return jsonify({"error": "Unauthorized"}), 401
    for email in emails[user]:
        if email["id"] == email_id:
            email["read"] = True
            break
    return jsonify({"message": "Marked as read"})


@app.route("/api/status", methods=["GET"])
def status():
    return jsonify({
        "model_loaded": model is not None,
        "accuracy": model_accuracy,
        "url_detection": True,
        "google_safe_browsing": True,
        "own_rules": True
    })


# ══════════════════════════════════════════
#   STARTUP
# ══════════════════════════════════════════

if __name__ == "__main__":
    if os.path.exists(MODEL_PATH) and os.path.exists(VECTORIZER_PATH):
        load_model()
        try:
            df = pd.read_csv("phishing_email.csv")
            X = df["text_combined"]
            y = df["label"]
            _, X_test, _, y_test = train_test_split(
                X, y, test_size=0.2, random_state=42)
            X_test_tfidf = vectorizer.transform(X_test)
            y_pred = model.predict(X_test_tfidf)
            model_accuracy = round(accuracy_score(y_test, y_pred) * 100, 2)
            print(f"📊 Accuracy: {model_accuracy}%")
        except Exception as e:
            print(f"⚠ {e}")
    else:
        train_and_save_model()

    print("🚀 MiniMail v3 running at http://localhost:5000")
    print("✅ ML Text Detection: ENABLED (75% threshold)")
    print("✅ Google Safe Browsing: ENABLED")
    print("✅ Own URL Rules: ENABLED")
    app.run(debug=True, port=5000)
