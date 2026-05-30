import joblib
import json
import pandas as pd

# نفس دالة استخراج الفيتشر (انسخيها كما هي)
from urllib.parse import urlparse
import re
import math
from collections import Counter

def calculate_entropy(text):
    if len(text) == 0:
        return 0
    probs = [count / len(text) for count in Counter(text).values()]
    return -sum(p * math.log2(p) for p in probs)

SHORTENING_SERVICES = [
    "bit.ly", "tinyurl.com", "t.co",
    "goo.gl", "is.gd", "ow.ly"
]

def extract_features(url):
    features = {}

    features['url_length'] = len(url)
    features['dot_count'] = url.count('.')
    features['dash_count'] = url.count('-')
    features['underscore_count'] = url.count('_')
    features['slash_count'] = url.count('/')
    features['question_count'] = url.count('?')
    features['equal_count'] = url.count('=')
    features['ampersand_count'] = url.count('&')

    features['digit_count'] = sum(c.isdigit() for c in url)
    features['upper_count'] = sum(c.isupper() for c in url)
    features['lower_count'] = sum(c.islower() for c in url)

    features['has_https'] = 1 if url.startswith('https://') else 0
    features['has_http'] = 1 if url.startswith('http://') else 0
    features['has_www'] = 1 if 'www.' in url else 0

    ip_pattern = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
    features['has_ip'] = 1 if re.search(ip_pattern, url) else 0

    suspicious_words = [
        'click', 'download', 'free', 'win', 'prize',
        'offer', 'limited', 'urgent', 'verify', 'login'
    ]

    features['suspicious_words'] = sum(
        1 for word in suspicious_words if word in url.lower()
    )

    suspicious_chars = ['@', '#', '$', '%', '^', '*', '+', '~', '`']

    features['suspicious_chars'] = sum(
        1 for char in suspicious_chars if char in url
    )

    try:
        parsed = urlparse(url)
        features['domain_length'] = len(parsed.netloc)
        path_parts = parsed.path.split('/')
        features['path_depth'] = len([p for p in path_parts if p])
    except:
        features['domain_length'] = 0
        features['path_depth'] = 0

    features['entropy'] = calculate_entropy(url)

    features['is_shortened'] = 1 if any(
        s in url.lower() for s in SHORTENING_SERVICES
    ) else 0

    features['redirect_like'] = url.count("//") - 1
    features['has_redirect_param'] = 1 if "redirect=" in url.lower() else 0

    features['iframe_keyword'] = 1 if "iframe" in url.lower() else 0
    features['mouseover_keyword'] = 1 if "mouseover" in url.lower() else 0

    return features


# =========================
# تحميل المودل
# =========================
model = joblib.load("models/model.joblib")

with open("models/model_info.json", "r") as f:
    model_info = json.load(f)

FEATURES = model_info["feature_names"]

# =========================
# الرابط اللي تبين تختبرينه
# =========================
url = input("ادخل الرابط: ")
# استخراج الفيتشر
features = extract_features(url)

# تحويل لـ DataFrame
X = pd.DataFrame([features])

# ترتيب الفيتشر نفس التدريب
X = X[FEATURES]

# التوقع
prediction = model.predict(X)[0]
proba = model.predict_proba(X)[0]

# =========================
# عرض النتيجة
# =========================
labels = {
    0: "Safe ✅",
    1: "Suspicious ⚠️",
    2: "Malicious ❌"
}

print("Prediction:", labels[prediction])
print("Probabilities:", proba)