from flask import Flask, request, render_template
import pickle
import pytesseract
import cv2
import os
import re
from urllib.parse import urlparse

# =========================================
# 🔧 CONFIGURATION
# =========================================

pytesseract.pytesseract.tesseract_cmd = r"C:\Program Files\Tesseract-OCR\tesseract.exe"

app = Flask(__name__)

UPLOAD_FOLDER = "uploads"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER

# =========================================
# 📦 LOAD MODEL
# =========================================

model = pickle.load(open("model.pkl", "rb"))
vectorizer = pickle.load(open("vectorizer.pkl", "rb"))

# =========================================
# 🏷 TRUSTED BRANDS
# =========================================

KNOWN_BRANDS = {
    # Tech
    "apple": ["apple.com", "icloud.com"],
    "google": ["google.com", "gmail.com"],
    "microsoft": ["microsoft.com", "outlook.com"],
    "amazon": ["amazon.com"],
    "paypal": ["paypal.com"],
    "dropbox": ["dropbox.com"],

    # Indian Banks
    "hdfc": ["hdfcbank.com"],
    "sbi": ["sbi.co.in", "onlinesbi.sbi"],
    "icici": ["icicibank.com"],
    "axis": ["axisbank.com"],
    "kotak": ["kotak.com", "kotakbank.com"],
    "pnb": ["pnbindia.in"],
    "bank of baroda": ["bankofbaroda.in"],
    "indusind": ["indusind.com"],
    "yes bank": ["yesbank.in"],
    "idfc": ["idfcfirstbank.com"],

    # Global Banks
    "chase": ["chase.com"],
    "bank of america": ["bankofamerica.com"],
    "citibank": ["citi.com"],
    "hsbc": ["hsbc.com"],
    "barclays": ["barclays.co.uk", "barclays.com"],
    "wells fargo": ["wellsfargo.com"],
    "capital one": ["capitalone.com"],
}

SHORTENERS = ["bit.ly", "tinyurl.com", "rb.gy"]

# =========================================
# 🔍 BASIC TEXT CHECKS
# =========================================

def explain_text(text):
    suspicious_words = [
        "urgent", "verify", "password",
        "bank", "account", "limited",
        "winner", "free", "click"
    ]

    explanations = []
    for word in suspicious_words:
        if re.search(rf"\b{word}\b", text.lower()):
            explanations.append(f"Contains suspicious keyword: '{word}'")

    return explanations


# =========================================
# 🔗 URL + BRAND ANALYSIS
# =========================================

def analyze_urls(text):
    warnings = []
    brand_legit = False

    # Fix OCR line breaks
    text = re.sub(r'\s*\n\s*', '', text)

    urls = re.findall(r'https?://[a-zA-Z0-9./\-]+', text)
    text_lower = text.lower()

    for url in urls:
        clean_url = url.strip(").,>\"'")
        parsed = urlparse(clean_url)
        domain = parsed.netloc.lower()

        if domain.startswith("www."):
            domain = domain[4:]

        if not domain:
            continue

        # Shortener
        if any(short in domain for short in SHORTENERS):
            warnings.append(f"Shortened URL detected: {clean_url}")
            continue

        # IP address
        if re.match(r'\d+\.\d+\.\d+\.\d+', domain):
            warnings.append(f"IP-based URL detected: {clean_url}")
            continue

        # Brand check (STRICT domain match)
        for brand, official_domains in KNOWN_BRANDS.items():
            if brand in text_lower:
                if any(domain.endswith(official) for official in official_domains):
                    brand_legit = True
                else:
                    warnings.append(
                        f"Possible {brand.title()} impersonation: {domain}"
                    )

        # Non-HTTPS
        if not clean_url.startswith("https://"):
            warnings.append(f"Non-secure URL detected: {clean_url}")

    return warnings, brand_legit


# =========================================
# 🖍 HIGHLIGHT SUSPICIOUS WORDS
# =========================================

def highlight_suspicious(text):
    suspicious_words = [
        "urgent", "verify", "password",
        "bank", "account", "limited",
        "winner", "free", "click"
    ]

    for word in suspicious_words:
        text = re.sub(
            rf"\b({word})\b",
            r"<mark style='background-color:#ffeaa7'>\1</mark>",
            text,
            flags=re.IGNORECASE
        )

    return text


# =========================================
# 🧠 HYBRID SCORING (STABLE VERSION)
# =========================================

def hybrid_score(base_probability, explanations, url_warnings, brand_legit, text):

    probability = base_probability

    # 🔹 Very short / harmless messages protection
    if len(text.strip()) < 20:
        probability *= 0.3

    # 🔹 Small controlled increases
    if url_warnings:
        probability += 0.05

    if len(explanations) >= 3:
        probability += 0.05

    # 🔹 Strong reduction if brand-domain legit
    if brand_legit and not url_warnings:
        probability -= 0.25

    # Clamp safely
    probability = max(0.01, min(probability, 0.99))

    return probability


# =========================================
# 📩 TEXT ROUTE
# =========================================

@app.route("/", methods=["GET", "POST"])
def home():

    if request.method == "POST":
        text = request.form.get("email")

        if not text or len(text.strip()) == 0:
            return render_template("index.html")

        vectorized_text = vectorizer.transform([text])
        base_probability = model.predict_proba(vectorized_text)[0][1]

        explanations = explain_text(text)
        url_warnings, brand_legit = analyze_urls(text)

        explanations.extend(url_warnings)

        probability = hybrid_score(
            base_probability,
            explanations,
            url_warnings,
            brand_legit,
            text
        )

        confidence = round(probability * 100, 2)

        if probability > 0.75:
            prediction = "⚠ Phishing Detected"
            risk_level = "High Risk"
        elif probability > 0.45:
            prediction = "⚠ Suspicious Email"
            risk_level = "Medium Risk"
        else:
            prediction = "✅ Safe Email"
            risk_level = "Low Risk"

        highlighted_text = highlight_suspicious(text)

        return render_template(
            "index.html",
            prediction=prediction,
            confidence=confidence,
            risk_level=risk_level,
            explanations=explanations,
            extracted_text=highlighted_text
        )

    return render_template("index.html")


# =========================================
# 🖼 IMAGE ROUTE
# =========================================

@app.route("/analyze_image", methods=["POST"])
def analyze_image():

    if "image" not in request.files:
        return render_template("index.html")

    file = request.files["image"]

    if file.filename == "":
        return render_template("index.html")

    filepath = os.path.join(app.config["UPLOAD_FOLDER"], file.filename)
    file.save(filepath)

    img = cv2.imread(filepath)
    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)

    extracted_text = pytesseract.image_to_string(gray)

    # Clean OCR spacing
    extracted_text = extracted_text.replace(" .", ".")
    extracted_text = extracted_text.replace(". ", ".")
    extracted_text = extracted_text.replace(" /", "/")
    extracted_text = extracted_text.replace("/ ", "/")

    extracted_text = re.sub(r'[^\w\s@.:/-]', '', extracted_text)

    vectorized_text = vectorizer.transform([extracted_text])
    base_probability = model.predict_proba(vectorized_text)[0][1]

    explanations = explain_text(extracted_text)
    url_warnings, brand_legit = analyze_urls(extracted_text)

    explanations.extend(url_warnings)

    probability = hybrid_score(
        base_probability,
        explanations,
        url_warnings,
        brand_legit,
        extracted_text
    )

    confidence = round(probability * 100, 2)

    if probability > 0.75:
        prediction = "⚠ Phishing Detected"
        risk_level = "High Risk"
    elif probability > 0.45:
        prediction = "⚠ Suspicious Email"
        risk_level = "Medium Risk"
    else:
        prediction = "✅ Safe Email"
        risk_level = "Low Risk"

    highlighted_text = highlight_suspicious(extracted_text)

    return render_template(
        "index.html",
        prediction=prediction,
        confidence=confidence,
        risk_level=risk_level,
        explanations=explanations,
        extracted_text=highlighted_text
    )


# =========================================
# 🚀 RUN APP
# =========================================

if __name__ == "__main__":
    app.run(debug=True)