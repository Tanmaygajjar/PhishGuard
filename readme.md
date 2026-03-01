# PhishGuard – AI Powered Phishing Detection System

##  Team
Tanmay Gajjar  
Bhakti Kareliya

---

##  Problem Statement
Phishing emails and spoofed brand impersonation attacks are increasing rapidly. Traditional filters fail to detect image-based phishing and hybrid attacks.

---

##  Our Solution
PhishGuard is a hybrid phishing detection system that:

- Uses Machine Learning for text classification
- Extracts text from images using OCR (Tesseract)
- Detects suspicious URLs
- Performs Brand + Domain Match Validation
- Uses Hybrid Scoring for better accuracy

---

##  Core Features

 Text Email Analysis  
 Image-based Phishing Detection (OCR)  
 Suspicious URL Detection  
 Brand Impersonation Detection  
 Hybrid Risk Scoring System  
 Confidence-based Risk Classification  

---

##  Tech Stack

- Python
- Flask
- Scikit-learn
- OpenCV
- Tesseract OCR
- HTML + CSS

---

##  Architecture

1. User inputs email text or uploads image
2. OCR extracts text (if image)
3. Text → Vectorizer → ML Model
4. Rule-based URL + Brand checks
5. Hybrid risk scoring
6. Risk level + explanation displayed

---

##  Future Improvements

- Email header analysis
- Domain reputation API integration
- Transformer-based NLP model
- Real-time browser extension
- Deployment on cloud infrastructure

---

##  How to Run

1. Create a "templates" folder and put the 'index.html' file in that "templates" folder

2. Download tesseract
    - Windows:
    Download from github " https://github.com/UB-Mannheim/tesseract/wiki"
    Path: C:\Users\YourUsername\Tesseract-OCR\tesseract.exe

    - macOS:
    Use Homebrew: brew install tesseract
    Path: /usr/local/bin/tesseract

    - Linux (Ubuntu/Debian):
    Use apt: sudo apt-get install tesseract-ocr
    Path: /usr/bin/tesseract

    - Linux (Fedora/CentOS):
    Use yum/dnf: sudo yum install tesseract
    Path: /usr/bin/tesseract

    Important steps:
        You must update the path in app.py for your OS
        Windows users: Replace YourUsername with your actual Windows username
        macOS users: If Homebrew path is different, use which tesseract to find it
        Linux users: If path is different, use which tesseract to find it

        In app.py update line 11:
        pytesseract.pytesseract.tesseract_cmd = r"Add path of tesseract"


```bash
pip install -r requirements.txt
python app.py
Open http://127.0.0.1:5000