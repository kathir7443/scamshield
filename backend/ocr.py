import re
from PIL import Image
import pytesseract

PHONE_REGEX = re.compile(r"(?:\+91[-\s]?)?[6-9]\d{9}")
OTP_REGEX = re.compile(r"(?<!\w)(\d{4,8})(?!\w)")
URL_REGEX = re.compile(r"https?://(?:[-\w.]|%[\da-fA-F]{2})+[^\s]*")
EMAIL_REGEX = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")

def extract_text(image_path):
    img = Image.open(image_path)
    text = pytesseract.image_to_string(img)
    return text.strip()

def clean_text(text):
    t = text.lower()
    t = re.sub(r"http\S+", "", t)
    t = re.sub(r"[^a-z0-9\s]", "", t)
    t = re.sub(r"\s+", " ", t).strip()
    return t

def extract_metadata(text):
    phones = list(set(PHONE_REGEX.findall(text)))
    otps = [m for m in OTP_REGEX.findall(text) if len(m) >= 4]
    urls = URL_REGEX.findall(text)
    emails = EMAIL_REGEX.findall(text)
    return {
        "phone_numbers": phones,
        "otps": otps,
        "urls": urls,
        "emails": emails,
    }
