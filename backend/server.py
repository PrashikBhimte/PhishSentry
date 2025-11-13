import uvicorn
from fastapi import FastAPI
from pydantic import BaseModel
import json
import numpy as np

import whois
import ssl
import socket
from datetime import datetime
from urllib.parse import urlparse

from tensorflow.keras.models import load_model
from tensorflow.keras.preprocessing.text import tokenizer_from_json
from tensorflow.keras.preprocessing.sequence import pad_sequences

MAX_LEN_URL = 200

with open('../model_training/tier1_tokenizer.json') as f:
    data = json.load(f)
    tier1_tokenizer = tokenizer_from_json(data)

tier1_model = load_model('../model_training/tier1_url_model.h5')

from transformers import (
    AutoTokenizer, 
    AutoModelForSequenceClassification,
    pipeline
)
import torch

TIER3_MODEL_PATH = "../model_training/tier3_model/content/tier3_nlp_model/final"

tier3_tokenizer = AutoTokenizer.from_pretrained(TIER3_MODEL_PATH)
tier3_model = AutoModelForSequenceClassification.from_pretrained(TIER3_MODEL_PATH)

device = 0 if torch.cuda.is_available() else -1
nlp_pipeline = pipeline(
    "text-classification", 
    model=tier3_model, 
    tokenizer=tier3_tokenizer,
    device=device
)


def get_domain_info(url: str):
    domain_age_days = None
    cert_age_days = None

    try:

        parsed_url = urlparse(url)
        domain = parsed_url.netloc
        if domain.startswith("www."):
            domain = domain[4:]

        w = whois.query(domain)

        if w and w.creation_date:
            creation_date = w.creation_date[0] if isinstance(w.creation_date, list) else w.creation_date
            domain_age = datetime.now() - creation_date
            domain_age_days = domain_age.days
        else:
            print(f"Warning: Could not get WHOIS creation date for {domain}")

        context = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()

        cert_issue_date_str = cert['notBefore']
        cert_issue_date = datetime.strptime(cert_issue_date_str, '%b %d %H:%M:%S %Y %Z')

        cert_age = datetime.now() - cert_issue_date
        cert_age_days = cert_age.days

    except Exception as e:
        print(f"Warning: Could not get domain/cert info for {url}. Error: {e}")

    return domain_age_days, cert_age_days


app = FastAPI()

class URLRequest(BaseModel):
    url: str


class TextRequest(BaseModel):
    text: str


class Tier1Response(BaseModel):
    url: str
    is_suspicious: bool
    score: float
    domain_age: int | None
    cert_age: int | None


class Tier3Response(BaseModel):
    is_phishing: bool
    score: float


@app.get("/")
def read_root():
    return {"status": "PhishSentry API is running."}


@app.post("/analyze-url", response_model=Tier1Response)
async def analyze_url(request: URLRequest):
    url = request.url

    new_sequences = tier1_tokenizer.texts_to_sequences([url])
    new_padded = pad_sequences(new_sequences, maxlen=MAX_LEN_URL, padding='post', truncating='post')

    prediction = tier1_model.predict(new_padded)
    score = float(prediction[0][0])

    domain_age, cert_age = get_domain_info(url)

    is_suspicious_by_age = False

    if domain_age is not None and domain_age < 30:
        print(f"Flagged by Domain Age: {domain_age} days")
        score = max(score, 0.95)
        is_suspicious_by_age = True

    if cert_age is not None and cert_age < 7:
        print(f"Flagged by Cert Age: {cert_age} days")
        score = min(score * 1.5, 0.99)
        is_suspicious_by_age = True

    is_suspicious = (score > 0.3) or is_suspicious_by_age

    return {
        "url": url,
        "is_suspicious": is_suspicious,
        "score": score,
        "domain_age": domain_age,
        "cert_age": cert_age
    }


@app.post("/analyze-text", response_model=Tier3Response)
async def analyze_text(request: TextRequest):
    text = request.text

    result = nlp_pipeline(text, truncation=True, max_length=512)

    label = result[0]['label']
    score = float(result[0]['score'])

    is_phishing = (label == 'malicious')

    return {
        "is_phishing": is_phishing,
        "score": score
    }
