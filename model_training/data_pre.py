import pandas as pd
from pathlib import Path
from bs4 import BeautifulSoup
import sys
import os

print("Starting data preparation...")

dataset_root = Path('../dataset/Phishing_dataset')
output_csv_file = 'text_dataset.csv'

data_records = []

print("Processing malicious files...")
malicious_files_html = list(dataset_root.glob('malicious/**/*.html'))
malicious_files_htm = list(dataset_root.glob('malicious/**/*.htm'))
malicious_files = malicious_files_html + malicious_files_htm
print(f"Found {len(malicious_files)} malicious files.")

for file_path in malicious_files[:1000]:
    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            soup = BeautifulSoup(f, 'html.parser')
            text = soup.get_text(separator=' ', strip=True)
            
            if text:
                data_records.append({'text': text, 'label': 'malicious'})
    except Exception as e:
        print(f"Warning: Could not read {file_path}. Error: {e}")

print("Processing benign files...")
benign_files_html = list(dataset_root.glob('benign/**/*.html'))
benign_files_htm = list(dataset_root.glob('benign/**/*.htm'))
benign_files = benign_files_html + benign_files_htm
print(f"Found {len(benign_files)} benign files.")

for file_path in benign_files[:1000]:
    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            soup = BeautifulSoup(f, 'html.parser')
            text = soup.get_text(separator=' ', strip=True)
            
            if text:
                data_records.append({'text': text, 'label': 'benign'})
    except Exception as e:
        print(f"Warning: Could not read {file_path}. Error: {e}")

if not data_records:
    print("Error: No data was extracted. Check your folder structure ('dataset/benign', 'dataset/malicious').")
    sys.exit()

print(f"\nTotal files processed: {len(data_records)}")

df = pd.DataFrame(data_records)

df = df.sample(frac=1, random_state=42).reset_index(drop=True)

df.to_csv(output_csv_file, index=False)

print(f"\nSuccess! Data preparation complete.")
print(f"Clean data saved to '{output_csv_file}'")
print("\n--- Data Head ---")
print(df.head())
print("\n--- Label Distribution ---")
print(df['label'].value_counts())