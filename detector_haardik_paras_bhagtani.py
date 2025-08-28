import sys
import csv
import json
import re

regex_phone_number = re.compile(r"\b\d{10}\b")
regex_aadhaar = re.compile(r"\b\d{4}\s?\d{4}\s?\d{4}\b")
regex_passport = re.compile(r"\b([A-Z][0-9]{7})\b")
regex_upi = re.compile(r"\b[\w\.\-]+@\w+\b")
regex_email = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-z]{2,}")
regex_ip = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def detect_and_redact(record: dict):
    is_pii = False
    redacted_record = {}

    is_pii_flags = {
        "name": False,
        "email": False,
        "address": False,
        "ip_address": False,
        "device_id": False
    }

    for key, value in record.items():
        if not value or not isinstance(value, str):
            redacted_record[key] = value
            continue

        v = value.strip()

        if regex_phone_number.fullmatch(v) or regex_aadhaar.fullmatch(v) or regex_passport.fullmatch(v) or regex_upi.fullmatch(v):
            is_pii = True
            redacted_record[key] = "[REDACTED_PII]"
        elif regex_email.fullmatch(v):
            is_pii_flags["email"] = True
            redacted_record[key] = "[REDACTED_PII]"   
        elif regex_ip.fullmatch(v):
            is_pii_flags["ip_address"] = True
            redacted_record[key] = "[REDACTED_PII]"
        elif key in ["name", "first_name", "last_name"]:
            if " " in v:  # Full name
                is_pii_flags["name"] = True
                redacted_record[key] = "[REDACTED_PII]"
            else:
                redacted_record[key] = v
        elif key in ["address", "city", "state", "pin_code"]:
            is_pii_flags["address"] = True
            redacted_record[key] = "[REDACTED_PII]"
        elif key in ["device_id"]:
            is_pii_flags["device_id"] = True
            redacted_record[key] = "[REDACTED_PII]"
        else:
            redacted_record[key] = v

    if any([
        (is_pii_flags["name"] and is_pii_flags["email"]),
        (is_pii_flags["name"] and is_pii_flags["address"]),
        (is_pii_flags["email"] and is_pii_flags["address"]),
        (is_pii_flags["ip_address"] and is_pii_flags["name"]),
        (is_pii_flags["device_id"] and is_pii_flags["name"]),]):
        is_pii = True

    return redacted_record, is_pii

def process_csv(input):
    output = "redacted_output_haardik_paras_bhagtani.csv"

    with open(input, newline='', encoding="utf-8") as infile, open(output, "w", newline='', encoding="utf-8") as outfile:

        reader = csv.DictReader(infile)
        fieldnames = ["record_id", "redacted_data_json", "is_pii"]
        writer = csv.DictWriter(outfile, fieldnames=fieldnames)
        writer.writeheader()

        for row in reader:
            record_id = row["record_id"]
            try:
                data_json = json.loads(row["data_json"])
            except json.JSONDecodeError:
                data_json = {}

            redacted_data, is_pii = detect_and_redact(data_json)

            writer.writerow({
                "record_id": record_id,
                "redacted_data_json": json.dumps(redacted_data),
                "is_pii": str(is_pii)
            })

    print(f"Output file - {output}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(f"Usage: python3 {sys.argv[0]} <csv_file>")
        sys.exit(1)

    process_csv(sys.argv[1])
