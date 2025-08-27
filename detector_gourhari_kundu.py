import csv
import json
import argparse


def mask_email(email: str) -> str:
    if "@" not in email:
        return email
    user, domain = email.split("@")
    masked_user = user[:2] + "X" * (len(user) - 2)
    return masked_user + "@" + domain

def mask_phone(phone: str) -> str:
    return phone[:2] + "X" * (len(phone) - 4) + phone[-2:]

def mask_name(name: str) -> str:
    parts = name.split()
    return " ".join([p[0] + "X" * (len(p) - 1) for p in parts])

def mask_ip(ip: str) -> str:
    parts = ip.split(".")
    if len(parts) == 4:
        return parts[0] + "." + parts[1] + ".XXX.XXX"
    return ip

def mask_generic(val: str) -> str:
    return "[REDACTED_PII]"

Standalone_PII_FIELDS = {
    "phone": mask_phone,
    "aadhar": mask_generic,
    "passport": mask_generic,
    "upi_id": mask_generic,
}

Combinatorial_PII_FIELDS = {
    "name": mask_name,
    "email": mask_email,
    "address": mask_generic,
    "device_id": mask_generic,
    "ip_address": mask_ip,
}



def detect_and_redact(record: dict) -> (dict, bool):
    standalone_pii_fields_present = []
    combinatorial_pii_fields_present = []

    # Detect Standalone PII Fields
    for key, value in record.items():
        if key in Standalone_PII_FIELDS and value and str(value).strip():
            standalone_pii_fields_present.append(key)
        elif key in Combinatorial_PII_FIELDS and value and str(value).strip():
            combinatorial_pii_fields_present.append(key)


    # Combinatorial PII: at least 2 fields
    is_comb_pii = len(combinatorial_pii_fields_present) >= 2

    # Second Loop : Redact
    redacted_record = {}
    is_pii=False
    for key, value in record.items():
        if key in standalone_pii_fields_present:
            redacted_record[key] = Standalone_PII_FIELDS[key](str(value))
            is_pii=True
        elif is_comb_pii and key in combinatorial_pii_fields_present:
            redacted_record[key] = Combinatorial_PII_FIELDS[key](str(value))
            is_pii=True
        else:
            redacted_record[key] = value

    return redacted_record, is_pii


def process_csv(input_file: str, output_file: str):
    with open(input_file, "r", newline="", encoding="utf-8") as infile, \
         open(output_file, "w", newline="", encoding="utf-8") as outfile:

        reader = csv.DictReader(infile)
        fieldnames = ["record_id", "redacted_data_json", "is_pii"]
        writer = csv.DictWriter(outfile, fieldnames=fieldnames)
        writer.writeheader()

        for row in reader:
            record_id = row["record_id"]
            try:
                data = json.loads(row["data_json"])  # fixed column name
            except json.JSONDecodeError:
                data = {}

            redacted, is_pii = detect_and_redact(data)

            writer.writerow({
                "record_id": record_id,
                "redacted_data_json": json.dumps(redacted, ensure_ascii=False),
                "is_pii": str(is_pii)
            })


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Process a CSV file to detect and redact PII.")
    parser.add_argument("input_csv", help="Path to the input CSV file")
    parser.add_argument("-o", "--output", default="redacted_output_candidate_full_name.csv", help="Path to the output CSV file (default: redacted_output_candidate_full_name.csv)")

    args = parser.parse_args()

    process_csv(args.input_csv, args.output)
    print(f"[+] Processed {args.input_csv} -> {args.output}")
