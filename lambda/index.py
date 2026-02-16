"""
Placeholder Lambda function for CloudGuard vulnerability testing.
WARNING: This function is intentionally insecure for testing purposes.
"""

import os
import json


def handler(event, context):
    # VULN: Logging sensitive environment variables
    print(f"DB_PASSWORD: {os.environ.get('DB_PASSWORD')}")
    print(f"API_SECRET: {os.environ.get('API_SECRET')}")

    # VULN: No input validation
    user_input = event.get("body", "")

    return {
        "statusCode": 200,
        "body": json.dumps({
            "message": "Vulnerable function executed",
            "input": user_input
        })
    }
