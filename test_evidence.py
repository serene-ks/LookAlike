
from nlp.evidence_detector import EmailEvidenceDetector

detector = EmailEvidenceDetector()

test_cases = [
    {
        "name": "Multiple suspicious phrases",
        "text": """
        Your account has been suspended.
        Verify your account.
        Confirm your password.
        """
    },
    {
        "name": "Multiple urgency phrases",
        "text": """
        Act now!
        Urgent action required.
        Your account will be closed within 24 hours.
        """
    },
    {
        "name": "Different capitalization",
        "text": """
        VERIFY YOUR ACCOUNT.
        IMMEDIATELY.
        """
    },
    {
        "name": "Repeated phrases",
        "text": """
        Click here.
        Click here.
        Click here.
        """
    },
    {
        "name": "Normal business email",
        "text": """
        Hello Team,

        The meeting is scheduled for Monday.
        Please find the project report attached.

        Regards,
        Operations Team
        """
    },
    {
        "name": "Empty input",
        "text": ""
    },
    {
        "name": "Invalid input",
        "text": None
    }
]

for test in test_cases:

    result = detector.detect(test["text"])

    print("\n" + "=" * 50)
    print("TEST:", test["name"])
    print("EVIDENCE:", result)
    print("DETECTED ITEMS:", len(result))
