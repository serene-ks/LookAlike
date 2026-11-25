import time
from nlp.intent_classifier import PhishingIntentClassifier

classifier = PhishingIntentClassifier()

test_emails = [
    {
        "name": "Safe Email",
        "text": """
        Hello John,

        Your meeting is scheduled for tomorrow at 10 AM.
        Please find the agenda attached.

        Regards,
        HR Team
        """
    },
    {
        "name": "Phishing Email",
        "text": """
        Dear Customer,

        Your account has been suspended.
        Verify your identity immediately using this link.

        Regards,
        Security Team
        """
    },
    {
        "name": "Empty Email",
        "text": ""
    }
]

for email in test_emails:
    start = time.time()

    result = classifier.predict(email["text"])

    elapsed = time.time() - start

    print("\n" + "=" * 45)
    print("TEST:", email["name"])
    print("RESULT:", result)
    print("TIME:", round(elapsed, 3), "seconds")