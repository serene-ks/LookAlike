from nlp.intent_classifier import PhishingIntentClassifier

classifier = PhishingIntentClassifier()

email = """
Dear Customer,

Your account requires verification.
Please review your account using the provided link.

Regards,
Security Team
"""

result = classifier.predict(email)

print("\nPrediction:")
print(result)