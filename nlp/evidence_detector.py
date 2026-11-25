import re


class EmailEvidenceDetector:

    def __init__(self):

        
        self.patterns = {
            "suspicious_phrases": [
                r"\bverify your account\b",
                r"\baccount (?:has been )?suspended\b",
                r"\bconfirm your password\b",
                r"\bclick here\b",
                r"\bunusual activity\b",
                r"\bupdate your credentials\b",
                r"\bvalidate your identity\b",
                r"\bbank account details\b",
                r"\baccount requires verification\b",
                r"\breview your account\b",
                r"\breset your password\b"
            ],

            "urgency_phrases": [
                r"\bimmediately\b",
                r"\burgent action required\b",
                r"\bact now\b",
                r"\bwithin 24 hours\b",
                r"\baccount will be closed\b",
                r"\bfinal warning\b",
                r"\bexpires today\b",
                r"\blimited time\b",
                r"\bas soon as possible\b",
                r"\bwithout delay\b"
            ]
        }


    def detect(self, email_text):

        if not isinstance(email_text, str) or not email_text.strip():
            return []

        evidence = []

        for category, patterns in self.patterns.items():

            for pattern in patterns:

                matches = re.findall(
                    pattern,
                    email_text,
                    flags=re.IGNORECASE
                )

                if matches:
                    evidence.append({
                        "category": category,
                        "phrase": matches[0],
                        "count": len(matches)
                    })

        return evidence