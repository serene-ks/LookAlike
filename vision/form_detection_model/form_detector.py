import re
import cv2
import pytesseract
from ultralytics import YOLO


# Change this path if Tesseract is installed elsewhere.
pytesseract.pytesseract.tesseract_cmd = (
    r"C:\Program Files\Tesseract-OCR\tesseract.exe"
)


class FormDetector:

    def __init__(self, model_path, confidence=0.35):

        self.model = YOLO(model_path)
        self.confidence = confidence

        self.class_names = {
            0: "logo",
            1: "input",
            2: "button",
            3: "label",
            4: "block"
        }

    # ------------------------------------------
    # 1. DETECT WEBPAGE ELEMENTS
    # ------------------------------------------

    def detect_elements(self, image_path):

        results = self.model.predict(
            source=image_path,
            conf=self.confidence,
            verbose=False
        )

        detections = []

        for result in results:

            for box in result.boxes:

                class_id = int(box.cls[0])

                x1, y1, x2, y2 = map(
                    int,
                    box.xyxy[0].tolist()
                )

                detections.append({
                    "class": self.class_names.get(
                        class_id, "unknown"
                    ),
                    "confidence": float(box.conf[0]),
                    "bbox": [x1, y1, x2, y2]
                })

        return detections

    # ------------------------------------------
    # 2. CHECK SPATIAL DISTANCE
    # ------------------------------------------

    @staticmethod
    def is_near(box1, box2, threshold=100):

        center1 = (
            (box1[0] + box1[2]) / 2,
            (box1[1] + box1[3]) / 2
        )

        center2 = (
            (box2[0] + box2[2]) / 2,
            (box2[1] + box2[3]) / 2
        )

        distance = (
            (center1[0] - center2[0]) ** 2
            + (center1[1] - center2[1]) ** 2
        ) ** 0.5

        return distance <= threshold

    # ------------------------------------------
    # 3. OCR-BASED FORM CLASSIFICATION
    # ------------------------------------------

    def classify_form(self, image, bbox):

        x1, y1, x2, y2 = bbox

        height, width = image.shape[:2]

        padding = 60

        x1 = max(0, x1 - padding)
        y1 = max(0, y1 - padding)
        x2 = min(width, x2 + padding)
        y2 = min(height, y2 + padding)

        crop = image[y1:y2, x1:x2]

        if crop.size == 0:
            return "unclassified_form", ""

        # 1. Convert to grayscale
        gray = cv2.cvtColor(
            crop,
            cv2.COLOR_BGR2GRAY
        )

        # 2. Enlarge the image
        enlarged = cv2.resize(
            gray,
            None,
            fx=3,
            fy=3,
            interpolation=cv2.INTER_CUBIC
        )

        # 3. Reduce noise
        blurred = cv2.GaussianBlur(
            enlarged,
            (3, 3),
            0
        )

        # 4. Apply adaptive thresholding
        processed = cv2.adaptiveThreshold(
            blurred,
            255,
            cv2.ADAPTIVE_THRESH_GAUSSIAN_C,
            cv2.THRESH_BINARY,
            31,
            11
        )

        # 5. Extract OCR text
        text = pytesseract.image_to_string(
            processed,
            config="--oem 3 --psm 11"
        )

        text = re.sub(
            r"\s+",
            " ",
            text.lower()
        ).strip()

        print("\nOCR Extracted Text:", text)

        # Authentication indicators
        auth_patterns = [
            r"\bsign\s*in\b",
            r"\blog\s*in\b",
            r"\blogin\b",
            r"\bpassword\b",
            r"\bpasscode\b",
            r"\bone.time.code\b",
            r"\botp\b",
            r"\bcreate account\b",
            r"\bregister\b",
            r"\bverify identity\b",
            r"\busername\b"
        ]

        # Search indicators
        search_patterns = [
            r"\bsearch\b",
            r"\bask google\b",
            r"\bsearch the web\b",
            r"\bsearch google\b"
        ]

                # Contact form indicators
        contact_patterns = [
            r"\bname\b",
            r"\bemail\b",
            r"\be.mail\b",
            r"\bphone\b",
            r"\bphone number\b",
            r"\baddress\b",
            r"\bmessage\b",
            r"\bsubject\b",
            r"\bcontact us\b"
        ]

        has_auth = any(
            re.search(pattern, text)
            for pattern in auth_patterns
        )

        has_search = any(
            re.search(pattern, text)
            for pattern in search_patterns
        )

        has_contact = any(
            re.search(pattern, text)
            for pattern in contact_patterns
        )

        if has_auth:
            classification = "credential_form"

        elif has_search:
            classification = "non_credential_form"

        elif has_contact:
            classification = "contact_form"

        else:
            classification = "unclassified_form"

        return classification, text

    # ------------------------------------------
    # 4. DETECT AND GROUP FORM REGIONS
    # ------------------------------------------

    def detect_forms(self, image_path):

        detections = self.detect_elements(image_path)

        image = cv2.imread(str(image_path))

        if image is None:
            raise ValueError(
                f"Cannot read image: {image_path}"
            )

        inputs = [
            d for d in detections
            if d["class"] == "input"
        ]

        buttons = [
            d for d in detections
            if d["class"] == "button"
        ]

        labels = [
            d for d in detections
            if d["class"] == "label"
        ]

        form_groups = []

        # Create candidate groups around input fields.
        for input_element in inputs:

            group = {
                "inputs": [input_element],
                "buttons": [],
                "labels": []
            }

            for button in buttons:
                if self.is_near(
                    input_element["bbox"],
                    button["bbox"]
                ):
                    group["buttons"].append(button)

            for label in labels:
                if self.is_near(
                    input_element["bbox"],
                    label["bbox"]
                ):
                    group["labels"].append(label)

            form_groups.append(group)

        # Merge groups using horizontal alignment
        # and vertical proximity.
        merged = []

        def horizontal_overlap(box1, box2):

            overlap = max(
                0,
                min(box1[2], box2[2]) -
                max(box1[0], box2[0])
            )

            min_width = max(
                1,
                min(
                    box1[2] - box1[0],
                    box2[2] - box2[0]
                )
            )

            return overlap / min_width >= 0.3

        def vertically_close(box1, box2, max_gap=220):

            gap = max(
                0,
                max(
                    box2[1] - box1[3],
                    box1[1] - box2[3]
                )
            )

            return gap <= max_gap

        def should_merge(box1, box2):

            return (
                horizontal_overlap(box1, box2)
                and vertically_close(box1, box2)
            )

        for group in form_groups:

            current_boxes = (
                group["inputs"]
                + group["buttons"]
                + group["labels"]
            )

            matching_groups = []

            for existing in merged:

                existing_boxes = (
                    existing["inputs"]
                    + existing["buttons"]
                    + existing["labels"]
                )

                if any(
                    should_merge(a["bbox"], b["bbox"])
                    for a in current_boxes
                    for b in existing_boxes
                ):
                    matching_groups.append(existing)

            if matching_groups:

                target = matching_groups[0]

                for key in ("inputs", "buttons", "labels"):
                    for item in group[key]:
                        if item not in target[key]:
                            target[key].append(item)

                # Merge any other matching groups too.
                for extra in matching_groups[1:]:

                    for key in ("inputs", "buttons", "labels"):
                        for item in extra[key]:
                            if item not in target[key]:
                                target[key].append(item)

                    merged.remove(extra)

            else:
                merged.append(group)

        # Build final form results.
        forms = []

        for group in merged:

            elements = (
                group["inputs"]
                + group["buttons"]
                + group["labels"]
            )

            if not group["inputs"]:
                continue

            x1 = min(
                e["bbox"][0] for e in elements
            )

            y1 = min(
                e["bbox"][1] for e in elements
            )

            x2 = max(
                e["bbox"][2] for e in elements
            )

            y2 = max(
                e["bbox"][3] for e in elements
            )

            bbox = [x1, y1, x2, y2]

            classification, ocr_text = (
                self.classify_form(image, bbox)
            )

            # Structural fallback when OCR cannot identify the form.
            if (
                classification == "unclassified_form"
                and len(group["inputs"]) >= 2
                and len(group["buttons"]) >= 1
            ):
                classification = "potential_credential_form"

            avg_confidence = (
                sum(e["confidence"] for e in elements)
                / len(elements)
            )

            forms.append({

                "bbox": bbox,

                "input_count": len(group["inputs"]),

                "button_count": len(group["buttons"]),

                "label_count": len(group["labels"]),

                "confidence": round(
                    avg_confidence, 3
                ),

                "classification": classification,

                "ocr_text": ocr_text

            })

        return {
            "element_detections": detections,
            "form_count": len(forms),
            "forms": forms
        }

    # ------------------------------------------
    # 5. VISUALIZE DETECTED FORMS
    # ------------------------------------------

    def visualize(
        self,
        image_path,
        output_path="form_detection.jpg"
    ):

        result = self.detect_forms(image_path)

        image = cv2.imread(str(image_path))

        if image is None:
            raise ValueError(
                f"Cannot read image: {image_path}"
            )

        colors = {
            "credential_form": (0, 255, 0),
            "potential_credential_form": (0, 165, 255),
            "non_credential_form": (0, 0, 255),
            "unclassified_form": (0, 255, 255),
            "contact_form": (255, 165, 0),
        }

        for index, form in enumerate(
            result["forms"], 1
        ):

            x1, y1, x2, y2 = form["bbox"]

            classification = form["classification"]

            color = colors.get(
                classification,
                (255, 255, 255)
            )

            cv2.rectangle(
                image,
                (x1, y1),
                (x2, y2),
                color,
                2
            )

            text = f"Form {index}: {classification}"

            cv2.putText(
                image,
                text,
                (x1, max(y1 - 10, 20)),
                cv2.FONT_HERSHEY_SIMPLEX,
                0.55,
                color,
                2
            )

        cv2.imwrite(output_path, image)

        return result


# ------------------------------------------
# 6. MAIN EXECUTION
# ------------------------------------------

if __name__ == "__main__":

    MODEL_PATH = "best.pt"
    IMAGE_PATH = "PATH/TO/IMAGE"

    detector = FormDetector(
        model_path=MODEL_PATH,
        confidence=0.35
    )

    try:

        result = detector.detect_forms(IMAGE_PATH)

        print("\nDetected forms:", result["form_count"])

        for index, form in enumerate(
            result["forms"], 1
        ):

            print(f"\nForm {index}")
            print("Classification:", form["classification"])
            print("Bounding box:", form["bbox"])
            print("Inputs:", form["input_count"])
            print("Buttons:", form["button_count"])
            print("Labels:", form["label_count"])
            print("Confidence:", form["confidence"])
            print("OCR text:", form["ocr_text"])

        detector.visualize(
            IMAGE_PATH,
            "form_detection.jpg"
        )

        print("\nVisualization saved successfully.")

    except Exception as error:

        print("\nError:", error)
