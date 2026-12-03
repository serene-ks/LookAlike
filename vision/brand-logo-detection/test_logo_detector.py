from pathlib import Path

from logo_detector import LogoDetector


def main() -> None:
    # Put a test image at samples/test.jpg, or change this path.
    image_path = Path("samples/test.jpg")
    if not image_path.is_file():
        raise FileNotFoundError(
            f"{image_path} does not exist. Add a test image or edit this path."
        )

    detector = LogoDetector(score_threshold=0.35, device="cuda:0")
    result = detector.predict_and_save(image_path, output_dir="outputs")
    print(result)


if __name__ == "__main__":
    main()
