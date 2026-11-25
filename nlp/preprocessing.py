from transformers import AutoTokenizer

# Model Configuration:
MODEL_NAME = "distilbert-base-uncased"
MAX_LENGTH = 512


def load_tokenizer():
    tokenizer = AutoTokenizer.from_pretrained(MODEL_NAME)
    return tokenizer


def tokenize_batch(batch, tokenizer):
    return tokenizer(
        batch["Email Text"],
        truncation=True,
        max_length=MAX_LENGTH
    )


def tokenize_email(email_text, tokenizer=None):
    # Tokenize a single email text for inference
    if tokenizer is None:
        tokenizer = load_tokenizer()

    return tokenizer(
        email_text, 
        truncation=True, 
        max_length=MAX_LENGTH,
        padding="max_length",
        return_tensors="pt"
    )