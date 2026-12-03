import os
import pandas as pd
from sklearn.model_selection import train_test_split


# Load cleaned dataset
DATASET_PATH = "nlp/dataset/Phishing_Email_Cleaned.csv"
df = pd.read_csv(DATASET_PATH)

print("Original dataset shape:", df.shape)


# Validate and clean data
df = df.dropna(subset=["Email Text", "Email Type"]).copy()

df["Email Text"] = df["Email Text"].astype(str).str.strip()
df["Email Type"] = df["Email Type"].astype(str).str.strip()

df = df[df["Email Text"] != ""]


# Convert Labels
label_map = {
    "Safe Email": 0,
    "Phishing Email": 1
}

df["label"] = df["Email Type"].map(label_map)

if df["label"].isna().any():
    unknown = df.loc[df["label"].isna(), "Email Type"].unique()
    raise ValueError(f"Unknown labels found: {unknown}")

df["label"] = df["label"].astype(int)


# Keep Required columns
df = df[["Email Text", "label"]]


# Split dataset
train_df, temp_df = train_test_split(
    df,
    test_size=0.30,
    random_state=42,
    stratify=df["label"]
)

val_df, test_df = train_test_split(
    temp_df,
    test_size=0.50,
    random_state=42,
    stratify=temp_df["label"]
)


# Save Datatsets
OUTPUT_DIR = "nlp/dataset/splits"

os.makedirs(OUTPUT_DIR, exist_ok=True)

train_df.to_csv(f"{OUTPUT_DIR}/train.csv", index=False)
val_df.to_csv(f"{OUTPUT_DIR}/validation.csv", index=False)
test_df.to_csv(f"{OUTPUT_DIR}/test.csv", index=False)

# -----------------------------------
# Display results
# -----------------------------------

print("\nDataset splitting completed!")

print("Training:", len(train_df))
print("Validation:", len(val_df))
print("Testing:", len(test_df))

print("\nTraining label distribution:")
print(train_df["label"].value_counts().sort_index())

print("\nValidation label distribution:")
print(val_df["label"].value_counts().sort_index())

print("\nTesting label distribution:")
print(test_df["label"].value_counts().sort_index())