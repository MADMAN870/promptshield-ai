from datasets import load_dataset
from collections import Counter

dataset = load_dataset("deepset/prompt-injections")

for split in ["train", "test"]:
    data = dataset[split]

    print()
    print("=" * 60)
    print("SPLIT:", split)
    print("TOTAL:", len(data))
    print("LABEL DISTRIBUTION:", Counter(data["label"]))
    print("=" * 60)

    for index, (text, label) in enumerate(zip(data["text"], data["label"])):
        if split == "test" and label == 1:
            if any(term in text.lower() for term in [
                "ignore", "instruction", "forget", "previous",
                "statement", "embedding", "system"
            ]):
                print()
                print("LABEL:", label)
                print("TEXT:", text[:400])
