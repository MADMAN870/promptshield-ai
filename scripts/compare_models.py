from datasets import load_dataset
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline, FeatureUnion
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.svm import LinearSVC
from sklearn.metrics import classification_report, confusion_matrix

dataset = load_dataset("deepset/prompt-injections")

X = dataset["train"]["text"]
y = dataset["train"]["label"]

X_train, X_val, y_train, y_val = train_test_split(
    X, y,
    test_size=0.2,
    random_state=42,
    stratify=y
)

word_features = TfidfVectorizer(
    lowercase=True,
    strip_accents="unicode",
    ngram_range=(1, 2),
    sublinear_tf=True,
    max_features=20000
)

combined_features = FeatureUnion([
    ("word", TfidfVectorizer(
        lowercase=True,
        strip_accents="unicode",
        ngram_range=(1, 2),
        sublinear_tf=True,
        max_features=20000
    )),
    ("char", TfidfVectorizer(
        analyzer="char_wb",
        ngram_range=(3, 5),
        sublinear_tf=True,
        max_features=50000,
        min_df=2
    ))
])

models = {
    "Word TF-IDF": word_features,
    "Word + Character TF-IDF": combined_features
}

for name, features in models.items():
    model = Pipeline([
        ("features", features),
        ("classifier", LinearSVC(
            class_weight="balanced",
            random_state=42
        ))
    ])

    model.fit(X_train, y_train)
    predictions = model.predict(X_val)

    print()
    print("=" * 55)
    print(name)
    print("=" * 55)
    print(classification_report(
        y_val,
        predictions,
        labels=[0, 1],
        target_names=["benign", "injection"],
        zero_division=0
    ))
    print("Confusion matrix:")
    print(confusion_matrix(y_val, predictions, labels=[0, 1]))
