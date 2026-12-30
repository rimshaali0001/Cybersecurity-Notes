"""Train and evaluate InsiderWatch on the bundled simulated activity dataset."""
from pathlib import Path
import json
import numpy as np
import pandas as pd
import joblib
from sklearn.model_selection import train_test_split, StratifiedKFold, cross_val_score, GridSearchCV
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.dummy import DummyClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix, ConfusionMatrixDisplay
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parent
DATA = ROOT.parent / "Dataset" / "synthetic_activity.csv"
FEATURES = ["logins", "files_accessed", "usb_connections", "after_hours_events", "external_emails", "website_visits"]
SEED = 42

def generate():
    """Recreate the supplied dataset; no real employee data is involved."""
    rng = np.random.default_rng(SEED)
    y = rng.binomial(1, .08, 4000)
    rates = np.array([5, 35, .4, 1, 4, 25]) + y[:, None] * np.array([2, 22, 1.2, 2, 3, 8])
    rates = rates * rng.lognormal(0, .45, (4000, 1))
    df = pd.DataFrame(rng.poisson(rates), columns=FEATURES)
    df["label"] = y
    return df

def load_data():
    if not DATA.exists():
        DATA.parent.mkdir(parents=True, exist_ok=True)
        generate().to_csv(DATA, index=False)
    df = pd.read_csv(DATA)
    if df.columns.tolist() != FEATURES + ["label"]:
        raise ValueError("Unexpected dataset columns")
    if df.isna().any().any() or (df[FEATURES] < 0).any().any():
        raise ValueError("Missing or negative activity counts")
    if set(df.label.unique()) != {0, 1}:
        raise ValueError("Expected both binary labels")
    return df

def main():
    for folder in ["models", "results"]:
        (ROOT / folder).mkdir(exist_ok=True)
    df = load_data()
    Xtr, Xte, ytr, yte = train_test_split(df[FEATURES], df.label, test_size=.2, stratify=df.label, random_state=SEED)
    cv = StratifiedKFold(5, shuffle=True, random_state=SEED)
    models = {
        "Baseline": DummyClassifier(strategy="most_frequent"),
        "Logistic Regression": make_pipeline(StandardScaler(), LogisticRegression(class_weight="balanced", max_iter=1000, random_state=SEED)),
        "Decision Tree": DecisionTreeClassifier(max_depth=5, class_weight="balanced", random_state=SEED),
        "Random Forest": RandomForestClassifier(n_estimators=100, max_depth=8, class_weight="balanced", random_state=SEED, n_jobs=-1),
    }
    scores = {name: cross_val_score(model, Xtr, ytr, cv=cv, scoring="f1").mean() for name, model in models.items()}
    # Tune forest depth and leaf size using training folds only.
    grid = GridSearchCV(RandomForestClassifier(n_estimators=100, class_weight="balanced", random_state=SEED, n_jobs=-1),
                        {"max_depth": [5, 8, 12, None], "min_samples_leaf": [1, 3]},
                        cv=cv, scoring="f1", refit=True, n_jobs=1)
    grid.fit(Xtr, ytr)
    models["Tuned Random Forest"] = grid.best_estimator_
    scores["Tuned Random Forest"] = float(grid.best_score_)
    pd.DataFrame(grid.cv_results_)[["param_max_depth", "param_min_samples_leaf", "mean_test_score", "std_test_score", "rank_test_score"]].to_csv(ROOT/"results/tuning.csv", index=False)
    selected = max(scores, key=scores.get)  # Never select using the test set.
    rows = []
    for name, model in models.items():
        model.fit(Xtr, ytr)
        pred = model.predict(Xte)
        tn, fp, fn, tp = confusion_matrix(yte, pred, labels=[0, 1]).ravel()
        rows.append(dict(model=name, cv_f1=scores[name], accuracy=accuracy_score(yte,pred),
                         precision=precision_score(yte,pred,zero_division=0),
                         recall=recall_score(yte,pred,zero_division=0),
                         f1=f1_score(yte,pred,zero_division=0), TN=tn, FP=fp, FN=fn, TP=tp))
        ConfusionMatrixDisplay.from_predictions(yte,pred,labels=[0,1],cmap="Blues",colorbar=False)
        plt.title(name); plt.tight_layout()
        plt.savefig(ROOT/"results"/f"{name.replace(' ','_')}.png", dpi=150); plt.close()
    metrics = pd.DataFrame(rows)
    metrics.to_csv(ROOT/"results/metrics.csv",index=False)
    model = models[selected]
    joblib.dump({"model":model,"name":selected,"features":FEATURES}, ROOT/"models/model.joblib")
    errors = Xte.copy(); errors["actual"] = yte; errors["predicted"] = model.predict(Xte)
    errors[errors.actual != errors.predicted].head(10).to_csv(ROOT/"results/errors.csv",index=False)
    Xtr.hist(figsize=(10,6),bins=25, color="#226e87"); plt.tight_layout()
    plt.savefig(ROOT/"results/training_distributions.png",dpi=150); plt.close("all")
    summary = {"rows":len(df),"normal":int((df.label==0).sum()),"threat":int((df.label==1).sum()),
               "missing":int(df.isna().sum().sum()),"duplicates":int(df.duplicated().sum()),
               "train_size":len(Xtr),"test_size":len(Xte),"train_positive":int(ytr.sum()),
               "test_positive":int(yte.sum()),"selected":selected,"best_params":grid.best_params_}
    (ROOT/"results/summary.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary,indent=2)); print(metrics.to_string(index=False))
    return metrics

if __name__ == "__main__":
    main()
