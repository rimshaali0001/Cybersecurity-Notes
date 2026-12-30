"""Demonstrate a model prediction for two hypothetical activity records."""
from pathlib import Path
import joblib
import pandas as pd

ROOT = Path(__file__).resolve().parent

def main():
    bundle = joblib.load(ROOT / "models" / "model.joblib")
    samples = pd.DataFrame([[5, 35, 0, 1, 4, 25], [7, 80, 3, 5, 10, 40]], columns=bundle["features"])
    model = bundle["model"]
    samples["prediction"] = model.predict(samples[bundle["features"]])
    samples["simulated_threat_score"] = model.predict_proba(samples[bundle["features"]])[:, 1]
    print("Selected model:", bundle["name"])
    print(samples.to_string(index=False))
    print("1 = flag for human review; 0 = no flag. Scores are not real-world risk estimates.")

if __name__ == "__main__":
    main()
