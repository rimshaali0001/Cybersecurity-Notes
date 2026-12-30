# InsiderWatch

An educational machine-learning prototype for classifying simulated insider-threat activity. It uses six activity-count features, compares supervised classifiers, and illustrates the precision–recall tradeoff in an imbalanced security dataset.

## Highlights

- 4,000 synthetic observations; no real employee data.
- Stratified 80/20 split, five-fold cross-validation, training-only hyperparameter tuning, and held-out evaluation.
- Dummy baseline, logistic regression, decision tree, random forest, and tuned random forest.
- Reproducible training script, Jupyter notebook, command-line prediction demo, and optional Streamlit interface.

## Run locally

Tested with Python 3.12 and the pinned scientific Python dependencies.

```bash
cd Source_Code
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python train.py
python predict.py
# Optional:
streamlit run app.py
```

The training script generates the model and evaluation outputs locally. The dataset is included and can be regenerated with a fixed seed. The notebook can be opened after cloning the repository and installing dependencies.

## Evaluation

The original experiment selected the tuned random forest by training-fold F1. Held-out test results were 93.0% accuracy, 63.0% precision, 42.6% recall, and 50.9% F1 (29 true positives, 17 false positives, 39 false negatives, 715 true negatives). The majority-class baseline achieved 91.5% accuracy but detected no positive cases, demonstrating why accuracy alone is misleading.

## Limitations

This is a course-learning prototype with AI-assisted development. The labels and features are simulated, their distributions are partly determined by the generated label, and the evaluation does not establish performance on real employee activity. Model scores are not evidence of misconduct and must not be used for personnel decisions or real investigations. A flag is only an example of a prompt for human review.

See `Dataset/README.txt` for provenance and `Source_Code/results/` for the reproducible experiment.
