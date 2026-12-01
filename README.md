# Fraud Detection Web App

A Python web app that uses a machine learning model (Random Forest) to estimate how likely a transaction is to be fraudulent. You enter a transaction in the browser and get a fraud probability and a verdict.

---

## Project structure

```
fraud-detection/
├── README.md              <- this file
├── requirements.txt       <- pinned Python packages
├── train.py               <- trains the model and saves it
├── app.py                 <- Flask web server and /predict endpoint
├── data/
│   └── creditcard.csv     <- dataset (not included, see Setup)
├── model/
│   └── fraud_model.joblib <- created by train.py
└── templates/
    └── index.html         <- the web page
```

---

## How it works

1. **train.py** loads the dataset, splits it into training and test data, trains a pipeline (feature scaling and a Random Forest), prints evaluation metrics, and saves the pipeline to `model/fraud_model.joblib`.
2. **app.py** loads the saved pipeline when the server starts. When the browser sends a transaction to `/predict`, it builds a row with the same feature columns, asks the model for a probability, and returns JSON.
3. **index.html** is the form. It collects the values, sends them to `/predict`, and shows the result as a colour-coded verdict and a probability bar.

---

## Requirements

- Python 3.10 or newer
- The dataset: **Credit Card Fraud Detection** from Kaggle (`creditcard.csv`)

Packages (listed in `requirements.txt`):

- pandas
- numpy
- scikit-learn
- joblib
- flask
- gunicorn (only needed for deployment)

---

## Setup

### 1. Create and activate a virtual environment

```bash
python -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate
```

### 2. Install the packages

```bash
pip install -r requirements.txt
```

### 3. Add the dataset

Download `creditcard.csv` from Kaggle and place it at:

```
data/creditcard.csv
```

The file has these columns: `Time`, `V1` to `V28`, `Amount`, and `Class` (1 = fraud, 0 = not fraud).

---

## Training the model

```bash
python train.py
```

This prints a classification report and the ROC-AUC score, then saves the model to `model/fraud_model.joblib`.

**Reading the results**

- **Recall on the fraud class:** how many real frauds the model catches. Higher is better.
- **Precision on the fraud class:** how many flagged transactions are really fraud. Higher means fewer false alarms.
- **ROC-AUC:** overall ranking quality. Closer to 1.0 is better.

Accuracy is not a useful measure here, because fraud is less than 0.2% of the data.

Retrain whenever you change the features, the model settings, or the dataset.

---

## Running the web app

```bash
python app.py
```

Open **http://127.0.0.1:5000** in your browser.

1. Enter the **Time** and **Amount** of a transaction.
2. Optionally open "Advanced" and fill in V1 to V28. Anything left at 0 is treated as 0.
3. Click **Check transaction**.
4. The page shows "Likely fraud" (red) or "Looks legitimate" (green), with the fraud probability.

### The /predict endpoint

You can also call the model directly:

```bash
curl -X POST http://127.0.0.1:5000/predict \
  -H "Content-Type: application/json" \
  -d '{"Time": 3600, "Amount": 150.0}'
```

Response:

```json
{
  "probability": 0.0312,
  "is_fraud": false
}
```

Any feature you leave out is filled with 0.

---

## Deployment

The app needs a server that runs Python. Options include Render, Railway, and PythonAnywhere.

1. Add `gunicorn` to `requirements.txt` (`pip install gunicorn` then `pip freeze > requirements.txt`).
2. Commit the code and the `model/` folder. Do not commit the large dataset.
3. Set the start command to:

   ```bash
   gunicorn app:app
   ```

4. Make sure `debug=True` is only used locally. The `if __name__ == "__main__"` block in `app.py` is for local runs only.

---

## Troubleshooting

| Problem | Likely cause and fix |
|---|---|
| `FileNotFoundError: data/creditcard.csv` | The dataset is not in the `data/` folder. Download it from Kaggle. |
| `FileNotFoundError: model/fraud_model.joblib` | Run `python train.py` first. |
| `InconsistentVersionWarning` or unpickling errors | The model was saved with a different scikit-learn version. Retrain with the versions in `requirements.txt`. |
| Page says "Could not get a prediction" | The Flask server is not running, or the URL is wrong. Check the terminal for errors. |
| Every transaction shows the same result | Check that the form values are being sent. Open the browser's developer tools (Network tab) and inspect the `/predict` request. |
| Predictions look too sensitive or too lenient | Change the threshold in `app.py` (currently `0.5`) or retrain with different settings. |

---

## Limitations

- The model is trained on a public, anonymised dataset. Its results will not match real banking data.
- Predictions are estimates. They should not be used alone to block a real customer's payment.
- The app does not store transactions or user accounts. Add logging or a database if you need a history.

---

## Possible next steps

- Save each prediction to a database for review.
- Add a login page.
- Try gradient boosting (XGBoost or LightGBM) and compare the metrics.
- Show a chart of the feature importances.
- Add tests for the `/predict` endpoint.
