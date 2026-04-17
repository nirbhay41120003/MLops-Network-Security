# MLOps Network Security: Phishing URL Detection

An end-to-end MLOps project for phishing detection using a classical ML pipeline, FastAPI inference service, artifact tracking, and cloud synchronization.

This repository includes:
- Data ingestion from MongoDB
- Data validation and drift report generation
- Data transformation and preprocessing pipeline
- Model training with multiple classifiers
- Experiment tracking with MLflow + DagsHub
- Batch and URL-level prediction APIs with FastAPI
- Artifact/model sync to AWS S3

## 1. Project Structure

Key directories and files:

- `networksecurity/components/`: pipeline components (ingestion, validation, transformation, trainer)
- `networksecurity/pipeline/training_pipeline.py`: orchestrates the full training pipeline
- `app.py`: FastAPI application (`/train`, `/predict`, `/predict-url`)
- `main.py`: script entry point for local pipeline execution
- `push_data.py`: utility to load CSV data into MongoDB
- `data_schema/schema.yaml`: expected schema/feature definitions
- `Artifacts/`: timestamped pipeline run artifacts
- `final_model/`: production model and preprocessor used by API routes
- `templates/`: HTML templates for web responses

## 2. How the Pipeline Works

The training pipeline executes the following stages:

1. Data Ingestion
	 - Reads records from MongoDB collection `NetworkData` in database `NIRBHAY_DB`
	 - Exports feature store CSV
	 - Splits data into train/test CSV files

2. Data Validation
	 - Validates schema and data
	 - Generates data drift report YAML

3. Data Transformation
	 - Builds preprocessing object
	 - Converts train/test sets to transformed NumPy arrays

4. Model Training
	 - Trains and evaluates models such as Random Forest, Decision Tree, Gradient Boosting, Logistic Regression, AdaBoost
	 - Logs metrics and model to MLflow (DagsHub)
	 - Saves model artifacts and final model files

5. Artifact Sync
	 - Uploads artifacts and final model directories to configured AWS S3 bucket

## 3. Prerequisites

- Python 3.9+ (recommended)
- Git
- MongoDB Atlas or accessible MongoDB instance
- AWS credentials (for S3 sync)
- DagsHub credentials/token (for MLflow tracking)

## 4. Installation

```bash
git clone <your-repo-url>
cd "MLOps Bootcamp Network Security"

python -m venv .venv
source .venv/bin/activate

pip install --upgrade pip
pip install -r requirements.txt
pip install -e .
```

## 5. Environment Variables

Create a `.env` file in the project root.

At minimum, set:

```env
# MongoDB connection string
MONGO_DB_URL=<your_mongodb_connection_string>

# For compatibility with app.py (it currently reads this key)
MONGODB_URL_KEY=<your_mongodb_connection_string>

# AWS (required for S3 sync in training pipeline)
AWS_ACCESS_KEY_ID=<your_access_key>
AWS_SECRET_ACCESS_KEY=<your_secret_key>
AWS_REGION=us-east-1

# Optional, used in deployment workflows
AWS_ECR_LOGIN_URI=<account_id>.dkr.ecr.us-east-1.amazonaws.com
ECR_REPOSITORY_NAME=networkssecurity
```

Notes:
- `app.py` reads `MONGODB_URL_KEY`.
- data ingestion utility/components use `MONGO_DB_URL`.
- keeping both keys avoids runtime issues without code changes.

## 6. Load Training Data into MongoDB

Use `push_data.py` to import `Network_Data/phisingData.csv` into MongoDB:

```bash
python push_data.py
```

By default, this loads into:
- Database: `NIRBHAY_DB`
- Collection: `NetworkData`

## 7. Run Training Pipeline

Option A: run standalone script:

```bash
python main.py
```

Option B: trigger training through API endpoint after starting FastAPI:

```bash
curl http://127.0.0.1:8000/train
```

Outputs are created under timestamped folders in `Artifacts/` and model files in `final_model/`.

## 8. Run FastAPI Service

```bash
python app.py
```

Server starts on `0.0.0.0:8000`.

### Available Endpoints

- `GET /`
	- Serves URL detector web page

- `GET /train`
	- Runs full training pipeline

- `POST /predict`
	- Accepts CSV upload and returns prediction table view

- `POST /predict-url`
	- Accepts JSON payload:

```json
{
	"url": "https://example.com"
}
```

	- Returns phishing/safe status, prediction, confidence, and risk indicators.

## 9. MLflow + DagsHub Tracking

Model training logs metrics and model artifacts to DagsHub-backed MLflow.

Current trainer code initializes DagsHub repo and sets:
- `MLFLOW_TRACKING_URI`
- `MLFLOW_TRACKING_USERNAME`
- `MLFLOW_TRACKING_PASSWORD`

For security, prefer moving any hardcoded credentials from source code into environment variables before production use.

## 10. Docker and EC2 Setup (Reference)

EC2 Docker setup commands:

```bash
sudo apt-get update -y
sudo apt-get upgrade -y

curl -fsSL https://get.docker.com -o get-docker.sh
sudo sh get-docker.sh
sudo usermod -aG docker ubuntu
newgrp docker
```

Build and run image locally (example):

```bash
docker build -t networkssecurity:latest .
docker run -p 8000:8000 --env-file .env networkssecurity:latest
```

## 11. GitHub Secrets (CI/CD)

If you deploy via GitHub Actions, configure repository secrets:

- `AWS_ACCESS_KEY_ID`
- `AWS_SECRET_ACCESS_KEY`
- `AWS_REGION`
- `AWS_ECR_LOGIN_URI`
- `ECR_REPOSITORY_NAME`

## 12. Common Issues

- Mongo connection errors:
	- Verify `.env` keys (`MONGO_DB_URL` and `MONGODB_URL_KEY`)

- Missing model files at inference:
	- Run training first so `final_model/model.pkl` and `final_model/preprocessor.pkl` exist

- S3 sync failures:
	- Validate AWS credentials and bucket access

## 13. License

This project currently has no explicit license file. Add a `LICENSE` file if you plan to open-source it publicly.