import sys
import os

import certifi
ca = certifi.where()

from dotenv import load_dotenv
load_dotenv()
mongo_db_url = os.getenv("MONGODB_URL_KEY")
print(mongo_db_url)
import pymongo
from networksecurity.exception.exception import NetworkSecurityException
from networksecurity.logging.logger import logging
from networksecurity.pipeline.training_pipeline import TrainingPipeline

from fastapi.middleware.cors import CORSMiddleware
from fastapi import FastAPI, File, UploadFile,Request
from uvicorn import run as app_run
from fastapi.responses import Response
import pandas as pd

from networksecurity.utils.main_utils.utils import load_object

from networksecurity.utils.ml_utils.model.estimator import NetworkModel


client = pymongo.MongoClient(mongo_db_url, tlsCAFile=ca)

from networksecurity.constant.training_pipeline import DATA_INGESTION_COLLECTION_NAME
from networksecurity.constant.training_pipeline import DATA_INGESTION_DATABASE_NAME

database = client[DATA_INGESTION_DATABASE_NAME]
collection = database[DATA_INGESTION_COLLECTION_NAME]

app = FastAPI()
origins = ["*"]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

from fastapi.templating import Jinja2Templates
from pydantic import BaseModel
from fastapi.responses import HTMLResponse
from networksecurity.utils.url_feature_extractor import URLFeatureExtractor

templates = Jinja2Templates(directory="./templates")

class URLInput(BaseModel):
    url: str

@app.get("/", tags=["authentication"])
async def index():
    with open("./templates/url_detector.html", "r") as f:
        return HTMLResponse(content=f.read())

@app.get("/train")
async def train_route():
    try:
        train_pipeline=TrainingPipeline()
        train_pipeline.run_pipeline()
        return Response("Training is successful")
    except Exception as e:
        raise NetworkSecurityException(e,sys)
    
@app.post("/predict")
async def predict_route(request: Request,file: UploadFile = File(...)):
    try:
        df=pd.read_csv(file.file)
        #print(df)
        preprocesor=load_object("final_model/preprocessor.pkl")
        final_model=load_object("final_model/model.pkl")
        network_model = NetworkModel(preprocessor=preprocesor,model=final_model)
        print(df.iloc[0])
        y_pred = network_model.predict(df)
        print(y_pred)
        df['predicted_column'] = y_pred
        print(df['predicted_column'])
        #df['predicted_column'].replace(-1, 0)
        #return df.to_json()
        df.to_csv('prediction_output/output.csv')
        table_html = df.to_html(classes='table table-striped')
        #print(table_html)
        return templates.TemplateResponse("table.html", {"request": request, "table": table_html})
        
    except Exception as e:
            raise NetworkSecurityException(e,sys)

@app.post("/predict-url")
async def predict_url_route(url_input: URLInput):
    """
    Predict if a URL is phishing or not
    URL should be complete with http:// or https://
    """
    try:
        # Extract features from URL
        extractor = URLFeatureExtractor(url_input.url)
        feature_df = extractor.get_feature_dataframe()
        
        # Load model and preprocessor
        preprocessor = load_object("final_model/preprocessor.pkl")
        final_model = load_object("final_model/model.pkl")
        network_model = NetworkModel(preprocessor=preprocessor, model=final_model)
        
        # Make prediction
        y_pred = network_model.predict(feature_df)
        prediction = int(y_pred[0])
        
        # Calculate confidence (simulated based on feature patterns)
        features = extractor.extract_all_features()
        risk_score = 0
        indicators = 0
        
        # Count suspicious indicators
        for key, value in features.items():
            if value == -1:
                risk_score += 1
            indicators += 1
        
        # Confidence from model certainty
        confidence = min(1.0, (abs(risk_score) / indicators)) if prediction == -1 else (1.0 - abs(risk_score) / indicators)
        confidence = max(0.5, min(1.0, confidence))  # Ensure between 0.5 and 1.0
        
        return {
            "url": url_input.url,
            "prediction": prediction,
            "status": "SAFE" if prediction == 1 else "PHISHING",
            "risk_indicators": risk_score,
            "total_features": indicators,
            "confidence": float(confidence)
        }
        
    except Exception as e:
        raise NetworkSecurityException(e,sys)
    

    
if __name__=="__main__":
    app_run(app,host="0.0.0.0",port=8000)
