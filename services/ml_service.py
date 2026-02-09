import joblib
import numpy as np

model = joblib.load("models/isolation_forest.pkl")

def score_event(event_vector):
    score = model.decision_function([event_vector])[0]
    prediction = model.predict([event_vector])[0]
    return float(score), int(prediction)
