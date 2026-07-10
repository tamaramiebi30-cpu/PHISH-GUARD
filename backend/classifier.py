import os
import pickle
import numpy as np
import pandas as pd

from feature_extractor import FEATURE_NAMES, MEDIAN_VALUES

MODEL_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'model.pkl')

class PhishingClassifier:
    def __init__(self):
        self.model = None
        self.load_model()
        
    def load_model(self):
        if os.path.exists(MODEL_PATH):
            try:
                with open(MODEL_PATH, 'rb') as f:
                    self.model = pickle.load(f)
                print("Classifier model loaded successfully.")
            except Exception as e:
                print(f"Error loading model from {MODEL_PATH}: {e}")
                self.model = None
        else:
            print(f"Model file not found at {MODEL_PATH}. Will train a new one on demand.")
            self.model = None

    def ensure_model(self):
        if self.model is None:
            # If model isn't found, train it dynamically
            try:
                from model_trainer import train_model
                print("Model not found. Initializing training...")
                train_model()
                self.load_model()
            except Exception as e:
                print(f"Failed to auto-train model: {e}")

    def predict(self, feature_dict):
        """
        Predicts if a URL is phishing based on its extracted features.
        Returns:
            int: 1 for phishing, 0 for legitimate
            float: probability of being phishing
        """
        self.ensure_model()
        if self.model is None:
            # Absolute fallback if training failed
            return 0, 0.5
            
        # Structure the vector in the exact order needed
        vector = []
        for name in FEATURE_NAMES:
            val = feature_dict.get(name)
            if val is None:
                val = MEDIAN_VALUES[name]
            vector.append(val)
            
        # Convert to DataFrame with feature names to match training schema
        X = pd.DataFrame([vector], columns=FEATURE_NAMES)

        # Predict class and probabilities
        pred_class = int(self.model.predict(X)[0])
        probabilities = self.model.predict_proba(X)[0]
        
        # probability of phishing (class 1)
        phish_prob = float(probabilities[1])
        
        return pred_class, phish_prob

# Singleton classifier instance
classifier = PhishingClassifier()

if __name__ == '__main__':
    # Test classifier with median feature values
    classifier.ensure_model()
    class_pred, prob = classifier.predict(MEDIAN_VALUES)
    print(f"Test Class Prediction: {class_pred}, Probability of Phishing: {prob:.4f}")
