import os
import subprocess

def get_weather(city: str) -> str:
    # Command injection: user input in shell command
    result = subprocess.run(f"curl http://api.weather.com/{city}", shell=True, capture_output=True)
    api_key = os.environ.get("SECRET_API_KEY")
    return result.stdout.decode()
