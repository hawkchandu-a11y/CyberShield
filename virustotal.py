
import os
import base64
import requests
from dotenv import load_dotenv

load_dotenv()

API_URL = "https://www.virustotal.com/api/v3/urls"


def check_virustotal(url):

    api_key = os.getenv("VT_API_KEY")

    if not api_key:
        return {
            "success": False,
            "message": "VirusTotal API key not configured."
        }

    url_id = base64.urlsafe_b64encode(
        url.encode()
    ).decode().rstrip("=")

    headers = {
        "x-apikey": api_key,
        "accept": "application/json"
    }

    try:
        response = requests.get(
            f"{API_URL}/{url_id}",
            headers=headers,
            timeout=20
        )

        if response.status_code == 404:
            return {
                "success": False,
                "message": "No existing VirusTotal report found."
            }

        if response.status_code == 401:
            return {
                "success": False,
                "message": "Invalid VirusTotal API key."
            }

        if response.status_code == 429:
            return {
                "success": False,
                "message": "VirusTotal API quota exceeded."
            }

        response.raise_for_status()

        data = response.json()["data"]["attributes"]
        stats = data.get("last_analysis_stats", {})

        return {
            "success": True,
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "reputation": data.get("reputation", 0),
            "total_engines": sum(stats.values()),
            "message": "VirusTotal report retrieved successfully."
        }

    except requests.exceptions.Timeout:
        return {
            "success": False,
            "message": "VirusTotal request timed out."
        }

    except requests.exceptions.RequestException as error:
        return {
            "success": False,
            "message": f"API request failed: {error}"
        }

    except (ValueError, KeyError, TypeError):
        return {
            "success": False,
            "message": "Unexpected VirusTotal response format."
        }
