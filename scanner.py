
from urllib.parse import urlsplit

from threat_detection import analyze_url
from domain_analysis import analyze_domain


def scan_url(url):
    """
    Run URL risk analysis and domain intelligence checks.
    """

    url_result = analyze_url(url)

    result = {
        "url_analysis": url_result,
        "domain_analysis": None
    }

    if not url_result.get("valid"):
        return result

    try:
        hostname = urlsplit(url_result["url"]).hostname

        if hostname:
            result["domain_analysis"] = analyze_domain(hostname)

    except (ValueError, TypeError) as error:
        result["domain_analysis"] = {
            "errors": [str(error)]
        }

    return result
