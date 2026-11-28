
import ipaddress
from urllib.parse import urlsplit, unquote


SUSPICIOUS_KEYWORDS = [
    "login",
    "verify",
    "account",
    "update",
    "secure",
    "signin",
    "password",
    "banking",
    "confirm",
    "wallet",
    "payment",
]

SUSPICIOUS_TLDS = {
    "zip", "mov", "top", "xyz", "click",
    "work", "country", "gq", "tk"
}


def analyze_url(url):
    """
    Analyze URL characteristics and calculate a heuristic risk score.

    Returns:
        dict: URL, risk score, risk level and detection findings.
    """

    findings = []
    score = 0

    # Normalize the input
    url = url.strip()

    if not url:
        return {
            "url": url,
            "valid": False,
            "risk_score": 0,
            "risk_level": "Invalid",
            "findings": []
        }

    # Add a scheme if the user did not provide one
    if "://" not in url:
        url = "https://" + url

    try:
        parsed = urlsplit(url)

        hostname = parsed.hostname

        if parsed.scheme not in ("http", "https"):
            raise ValueError("Unsupported URL scheme")

        if not hostname:
            raise ValueError("Missing hostname")

        # Validate hostname and port syntax
        _ = parsed.port

    except ValueError:
        return {
            "url": url,
            "valid": False,
            "risk_score": 0,
            "risk_level": "Invalid",
            "findings": [{
                "title": "Invalid URL",
                "detail": "The supplied URL could not be parsed correctly.",
                "points": 0,
                "severity": "Info"
            }]
        }

    hostname = hostname.lower().rstrip(".")
    decoded_url = unquote(url).lower()

    def add_finding(title, detail, points, severity="Medium"):
        nonlocal score
        score += points

        findings.append({
            "title": title,
            "detail": detail,
            "points": points,
            "severity": severity
        })

    # 1. HTTPS analysis
    if parsed.scheme == "http":
        add_finding(
            "Unencrypted HTTP",
            "The URL uses HTTP instead of encrypted HTTPS.",
            10,
            "Medium"
        )

    # 2. IP address detection
    try:
        ipaddress.ip_address(hostname)
        add_finding(
            "IP Address in URL",
            "The website uses an IP address instead of a domain name.",
            20,
            "High"
        )
    except ValueError:
        pass

    # 3. URL user-information / @ symbol
    if "@" in parsed.netloc:
        add_finding(
            "URL Credential or @ Pattern",
            "The URL contains an @ symbol in its network location.",
            20,
            "High"
        )

    # 4. Punycode detection
    if "xn--" in hostname:
        add_finding(
            "Punycode Domain",
            "The hostname contains encoded internationalized characters.",
            15,
            "Medium"
        )

    # 5. Suspicious keywords
    matched_keywords = [
        word for word in SUSPICIOUS_KEYWORDS
        if word in decoded_url
    ]

    if matched_keywords:
        add_finding(
            "Suspicious Keywords",
            "Found keywords: " + ", ".join(matched_keywords),
            min(20, len(matched_keywords) * 5),
            "Medium"
        )

    # 6. Excessively long URL
    if len(url) > 100:
        add_finding(
            "Unusually Long URL",
            f"The URL contains {len(url)} characters.",
            10,
            "Medium"
        )

    # 7. Excessive subdomains
    domain_parts = hostname.split(".")

    if len(domain_parts) > 4:
        add_finding(
            "Excessive Subdomains",
            "The hostname contains an unusually high number of labels.",
            10,
            "Medium"
        )

    # 8. Hyphen-heavy hostname
    if hostname.count("-") >= 3:
        add_finding(
            "Multiple Hyphens in Domain",
            "The hostname contains three or more hyphens.",
            10,
            "Medium"
        )

    # 9. Suspicious top-level domain
    tld = domain_parts[-1] if domain_parts else ""

    if tld in SUSPICIOUS_TLDS:
        add_finding(
            "Unusual Top-Level Domain",
            f"The domain uses the .{tld} top-level domain.",
            10,
            "Low"
        )

    # Calculate final score
    score = min(score, 100)

    if score >= 60:
        risk_level = "High Risk"
    elif score >= 30:
        risk_level = "Medium Risk"
    else:
        risk_level = "Low Risk"

    return {
        "url": url,
        "valid": True,
        "hostname": hostname,
        "scheme": parsed.scheme,
        "risk_score": score,
        "risk_level": risk_level,
        "findings": findings
    }
