
import dns.resolver
import ipaddress
import socket
import ssl
import certifi

from datetime import datetime, timezone


def analyze_domain(hostname, timeout=4):

    result = {
        "hostname": hostname,
        "dns": {
            "a_records": [],
            "mx_records": [],
            "ns_records": []
        },
        "ssl": {
            "checked": False,
            "valid": None,
            "expiry": None,
            "days_remaining": None,
            "message": "Not checked"
        },
        "errors": []
    }

    hostname = hostname.strip().lower().rstrip(".")
    result["hostname"] = hostname

    if not hostname or any(c.isspace() for c in hostname):
        result["errors"].append("Invalid hostname.")
        return result

    try:
        ipaddress.ip_address(hostname)
        result["errors"].append(
            "DNS and TLS domain analysis skipped for IP address."
        )
        return result
    except ValueError:
        pass

    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    resolver.timeout = timeout

    for record_type in ["A", "MX", "NS"]:
        try:
            answers = resolver.resolve(hostname, record_type)

            if record_type == "A":
                result["dns"]["a_records"] = [
                    str(answer) for answer in answers
                ]

            elif record_type == "MX":
                result["dns"]["mx_records"] = [
                    str(answer.exchange).rstrip(".")
                    for answer in answers
                ]

            elif record_type == "NS":
                result["dns"]["ns_records"] = [
                    str(answer.target).rstrip(".")
                    for answer in answers
                ]

        except (
            dns.resolver.NoAnswer,
            dns.resolver.NXDOMAIN,
            dns.resolver.NoNameservers,
            dns.exception.Timeout
        ) as error:
            result["errors"].append(
                f"{record_type} lookup: {type(error).__name__}"
            )

    public_ips = []

    for address in result["dns"]["a_records"]:
        try:
            ip = ipaddress.ip_address(address)

            if ip.is_global:
                public_ips.append(address)

        except ValueError:
            continue

    if not public_ips:
        result["ssl"]["message"] = (
            "TLS skipped: no public IPv4 address resolved."
        )
        return result

    try:
        context = ssl.create_default_context(
            cafile=certifi.where()
        )

        with socket.create_connection(
            (public_ips[0], 443),
            timeout=timeout
        ) as raw_socket:

            with context.wrap_socket(
                raw_socket,
                server_hostname=hostname
            ) as secure_socket:

                certificate = secure_socket.getpeercert()

        expiry_timestamp = ssl.cert_time_to_seconds(
            certificate["notAfter"]
        )

        expiry_date = datetime.fromtimestamp(
            expiry_timestamp,
            tz=timezone.utc
        )

        remaining = expiry_date - datetime.now(timezone.utc)

        result["ssl"] = {
            "checked": True,
            "valid": remaining.total_seconds() > 0,
            "expiry": expiry_date.isoformat(),
            "days_remaining": remaining.days,
            "message": (
                "Certificate verified successfully."
                if remaining.total_seconds() > 0
                else "Certificate has expired."
            )
        }

    except ssl.SSLCertVerificationError as error:
        result["ssl"].update({
            "checked": True,
            "valid": False,
            "message": f"Certificate verification failed: {error}"
        })

    except (OSError, ssl.SSLError, ValueError) as error:
        result["ssl"].update({
            "checked": True,
            "valid": False,
            "message": f"TLS inspection failed: {error}"
        })

    return result
