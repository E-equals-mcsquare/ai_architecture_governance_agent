import os
import boto3
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional
from fastmcp import FastMCP

# -----------------------------
# Environment Configuration
# -----------------------------

AWS_PROFILE = os.environ.get("AWS_PROFILE", "default")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")

session = boto3.Session(profile_name=AWS_PROFILE, region_name=AWS_REGION)

sesv2_client = session.client("sesv2")
cloudwatch_client = session.client("cloudwatch")

HIGH_BOUNCE_THRESHOLD = 0.05    # 5%
HIGH_COMPLAINT_THRESHOLD = 0.001  # 0.1%

mcp = FastMCP(
    "aws-ses-governance-mcp",
    instructions="Provides identity verification, reputation, security hardening, and governance tools for Amazon SES (v2)."
)


# ─────────────────────────────────────────────────────────────
# 1️⃣  CORE SES DISCOVERY TOOLS
# ─────────────────────────────────────────────────────────────

@mcp.tool()
async def get_ses_account_details() -> Dict[str, Any]:
    """Returns account-level SES details: production access status, sending enabled flag, and reputation metrics."""
    account = sesv2_client.get_account()
    enforcement = account.get("EnforcementStatus", "")
    sending_enabled = account.get("SendingEnabled", False)
    reputation = account.get("ReputationOptions", {})
    production_access = account.get("ProductionAccessEnabled", False)

    return {
        "sending_enabled": sending_enabled,
        "production_access_enabled": production_access,
        "enforcement_status": enforcement,
        "reputation_metrics_enabled": reputation.get("ReputationMetricsEnabled", False),
        "last_fresh_start": str(reputation.get("LastFreshStart", "")),
        "dedicated_ip_auto_warmup_enabled": account.get("DedicatedIpAutoWarmupEnabled", False),
    }


@mcp.tool()
async def list_ses_email_identities() -> List[Dict[str, Any]]:
    """Lists all email identities (email addresses and domains) configured in SES."""
    paginator = sesv2_client.get_paginator("list_email_identities")
    identities = []
    for page in paginator.paginate():
        for identity in page.get("EmailIdentities", []):
            identities.append({
                "identity_name": identity.get("IdentityName"),
                "identity_type": identity.get("IdentityType"),
                "sending_enabled": identity.get("SendingEnabled"),
                "verification_status": identity.get("VerificationStatus"),
            })
    return identities


@mcp.tool()
async def get_ses_email_identity(identity: str) -> Dict[str, Any]:
    """Returns full details of a specific SES email identity (address or domain)."""
    response = sesv2_client.get_email_identity(EmailIdentity=identity)
    return {
        "identity": identity,
        "identity_type": response.get("IdentityType"),
        "sending_enabled": response.get("SendingEnabled"),
        "feedback_forwarding_status": response.get("FeedbackForwardingStatus"),
        "verification_status": response.get("VerificationStatus"),
        "dkim_attributes": response.get("DkimAttributes", {}),
        "mail_from_attributes": response.get("MailFromAttributes", {}),
        "policies": list(response.get("Policies", {}).keys()),
        "tags": response.get("Tags", []),
        "configuration_set_name": response.get("ConfigurationSetName"),
    }


@mcp.tool()
async def get_ses_domain_identity(domain: str) -> Dict[str, Any]:
    """Returns verification and DKIM details for a domain-type SES identity."""
    response = sesv2_client.get_email_identity(EmailIdentity=domain)
    dkim = response.get("DkimAttributes", {})
    mail_from = response.get("MailFromAttributes", {})
    return {
        "domain": domain,
        "identity_type": response.get("IdentityType"),
        "verification_status": response.get("VerificationStatus"),
        "sending_enabled": response.get("SendingEnabled"),
        "dkim_signing_enabled": dkim.get("SigningEnabled"),
        "dkim_status": dkim.get("Status"),
        "dkim_signing_attributes_origin": dkim.get("SigningAttributesOrigin"),
        "dkim_tokens": dkim.get("Tokens", []),
        "mail_from_domain": mail_from.get("MailFromDomain"),
        "mail_from_domain_status": mail_from.get("MailFromDomainStatus"),
        "behavior_on_mx_failure": mail_from.get("BehaviorOnMxFailure"),
    }


# ─────────────────────────────────────────────────────────────
# 2️⃣  IDENTITY VERIFICATION & SECURITY TOOLS
# ─────────────────────────────────────────────────────────────

@mcp.tool()
async def check_identity_verified(identity: str) -> Dict[str, Any]:
    """Checks whether a specific SES identity (email or domain) has been verified."""
    response = sesv2_client.get_email_identity(EmailIdentity=identity)
    status = response.get("VerificationStatus", "NOT_STARTED")
    return {
        "identity": identity,
        "verification_status": status,
        "is_verified": status == "SUCCESS",
        "risk": "HIGH — unverified identity cannot send email." if status != "SUCCESS" else "OK",
    }


@mcp.tool()
async def detect_unverified_domain() -> List[Dict[str, Any]]:
    """Scans all SES domain identities and returns those that are not verified."""
    paginator = sesv2_client.get_paginator("list_email_identities")
    unverified = []
    for page in paginator.paginate():
        for identity in page.get("EmailIdentities", []):
            if identity.get("IdentityType") == "DOMAIN" and identity.get("VerificationStatus") != "SUCCESS":
                unverified.append({
                    "domain": identity.get("IdentityName"),
                    "verification_status": identity.get("VerificationStatus"),
                })
    return unverified


@mcp.tool()
async def detect_unverified_email() -> List[Dict[str, Any]]:
    """Scans all SES email address identities and returns those that are not verified."""
    paginator = sesv2_client.get_paginator("list_email_identities")
    unverified = []
    for page in paginator.paginate():
        for identity in page.get("EmailIdentities", []):
            if identity.get("IdentityType") == "EMAIL_ADDRESS" and identity.get("VerificationStatus") != "SUCCESS":
                unverified.append({
                    "email": identity.get("IdentityName"),
                    "verification_status": identity.get("VerificationStatus"),
                })
    return unverified


@mcp.tool()
async def check_dkim_enabled(identity: str) -> Dict[str, Any]:
    """Checks whether DKIM signing is enabled for an SES identity."""
    response = sesv2_client.get_email_identity(EmailIdentity=identity)
    dkim = response.get("DkimAttributes", {})
    signing_enabled = dkim.get("SigningEnabled", False)
    return {
        "identity": identity,
        "dkim_signing_enabled": signing_enabled,
        "risk": "HIGH — DKIM signing disabled; emails may be flagged as spam." if not signing_enabled else "OK",
    }


@mcp.tool()
async def check_dkim_signing_status(identity: str) -> Dict[str, Any]:
    """Returns the DKIM signing status (SUCCESS, FAILED, PENDING, NOT_STARTED, TEMPORARY_FAILURE) for an SES identity."""
    response = sesv2_client.get_email_identity(EmailIdentity=identity)
    dkim = response.get("DkimAttributes", {})
    status = dkim.get("Status", "NOT_STARTED")
    return {
        "identity": identity,
        "dkim_signing_enabled": dkim.get("SigningEnabled", False),
        "dkim_status": status,
        "signing_attributes_origin": dkim.get("SigningAttributesOrigin"),
        "risk": f"HIGH — DKIM status is {status}." if status not in ("SUCCESS",) else "OK",
    }


@mcp.tool()
async def detect_dkim_misconfiguration() -> List[Dict[str, Any]]:
    """Scans all SES identities and returns those where DKIM is disabled or not in SUCCESS status."""
    paginator = sesv2_client.get_paginator("list_email_identities")
    misconfigured = []
    for page in paginator.paginate():
        for identity in page.get("EmailIdentities", []):
            name = identity.get("IdentityName")
            try:
                detail = sesv2_client.get_email_identity(EmailIdentity=name)
                dkim = detail.get("DkimAttributes", {})
                if not dkim.get("SigningEnabled") or dkim.get("Status") != "SUCCESS":
                    misconfigured.append({
                        "identity": name,
                        "dkim_signing_enabled": dkim.get("SigningEnabled"),
                        "dkim_status": dkim.get("Status"),
                    })
            except Exception:
                pass
    return misconfigured


@mcp.tool()
async def check_spf_records_present(domain: str) -> Dict[str, Any]:
    """
    Checks whether the MAIL FROM domain is configured for an SES domain identity,
    which is required for proper SPF alignment. SPF record validation requires DNS resolution.
    """
    response = sesv2_client.get_email_identity(EmailIdentity=domain)
    mail_from = response.get("MailFromAttributes", {})
    mail_from_domain = mail_from.get("MailFromDomain")
    mail_from_status = mail_from.get("MailFromDomainStatus")
    return {
        "domain": domain,
        "mail_from_domain": mail_from_domain,
        "mail_from_domain_status": mail_from_status,
        "spf_configured": mail_from_domain is not None,
        "spf_status": mail_from_status,
        "risk": "MEDIUM — no custom MAIL FROM domain; SPF alignment may fail." if not mail_from_domain else "OK",
    }


@mcp.tool()
async def detect_easy_dkim_usage(identity: str) -> Dict[str, Any]:
    """Detects whether an SES identity uses Easy DKIM (AWS-managed) for signing."""
    response = sesv2_client.get_email_identity(EmailIdentity=identity)
    dkim = response.get("DkimAttributes", {})
    origin = dkim.get("SigningAttributesOrigin", "")
    return {
        "identity": identity,
        "signing_attributes_origin": origin,
        "uses_easy_dkim": origin == "AWS_SES",
        "dkim_key_length": dkim.get("CurrentSigningKeyLength"),
    }


@mcp.tool()
async def detect_custom_dkim_key(identity: str) -> Dict[str, Any]:
    """Detects whether an SES identity uses a customer-managed (BYO DKIM) private key for signing."""
    response = sesv2_client.get_email_identity(EmailIdentity=identity)
    dkim = response.get("DkimAttributes", {})
    origin = dkim.get("SigningAttributesOrigin", "")
    return {
        "identity": identity,
        "signing_attributes_origin": origin,
        "uses_custom_dkim": origin == "EXTERNAL",
        "dkim_status": dkim.get("Status"),
    }


# ─────────────────────────────────────────────────────────────
# 3️⃣  SENDING LIMITS & QUOTA TOOLS
# ─────────────────────────────────────────────────────────────

@mcp.tool()
async def get_ses_sending_quota() -> Dict[str, Any]:
    """Returns the account's SES sending quota: max 24-hour send limit, max send rate, and emails sent in the last 24 hours."""
    account = sesv2_client.get_account()
    quota = account.get("SendQuota", {})
    return {
        "max_24h_send": quota.get("Max24HourSend"),
        "max_send_rate_per_second": quota.get("MaxSendRate"),
        "sent_last_24h": quota.get("SentLast24Hours"),
        "utilization_percent": round(
            (quota.get("SentLast24Hours", 0) / quota.get("Max24HourSend", 1)) * 100, 2
        ) if quota.get("Max24HourSend") else None,
    }


@mcp.tool()
async def detect_ses_sandbox_mode() -> Dict[str, Any]:
    """Detects whether the SES account is still in sandbox mode (production access not granted)."""
    account = sesv2_client.get_account()
    production_access = account.get("ProductionAccessEnabled", False)
    sending_enabled = account.get("SendingEnabled", False)
    return {
        "in_sandbox": not production_access,
        "production_access_enabled": production_access,
        "sending_enabled": sending_enabled,
        "risk": "HIGH — account is in SES sandbox; can only send to verified addresses." if not production_access else "OK",
    }


# ─────────────────────────────────────────────────────────────
# 4️⃣  CONFIGURATION SETS & EVENT DESTINATIONS
# ─────────────────────────────────────────────────────────────

@mcp.tool()
async def list_configuration_sets() -> List[Dict[str, Any]]:
    """Lists all SES configuration sets in the account."""
    paginator = sesv2_client.get_paginator("list_configuration_sets")
    config_sets = []
    for page in paginator.paginate():
        for name in page.get("ConfigurationSets", []):
            config_sets.append({"configuration_set_name": name})
    return config_sets


@mcp.tool()
async def get_configuration_set(configuration_set_name: str) -> Dict[str, Any]:
    """Returns full details of a specific SES configuration set including reputation, sending, tracking, and suppression options."""
    response = sesv2_client.get_configuration_set(ConfigurationSetName=configuration_set_name)
    return {
        "configuration_set_name": configuration_set_name,
        "tracking_options": response.get("TrackingOptions"),
        "delivery_options": response.get("DeliveryOptions"),
        "reputation_options": response.get("ReputationOptions"),
        "sending_options": response.get("SendingOptions"),
        "suppression_options": response.get("SuppressionOptions"),
        "vdm_options": response.get("VdmOptions"),
    }


@mcp.tool()
async def list_configuration_set_event_destinations(configuration_set_name: str) -> List[Dict[str, Any]]:
    """Lists all event destinations configured for a specific SES configuration set."""
    response = sesv2_client.get_configuration_set_event_destinations(
        ConfigurationSetName=configuration_set_name
    )
    destinations = []
    for dest in response.get("EventDestinations", []):
        destinations.append({
            "name": dest.get("Name"),
            "enabled": dest.get("Enabled"),
            "matching_event_types": dest.get("MatchingEventTypes", []),
            "kinesis_firehose": dest.get("KinesisFirehoseDestination"),
            "cloudwatch": dest.get("CloudWatchDestination"),
            "sns": dest.get("SnsDestination"),
            "pinpoint": dest.get("PinpointDestination"),
            "event_bridge": dest.get("EventBridgeDestination"),
        })
    return destinations


@mcp.tool()
async def detect_missing_event_destination(configuration_set_name: str) -> Dict[str, Any]:
    """Detects if a configuration set has no event destinations configured."""
    response = sesv2_client.get_configuration_set_event_destinations(
        ConfigurationSetName=configuration_set_name
    )
    destinations = response.get("EventDestinations", [])
    return {
        "configuration_set_name": configuration_set_name,
        "event_destination_count": len(destinations),
        "missing_event_destination": len(destinations) == 0,
        "risk": "MEDIUM — no event destinations; bounces, complaints, and delivery events are not captured." if not destinations else "OK",
    }


@mcp.tool()
async def detect_no_cloudwatch_metrics(configuration_set_name: str) -> Dict[str, Any]:
    """Detects if a configuration set has no CloudWatch event destination configured."""
    response = sesv2_client.get_configuration_set_event_destinations(
        ConfigurationSetName=configuration_set_name
    )
    has_cloudwatch = any(
        dest.get("CloudWatchDestination") and dest.get("Enabled")
        for dest in response.get("EventDestinations", [])
    )
    return {
        "configuration_set_name": configuration_set_name,
        "cloudwatch_metrics_enabled": has_cloudwatch,
        "risk": "LOW — no CloudWatch event destination; SES metrics will not appear in CloudWatch." if not has_cloudwatch else "OK",
    }


@mcp.tool()
async def detect_no_sns_notifications(configuration_set_name: str) -> Dict[str, Any]:
    """Detects if a configuration set has no SNS event destination configured for bounce and complaint notifications."""
    response = sesv2_client.get_configuration_set_event_destinations(
        ConfigurationSetName=configuration_set_name
    )
    has_sns = any(
        dest.get("SnsDestination") and dest.get("Enabled")
        for dest in response.get("EventDestinations", [])
    )
    return {
        "configuration_set_name": configuration_set_name,
        "sns_notifications_enabled": has_sns,
        "risk": "MEDIUM — no SNS event destination; bounce and complaint alerts will not fire." if not has_sns else "OK",
    }


@mcp.tool()
async def list_dedicated_ip_pools() -> List[Dict[str, Any]]:
    """Lists all dedicated IP pools configured in the SES account."""
    paginator = sesv2_client.get_paginator("list_dedicated_ip_pools")
    pools = []
    for page in paginator.paginate():
        for pool_name in page.get("DedicatedIpPools", []):
            pools.append({"pool_name": pool_name})
    return pools


@mcp.tool()
async def check_ip_pool_association(configuration_set_name: str) -> Dict[str, Any]:
    """Checks whether a configuration set is associated with a dedicated IP pool."""
    response = sesv2_client.get_configuration_set(ConfigurationSetName=configuration_set_name)
    delivery = response.get("DeliveryOptions", {})
    sending_pool = delivery.get("SendingPoolName")
    tls_policy = delivery.get("TlsPolicy")
    return {
        "configuration_set_name": configuration_set_name,
        "dedicated_ip_pool": sending_pool,
        "uses_dedicated_ip_pool": sending_pool is not None,
        "tls_policy": tls_policy,
    }


# ─────────────────────────────────────────────────────────────
# 5️⃣  REPUTATION & COMPLIANCE TOOLS
# ─────────────────────────────────────────────────────────────

@mcp.tool()
async def get_ses_reputation_options() -> Dict[str, Any]:
    """Returns the account-level reputation monitoring options for SES."""
    account = sesv2_client.get_account()
    reputation = account.get("ReputationOptions", {})
    return {
        "reputation_metrics_enabled": reputation.get("ReputationMetricsEnabled", False),
        "last_fresh_start": str(reputation.get("LastFreshStart", "")),
        "risk": "LOW — reputation metrics disabled; cannot monitor bounce/complaint trends." if not reputation.get("ReputationMetricsEnabled") else "OK",
    }


@mcp.tool()
async def get_ses_suppression_attributes() -> Dict[str, Any]:
    """Returns the account-level suppression list attributes (bounce and complaint suppression settings)."""
    account = sesv2_client.get_account()
    suppression = account.get("SuppressionAttributes", {})
    return {
        "suppressed_reasons": suppression.get("SuppressedReasons", []),
        "bounces_suppressed": "BOUNCE" in suppression.get("SuppressedReasons", []),
        "complaints_suppressed": "COMPLAINT" in suppression.get("SuppressedReasons", []),
    }


@mcp.tool()
async def get_ses_suppressed_destinations(
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Returns suppressed email addresses from the SES account-level suppression list."""
    kwargs = {}
    if start_date:
        kwargs["StartDate"] = datetime.fromisoformat(start_date)
    if end_date:
        kwargs["EndDate"] = datetime.fromisoformat(end_date)

    paginator = sesv2_client.get_paginator("list_suppressed_destinations")
    suppressed = []
    for page in paginator.paginate(**kwargs):
        for dest in page.get("SuppressedDestinationSummaries", []):
            suppressed.append({
                "email_address": dest.get("EmailAddress"),
                "reason": dest.get("Reason"),
                "last_update_time": str(dest.get("LastUpdateTime", "")),
            })
    return suppressed


@mcp.tool()
async def get_ses_bounce_rate(hours: int = 24) -> Dict[str, Any]:
    """Returns the SES bounce rate from CloudWatch Reputation metrics over the specified time window."""
    now = datetime.now(timezone.utc)
    result = cloudwatch_client.get_metric_statistics(
        Namespace="AWS/SES",
        MetricName="Reputation.BounceRate",
        StartTime=now - timedelta(hours=hours),
        EndTime=now,
        Period=hours * 3600,
        Statistics=["Average"],
    )
    datapoints = result.get("Datapoints", [])
    rate = datapoints[-1].get("Average") if datapoints else None
    return {
        "period_hours": hours,
        "bounce_rate": rate,
        "threshold": HIGH_BOUNCE_THRESHOLD,
        "exceeds_threshold": rate is not None and rate > HIGH_BOUNCE_THRESHOLD,
    }


@mcp.tool()
async def get_ses_complaint_rate(hours: int = 24) -> Dict[str, Any]:
    """Returns the SES complaint rate from CloudWatch Reputation metrics over the specified time window."""
    now = datetime.now(timezone.utc)
    result = cloudwatch_client.get_metric_statistics(
        Namespace="AWS/SES",
        MetricName="Reputation.ComplaintRate",
        StartTime=now - timedelta(hours=hours),
        EndTime=now,
        Period=hours * 3600,
        Statistics=["Average"],
    )
    datapoints = result.get("Datapoints", [])
    rate = datapoints[-1].get("Average") if datapoints else None
    return {
        "period_hours": hours,
        "complaint_rate": rate,
        "threshold": HIGH_COMPLAINT_THRESHOLD,
        "exceeds_threshold": rate is not None and rate > HIGH_COMPLAINT_THRESHOLD,
    }


@mcp.tool()
async def detect_high_bounce_rate(hours: int = 24) -> Dict[str, Any]:
    """Detects if the SES bounce rate exceeds the AWS-recommended threshold of 5%."""
    now = datetime.now(timezone.utc)
    result = cloudwatch_client.get_metric_statistics(
        Namespace="AWS/SES",
        MetricName="Reputation.BounceRate",
        StartTime=now - timedelta(hours=hours),
        EndTime=now,
        Period=hours * 3600,
        Statistics=["Average"],
    )
    datapoints = result.get("Datapoints", [])
    rate = datapoints[-1].get("Average") if datapoints else None
    high = rate is not None and rate > HIGH_BOUNCE_THRESHOLD
    return {
        "period_hours": hours,
        "bounce_rate": rate,
        "threshold": HIGH_BOUNCE_THRESHOLD,
        "high_bounce_rate": high,
        "risk": f"HIGH — bounce rate {round((rate or 0) * 100, 2)}% exceeds {HIGH_BOUNCE_THRESHOLD * 100}% threshold. AWS may pause sending." if high else "OK",
    }


# ─────────────────────────────────────────────────────────────
# 6️⃣  EVENTING & MONITORING TOOLS
# ─────────────────────────────────────────────────────────────

@mcp.tool()
async def check_feedback_forwarding_enabled(identity: str) -> Dict[str, Any]:
    """Checks whether feedback forwarding (bounce and complaint notifications to the From address) is enabled for an SES identity."""
    response = sesv2_client.get_email_identity(EmailIdentity=identity)
    forwarding_enabled = response.get("FeedbackForwardingStatus", False)
    return {
        "identity": identity,
        "feedback_forwarding_enabled": forwarding_enabled,
        "recommendation": "Consider disabling feedback forwarding and using SNS destinations instead for scalable bounce/complaint handling." if forwarding_enabled else "OK",
    }


@mcp.tool()
async def check_sns_feedback_topic(identity: str) -> Dict[str, Any]:
    """Checks whether SNS topics are configured for bounce, complaint, and delivery notifications on an SES identity."""
    # SES v2 — SNS notifications are handled via configuration sets and event destinations
    response = sesv2_client.get_email_identity(EmailIdentity=identity)
    config_set = response.get("ConfigurationSetName")
    if not config_set:
        return {
            "identity": identity,
            "configuration_set": None,
            "sns_configured": False,
            "risk": "MEDIUM — no configuration set associated; SNS notifications not configured.",
        }

    destinations = sesv2_client.get_configuration_set_event_destinations(
        ConfigurationSetName=config_set
    ).get("EventDestinations", [])

    sns_destinations = [
        {
            "name": d.get("Name"),
            "enabled": d.get("Enabled"),
            "topic_arn": d.get("SnsDestination", {}).get("TopicArn"),
            "event_types": d.get("MatchingEventTypes", []),
        }
        for d in destinations
        if d.get("SnsDestination")
    ]

    return {
        "identity": identity,
        "configuration_set": config_set,
        "sns_configured": len(sns_destinations) > 0,
        "sns_destinations": sns_destinations,
    }


@mcp.tool()
async def detect_missing_feedback_topic(identity: str) -> Dict[str, Any]:
    """Detects if an SES identity has no SNS feedback topic configured for bounce and complaint handling."""
    response = sesv2_client.get_email_identity(EmailIdentity=identity)
    config_set = response.get("ConfigurationSetName")

    if not config_set:
        return {
            "identity": identity,
            "missing_feedback_topic": True,
            "risk": "MEDIUM — no configuration set; bounce and complaint SNS notifications are not set up.",
        }

    destinations = sesv2_client.get_configuration_set_event_destinations(
        ConfigurationSetName=config_set
    ).get("EventDestinations", [])

    has_sns = any(d.get("SnsDestination") and d.get("Enabled") for d in destinations)
    return {
        "identity": identity,
        "configuration_set": config_set,
        "missing_feedback_topic": not has_sns,
        "risk": "MEDIUM — no active SNS event destination; bounce/complaint feedback not forwarded." if not has_sns else "OK",
    }


# ─────────────────────────────────────────────────────────────
# 7️⃣  SECURITY HARDENING TOOLS
# ─────────────────────────────────────────────────────────────

@mcp.tool()
async def detect_open_sending_identity() -> List[Dict[str, Any]]:
    """Returns all SES identities that have sending enabled and are verified but lack a configuration set."""
    paginator = sesv2_client.get_paginator("list_email_identities")
    open_identities = []
    for page in paginator.paginate():
        for identity in page.get("EmailIdentities", []):
            if identity.get("SendingEnabled") and identity.get("VerificationStatus") == "SUCCESS":
                name = identity.get("IdentityName")
                try:
                    detail = sesv2_client.get_email_identity(EmailIdentity=name)
                    if not detail.get("ConfigurationSetName"):
                        open_identities.append({
                            "identity": name,
                            "identity_type": identity.get("IdentityType"),
                            "risk": "MEDIUM — sending identity has no configuration set; events and policies are unenforced.",
                        })
                except Exception:
                    pass
    return open_identities


@mcp.tool()
async def detect_missing_dkim() -> List[Dict[str, Any]]:
    """Scans all SES identities and returns those where DKIM signing is completely absent or disabled."""
    paginator = sesv2_client.get_paginator("list_email_identities")
    missing = []
    for page in paginator.paginate():
        for identity in page.get("EmailIdentities", []):
            name = identity.get("IdentityName")
            try:
                detail = sesv2_client.get_email_identity(EmailIdentity=name)
                dkim = detail.get("DkimAttributes", {})
                if not dkim or not dkim.get("SigningEnabled"):
                    missing.append({
                        "identity": name,
                        "identity_type": identity.get("IdentityType"),
                        "dkim_signing_enabled": dkim.get("SigningEnabled", False),
                        "dkim_status": dkim.get("Status"),
                        "risk": "HIGH — DKIM not enabled; emails are at higher risk of being marked as spam.",
                    })
            except Exception:
                pass
    return missing


@mcp.tool()
async def detect_no_tls_enforcement(configuration_set_name: str) -> Dict[str, Any]:
    """Detects if a configuration set does not enforce TLS for outbound email delivery."""
    response = sesv2_client.get_configuration_set(ConfigurationSetName=configuration_set_name)
    delivery = response.get("DeliveryOptions", {})
    tls_policy = delivery.get("TlsPolicy", "OPTIONAL")
    return {
        "configuration_set_name": configuration_set_name,
        "tls_policy": tls_policy,
        "tls_enforced": tls_policy == "REQUIRE",
        "risk": "HIGH — TLS policy is OPTIONAL; email may be delivered over unencrypted connections." if tls_policy != "REQUIRE" else "OK",
    }


@mcp.tool()
async def detect_weak_mail_from_domain_config(identity: str) -> Dict[str, Any]:
    """Detects weak MAIL FROM domain configuration that allows silent fallback on MX lookup failure."""
    response = sesv2_client.get_email_identity(EmailIdentity=identity)
    mail_from = response.get("MailFromAttributes", {})
    mail_from_domain = mail_from.get("MailFromDomain")
    behavior = mail_from.get("BehaviorOnMxFailure", "USE_DEFAULT_VALUE")
    status = mail_from.get("MailFromDomainStatus")

    issues = []
    if not mail_from_domain:
        issues.append("No custom MAIL FROM domain configured.")
    if behavior == "USE_DEFAULT_VALUE":
        issues.append("BehaviorOnMxFailure is USE_DEFAULT_VALUE; SES will silently fall back if MX lookup fails.")
    if status and status != "SUCCESS":
        issues.append(f"MAIL FROM domain status is {status}.")

    return {
        "identity": identity,
        "mail_from_domain": mail_from_domain,
        "mail_from_domain_status": status,
        "behavior_on_mx_failure": behavior,
        "issues": issues,
        "risk": "MEDIUM" if issues else "OK",
    }


# ─────────────────────────────────────────────────────────────
# RUN SERVER
# ─────────────────────────────────────────────────────────────

def main():
    mcp.run()


if __name__ == "__main__":
    main()
