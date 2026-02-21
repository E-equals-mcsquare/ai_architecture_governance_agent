import os
import re
import json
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

lambda_client = session.client("lambda")
iam_client = session.client("iam")
cloudwatch_client = session.client("cloudwatch")
logs_client = session.client("logs")
ec2_client = session.client("ec2")
apigateway_client = session.client("apigateway")
sqs_client = session.client("sqs")

mcp = FastMCP(
    "aws-lambda-governance-mcp",
    instructions="Provides deep inspection, security analysis, and governance tools for AWS Lambda functions."
)

# ─────────────────────────────────────────────────────────────
# 1️⃣  CORE FUNCTION INSPECTION
# ─────────────────────────────────────────────────────────────

@mcp.tool()
async def list_lambda_functions(name_prefix: Optional[str] = None) -> List[Dict[str, Any]]:
    """Lists all Lambda functions in the account, optionally filtered by name prefix."""
    paginator = lambda_client.get_paginator("list_functions")
    functions = []
    for page in paginator.paginate():
        for fn in page.get("Functions", []):
            if name_prefix and not fn["FunctionName"].startswith(name_prefix):
                continue
            functions.append({
                "function_name": fn["FunctionName"],
                "runtime": fn.get("Runtime"),
                "memory_mb": fn.get("MemorySize"),
                "timeout_s": fn.get("Timeout"),
                "last_modified": fn.get("LastModified"),
                "role": fn.get("Role"),
            })
    return functions


@mcp.tool()
async def get_lambda_function(function_name: str) -> Dict[str, Any]:
    """Returns full details of a Lambda function including code location and configuration."""
    response = lambda_client.get_function(FunctionName=function_name)
    config = response.get("Configuration", {})
    code = response.get("Code", {})
    return {
        "function_name": config.get("FunctionName"),
        "arn": config.get("FunctionArn"),
        "runtime": config.get("Runtime"),
        "handler": config.get("Handler"),
        "memory_mb": config.get("MemorySize"),
        "timeout_s": config.get("Timeout"),
        "last_modified": config.get("LastModified"),
        "role": config.get("Role"),
        "description": config.get("Description"),
        "code_size_bytes": config.get("CodeSize"),
        "code_location": code.get("Location"),
        "state": config.get("State"),
        "state_reason": config.get("StateReason"),
    }


@mcp.tool()
async def get_lambda_configuration(function_name: str) -> Dict[str, Any]:
    """Returns the full function configuration without code details."""
    return lambda_client.get_function_configuration(FunctionName=function_name)


@mcp.tool()
async def get_lambda_code_location(function_name: str) -> Dict[str, str]:
    """Returns the pre-signed S3 URL to download the Lambda deployment package."""
    response = lambda_client.get_function(FunctionName=function_name)
    code = response.get("Code", {})
    return {
        "function_name": function_name,
        "repository_type": code.get("RepositoryType"),
        "location": code.get("Location"),
    }


@mcp.tool()
async def list_lambda_versions(function_name: str) -> List[Dict[str, Any]]:
    """Lists all published versions of a Lambda function."""
    paginator = lambda_client.get_paginator("list_versions_by_function")
    versions = []
    for page in paginator.paginate(FunctionName=function_name):
        for v in page.get("Versions", []):
            versions.append({
                "version": v.get("Version"),
                "description": v.get("Description"),
                "runtime": v.get("Runtime"),
                "last_modified": v.get("LastModified"),
                "code_size_bytes": v.get("CodeSize"),
            })
    return versions


@mcp.tool()
async def list_lambda_aliases(function_name: str) -> List[Dict[str, Any]]:
    """Lists all aliases for a Lambda function."""
    paginator = lambda_client.get_paginator("list_aliases")
    aliases = []
    for page in paginator.paginate(FunctionName=function_name):
        for a in page.get("Aliases", []):
            aliases.append({
                "name": a.get("Name"),
                "function_version": a.get("FunctionVersion"),
                "description": a.get("Description"),
                "routing_config": a.get("RoutingConfig"),
            })
    return aliases


@mcp.tool()
async def get_lambda_alias(function_name: str, alias_name: str) -> Dict[str, Any]:
    """Returns details of a specific Lambda alias including routing configuration."""
    return lambda_client.get_alias(FunctionName=function_name, Name=alias_name)


@mcp.tool()
async def get_lambda_version_details(function_name: str, version: str) -> Dict[str, Any]:
    """Returns configuration details of a specific published Lambda version."""
    return lambda_client.get_function_configuration(
        FunctionName=function_name, Qualifier=version
    )


@mcp.tool()
async def invoke_lambda(function_name: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    """Synchronously invokes a Lambda function and returns the response payload."""
    response = lambda_client.invoke(
        FunctionName=function_name,
        InvocationType="RequestResponse",
        Payload=json.dumps(payload),
    )
    raw = response["Payload"].read()
    try:
        result = json.loads(raw)
    except Exception:
        result = raw.decode("utf-8", errors="replace")
    return {
        "status_code": response.get("StatusCode"),
        "function_error": response.get("FunctionError"),
        "payload": result,
    }


@mcp.tool()
async def invoke_lambda_async(function_name: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    """Asynchronously invokes a Lambda function (Event invocation type). Returns status only."""
    response = lambda_client.invoke(
        FunctionName=function_name,
        InvocationType="Event",
        Payload=json.dumps(payload),
    )
    return {
        "status_code": response.get("StatusCode"),
        "request_id": response["ResponseMetadata"].get("RequestId"),
    }


# ─────────────────────────────────────────────────────────────
# 2️⃣  EVENT SOURCE & TRIGGER TOOLS
# ─────────────────────────────────────────────────────────────

@mcp.tool()
async def list_lambda_event_source_mappings(function_name: str) -> List[Dict[str, Any]]:
    """Lists all event source mappings (SQS, DynamoDB Streams, Kinesis, etc.) for a function."""
    paginator = lambda_client.get_paginator("list_event_source_mappings")
    mappings = []
    for page in paginator.paginate(FunctionName=function_name):
        for m in page.get("EventSourceMappings", []):
            mappings.append({
                "uuid": m.get("UUID"),
                "event_source_arn": m.get("EventSourceArn"),
                "state": m.get("State"),
                "batch_size": m.get("BatchSize"),
                "starting_position": m.get("StartingPosition"),
                "bisect_on_error": m.get("BisectBatchOnFunctionError"),
                "max_retry_attempts": m.get("MaximumRetryAttempts"),
                "destination_config": m.get("DestinationConfig"),
            })
    return mappings


@mcp.tool()
async def get_event_source_mapping(uuid: str) -> Dict[str, Any]:
    """Returns full details of a specific event source mapping by UUID."""
    return lambda_client.get_event_source_mapping(UUID=uuid)


@mcp.tool()
async def detect_lambda_trigger_types(function_name: str) -> Dict[str, Any]:
    """Identifies all trigger types attached to a Lambda function (SQS, DynamoDB, Kinesis, S3, SNS, etc.)."""
    mappings = lambda_client.list_event_source_mappings(FunctionName=function_name)
    trigger_map: Dict[str, List[str]] = {}

    for m in mappings.get("EventSourceMappings", []):
        arn = m.get("EventSourceArn", "")
        if ":sqs:" in arn:
            trigger_map.setdefault("SQS", []).append(arn)
        elif ":dynamodb:" in arn:
            trigger_map.setdefault("DynamoDB Streams", []).append(arn)
        elif ":kinesis:" in arn:
            trigger_map.setdefault("Kinesis", []).append(arn)
        elif ":msk:" in arn or "kafka" in arn.lower():
            trigger_map.setdefault("MSK / Kafka", []).append(arn)
        else:
            trigger_map.setdefault("Other", []).append(arn)

    # Check resource-based policy for S3, SNS, API GW triggers
    policy_triggers = []
    try:
        policy_resp = lambda_client.get_policy(FunctionName=function_name)
        policy = json.loads(policy_resp["Policy"])
        for stmt in policy.get("Statement", []):
            principal = str(stmt.get("Principal", ""))
            if "s3.amazonaws.com" in principal:
                policy_triggers.append("S3")
            elif "sns.amazonaws.com" in principal:
                policy_triggers.append("SNS")
            elif "apigateway.amazonaws.com" in principal:
                policy_triggers.append("API Gateway")
            elif "events.amazonaws.com" in principal:
                policy_triggers.append("EventBridge")
    except lambda_client.exceptions.ResourceNotFoundException:
        pass

    return {
        "function_name": function_name,
        "event_source_triggers": trigger_map,
        "resource_policy_triggers": list(set(policy_triggers)),
    }


@mcp.tool()
async def check_lambda_api_gateway_integration(function_name: str) -> Dict[str, Any]:
    """Checks if a Lambda function is integrated with API Gateway by inspecting its resource-based policy."""
    integrations = []
    try:
        policy_resp = lambda_client.get_policy(FunctionName=function_name)
        policy = json.loads(policy_resp["Policy"])
        for stmt in policy.get("Statement", []):
            principal = stmt.get("Principal", {})
            service = principal if isinstance(principal, str) else principal.get("Service", "")
            if "apigateway.amazonaws.com" in str(service):
                integrations.append({
                    "statement_id": stmt.get("Sid"),
                    "source_arn": stmt.get("Condition", {})
                        .get("ArnLike", {})
                        .get("AWS:SourceArn"),
                    "action": stmt.get("Action"),
                })
    except lambda_client.exceptions.ResourceNotFoundException:
        pass

    return {
        "function_name": function_name,
        "api_gateway_integrated": len(integrations) > 0,
        "integrations": integrations,
    }


# ─────────────────────────────────────────────────────────────
# 3️⃣  IAM & SECURITY TOOLS
# ─────────────────────────────────────────────────────────────

@mcp.tool()
async def get_lambda_execution_role(function_name: str) -> Dict[str, Any]:
    """Returns the IAM execution role ARN and its attached policies for a Lambda function."""
    config = lambda_client.get_function_configuration(FunctionName=function_name)
    role_arn = config.get("Role", "")
    role_name = role_arn.split("/")[-1] if role_arn else ""

    attached = iam_client.list_attached_role_policies(RoleName=role_name).get("AttachedPolicies", [])
    inline = iam_client.list_role_policies(RoleName=role_name).get("PolicyNames", [])

    return {
        "function_name": function_name,
        "role_arn": role_arn,
        "role_name": role_name,
        "attached_policies": [p["PolicyName"] for p in attached],
        "inline_policies": inline,
    }


@mcp.tool()
async def analyze_lambda_role_risk(function_name: str) -> Dict[str, Any]:
    """Analyzes the Lambda execution role for governance risks such as overly broad permissions."""
    config = lambda_client.get_function_configuration(FunctionName=function_name)
    role_arn = config.get("Role", "")
    role_name = role_arn.split("/")[-1] if role_arn else ""

    attached = iam_client.list_attached_role_policies(RoleName=role_name).get("AttachedPolicies", [])
    inline_names = iam_client.list_role_policies(RoleName=role_name).get("PolicyNames", [])

    risk_flags = []

    for p in attached:
        if "AdministratorAccess" in p["PolicyName"]:
            risk_flags.append("ADMINISTRATOR_ACCESS_ATTACHED")
        if "PowerUser" in p["PolicyName"]:
            risk_flags.append("POWER_USER_ACCESS_ATTACHED")

    if inline_names:
        risk_flags.append(f"HAS_INLINE_POLICIES ({len(inline_names)})")

    # Check inline policies for wildcard actions
    for name in inline_names:
        doc = iam_client.get_role_policy(RoleName=role_name, PolicyName=name)
        for stmt in doc.get("PolicyDocument", {}).get("Statement", []):
            action = stmt.get("Action", [])
            resource = stmt.get("Resource", [])
            if action == "*" or action == ["*"]:
                risk_flags.append(f"WILDCARD_ACTION in inline policy '{name}'")
            if resource == "*" or resource == ["*"]:
                risk_flags.append(f"WILDCARD_RESOURCE in inline policy '{name}'")

    return {
        "function_name": function_name,
        "role_name": role_name,
        "risk_flags": risk_flags,
        "risk_level": "HIGH" if risk_flags else "LOW",
    }


@mcp.tool()
async def get_lambda_resource_policy(function_name: str) -> Dict[str, Any]:
    """Returns the resource-based policy (permissions policy) attached to a Lambda function."""
    try:
        response = lambda_client.get_policy(FunctionName=function_name)
        return {
            "function_name": function_name,
            "policy": json.loads(response["Policy"]),
            "revision_id": response.get("RevisionId"),
        }
    except lambda_client.exceptions.ResourceNotFoundException:
        return {"function_name": function_name, "policy": None, "message": "No resource policy attached."}


@mcp.tool()
async def detect_public_lambda_access(function_name: str) -> Dict[str, Any]:
    """Detects if the Lambda function's resource policy allows public access (Principal: '*')."""
    try:
        response = lambda_client.get_policy(FunctionName=function_name)
        policy = json.loads(response["Policy"])
        public_statements = [
            stmt for stmt in policy.get("Statement", [])
            if stmt.get("Principal") == "*"
            or stmt.get("Principal", {}).get("AWS") == "*"
        ]
        return {
            "function_name": function_name,
            "is_public": len(public_statements) > 0,
            "public_statements": public_statements,
        }
    except lambda_client.exceptions.ResourceNotFoundException:
        return {"function_name": function_name, "is_public": False, "message": "No resource policy."}


@mcp.tool()
async def list_lambda_permissions(function_name: str) -> List[Dict[str, Any]]:
    """Lists all permission statements in the Lambda resource-based policy."""
    try:
        response = lambda_client.get_policy(FunctionName=function_name)
        policy = json.loads(response["Policy"])
        return policy.get("Statement", [])
    except lambda_client.exceptions.ResourceNotFoundException:
        return []


@mcp.tool()
async def detect_cross_account_invocation(function_name: str) -> Dict[str, Any]:
    """Detects cross-account principals in the Lambda resource-based policy."""
    account_id = boto3.client("sts").get_caller_identity()["Account"]
    cross_account = []
    try:
        response = lambda_client.get_policy(FunctionName=function_name)
        policy = json.loads(response["Policy"])
        for stmt in policy.get("Statement", []):
            principal = stmt.get("Principal", {})
            arns = []
            if isinstance(principal, str):
                arns = [principal]
            elif isinstance(principal, dict):
                arns = principal.get("AWS", [])
                if isinstance(arns, str):
                    arns = [arns]
            for arn in arns:
                if arn != "*" and account_id not in arn:
                    cross_account.append({"arn": arn, "statement_id": stmt.get("Sid")})
    except lambda_client.exceptions.ResourceNotFoundException:
        pass

    return {
        "function_name": function_name,
        "has_cross_account_access": len(cross_account) > 0,
        "cross_account_principals": cross_account,
    }


# ─────────────────────────────────────────────────────────────
# 4️⃣  CONCURRENCY & SCALING TOOLS
# ─────────────────────────────────────────────────────────────

@mcp.tool()
async def get_lambda_reserved_concurrency(function_name: str) -> Dict[str, Any]:
    """Returns the reserved concurrency setting for a Lambda function."""
    try:
        response = lambda_client.get_function_concurrency(FunctionName=function_name)
        reserved = response.get("ReservedConcurrentExecutions")
    except Exception:
        reserved = None
    return {
        "function_name": function_name,
        "reserved_concurrency": reserved,
        "is_throttled_to_zero": reserved == 0,
    }


@mcp.tool()
async def list_provisioned_concurrency_configs(function_name: str) -> List[Dict[str, Any]]:
    """Lists all provisioned concurrency configurations for a Lambda function."""
    paginator = lambda_client.get_paginator("list_provisioned_concurrency_configs")
    configs = []
    for page in paginator.paginate(FunctionName=function_name):
        for c in page.get("ProvisionedConcurrencyConfigs", []):
            configs.append({
                "qualifier": c.get("FunctionArn", "").split(":")[-1],
                "requested": c.get("RequestedProvisionedConcurrentExecutions"),
                "allocated": c.get("AllocatedProvisionedConcurrentExecutions"),
                "available": c.get("AvailableProvisionedConcurrentExecutions"),
                "status": c.get("Status"),
            })
    return configs


@mcp.tool()
async def get_provisioned_concurrency_config(function_name: str, qualifier: str) -> Dict[str, Any]:
    """Returns the provisioned concurrency configuration for a specific alias or version."""
    return lambda_client.get_provisioned_concurrency_config(
        FunctionName=function_name, Qualifier=qualifier
    )


@mcp.tool()
async def detect_no_concurrency_limit(function_name: str) -> Dict[str, Any]:
    """Detects if a Lambda function has no reserved concurrency limit set (unbounded scaling risk)."""
    try:
        response = lambda_client.get_function_concurrency(FunctionName=function_name)
        reserved = response.get("ReservedConcurrentExecutions")
    except Exception:
        reserved = None
    return {
        "function_name": function_name,
        "no_concurrency_limit": reserved is None,
        "risk": "HIGH — function can consume entire account concurrency pool." if reserved is None else "OK",
    }


@mcp.tool()
async def detect_throttle_risk(function_name: str) -> Dict[str, Any]:
    """Evaluates throttle risk by checking reserved concurrency vs recent throttle metrics."""
    try:
        reserved = lambda_client.get_function_concurrency(
            FunctionName=function_name
        ).get("ReservedConcurrentExecutions")
    except Exception:
        reserved = None

    now = datetime.now(timezone.utc)
    throttles = cloudwatch_client.get_metric_statistics(
        Namespace="AWS/Lambda",
        MetricName="Throttles",
        Dimensions=[{"Name": "FunctionName", "Value": function_name}],
        StartTime=now - timedelta(hours=24),
        EndTime=now,
        Period=86400,
        Statistics=["Sum"],
    )
    total_throttles = sum(d["Sum"] for d in throttles.get("Datapoints", []))

    return {
        "function_name": function_name,
        "reserved_concurrency": reserved,
        "throttles_last_24h": total_throttles,
        "throttle_risk": "HIGH" if total_throttles > 0 else "LOW",
    }


# ─────────────────────────────────────────────────────────────
# 5️⃣  DLQ & ERROR HANDLING TOOLS
# ─────────────────────────────────────────────────────────────

@mcp.tool()
async def get_lambda_dlq_config(function_name: str) -> Dict[str, Any]:
    """Returns the Dead Letter Queue (DLQ) configuration for a Lambda function."""
    config = lambda_client.get_function_configuration(FunctionName=function_name)
    dlq = config.get("DeadLetterConfig", {})
    return {
        "function_name": function_name,
        "dlq_configured": bool(dlq.get("TargetArn")),
        "target_arn": dlq.get("TargetArn"),
    }


@mcp.tool()
async def detect_missing_dlq(function_name: str) -> Dict[str, Any]:
    """Detects if a Lambda function is missing a Dead Letter Queue configuration."""
    config = lambda_client.get_function_configuration(FunctionName=function_name)
    dlq = config.get("DeadLetterConfig", {})
    missing = not bool(dlq.get("TargetArn"))
    return {
        "function_name": function_name,
        "missing_dlq": missing,
        "risk": "MEDIUM — failed async invocations will be silently dropped." if missing else "OK",
    }


@mcp.tool()
async def validate_dlq_target(function_name: str) -> Dict[str, Any]:
    """Validates that the DLQ target ARN is a reachable SQS queue or SNS topic."""
    config = lambda_client.get_function_configuration(FunctionName=function_name)
    target_arn = config.get("DeadLetterConfig", {}).get("TargetArn")
    if not target_arn:
        return {"function_name": function_name, "valid": False, "reason": "No DLQ configured."}

    if ":sqs:" in target_arn:
        target_type = "SQS"
    elif ":sns:" in target_arn:
        target_type = "SNS"
    else:
        target_type = "Unknown"

    return {
        "function_name": function_name,
        "target_arn": target_arn,
        "target_type": target_type,
        "valid": target_type in ("SQS", "SNS"),
    }


@mcp.tool()
async def get_async_invocation_config(function_name: str) -> Dict[str, Any]:
    """Returns the asynchronous invocation configuration including retry attempts and failure destinations."""
    try:
        response = lambda_client.get_function_event_invoke_config(FunctionName=function_name)
        return {
            "function_name": function_name,
            "maximum_retry_attempts": response.get("MaximumRetryAttempts"),
            "maximum_event_age_seconds": response.get("MaximumEventAgeInSeconds"),
            "on_success_destination": response.get("DestinationConfig", {})
                .get("OnSuccess", {}).get("Destination"),
            "on_failure_destination": response.get("DestinationConfig", {})
                .get("OnFailure", {}).get("Destination"),
        }
    except lambda_client.exceptions.ResourceNotFoundException:
        return {"function_name": function_name, "config": None, "message": "No async invocation config set."}


@mcp.tool()
async def detect_excessive_retries(function_name: str) -> Dict[str, Any]:
    """Detects if the async invocation retry setting is at the maximum (2), which may cause long delays."""
    try:
        response = lambda_client.get_function_event_invoke_config(FunctionName=function_name)
        retries = response.get("MaximumRetryAttempts", 2)
    except lambda_client.exceptions.ResourceNotFoundException:
        retries = 2  # AWS default

    return {
        "function_name": function_name,
        "maximum_retry_attempts": retries,
        "excessive": retries == 2,
        "recommendation": "Consider reducing retries or adding a failure destination to avoid silent data loss." if retries == 2 else "OK",
    }


@mcp.tool()
async def detect_no_failure_destination(function_name: str) -> Dict[str, Any]:
    """Detects if a Lambda function has no OnFailure destination configured for async invocations."""
    try:
        response = lambda_client.get_function_event_invoke_config(FunctionName=function_name)
        failure_dest = response.get("DestinationConfig", {}).get("OnFailure", {}).get("Destination")
    except lambda_client.exceptions.ResourceNotFoundException:
        failure_dest = None

    return {
        "function_name": function_name,
        "failure_destination_missing": failure_dest is None,
        "risk": "MEDIUM — async failures will not be captured." if failure_dest is None else "OK",
    }


# ─────────────────────────────────────────────────────────────
# 6️⃣  ENVIRONMENT & RUNTIME TOOLS
# ─────────────────────────────────────────────────────────────

DEPRECATED_RUNTIMES = {
    "nodejs6.10", "nodejs8.10", "nodejs10.x", "nodejs12.x", "nodejs14.x",
    "python2.7", "python3.6", "python3.7",
    "ruby2.5", "ruby2.7",
    "java8",
    "dotnetcore1.0", "dotnetcore2.0", "dotnetcore2.1", "dotnet5.0",
}

CREDENTIAL_PATTERNS = [
    r"(?i)(password|passwd|secret|api_key|apikey|access_key|token|credential)",
    r"AKIA[0-9A-Z]{16}",       # AWS Access Key ID pattern
]


@mcp.tool()
async def get_lambda_environment_variables(function_name: str) -> Dict[str, Any]:
    """Returns environment variable keys for a Lambda function (values redacted for security)."""
    config = lambda_client.get_function_configuration(FunctionName=function_name)
    env_vars = config.get("Environment", {}).get("Variables", {})
    return {
        "function_name": function_name,
        "variable_count": len(env_vars),
        "keys": list(env_vars.keys()),
    }


@mcp.tool()
async def detect_secrets_in_env(function_name: str) -> Dict[str, Any]:
    """Scans environment variable keys and values for patterns suggesting embedded secrets."""
    config = lambda_client.get_function_configuration(FunctionName=function_name)
    env_vars = config.get("Environment", {}).get("Variables", {})
    flagged = []

    for key, value in env_vars.items():
        for pattern in CREDENTIAL_PATTERNS:
            if re.search(pattern, key) or re.search(pattern, value):
                flagged.append({"key": key, "reason": pattern})
                break

    return {
        "function_name": function_name,
        "flagged_variables": flagged,
        "risk": "HIGH — potential secrets in plaintext environment variables." if flagged else "OK",
    }


@mcp.tool()
async def detect_plaintext_credentials(function_name: str) -> Dict[str, Any]:
    """Detects AWS Access Key IDs or other credential patterns directly in environment variable values."""
    config = lambda_client.get_function_configuration(FunctionName=function_name)
    env_vars = config.get("Environment", {}).get("Variables", {})
    findings = []

    for key, value in env_vars.items():
        if re.search(r"AKIA[0-9A-Z]{16}", value):
            findings.append({"key": key, "type": "AWS Access Key ID detected"})
        elif re.search(r"(?i)(password|secret)\s*=\s*\S+", value):
            findings.append({"key": key, "type": "Possible plaintext password"})

    return {
        "function_name": function_name,
        "plaintext_credentials_found": len(findings) > 0,
        "findings": findings,
        "recommendation": "Use AWS Secrets Manager or SSM Parameter Store instead." if findings else "OK",
    }


@mcp.tool()
async def get_lambda_runtime_info(function_name: str) -> Dict[str, Any]:
    """Returns the runtime, handler, architecture, and package type of a Lambda function."""
    config = lambda_client.get_function_configuration(FunctionName=function_name)
    return {
        "function_name": function_name,
        "runtime": config.get("Runtime"),
        "handler": config.get("Handler"),
        "architectures": config.get("Architectures", ["x86_64"]),
        "package_type": config.get("PackageType"),
    }


@mcp.tool()
async def detect_deprecated_runtime(function_name: str) -> Dict[str, Any]:
    """Detects if a Lambda function is using a deprecated or end-of-life runtime."""
    config = lambda_client.get_function_configuration(FunctionName=function_name)
    runtime = config.get("Runtime", "")
    deprecated = runtime in DEPRECATED_RUNTIMES
    return {
        "function_name": function_name,
        "runtime": runtime,
        "is_deprecated": deprecated,
        "risk": f"HIGH — runtime '{runtime}' is deprecated and no longer receives security patches." if deprecated else "OK",
    }


@mcp.tool()
async def detect_arm_vs_x86(function_name: str) -> Dict[str, Any]:
    """Returns the processor architecture of the Lambda function (arm64 or x86_64)."""
    config = lambda_client.get_function_configuration(FunctionName=function_name)
    architectures = config.get("Architectures", ["x86_64"])
    return {
        "function_name": function_name,
        "architectures": architectures,
        "is_arm64": "arm64" in architectures,
    }


@mcp.tool()
async def check_architecture_cost_optimization(function_name: str) -> Dict[str, Any]:
    """Checks if the Lambda function could benefit from switching to arm64 (Graviton2) for cost savings."""
    config = lambda_client.get_function_configuration(FunctionName=function_name)
    architectures = config.get("Architectures", ["x86_64"])
    runtime = config.get("Runtime", "")
    arm_supported_runtimes = {
        "nodejs18.x", "nodejs20.x", "python3.8", "python3.9", "python3.10",
        "python3.11", "python3.12", "java11", "java17", "java21",
        "dotnet6", "dotnet8", "ruby3.2",
    }
    is_x86 = "x86_64" in architectures and "arm64" not in architectures
    can_switch = is_x86 and runtime in arm_supported_runtimes

    return {
        "function_name": function_name,
        "current_architecture": architectures,
        "runtime": runtime,
        "recommend_arm64": can_switch,
        "estimated_savings": "Up to 20% cost reduction and 20% better performance with arm64." if can_switch else "N/A",
    }


# ─────────────────────────────────────────────────────────────
# 7️⃣  NETWORKING TOOLS (VPC)
# ─────────────────────────────────────────────────────────────

@mcp.tool()
async def get_lambda_vpc_config(function_name: str) -> Dict[str, Any]:
    """Returns the VPC configuration of a Lambda function including subnet and security group IDs."""
    config = lambda_client.get_function_configuration(FunctionName=function_name)
    vpc = config.get("VpcConfig", {})
    return {
        "function_name": function_name,
        "vpc_id": vpc.get("VpcId"),
        "subnet_ids": vpc.get("SubnetIds", []),
        "security_group_ids": vpc.get("SecurityGroupIds", []),
        "in_vpc": bool(vpc.get("VpcId")),
    }


@mcp.tool()
async def detect_lambda_in_public_subnet(function_name: str) -> Dict[str, Any]:
    """Detects if a Lambda function is deployed in a public subnet (has route to Internet Gateway)."""
    config = lambda_client.get_function_configuration(FunctionName=function_name)
    vpc = config.get("VpcConfig", {})
    subnet_ids = vpc.get("SubnetIds", [])

    if not subnet_ids:
        return {"function_name": function_name, "in_public_subnet": False, "message": "Function is not in a VPC."}

    public_subnets = []
    for subnet_id in subnet_ids:
        route_tables = ec2_client.describe_route_tables(
            Filters=[{"Name": "association.subnet-id", "Values": [subnet_id]}]
        ).get("RouteTables", [])

        for rt in route_tables:
            for route in rt.get("Routes", []):
                if route.get("GatewayId", "").startswith("igw-"):
                    public_subnets.append(subnet_id)
                    break

    return {
        "function_name": function_name,
        "subnet_ids": subnet_ids,
        "public_subnets": public_subnets,
        "in_public_subnet": len(public_subnets) > 0,
        "risk": "MEDIUM — Lambda in public subnet; internet access via IGW may expose function." if public_subnets else "OK",
    }


@mcp.tool()
async def detect_missing_nat_gateway_dependency(function_name: str) -> Dict[str, Any]:
    """Detects if a VPC-attached Lambda function lacks a NAT Gateway for outbound internet access."""
    config = lambda_client.get_function_configuration(FunctionName=function_name)
    vpc = config.get("VpcConfig", {})
    subnet_ids = vpc.get("SubnetIds", [])

    if not subnet_ids:
        return {"function_name": function_name, "in_vpc": False, "message": "Function is not in a VPC."}

    subnets_with_nat = []
    for subnet_id in subnet_ids:
        route_tables = ec2_client.describe_route_tables(
            Filters=[{"Name": "association.subnet-id", "Values": [subnet_id]}]
        ).get("RouteTables", [])

        for rt in route_tables:
            for route in rt.get("Routes", []):
                if route.get("NatGatewayId"):
                    subnets_with_nat.append(subnet_id)
                    break

    has_nat = len(subnets_with_nat) > 0
    return {
        "function_name": function_name,
        "subnet_ids": subnet_ids,
        "subnets_with_nat_route": subnets_with_nat,
        "has_nat_gateway_route": has_nat,
        "risk": "MEDIUM — VPC Lambda may lack outbound internet access without a NAT Gateway." if not has_nat else "OK",
    }


# ─────────────────────────────────────────────────────────────
# 8️⃣  OBSERVABILITY & CLOUDWATCH TOOLS
# ─────────────────────────────────────────────────────────────

def _get_metric_sum(function_name: str, metric_name: str, hours: int = 24) -> float:
    now = datetime.now(timezone.utc)
    result = cloudwatch_client.get_metric_statistics(
        Namespace="AWS/Lambda",
        MetricName=metric_name,
        Dimensions=[{"Name": "FunctionName", "Value": function_name}],
        StartTime=now - timedelta(hours=hours),
        EndTime=now,
        Period=hours * 3600,
        Statistics=["Sum"],
    )
    return sum(d["Sum"] for d in result.get("Datapoints", []))


@mcp.tool()
async def get_lambda_error_rate(function_name: str, hours: int = 24) -> Dict[str, Any]:
    """Returns the error rate (errors / invocations) for a Lambda function over the specified time window."""
    errors = _get_metric_sum(function_name, "Errors", hours)
    invocations = _get_metric_sum(function_name, "Invocations", hours)
    rate = (errors / invocations * 100) if invocations > 0 else 0.0
    return {
        "function_name": function_name,
        "period_hours": hours,
        "invocations": invocations,
        "errors": errors,
        "error_rate_percent": round(rate, 2),
    }


@mcp.tool()
async def get_lambda_throttle_count(function_name: str, hours: int = 24) -> Dict[str, Any]:
    """Returns the total throttle count for a Lambda function over the specified time window."""
    throttles = _get_metric_sum(function_name, "Throttles", hours)
    return {
        "function_name": function_name,
        "period_hours": hours,
        "total_throttles": throttles,
    }


@mcp.tool()
async def get_lambda_duration_percentiles(function_name: str, hours: int = 24) -> Dict[str, Any]:
    """Returns p50, p90, and p99 duration statistics for a Lambda function."""
    now = datetime.now(timezone.utc)
    results = {}
    for stat in ["p50", "p90", "p99"]:
        resp = cloudwatch_client.get_metric_statistics(
            Namespace="AWS/Lambda",
            MetricName="Duration",
            Dimensions=[{"Name": "FunctionName", "Value": function_name}],
            StartTime=now - timedelta(hours=hours),
            EndTime=now,
            Period=hours * 3600,
            Statistics=["Average"],
            ExtendedStatistics=[stat],
        )
        datapoints = resp.get("Datapoints", [])
        results[stat] = datapoints[-1].get("ExtendedStatistics", {}).get(stat) if datapoints else None
    return {"function_name": function_name, "period_hours": hours, "duration_ms": results}


@mcp.tool()
async def get_lambda_invocation_count(function_name: str, hours: int = 24) -> Dict[str, Any]:
    """Returns the total invocation count for a Lambda function over the specified time window."""
    count = _get_metric_sum(function_name, "Invocations", hours)
    return {"function_name": function_name, "period_hours": hours, "invocation_count": count}


@mcp.tool()
async def get_lambda_dlq_message_count(function_name: str) -> Dict[str, Any]:
    """Returns the approximate number of messages currently in the Lambda's configured DLQ."""
    config = lambda_client.get_function_configuration(FunctionName=function_name)
    dlq_arn = config.get("DeadLetterConfig", {}).get("TargetArn")

    if not dlq_arn or ":sqs:" not in dlq_arn:
        return {"function_name": function_name, "dlq_message_count": None, "reason": "No SQS DLQ configured."}

    queue_name = dlq_arn.split(":")[-1]
    account_id = dlq_arn.split(":")[4]
    region = dlq_arn.split(":")[3]
    queue_url = f"https://sqs.{region}.amazonaws.com/{account_id}/{queue_name}"

    attrs = sqs_client.get_queue_attributes(
        QueueUrl=queue_url,
        AttributeNames=["ApproximateNumberOfMessages"]
    ).get("Attributes", {})

    return {
        "function_name": function_name,
        "dlq_arn": dlq_arn,
        "dlq_message_count": int(attrs.get("ApproximateNumberOfMessages", 0)),
    }


@mcp.tool()
async def check_log_retention_policy(function_name: str) -> Dict[str, Any]:
    """Returns the CloudWatch Logs retention policy for the Lambda function's log group."""
    log_group = f"/aws/lambda/{function_name}"
    try:
        response = logs_client.describe_log_groups(logGroupNamePrefix=log_group)
        groups = response.get("logGroups", [])
        if not groups:
            return {"function_name": function_name, "log_group": log_group, "exists": False}
        group = groups[0]
        return {
            "function_name": function_name,
            "log_group": log_group,
            "retention_days": group.get("retentionInDays"),
            "stored_bytes": group.get("storedBytes"),
        }
    except Exception as e:
        return {"function_name": function_name, "error": str(e)}


@mcp.tool()
async def detect_no_log_retention(function_name: str) -> Dict[str, Any]:
    """Detects if the Lambda log group has no retention policy set (logs retained indefinitely)."""
    log_group = f"/aws/lambda/{function_name}"
    try:
        response = logs_client.describe_log_groups(logGroupNamePrefix=log_group)
        groups = response.get("logGroups", [])
        if not groups:
            return {"function_name": function_name, "log_group_exists": False}
        retention = groups[0].get("retentionInDays")
        return {
            "function_name": function_name,
            "retention_days": retention,
            "no_retention_set": retention is None,
            "risk": "LOW — logs retained indefinitely may increase storage costs." if retention is None else "OK",
        }
    except Exception as e:
        return {"function_name": function_name, "error": str(e)}


@mcp.tool()
async def detect_excessive_log_storage(function_name: str, threshold_gb: float = 10.0) -> Dict[str, Any]:
    """Detects if the Lambda log group exceeds a storage threshold (default 10 GB)."""
    log_group = f"/aws/lambda/{function_name}"
    try:
        response = logs_client.describe_log_groups(logGroupNamePrefix=log_group)
        groups = response.get("logGroups", [])
        if not groups:
            return {"function_name": function_name, "log_group_exists": False}
        stored_bytes = groups[0].get("storedBytes", 0)
        stored_gb = stored_bytes / (1024 ** 3)
        return {
            "function_name": function_name,
            "stored_gb": round(stored_gb, 3),
            "threshold_gb": threshold_gb,
            "exceeds_threshold": stored_gb > threshold_gb,
            "risk": f"MEDIUM — log group exceeds {threshold_gb} GB." if stored_gb > threshold_gb else "OK",
        }
    except Exception as e:
        return {"function_name": function_name, "error": str(e)}


# ─────────────────────────────────────────────────────────────
# 9️⃣  TAGGING & GOVERNANCE HYGIENE
# ─────────────────────────────────────────────────────────────

MANDATORY_TAGS = {"Environment", "Owner", "CostCenter", "Project"}


@mcp.tool()
async def list_lambda_tags(function_name: str) -> Dict[str, Any]:
    """Returns all tags applied to a Lambda function."""
    config = lambda_client.get_function_configuration(FunctionName=function_name)
    function_arn = config.get("FunctionArn", "")
    tags = lambda_client.list_tags(Resource=function_arn).get("Tags", {})
    return {"function_name": function_name, "tags": tags}


@mcp.tool()
async def detect_missing_mandatory_tags(function_name: str) -> Dict[str, Any]:
    """Detects missing mandatory governance tags on a Lambda function."""
    config = lambda_client.get_function_configuration(FunctionName=function_name)
    function_arn = config.get("FunctionArn", "")
    tags = lambda_client.list_tags(Resource=function_arn).get("Tags", {})
    missing = MANDATORY_TAGS - set(tags.keys())
    return {
        "function_name": function_name,
        "mandatory_tags": list(MANDATORY_TAGS),
        "present_tags": list(tags.keys()),
        "missing_tags": list(missing),
        "compliant": len(missing) == 0,
    }


@mcp.tool()
async def validate_tag_policy(function_name: str, required_tags: Optional[List[str]] = None) -> Dict[str, Any]:
    """Validates a Lambda function's tags against a required tag set (defaults to mandatory governance tags)."""
    required = set(required_tags) if required_tags else MANDATORY_TAGS
    config = lambda_client.get_function_configuration(FunctionName=function_name)
    function_arn = config.get("FunctionArn", "")
    tags = lambda_client.list_tags(Resource=function_arn).get("Tags", {})
    missing = required - set(tags.keys())
    return {
        "function_name": function_name,
        "required_tags": list(required),
        "applied_tags": tags,
        "missing_tags": list(missing),
        "policy_compliant": len(missing) == 0,
    }


# ─────────────────────────────────────────────────────────────
# 🔟  CODE INTEGRITY & DRIFT TOOLS
# ─────────────────────────────────────────────────────────────

@mcp.tool()
async def get_lambda_code_signing_config(function_name: str) -> Dict[str, Any]:
    """Returns the code signing configuration attached to a Lambda function."""
    try:
        response = lambda_client.get_function_code_signing_config(FunctionName=function_name)
        csc_arn = response.get("CodeSigningConfigArn")
        if csc_arn:
            csc = lambda_client.get_code_signing_config(CodeSigningConfigArn=csc_arn)
            return {
                "function_name": function_name,
                "code_signing_enabled": True,
                "code_signing_config_arn": csc_arn,
                "allowed_publishers": csc.get("CodeSigningConfig", {})
                    .get("AllowedPublishers", {}).get("SigningProfileVersionArns", []),
                "untrusted_artifact_policy": csc.get("CodeSigningConfig", {})
                    .get("CodeSigningPolicies", {}).get("UntrustedArtifactOnDeployment"),
            }
        return {"function_name": function_name, "code_signing_enabled": False}
    except Exception as e:
        return {"function_name": function_name, "error": str(e)}


@mcp.tool()
async def detect_unsigned_code(function_name: str) -> Dict[str, Any]:
    """Detects if a Lambda function has no code signing configuration (unsigned deployments allowed)."""
    try:
        response = lambda_client.get_function_code_signing_config(FunctionName=function_name)
        has_signing = bool(response.get("CodeSigningConfigArn"))
    except Exception:
        has_signing = False

    return {
        "function_name": function_name,
        "code_signing_enabled": has_signing,
        "risk": "LOW — unsigned code allowed; consider enabling code signing for supply chain integrity." if not has_signing else "OK",
    }


@mcp.tool()
async def get_lambda_last_modified(function_name: str) -> Dict[str, Any]:
    """Returns when the Lambda function was last modified."""
    config = lambda_client.get_function_configuration(FunctionName=function_name)
    last_modified = config.get("LastModified")
    return {"function_name": function_name, "last_modified": last_modified}


@mcp.tool()
async def detect_stale_lambda(function_name: str, stale_days: int = 180) -> Dict[str, Any]:
    """Detects if a Lambda function has not been modified in more than the specified number of days."""
    config = lambda_client.get_function_configuration(FunctionName=function_name)
    last_modified_str = config.get("LastModified", "")
    try:
        last_modified = datetime.fromisoformat(last_modified_str.replace("Z", "+00:00"))
        age_days = (datetime.now(timezone.utc) - last_modified).days
        is_stale = age_days > stale_days
    except Exception:
        age_days = None
        is_stale = None

    return {
        "function_name": function_name,
        "last_modified": last_modified_str,
        "age_days": age_days,
        "stale_threshold_days": stale_days,
        "is_stale": is_stale,
        "risk": f"LOW — function not modified in {age_days} days; verify it is still needed." if is_stale else "OK",
    }


# ─────────────────────────────────────────────────────────────
# 1️⃣1️⃣  SNAPSTART & PERFORMANCE OPTIMIZATION
# ─────────────────────────────────────────────────────────────

@mcp.tool()
async def get_lambda_snapstart_config(function_name: str) -> Dict[str, Any]:
    """Returns the SnapStart configuration of a Lambda function (Java runtimes only)."""
    config = lambda_client.get_function_configuration(FunctionName=function_name)
    snapstart = config.get("SnapStart", {})
    return {
        "function_name": function_name,
        "apply_on": snapstart.get("ApplyOn", "None"),
        "optimization_status": snapstart.get("OptimizationStatus"),
        "snapstart_enabled": snapstart.get("ApplyOn") == "PublishedVersions",
    }


@mcp.tool()
async def detect_snapstart_enabled(function_name: str) -> Dict[str, Any]:
    """Detects whether SnapStart is enabled on a Lambda function."""
    config = lambda_client.get_function_configuration(FunctionName=function_name)
    snapstart = config.get("SnapStart", {})
    enabled = snapstart.get("ApplyOn") == "PublishedVersions"
    return {
        "function_name": function_name,
        "snapstart_enabled": enabled,
        "runtime": config.get("Runtime"),
    }


@mcp.tool()
async def recommend_snapstart(function_name: str) -> Dict[str, Any]:
    """Recommends enabling SnapStart for eligible Java Lambda functions to reduce cold start latency."""
    config = lambda_client.get_function_configuration(FunctionName=function_name)
    runtime = config.get("Runtime", "")
    snapstart = config.get("SnapStart", {})
    enabled = snapstart.get("ApplyOn") == "PublishedVersions"

    snapstart_eligible_runtimes = {"java11", "java17", "java21"}
    eligible = runtime in snapstart_eligible_runtimes

    return {
        "function_name": function_name,
        "runtime": runtime,
        "snapstart_eligible": eligible,
        "snapstart_enabled": enabled,
        "recommendation": "Enable SnapStart to reduce cold start latency by up to 90%." if eligible and not enabled
        else ("SnapStart is already enabled." if enabled else f"SnapStart is not available for runtime '{runtime}'."),
    }


# ─────────────────────────────────────────────────────────────
# RUN SERVER
# ─────────────────────────────────────────────────────────────

def main():
    mcp.run()


if __name__ == "__main__":
    main()
