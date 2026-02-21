import os
import json
import boto3
from datetime import datetime, timezone
from typing import Any, Dict, List
from fastmcp import FastMCP

# -----------------------------
# Environment Configuration
# -----------------------------

AWS_PROFILE = os.environ.get("AWS_PROFILE", "default")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")

session = boto3.Session(profile_name=AWS_PROFILE, region_name=AWS_REGION)

apigw_client = session.client("apigateway")          # REST APIs (v1)
apigwv2_client = session.client("apigatewayv2")      # HTTP / WebSocket APIs (v2)
wafv2_client = session.client("wafv2")
acm_client = session.client("acm")

mcp = FastMCP(
    "aws-api-gateway-governance-mcp",
    instructions="Provides deep inspection, security analysis, and governance tools for AWS API Gateway (REST, HTTP, and WebSocket APIs)."
)


# ─────────────────────────────────────────────────────────────
# 1️⃣  CORE API DISCOVERY — REST APIs (v1)
# ─────────────────────────────────────────────────────────────

@mcp.tool()
async def list_rest_apis() -> List[Dict[str, Any]]:
    """Lists all REST APIs in the account."""
    paginator = apigw_client.get_paginator("get_rest_apis")
    apis = []
    for page in paginator.paginate():
        for api in page.get("items", []):
            apis.append({
                "id": api.get("id"),
                "name": api.get("name"),
                "description": api.get("description"),
                "endpoint_configuration": api.get("endpointConfiguration"),
                "created_date": str(api.get("createdDate", "")),
            })
    return apis


@mcp.tool()
async def get_rest_api(api_id: str) -> Dict[str, Any]:
    """Returns full details of a specific REST API."""
    return apigw_client.get_rest_api(restApiId=api_id)


@mcp.tool()
async def get_resources(api_id: str) -> List[Dict[str, Any]]:
    """Lists all resources (paths) defined in a REST API."""
    paginator = apigw_client.get_paginator("get_resources")
    resources = []
    for page in paginator.paginate(restApiId=api_id):
        for r in page.get("items", []):
            resources.append({
                "id": r.get("id"),
                "path": r.get("path"),
                "path_part": r.get("pathPart"),
                "resource_methods": list(r.get("resourceMethods", {}).keys()),
            })
    return resources


@mcp.tool()
async def get_resource(api_id: str, resource_id: str) -> Dict[str, Any]:
    """Returns details of a specific resource within a REST API."""
    return apigw_client.get_resource(restApiId=api_id, resourceId=resource_id)


@mcp.tool()
async def get_method(api_id: str, resource_id: str, http_method: str) -> Dict[str, Any]:
    """Returns the method configuration including authorization and request parameters."""
    return apigw_client.get_method(
        restApiId=api_id, resourceId=resource_id, httpMethod=http_method
    )


@mcp.tool()
async def get_integration(api_id: str, resource_id: str, http_method: str) -> Dict[str, Any]:
    """Returns the integration configuration for a specific REST API method."""
    return apigw_client.get_integration(
        restApiId=api_id, resourceId=resource_id, httpMethod=http_method
    )


@mcp.tool()
async def get_stages(api_id: str) -> List[Dict[str, Any]]:
    """Lists all stages for a REST API."""
    response = apigw_client.get_stages(restApiId=api_id)
    stages = []
    for s in response.get("item", []):
        stages.append({
            "stage_name": s.get("stageName"),
            "deployment_id": s.get("deploymentId"),
            "description": s.get("description"),
            "throttling_burst_limit": s.get("defaultRouteSettings", {}).get("throttlingBurstLimit") if "defaultRouteSettings" in s else s.get("defaultRouteSettings"),
            "cache_cluster_enabled": s.get("cacheClusterEnabled"),
            "tracing_enabled": s.get("tracingEnabled"),
            "created_date": str(s.get("createdDate", "")),
        })
    return stages


@mcp.tool()
async def get_stage(api_id: str, stage_name: str) -> Dict[str, Any]:
    """Returns full configuration of a specific REST API stage."""
    return apigw_client.get_stage(restApiId=api_id, stageName=stage_name)


@mcp.tool()
async def get_deployments(api_id: str) -> List[Dict[str, Any]]:
    """Lists all deployments for a REST API."""
    paginator = apigw_client.get_paginator("get_deployments")
    deployments = []
    for page in paginator.paginate(restApiId=api_id):
        for d in page.get("items", []):
            deployments.append({
                "id": d.get("id"),
                "description": d.get("description"),
                "created_date": str(d.get("createdDate", "")),
            })
    return deployments


@mcp.tool()
async def get_authorizers(api_id: str) -> List[Dict[str, Any]]:
    """Lists all authorizers configured on a REST API."""
    response = apigw_client.get_authorizers(restApiId=api_id)
    return [
        {
            "id": a.get("id"),
            "name": a.get("name"),
            "type": a.get("type"),
            "provider_arns": a.get("providerARNs", []),
            "auth_type": a.get("authType"),
            "authorizer_uri": a.get("authorizerUri"),
        }
        for a in response.get("items", [])
    ]


@mcp.tool()
async def get_gateway_responses(api_id: str) -> List[Dict[str, Any]]:
    """Returns all customized gateway responses for a REST API."""
    response = apigw_client.get_gateway_responses(restApiId=api_id)
    return response.get("items", [])


# ─────────────────────────────────────────────────────────────
# 1️⃣  CORE API DISCOVERY — HTTP / WebSocket APIs (v2)
# ─────────────────────────────────────────────────────────────

@mcp.tool()
async def list_http_apis() -> List[Dict[str, Any]]:
    """Lists all HTTP and WebSocket APIs (API Gateway v2)."""
    paginator = apigwv2_client.get_paginator("get_apis")
    apis = []
    for page in paginator.paginate():
        for api in page.get("Items", []):
            apis.append({
                "api_id": api.get("ApiId"),
                "name": api.get("Name"),
                "protocol_type": api.get("ProtocolType"),
                "api_endpoint": api.get("ApiEndpoint"),
                "created_date": str(api.get("CreatedDate", "")),
                "cors_configuration": api.get("CorsConfiguration"),
            })
    return apis


@mcp.tool()
async def get_api(api_id: str) -> Dict[str, Any]:
    """Returns full details of an HTTP or WebSocket API (v2)."""
    return apigwv2_client.get_api(ApiId=api_id)


@mcp.tool()
async def get_routes(api_id: str) -> List[Dict[str, Any]]:
    """Lists all routes defined in an HTTP or WebSocket API."""
    paginator = apigwv2_client.get_paginator("get_routes")
    routes = []
    for page in paginator.paginate(ApiId=api_id):
        for r in page.get("Items", []):
            routes.append({
                "route_id": r.get("RouteId"),
                "route_key": r.get("RouteKey"),
                "authorization_type": r.get("AuthorizationType"),
                "authorizer_id": r.get("AuthorizerId"),
                "target": r.get("Target"),
                "api_key_required": r.get("ApiKeyRequired"),
            })
    return routes


@mcp.tool()
async def get_route(api_id: str, route_id: str) -> Dict[str, Any]:
    """Returns full details of a specific route in an HTTP or WebSocket API."""
    return apigwv2_client.get_route(ApiId=api_id, RouteId=route_id)


@mcp.tool()
async def get_integrations(api_id: str) -> List[Dict[str, Any]]:
    """Lists all integrations configured for an HTTP or WebSocket API."""
    paginator = apigwv2_client.get_paginator("get_integrations")
    integrations = []
    for page in paginator.paginate(ApiId=api_id):
        for i in page.get("Items", []):
            integrations.append({
                "integration_id": i.get("IntegrationId"),
                "integration_type": i.get("IntegrationType"),
                "integration_uri": i.get("IntegrationUri"),
                "integration_method": i.get("IntegrationMethod"),
                "connection_type": i.get("ConnectionType"),
                "timeout_ms": i.get("TimeoutInMillis"),
            })
    return integrations


@mcp.tool()
async def get_v2_integration(api_id: str, integration_id: str) -> Dict[str, Any]:
    """Returns full details of a specific integration in an HTTP or WebSocket API."""
    return apigwv2_client.get_integration(ApiId=api_id, IntegrationId=integration_id)


@mcp.tool()
async def get_v2_stages(api_id: str) -> List[Dict[str, Any]]:
    """Lists all stages for an HTTP or WebSocket API."""
    paginator = apigwv2_client.get_paginator("get_stages")
    stages = []
    for page in paginator.paginate(ApiId=api_id):
        for s in page.get("Items", []):
            stages.append({
                "stage_name": s.get("StageName"),
                "deployment_id": s.get("DeploymentId"),
                "auto_deploy": s.get("AutoDeploy"),
                "default_route_settings": s.get("DefaultRouteSettings"),
                "created_date": str(s.get("CreatedDate", "")),
            })
    return stages


@mcp.tool()
async def get_v2_stage(api_id: str, stage_name: str) -> Dict[str, Any]:
    """Returns full configuration of a specific HTTP or WebSocket API stage."""
    return apigwv2_client.get_stage(ApiId=api_id, StageName=stage_name)


@mcp.tool()
async def get_v2_authorizers(api_id: str) -> List[Dict[str, Any]]:
    """Lists all authorizers configured on an HTTP or WebSocket API."""
    paginator = apigwv2_client.get_paginator("get_authorizers")
    authorizers = []
    for page in paginator.paginate(ApiId=api_id):
        for a in page.get("Items", []):
            authorizers.append({
                "authorizer_id": a.get("AuthorizerId"),
                "name": a.get("Name"),
                "authorizer_type": a.get("AuthorizerType"),
                "identity_source": a.get("IdentitySource"),
                "jwt_configuration": a.get("JwtConfiguration"),
                "authorizer_uri": a.get("AuthorizerUri"),
            })
    return authorizers


# ─────────────────────────────────────────────────────────────
# 2️⃣  ENDPOINT EXPOSURE & SECURITY TOOLS
# ─────────────────────────────────────────────────────────────

@mcp.tool()
async def detect_public_api(api_id: str) -> Dict[str, Any]:
    """Detects if a REST API is publicly accessible based on its endpoint type and resource policy."""
    api = apigw_client.get_rest_api(restApiId=api_id)
    endpoint_types = api.get("endpointConfiguration", {}).get("types", [])
    is_private = "PRIVATE" in endpoint_types
    policy = api.get("policy")

    return {
        "api_id": api_id,
        "endpoint_types": endpoint_types,
        "is_private": is_private,
        "is_public": not is_private,
        "has_resource_policy": bool(policy),
        "risk": "REVIEW — public API without resource policy." if not is_private and not policy else "OK",
    }


@mcp.tool()
async def get_api_endpoint_type(api_id: str) -> Dict[str, Any]:
    """Returns the endpoint type of a REST API: EDGE, REGIONAL, or PRIVATE."""
    api = apigw_client.get_rest_api(restApiId=api_id)
    types = api.get("endpointConfiguration", {}).get("types", [])
    return {
        "api_id": api_id,
        "endpoint_types": types,
        "is_edge": "EDGE" in types,
        "is_regional": "REGIONAL" in types,
        "is_private": "PRIVATE" in types,
    }


@mcp.tool()
async def check_vpc_link_usage(api_id: str) -> Dict[str, Any]:
    """Checks if any integrations in a REST API use VPC Links for private backend connectivity."""
    paginator = apigw_client.get_paginator("get_resources")
    vpc_link_integrations = []

    for page in paginator.paginate(restApiId=api_id):
        for resource in page.get("items", []):
            for method in resource.get("resourceMethods", {}).keys():
                try:
                    integration = apigw_client.get_integration(
                        restApiId=api_id,
                        resourceId=resource["id"],
                        httpMethod=method,
                    )
                    if integration.get("connectionType") == "VPC_LINK":
                        vpc_link_integrations.append({
                            "path": resource.get("path"),
                            "method": method,
                            "connection_id": integration.get("connectionId"),
                        })
                except Exception:
                    pass

    return {
        "api_id": api_id,
        "uses_vpc_link": len(vpc_link_integrations) > 0,
        "vpc_link_integrations": vpc_link_integrations,
    }


@mcp.tool()
async def get_api_authorizers(api_id: str) -> List[Dict[str, Any]]:
    """Returns all authorizers configured on a REST API with their types and URIs."""
    response = apigw_client.get_authorizers(restApiId=api_id)
    return response.get("items", [])


@mcp.tool()
async def detect_missing_authorization(api_id: str) -> Dict[str, Any]:
    """Scans all methods in a REST API and detects routes with no authorization configured."""
    paginator = apigw_client.get_paginator("get_resources")
    unprotected = []

    for page in paginator.paginate(restApiId=api_id):
        for resource in page.get("items", []):
            for method in resource.get("resourceMethods", {}).keys():
                if method == "OPTIONS":
                    continue
                try:
                    m = apigw_client.get_method(
                        restApiId=api_id,
                        resourceId=resource["id"],
                        httpMethod=method,
                    )
                    auth_type = m.get("authorizationType", "NONE")
                    if auth_type == "NONE":
                        unprotected.append({
                            "path": resource.get("path"),
                            "method": method,
                            "authorization_type": auth_type,
                        })
                except Exception:
                    pass

    return {
        "api_id": api_id,
        "unprotected_methods": unprotected,
        "has_unprotected_methods": len(unprotected) > 0,
        "risk": f"HIGH — {len(unprotected)} method(s) have no authorization." if unprotected else "OK",
    }


@mcp.tool()
async def detect_lambda_authorizer_usage(api_id: str) -> Dict[str, Any]:
    """Detects if a REST API uses Lambda authorizers (TOKEN or REQUEST type)."""
    response = apigw_client.get_authorizers(restApiId=api_id)
    lambda_authorizers = [
        a for a in response.get("items", [])
        if a.get("type") in ("TOKEN", "REQUEST")
    ]
    return {
        "api_id": api_id,
        "uses_lambda_authorizer": len(lambda_authorizers) > 0,
        "lambda_authorizers": [{"id": a["id"], "name": a["name"], "type": a["type"]} for a in lambda_authorizers],
    }


@mcp.tool()
async def detect_cognito_authorizer_usage(api_id: str) -> Dict[str, Any]:
    """Detects if a REST API uses Amazon Cognito User Pool authorizers."""
    response = apigw_client.get_authorizers(restApiId=api_id)
    cognito_authorizers = [
        a for a in response.get("items", [])
        if a.get("type") == "COGNITO_USER_POOLS"
    ]
    return {
        "api_id": api_id,
        "uses_cognito_authorizer": len(cognito_authorizers) > 0,
        "cognito_authorizers": [{"id": a["id"], "name": a["name"]} for a in cognito_authorizers],
    }


@mcp.tool()
async def detect_no_auth_on_methods(api_id: str) -> List[Dict[str, Any]]:
    """Returns a flat list of all REST API methods that have authorizationType set to NONE."""
    paginator = apigw_client.get_paginator("get_resources")
    results = []

    for page in paginator.paginate(restApiId=api_id):
        for resource in page.get("items", []):
            for method in resource.get("resourceMethods", {}).keys():
                if method == "OPTIONS":
                    continue
                try:
                    m = apigw_client.get_method(
                        restApiId=api_id,
                        resourceId=resource["id"],
                        httpMethod=method,
                    )
                    if m.get("authorizationType") == "NONE":
                        results.append({
                            "path": resource.get("path"),
                            "method": method,
                        })
                except Exception:
                    pass

    return results


@mcp.tool()
async def check_method_auth_settings(api_id: str, resource_id: str, http_method: str) -> Dict[str, Any]:
    """Returns the authorization type, authorizer ID, and API key requirement for a specific method."""
    m = apigw_client.get_method(
        restApiId=api_id, resourceId=resource_id, httpMethod=http_method
    )
    return {
        "api_id": api_id,
        "resource_id": resource_id,
        "http_method": http_method,
        "authorization_type": m.get("authorizationType"),
        "authorizer_id": m.get("authorizerId"),
        "api_key_required": m.get("apiKeyRequired"),
        "request_validator_id": m.get("requestValidatorId"),
    }


@mcp.tool()
async def detect_iam_auth_only(api_id: str) -> Dict[str, Any]:
    """Detects if all methods in a REST API are protected exclusively by IAM authorization."""
    paginator = apigw_client.get_paginator("get_resources")
    non_iam_methods = []

    for page in paginator.paginate(restApiId=api_id):
        for resource in page.get("items", []):
            for method in resource.get("resourceMethods", {}).keys():
                if method == "OPTIONS":
                    continue
                try:
                    m = apigw_client.get_method(
                        restApiId=api_id,
                        resourceId=resource["id"],
                        httpMethod=method,
                    )
                    if m.get("authorizationType") != "AWS_IAM":
                        non_iam_methods.append({
                            "path": resource.get("path"),
                            "method": method,
                            "authorization_type": m.get("authorizationType"),
                        })
                except Exception:
                    pass

    return {
        "api_id": api_id,
        "iam_auth_only": len(non_iam_methods) == 0,
        "non_iam_methods": non_iam_methods,
    }


@mcp.tool()
async def detect_resource_policy(api_id: str) -> Dict[str, Any]:
    """Detects whether a REST API has a resource policy attached."""
    api = apigw_client.get_rest_api(restApiId=api_id)
    policy = api.get("policy")
    return {
        "api_id": api_id,
        "has_resource_policy": bool(policy),
        "policy": json.loads(policy) if policy else None,
    }


@mcp.tool()
async def get_api_resource_policy(api_id: str) -> Dict[str, Any]:
    """Returns the parsed resource policy of a REST API."""
    api = apigw_client.get_rest_api(restApiId=api_id)
    policy_raw = api.get("policy")
    return {
        "api_id": api_id,
        "policy": json.loads(policy_raw) if policy_raw else None,
    }


@mcp.tool()
async def detect_open_resource_policy(api_id: str) -> Dict[str, Any]:
    """Detects if the REST API resource policy allows access from any principal (Principal: '*')."""
    api = apigw_client.get_rest_api(restApiId=api_id)
    policy_raw = api.get("policy")
    if not policy_raw:
        return {"api_id": api_id, "is_open": False, "reason": "No resource policy attached."}

    policy = json.loads(policy_raw)
    open_statements = [
        stmt for stmt in policy.get("Statement", [])
        if stmt.get("Principal") == "*" or stmt.get("Principal", {}).get("AWS") == "*"
    ]
    return {
        "api_id": api_id,
        "is_open": len(open_statements) > 0,
        "open_statements": open_statements,
        "risk": "HIGH — resource policy allows access from any principal." if open_statements else "OK",
    }


# ─────────────────────────────────────────────────────────────
# 3️⃣  THROTTLING & RATE LIMITING TOOLS
# ─────────────────────────────────────────────────────────────

@mcp.tool()
async def get_stage_throttling_settings(api_id: str, stage_name: str) -> Dict[str, Any]:
    """Returns the throttling burst and rate limits configured on a REST API stage."""
    stage = apigw_client.get_stage(restApiId=api_id, stageName=stage_name)
    return {
        "api_id": api_id,
        "stage_name": stage_name,
        "burst_limit": stage.get("defaultRouteSettings", {}).get("throttlingBurstLimit") if "defaultRouteSettings" in stage else stage.get("throttlingBurstLimit"),
        "rate_limit": stage.get("defaultRouteSettings", {}).get("throttlingRateLimit") if "defaultRouteSettings" in stage else stage.get("throttlingRateLimit"),
        "method_settings": stage.get("methodSettings", {}),
    }


@mcp.tool()
async def get_usage_plans() -> List[Dict[str, Any]]:
    """Lists all usage plans configured in API Gateway."""
    paginator = apigw_client.get_paginator("get_usage_plans")
    plans = []
    for page in paginator.paginate():
        for p in page.get("items", []):
            plans.append({
                "id": p.get("id"),
                "name": p.get("name"),
                "description": p.get("description"),
                "throttle": p.get("throttle"),
                "quota": p.get("quota"),
                "api_stages": p.get("apiStages", []),
            })
    return plans


@mcp.tool()
async def get_usage_plan_keys(usage_plan_id: str) -> List[Dict[str, Any]]:
    """Lists all API keys associated with a usage plan."""
    paginator = apigw_client.get_paginator("get_usage_plan_keys")
    keys = []
    for page in paginator.paginate(usagePlanId=usage_plan_id):
        for k in page.get("items", []):
            keys.append({
                "id": k.get("id"),
                "name": k.get("name"),
                "type": k.get("type"),
                "value": k.get("value"),
            })
    return keys


@mcp.tool()
async def detect_no_rate_limiting(api_id: str, stage_name: str) -> Dict[str, Any]:
    """Detects if a REST API stage has no rate limiting configured."""
    stage = apigw_client.get_stage(restApiId=api_id, stageName=stage_name)
    rate_limit = stage.get("throttlingRateLimit")
    burst_limit = stage.get("throttlingBurstLimit")
    missing = rate_limit is None and burst_limit is None
    return {
        "api_id": api_id,
        "stage_name": stage_name,
        "rate_limit": rate_limit,
        "burst_limit": burst_limit,
        "no_rate_limiting": missing,
        "risk": "HIGH — stage has no throttling; susceptible to abuse and runaway costs." if missing else "OK",
    }


@mcp.tool()
async def detect_no_burst_limits(api_id: str, stage_name: str) -> Dict[str, Any]:
    """Detects if a REST API stage has no burst limit configured."""
    stage = apigw_client.get_stage(restApiId=api_id, stageName=stage_name)
    burst_limit = stage.get("throttlingBurstLimit")
    return {
        "api_id": api_id,
        "stage_name": stage_name,
        "burst_limit": burst_limit,
        "no_burst_limit": burst_limit is None,
        "risk": "MEDIUM — no burst limit; sudden traffic spikes may cause downstream overload." if burst_limit is None else "OK",
    }


# ─────────────────────────────────────────────────────────────
# 4️⃣  LOGGING & OBSERVABILITY TOOLS
# ─────────────────────────────────────────────────────────────

@mcp.tool()
async def check_access_logging_enabled(api_id: str, stage_name: str) -> Dict[str, Any]:
    """Checks if access logging is enabled on a REST API stage."""
    stage = apigw_client.get_stage(restApiId=api_id, stageName=stage_name)
    access_log_settings = stage.get("accessLogSettings", {})
    destination_arn = access_log_settings.get("destinationArn")
    return {
        "api_id": api_id,
        "stage_name": stage_name,
        "access_logging_enabled": bool(destination_arn),
        "log_destination_arn": destination_arn,
        "risk": "MEDIUM — access logging not enabled; API calls will not be auditable." if not destination_arn else "OK",
    }


@mcp.tool()
async def check_execution_logging_enabled(api_id: str, stage_name: str) -> Dict[str, Any]:
    """Checks if execution logging (request/response logging) is enabled on a REST API stage."""
    stage = apigw_client.get_stage(restApiId=api_id, stageName=stage_name)
    method_settings = stage.get("methodSettings", {})
    default = method_settings.get("*/*", {})
    log_level = default.get("loggingLevel", "OFF")
    return {
        "api_id": api_id,
        "stage_name": stage_name,
        "logging_level": log_level,
        "execution_logging_enabled": log_level not in ("OFF", ""),
        "risk": "LOW — execution logging is OFF; errors may be hard to diagnose." if log_level in ("OFF", "") else "OK",
    }


@mcp.tool()
async def get_log_level(api_id: str, stage_name: str) -> Dict[str, Any]:
    """Returns the logging level (OFF, ERROR, INFO) for a REST API stage."""
    stage = apigw_client.get_stage(restApiId=api_id, stageName=stage_name)
    method_settings = stage.get("methodSettings", {})
    default = method_settings.get("*/*", {})
    return {
        "api_id": api_id,
        "stage_name": stage_name,
        "logging_level": default.get("loggingLevel", "OFF"),
        "data_trace_enabled": default.get("dataTraceEnabled", False),
    }


@mcp.tool()
async def check_metrics_enabled(api_id: str, stage_name: str) -> Dict[str, Any]:
    """Checks if detailed CloudWatch metrics are enabled for a REST API stage."""
    stage = apigw_client.get_stage(restApiId=api_id, stageName=stage_name)
    method_settings = stage.get("methodSettings", {})
    default = method_settings.get("*/*", {})
    metrics_enabled = default.get("metricsEnabled", False)
    return {
        "api_id": api_id,
        "stage_name": stage_name,
        "metrics_enabled": metrics_enabled,
        "tracing_enabled": stage.get("tracingEnabled", False),
        "risk": "LOW — detailed metrics disabled; limited visibility into API performance." if not metrics_enabled else "OK",
    }


@mcp.tool()
async def detect_no_log_retention(log_group_name: str) -> Dict[str, Any]:
    """Checks if the API Gateway access log group has no retention policy set."""
    logs_client = session.client("logs")
    try:
        response = logs_client.describe_log_groups(logGroupNamePrefix=log_group_name)
        groups = response.get("logGroups", [])
        if not groups:
            return {"log_group": log_group_name, "exists": False}
        retention = groups[0].get("retentionInDays")
        return {
            "log_group": log_group_name,
            "retention_days": retention,
            "no_retention_set": retention is None,
            "risk": "LOW — logs retained indefinitely; may increase storage costs." if retention is None else "OK",
        }
    except Exception as e:
        return {"log_group": log_group_name, "error": str(e)}


# ─────────────────────────────────────────────────────────────
# 5️⃣  INTEGRATION-LEVEL INSPECTION TOOLS
# ─────────────────────────────────────────────────────────────

@mcp.tool()
async def get_api_integrations(api_id: str) -> List[Dict[str, Any]]:
    """Returns all integrations across all resources and methods in a REST API."""
    paginator = apigw_client.get_paginator("get_resources")
    results = []

    for page in paginator.paginate(restApiId=api_id):
        for resource in page.get("items", []):
            for method in resource.get("resourceMethods", {}).keys():
                try:
                    integration = apigw_client.get_integration(
                        restApiId=api_id,
                        resourceId=resource["id"],
                        httpMethod=method,
                    )
                    results.append({
                        "path": resource.get("path"),
                        "method": method,
                        "type": integration.get("type"),
                        "uri": integration.get("uri"),
                        "connection_type": integration.get("connectionType"),
                        "timeout_ms": integration.get("timeoutInMillis"),
                    })
                except Exception:
                    pass

    return results


@mcp.tool()
async def detect_lambda_proxy_integration(api_id: str) -> List[Dict[str, Any]]:
    """Detects all methods using AWS_PROXY (Lambda proxy) integration type."""
    paginator = apigw_client.get_paginator("get_resources")
    results = []

    for page in paginator.paginate(restApiId=api_id):
        for resource in page.get("items", []):
            for method in resource.get("resourceMethods", {}).keys():
                try:
                    integration = apigw_client.get_integration(
                        restApiId=api_id,
                        resourceId=resource["id"],
                        httpMethod=method,
                    )
                    if integration.get("type") == "AWS_PROXY":
                        results.append({"path": resource.get("path"), "method": method, "uri": integration.get("uri")})
                except Exception:
                    pass

    return results


@mcp.tool()
async def detect_http_integration(api_id: str) -> List[Dict[str, Any]]:
    """Detects all methods using HTTP or HTTP_PROXY integration (direct HTTP backend calls)."""
    paginator = apigw_client.get_paginator("get_resources")
    results = []

    for page in paginator.paginate(restApiId=api_id):
        for resource in page.get("items", []):
            for method in resource.get("resourceMethods", {}).keys():
                try:
                    integration = apigw_client.get_integration(
                        restApiId=api_id,
                        resourceId=resource["id"],
                        httpMethod=method,
                    )
                    if integration.get("type") in ("HTTP", "HTTP_PROXY"):
                        results.append({
                            "path": resource.get("path"),
                            "method": method,
                            "type": integration.get("type"),
                            "uri": integration.get("uri"),
                        })
                except Exception:
                    pass

    return results


@mcp.tool()
async def detect_mock_integration(api_id: str) -> List[Dict[str, Any]]:
    """Detects all methods using MOCK integration (returns static responses without a backend)."""
    paginator = apigw_client.get_paginator("get_resources")
    results = []

    for page in paginator.paginate(restApiId=api_id):
        for resource in page.get("items", []):
            for method in resource.get("resourceMethods", {}).keys():
                try:
                    integration = apigw_client.get_integration(
                        restApiId=api_id,
                        resourceId=resource["id"],
                        httpMethod=method,
                    )
                    if integration.get("type") == "MOCK":
                        results.append({"path": resource.get("path"), "method": method})
                except Exception:
                    pass

    return results


@mcp.tool()
async def detect_private_vpc_integration(api_id: str) -> List[Dict[str, Any]]:
    """Detects all methods using VPC_LINK connection type for private backend integration."""
    paginator = apigw_client.get_paginator("get_resources")
    results = []

    for page in paginator.paginate(restApiId=api_id):
        for resource in page.get("items", []):
            for method in resource.get("resourceMethods", {}).keys():
                try:
                    integration = apigw_client.get_integration(
                        restApiId=api_id,
                        resourceId=resource["id"],
                        httpMethod=method,
                    )
                    if integration.get("connectionType") == "VPC_LINK":
                        results.append({
                            "path": resource.get("path"),
                            "method": method,
                            "connection_id": integration.get("connectionId"),
                        })
                except Exception:
                    pass

    return results


@mcp.tool()
async def detect_unsecured_http_backend(api_id: str) -> List[Dict[str, Any]]:
    """Detects integrations that call HTTP (not HTTPS) backend URIs."""
    paginator = apigw_client.get_paginator("get_resources")
    results = []

    for page in paginator.paginate(restApiId=api_id):
        for resource in page.get("items", []):
            for method in resource.get("resourceMethods", {}).keys():
                try:
                    integration = apigw_client.get_integration(
                        restApiId=api_id,
                        resourceId=resource["id"],
                        httpMethod=method,
                    )
                    uri = integration.get("uri", "")
                    if uri.startswith("http://"):
                        results.append({
                            "path": resource.get("path"),
                            "method": method,
                            "uri": uri,
                            "risk": "HIGH — plaintext HTTP backend; data in transit is unencrypted.",
                        })
                except Exception:
                    pass

    return results


@mcp.tool()
async def check_integration_timeout(api_id: str) -> List[Dict[str, Any]]:
    """Returns the integration timeout for every method in a REST API and flags those at the maximum (29s)."""
    paginator = apigw_client.get_paginator("get_resources")
    results = []

    for page in paginator.paginate(restApiId=api_id):
        for resource in page.get("items", []):
            for method in resource.get("resourceMethods", {}).keys():
                try:
                    integration = apigw_client.get_integration(
                        restApiId=api_id,
                        resourceId=resource["id"],
                        httpMethod=method,
                    )
                    timeout = integration.get("timeoutInMillis", 29000)
                    results.append({
                        "path": resource.get("path"),
                        "method": method,
                        "timeout_ms": timeout,
                        "at_maximum": timeout == 29000,
                    })
                except Exception:
                    pass

    return results


@mcp.tool()
async def detect_missing_request_validation(api_id: str) -> List[Dict[str, Any]]:
    """Detects methods that have no request validator configured."""
    paginator = apigw_client.get_paginator("get_resources")
    results = []

    for page in paginator.paginate(restApiId=api_id):
        for resource in page.get("items", []):
            for method in resource.get("resourceMethods", {}).keys():
                if method == "OPTIONS":
                    continue
                try:
                    m = apigw_client.get_method(
                        restApiId=api_id,
                        resourceId=resource["id"],
                        httpMethod=method,
                    )
                    if not m.get("requestValidatorId"):
                        results.append({"path": resource.get("path"), "method": method})
                except Exception:
                    pass

    return results


# ─────────────────────────────────────────────────────────────
# 6️⃣  CORS GOVERNANCE TOOLS
# ─────────────────────────────────────────────────────────────

@mcp.tool()
async def check_cors_configuration(api_id: str) -> Dict[str, Any]:
    """Returns CORS configuration for an HTTP API (v2) or detects OPTIONS methods in a REST API."""
    # Try v2 first
    try:
        api = apigwv2_client.get_api(ApiId=api_id)
        cors = api.get("CorsConfiguration")
        return {
            "api_id": api_id,
            "api_type": "HTTP/WebSocket (v2)",
            "cors_configured": cors is not None,
            "cors_configuration": cors,
        }
    except Exception:
        pass

    # Fall back to v1 — check for OPTIONS methods as CORS indicator
    paginator = apigw_client.get_paginator("get_resources")
    options_found = []
    for page in paginator.paginate(restApiId=api_id):
        for resource in page.get("items", []):
            if "OPTIONS" in resource.get("resourceMethods", {}):
                options_found.append(resource.get("path"))

    return {
        "api_id": api_id,
        "api_type": "REST (v1)",
        "cors_configured": len(options_found) > 0,
        "paths_with_options": options_found,
    }


@mcp.tool()
async def detect_wildcard_cors(api_id: str) -> Dict[str, Any]:
    """Detects if an HTTP API has wildcard CORS origins configured (Allow-Origin: *)."""
    try:
        api = apigwv2_client.get_api(ApiId=api_id)
        cors = api.get("CorsConfiguration", {})
        allow_origins = cors.get("AllowOrigins", [])
        is_wildcard = "*" in allow_origins
        return {
            "api_id": api_id,
            "allow_origins": allow_origins,
            "wildcard_cors": is_wildcard,
            "risk": "MEDIUM — wildcard CORS allows any origin to access the API." if is_wildcard else "OK",
        }
    except Exception:
        return {"api_id": api_id, "error": "Not an HTTP/WebSocket v2 API or CORS not configured."}


@mcp.tool()
async def detect_insecure_cors_headers(api_id: str) -> Dict[str, Any]:
    """Detects overly permissive CORS headers (wildcard methods or exposed headers) in an HTTP API."""
    try:
        api = apigwv2_client.get_api(ApiId=api_id)
        cors = api.get("CorsConfiguration", {})
        allow_methods = cors.get("AllowMethods", [])
        expose_headers = cors.get("ExposeHeaders", [])
        allow_credentials = cors.get("AllowCredentials", False)

        issues = []
        if "*" in allow_methods:
            issues.append("Wildcard AllowMethods (*) permits all HTTP methods.")
        if "*" in expose_headers:
            issues.append("Wildcard ExposeHeaders (*) exposes all response headers.")
        if "*" in cors.get("AllowOrigins", []) and allow_credentials:
            issues.append("Wildcard AllowOrigins combined with AllowCredentials=true is insecure.")

        return {
            "api_id": api_id,
            "cors_configuration": cors,
            "issues": issues,
            "risk": "HIGH" if issues else "OK",
        }
    except Exception:
        return {"api_id": api_id, "error": "Not an HTTP/WebSocket v2 API or CORS not configured."}


# ─────────────────────────────────────────────────────────────
# 7️⃣  DEPLOYMENT & STAGE GOVERNANCE
# ─────────────────────────────────────────────────────────────

@mcp.tool()
async def check_auto_deploy_enabled(api_id: str) -> List[Dict[str, Any]]:
    """Checks if auto-deploy is enabled on any stage of an HTTP or WebSocket API (v2)."""
    paginator = apigwv2_client.get_paginator("get_stages")
    results = []
    for page in paginator.paginate(ApiId=api_id):
        for s in page.get("Items", []):
            results.append({
                "stage_name": s.get("StageName"),
                "auto_deploy": s.get("AutoDeploy", False),
                "risk": "MEDIUM — auto-deploy pushes changes immediately without explicit approval." if s.get("AutoDeploy") else "OK",
            })
    return results


@mcp.tool()
async def detect_no_stage_variables(api_id: str, stage_name: str) -> Dict[str, Any]:
    """Detects if a REST API stage has no stage variables configured."""
    stage = apigw_client.get_stage(restApiId=api_id, stageName=stage_name)
    variables = stage.get("variables", {})
    return {
        "api_id": api_id,
        "stage_name": stage_name,
        "has_stage_variables": len(variables) > 0,
        "stage_variables": variables,
    }


@mcp.tool()
async def check_multiple_stages(api_id: str) -> Dict[str, Any]:
    """Checks how many stages are deployed for a REST API and lists them."""
    response = apigw_client.get_stages(restApiId=api_id)
    stages = response.get("item", [])
    return {
        "api_id": api_id,
        "stage_count": len(stages),
        "stages": [s.get("stageName") for s in stages],
        "has_multiple_stages": len(stages) > 1,
    }


@mcp.tool()
async def detect_prod_stage_misconfig(api_id: str) -> Dict[str, Any]:
    """Checks the production stage for common misconfigurations: missing throttling, logging off, tracing disabled."""
    prod_candidates = ["prod", "production", "live", "v1"]
    response = apigw_client.get_stages(restApiId=api_id)
    stages = response.get("item", [])

    prod_stage = None
    for s in stages:
        if s.get("stageName", "").lower() in prod_candidates:
            prod_stage = s
            break

    if not prod_stage:
        return {"api_id": api_id, "prod_stage_found": False, "message": "No stage named prod/production/live/v1 found."}

    stage_name = prod_stage.get("stageName")
    method_settings = prod_stage.get("methodSettings", {}).get("*/*", {})
    issues = []

    if not prod_stage.get("tracingEnabled"):
        issues.append("X-Ray tracing is disabled.")
    if method_settings.get("loggingLevel", "OFF") == "OFF":
        issues.append("Execution logging is OFF.")
    if not method_settings.get("metricsEnabled"):
        issues.append("Detailed metrics are disabled.")
    if prod_stage.get("throttlingRateLimit") is None:
        issues.append("No stage-level rate limit configured.")

    return {
        "api_id": api_id,
        "stage_name": stage_name,
        "issues": issues,
        "risk": "HIGH" if len(issues) >= 3 else "MEDIUM" if issues else "OK",
    }


@mcp.tool()
async def check_canary_deployment_config(api_id: str, stage_name: str) -> Dict[str, Any]:
    """Returns the canary deployment configuration for a REST API stage."""
    stage = apigw_client.get_stage(restApiId=api_id, stageName=stage_name)
    canary = stage.get("canarySettings", {})
    return {
        "api_id": api_id,
        "stage_name": stage_name,
        "canary_enabled": bool(canary),
        "canary_percent_traffic": canary.get("percentTraffic"),
        "canary_deployment_id": canary.get("deploymentId"),
        "use_stage_cache": canary.get("useStageCache"),
    }


# ─────────────────────────────────────────────────────────────
# 8️⃣  WAF & EDGE PROTECTION TOOLS
# ─────────────────────────────────────────────────────────────

@mcp.tool()
async def detect_waf_association(api_arn: str) -> Dict[str, Any]:
    """Detects if a WAF Web ACL is associated with an API Gateway stage ARN."""
    try:
        response = wafv2_client.get_web_acl_for_resource(ResourceArn=api_arn)
        web_acl = response.get("WebACL")
        return {
            "api_arn": api_arn,
            "waf_associated": web_acl is not None,
            "web_acl_name": web_acl.get("Name") if web_acl else None,
            "web_acl_arn": web_acl.get("ARN") if web_acl else None,
        }
    except wafv2_client.exceptions.WAFNonexistentItemException:
        return {"api_arn": api_arn, "waf_associated": False}
    except Exception as e:
        return {"api_arn": api_arn, "error": str(e)}


@mcp.tool()
async def check_waf_rules(web_acl_arn: str) -> Dict[str, Any]:
    """Returns the rules configured in a WAF Web ACL by ARN."""
    try:
        # Extract scope, name, id from ARN
        # ARN format: arn:aws:wafv2:region:account:regional/webacl/name/id
        parts = web_acl_arn.split("/")
        name = parts[-2]
        waf_id = parts[-1]
        response = wafv2_client.get_web_acl(
            Name=name, Scope="REGIONAL", Id=waf_id
        )
        web_acl = response.get("WebACL", {})
        return {
            "web_acl_name": web_acl.get("Name"),
            "rule_count": len(web_acl.get("Rules", [])),
            "rules": [{"name": r.get("Name"), "priority": r.get("Priority")} for r in web_acl.get("Rules", [])],
            "default_action": web_acl.get("DefaultAction"),
        }
    except Exception as e:
        return {"web_acl_arn": web_acl_arn, "error": str(e)}


@mcp.tool()
async def detect_no_waf_on_public_api(api_id: str, stage_name: str, region: str) -> Dict[str, Any]:
    """Detects if a public-facing REST API stage has no WAF Web ACL associated."""
    api = apigw_client.get_rest_api(restApiId=api_id)
    endpoint_types = api.get("endpointConfiguration", {}).get("types", [])
    is_private = "PRIVATE" in endpoint_types

    if is_private:
        return {"api_id": api_id, "is_private": True, "waf_check": "N/A — private API."}

    stage_arn = f"arn:aws:apigateway:{region}::/restapis/{api_id}/stages/{stage_name}"
    try:
        response = wafv2_client.get_web_acl_for_resource(ResourceArn=stage_arn)
        waf = response.get("WebACL")
    except wafv2_client.exceptions.WAFNonexistentItemException:
        waf = None
    except Exception:
        waf = None

    return {
        "api_id": api_id,
        "stage_name": stage_name,
        "is_public": not is_private,
        "waf_associated": waf is not None,
        "risk": "HIGH — public API stage has no WAF protection." if waf is None else "OK",
    }


# ─────────────────────────────────────────────────────────────
# 9️⃣  CUSTOM DOMAIN GOVERNANCE
# ─────────────────────────────────────────────────────────────

@mcp.tool()
async def list_custom_domain_names() -> List[Dict[str, Any]]:
    """Lists all custom domain names configured in API Gateway."""
    paginator = apigw_client.get_paginator("get_domain_names")
    domains = []
    for page in paginator.paginate():
        for d in page.get("items", []):
            domains.append({
                "domain_name": d.get("domainName"),
                "certificate_arn": d.get("regionalCertificateArn") or d.get("distributionDomainName"),
                "security_policy": d.get("securityPolicy"),
                "endpoint_configuration": d.get("endpointConfiguration"),
            })
    return domains


@mcp.tool()
async def get_domain_name(domain_name: str) -> Dict[str, Any]:
    """Returns full configuration of a specific custom domain name."""
    return apigw_client.get_domain_name(domainName=domain_name)


@mcp.tool()
async def detect_tls_version(domain_name: str) -> Dict[str, Any]:
    """Detects the TLS security policy configured on a custom domain and flags TLS 1.0 usage."""
    domain = apigw_client.get_domain_name(domainName=domain_name)
    security_policy = domain.get("securityPolicy", "")
    is_tls10 = "TLS_1_0" in security_policy
    return {
        "domain_name": domain_name,
        "security_policy": security_policy,
        "tls_version": "TLS 1.0" if is_tls10 else "TLS 1.2+",
        "risk": "HIGH — TLS 1.0 is deprecated and insecure." if is_tls10 else "OK",
    }


@mcp.tool()
async def check_certificate_expiry(domain_name: str) -> Dict[str, Any]:
    """Checks the ACM certificate expiry for a custom domain and flags certificates expiring within 30 days."""
    domain = apigw_client.get_domain_name(domainName=domain_name)
    cert_arn = domain.get("regionalCertificateArn") or domain.get("certificateArn")

    if not cert_arn:
        return {"domain_name": domain_name, "certificate_arn": None, "message": "No ACM certificate found."}

    cert = acm_client.describe_certificate(CertificateArn=cert_arn)
    not_after = cert.get("Certificate", {}).get("NotAfter")

    if not not_after:
        return {"domain_name": domain_name, "certificate_arn": cert_arn, "expiry": None}

    days_until_expiry = (not_after.replace(tzinfo=timezone.utc) - datetime.now(timezone.utc)).days
    return {
        "domain_name": domain_name,
        "certificate_arn": cert_arn,
        "expiry_date": str(not_after),
        "days_until_expiry": days_until_expiry,
        "expiring_soon": days_until_expiry <= 30,
        "risk": f"HIGH — certificate expires in {days_until_expiry} days." if days_until_expiry <= 30 else "OK",
    }


@mcp.tool()
async def detect_no_custom_domain(api_id: str, stage_name: str) -> Dict[str, Any]:
    """Detects if an API stage has no custom domain mapping (using default execute-api endpoint)."""
    paginator = apigw_client.get_paginator("get_domain_names")
    mapped_apis = []

    for page in paginator.paginate():
        for domain in page.get("items", []):
            domain_name = domain.get("domainName", "")
            try:
                mappings = apigw_client.get_base_path_mappings(domainName=domain_name)
                for m in mappings.get("items", []):
                    if m.get("restApiId") == api_id and m.get("stage") == stage_name:
                        mapped_apis.append(domain_name)
            except Exception:
                pass

    return {
        "api_id": api_id,
        "stage_name": stage_name,
        "custom_domain_mapped": len(mapped_apis) > 0,
        "mapped_domains": mapped_apis,
        "risk": "LOW — using default execute-api endpoint; consider a custom domain for branding and certificate control." if not mapped_apis else "OK",
    }


@mcp.tool()
async def detect_multiple_base_path_mappings(domain_name: str) -> Dict[str, Any]:
    """Returns all base path mappings for a custom domain and flags if multiple APIs are mapped."""
    try:
        paginator = apigw_client.get_paginator("get_base_path_mappings")
        mappings = []
        for page in paginator.paginate(domainName=domain_name):
            for m in page.get("items", []):
                mappings.append({
                    "base_path": m.get("basePath"),
                    "rest_api_id": m.get("restApiId"),
                    "stage": m.get("stage"),
                })
        return {
            "domain_name": domain_name,
            "mapping_count": len(mappings),
            "mappings": mappings,
            "has_multiple_mappings": len(mappings) > 1,
        }
    except Exception as e:
        return {"domain_name": domain_name, "error": str(e)}


# ─────────────────────────────────────────────────────────────
# 🔟  QUOTAS & LIMITS
# ─────────────────────────────────────────────────────────────

@mcp.tool()
async def get_account_settings() -> Dict[str, Any]:
    """Returns API Gateway account-level settings including CloudWatch role ARN and throttling limits."""
    response = apigw_client.get_account()
    return {
        "cloudwatch_role_arn": response.get("cloudwatchRoleArn"),
        "throttle_settings": response.get("throttleSettings"),
        "features": response.get("features", []),
        "api_key_version": response.get("apiKeyVersion"),
    }


@mcp.tool()
async def detect_low_quota(usage_plan_id: str, threshold_requests_per_month: int = 1000) -> Dict[str, Any]:
    """Detects if a usage plan has a monthly quota below the specified threshold."""
    plan = apigw_client.get_usage_plan(usagePlanId=usage_plan_id)
    quota = plan.get("quota", {})
    limit = quota.get("limit")
    period = quota.get("period")

    is_low = limit is not None and period == "MONTH" and limit < threshold_requests_per_month
    return {
        "usage_plan_id": usage_plan_id,
        "quota_limit": limit,
        "quota_period": period,
        "threshold": threshold_requests_per_month,
        "is_low_quota": is_low,
        "risk": f"LOW — quota of {limit}/month may be too restrictive." if is_low else "OK",
    }


@mcp.tool()
async def detect_no_usage_plan(api_id: str, stage_name: str) -> Dict[str, Any]:
    """Detects if an API stage is not associated with any usage plan."""
    paginator = apigw_client.get_paginator("get_usage_plans")
    associated_plans = []

    for page in paginator.paginate():
        for plan in page.get("items", []):
            for api_stage in plan.get("apiStages", []):
                if api_stage.get("apiId") == api_id and api_stage.get("stage") == stage_name:
                    associated_plans.append({"plan_id": plan["id"], "plan_name": plan["name"]})

    return {
        "api_id": api_id,
        "stage_name": stage_name,
        "associated_usage_plans": associated_plans,
        "has_usage_plan": len(associated_plans) > 0,
        "risk": "MEDIUM — no usage plan; API keys and quotas are not enforced." if not associated_plans else "OK",
    }


# ─────────────────────────────────────────────────────────────
# RUN SERVER
# ─────────────────────────────────────────────────────────────

def main():
    mcp.run()


if __name__ == "__main__":
    main()
