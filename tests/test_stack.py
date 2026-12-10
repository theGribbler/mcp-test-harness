import aws_cdk as cdk
import pytest
from aws_cdk.assertions import Match, Template

from infra.harness_stack import HarnessStack


@pytest.fixture(scope="module")
def template():
    app = cdk.App()
    stack = HarnessStack(app, "McpTestHarnessPoc", env=cdk.Environment(account="111111111111", region="us-east-1"))
    return Template.from_stack(stack)


def test_origin_request_policy_forwards_tls_details_but_not_host(template):
    policies = template.find_resources("AWS::CloudFront::OriginRequestPolicy")
    (policy,) = policies.values()
    headers = policy["Properties"]["OriginRequestPolicyConfig"]["HeadersConfig"]
    assert headers["HeaderBehavior"] == "whitelist"
    assert "CloudFront-Viewer-TLS" in headers["Headers"]
    assert "CloudFront-Viewer-TLS-Details" in headers["Headers"]
    assert "x-harness-key" in headers["Headers"]
    assert not any(h.lower() == "host" for h in headers["Headers"])


def test_cloudfront_origin_adds_the_origin_verify_header(template):
    template.has_resource_properties("AWS::CloudFront::Distribution", {
        "DistributionConfig": Match.object_like({
            "Origins": [Match.object_like({
                "OriginCustomHeaders": [Match.object_like({"HeaderName": "x-origin-verify"})],
            })],
        }),
    })


def test_cloudfront_uses_the_default_certificate(template):
    (dist,) = template.find_resources("AWS::CloudFront::Distribution").values()
    assert "ViewerCertificate" not in dist["Properties"]["DistributionConfig"]


def test_three_python_3_12_functions(template):
    functions = template.find_resources("AWS::Lambda::Function")
    assert len(functions) == 3
    assert {f["Properties"]["Runtime"] for f in functions.values()} == {"python3.12"}


def test_simulator_registry_names_both_tests(template):
    functions = template.find_resources("AWS::Lambda::Function")
    simulator = next(f for f in functions.values() if f["Properties"]["Handler"] == "simulator.handler")
    env = simulator["Properties"]["Environment"]["Variables"]
    joined = env["TEST_FUNCTIONS"]["Fn::Join"][1]
    refs = [part["Ref"] for part in joined if isinstance(part, dict)]
    tls_id = next(k for k, f in functions.items() if f["Properties"]["Handler"] == "tls_test.handler")
    injection_id = next(k for k, f in functions.items() if f["Properties"]["Handler"] == "injection_test.handler")
    assert refs == [tls_id, injection_id]


def test_simulator_may_invoke_only_the_test_functions(template):
    policies = template.find_resources("AWS::IAM::Policy")
    invoke_resources = []
    for policy in policies.values():
        for statement in policy["Properties"]["PolicyDocument"]["Statement"]:
            if "lambda:InvokeFunction" in statement["Action"]:
                invoke_resources.extend(statement["Resource"])
    assert invoke_resources, "simulator should be allowed to invoke the tests"
    assert "*" not in invoke_resources


def test_sessions_table_has_ttl_and_on_demand_billing(template):
    template.has_resource_properties("AWS::DynamoDB::Table", {
        "BillingMode": "PAY_PER_REQUEST",
        "TimeToLiveSpecification": {"AttributeName": "expires_at", "Enabled": True},
    })


def test_api_stage_is_throttled(template):
    template.has_resource_properties("AWS::ApiGatewayV2::Stage", {
        "StageName": "$default",
        "DefaultRouteSettings": {"ThrottlingRateLimit": 10, "ThrottlingBurstLimit": 20},
    })


def test_routes_cover_mcp_and_results(template):
    routes = template.find_resources("AWS::ApiGatewayV2::Route")
    assert {r["Properties"]["RouteKey"] for r in routes.values()} == {"ANY /mcp", "GET /sessions/{id}/results"}
