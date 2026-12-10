"""The MCP test harness POC stack.

Client -> CloudFront (accepts TLS 1.0+, adds the client's TLS details)
       -> API Gateway HTTP API -> simulator Lambda -> test Lambdas.
"""
from aws_cdk import CfnOutput, Duration, RemovalPolicy, Stack
from aws_cdk import aws_apigatewayv2 as apigw
from aws_cdk import aws_apigatewayv2_integrations as integrations
from aws_cdk import aws_cloudfront as cloudfront
from aws_cdk import aws_cloudfront_origins as origins
from aws_cdk import aws_dynamodb as dynamodb
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_logs as logs
from aws_cdk import aws_secretsmanager as secretsmanager
from constructs import Construct

# Headers CloudFront passes to API Gateway. Host is deliberately absent:
# API Gateway rejects a Host that isn't its own.
FORWARDED_VIEWER_HEADERS = [
    "content-type",
    "accept",
    "mcp-session-id",
    "mcp-protocol-version",
    "x-harness-key",
]
CLOUDFRONT_TLS_HEADERS = ["CloudFront-Viewer-TLS", "CloudFront-Viewer-TLS-Details"]


class HarnessStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        # Secrets Manager generates one random value per secret, so there are two.
        client_key = secretsmanager.Secret(
            self, "ClientKey",
            description="MCP test harness: shared key clients send as x-harness-key",
            generate_secret_string=secretsmanager.SecretStringGenerator(exclude_punctuation=True, password_length=40),
        )
        origin_verify = secretsmanager.Secret(
            self, "OriginVerify",
            description="MCP test harness: header CloudFront adds so requests can't skip it",
            generate_secret_string=secretsmanager.SecretStringGenerator(exclude_punctuation=True, password_length=40),
        )

        sessions = dynamodb.Table(
            self, "Sessions",
            partition_key=dynamodb.Attribute(name="session_id", type=dynamodb.AttributeType.STRING),
            billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
            time_to_live_attribute="expires_at",
            removal_policy=RemovalPolicy.DESTROY,
        )

        tls_fn = self._function("TlsTest", "tls_test", "tls_test.handler", Duration.seconds(10))
        injection_fn = self._function("InjectionTest", "injection_test", "injection_test.handler", Duration.seconds(10))
        test_functions = [tls_fn, injection_fn]

        simulator_fn = self._function("Simulator", "simulator", "simulator.handler", Duration.seconds(29))
        simulator_fn.add_environment("SESSIONS_TABLE", sessions.table_name)
        simulator_fn.add_environment("CLIENT_KEY_SECRET_ARN", client_key.secret_arn)
        simulator_fn.add_environment("ORIGIN_VERIFY_SECRET_ARN", origin_verify.secret_arn)
        # The test registry: add a Lambda here to add a test.
        simulator_fn.add_environment("TEST_FUNCTIONS", ",".join(fn.function_name for fn in test_functions))
        sessions.grant_read_write_data(simulator_fn)
        client_key.grant_read(simulator_fn)
        origin_verify.grant_read(simulator_fn)
        for fn in test_functions:
            fn.grant_invoke(simulator_fn)

        api = apigw.HttpApi(self, "Api", api_name="mcp-test-harness", create_default_stage=False)
        apigw.HttpStage(
            self, "DefaultStage",
            http_api=api,
            stage_name="$default",
            auto_deploy=True,
            # A permanent public endpoint: cap what abuse can cost.
            throttle=apigw.ThrottleSettings(rate_limit=10, burst_limit=20),
        )
        integration = integrations.HttpLambdaIntegration("SimulatorIntegration", simulator_fn)
        api.add_routes(path="/mcp", methods=[apigw.HttpMethod.ANY], integration=integration)
        api.add_routes(path="/sessions/{id}/results", methods=[apigw.HttpMethod.GET], integration=integration)

        origin_request_policy = cloudfront.OriginRequestPolicy(
            self, "ForwardMcpAndTls",
            comment="MCP headers plus the viewer's TLS details",
            header_behavior=cloudfront.OriginRequestHeaderBehavior.allow_list(
                *FORWARDED_VIEWER_HEADERS, *CLOUDFRONT_TLS_HEADERS
            ),
            query_string_behavior=cloudfront.OriginRequestQueryStringBehavior.none(),
            cookie_behavior=cloudfront.OriginRequestCookieBehavior.none(),
        )
        api_domain = f"{api.api_id}.execute-api.{self.region}.amazonaws.com"
        # No certificate is given, so CloudFront uses *.cloudfront.net and the
        # TLSv1 security policy: TLS 1.0/1.1 clients connect, and the TLS test
        # can fail them (that's the point).
        distribution = cloudfront.Distribution(
            self, "Distribution",
            comment="MCP test harness simulator",
            price_class=cloudfront.PriceClass.PRICE_CLASS_100,
            default_behavior=cloudfront.BehaviorOptions(
                origin=origins.HttpOrigin(
                    api_domain,
                    protocol_policy=cloudfront.OriginProtocolPolicy.HTTPS_ONLY,
                    custom_headers={"x-origin-verify": origin_verify.secret_value.unsafe_unwrap()},
                ),
                viewer_protocol_policy=cloudfront.ViewerProtocolPolicy.HTTPS_ONLY,
                allowed_methods=cloudfront.AllowedMethods.ALLOW_ALL,
                cache_policy=cloudfront.CachePolicy.CACHING_DISABLED,
                origin_request_policy=origin_request_policy,
            ),
        )

        CfnOutput(self, "HarnessUrl", value=f"https://{distribution.distribution_domain_name}",
                  description="Give clients this URL. The MCP endpoint is /mcp.")
        CfnOutput(self, "McpEndpoint", value=f"https://{distribution.distribution_domain_name}/mcp")
        CfnOutput(self, "RawApiUrl", value=api.api_endpoint,
                  description="Direct API Gateway URL. It returns 403 on purpose: requests must come through CloudFront.")
        CfnOutput(self, "ClientKeySecretName", value=client_key.secret_name,
                  description="aws secretsmanager get-secret-value --secret-id <this> --query SecretString --output text")
        CfnOutput(self, "SessionsTableName", value=sessions.table_name)
        CfnOutput(self, "SimulatorFunctionName", value=simulator_fn.function_name)
        CfnOutput(self, "TlsTestFunctionName", value=tls_fn.function_name)
        CfnOutput(self, "InjectionTestFunctionName", value=injection_fn.function_name)

    def _function(self, construct_id, folder, handler, timeout):
        return lambda_.Function(
            self, construct_id,
            runtime=lambda_.Runtime.PYTHON_3_12,
            handler=handler,
            code=lambda_.Code.from_asset(f"lambdas/{folder}", exclude=["__pycache__", "*.pyc"]),
            timeout=timeout,
            memory_size=256,
            log_group=logs.LogGroup(self, f"{construct_id}Logs", retention=logs.RetentionDays.ONE_MONTH,
                                    removal_policy=RemovalPolicy.DESTROY),
        )
