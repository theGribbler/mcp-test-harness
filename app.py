#!/usr/bin/env python3
"""CDK entry point: one stack, McpTestHarnessPoc, in us-east-1."""
import os

import aws_cdk as cdk

from infra.harness_stack import HarnessStack

app = cdk.App()
HarnessStack(
    app,
    "McpTestHarnessPoc",
    env=cdk.Environment(account=os.environ.get("CDK_DEFAULT_ACCOUNT"), region="us-east-1"),
)
app.synth()
