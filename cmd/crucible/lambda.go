package main

import (
	"context"
	"encoding/json"
	"os"

	"github.com/aws/aws-lambda-go/lambda"

	"hyperspike.io/crucible/pkg/seed"
)

// onLambda reports whether crucible is running as a Lambda function, where
// `crucible seed` serves invocations instead of reading one payload. The
// Lambda runtime sets AWS_LAMBDA_RUNTIME_API.
func onLambda() bool { return os.Getenv("AWS_LAMBDA_RUNTIME_API") != "" }

// serveLambda serves the seed function: each invocation's event is a
// seed.Payload, and its response a seed.FunctionResult. An invocation
// stops before the function's timeout, and the hub invokes it again to
// carry on. It returns only when the runtime shuts the function down.
func serveLambda(ctx context.Context, opts seed.Options) {
	lambda.StartWithOptions(func(ctx context.Context, event json.RawMessage) (seed.FunctionResult, error) {
		return seed.RunFunction(ctx, event, opts, seed.DefaultFunctionMargin)
	}, lambda.WithContext(ctx))
}
