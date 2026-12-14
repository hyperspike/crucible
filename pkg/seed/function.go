package seed

import (
	"context"
	"time"
)

// DefaultFunctionMargin is how long before its deadline a seed function
// stops, so it can return a FunctionResult before the cloud kills it.
const DefaultFunctionMargin = 30 * time.Second

// RunFunction is the body of a seed function: it runs the payload's seed
// until ctx's deadline less margin. A run that finishes returns Done; one
// that runs out of time returns Done false, and the hub invokes the
// function again. Any other error is the seed's failure.
func RunFunction(ctx context.Context, raw []byte, opts Options, margin time.Duration) (FunctionResult, error) {
	p, bundle, err := UnmarshalPayload(raw)
	if err != nil {
		return FunctionResult{}, err
	}
	if opts, err = p.RunOptions(opts); err != nil {
		return FunctionResult{}, err
	}
	runCtx, cancel := ctx, context.CancelFunc(func() {})
	if deadline, ok := ctx.Deadline(); ok {
		runCtx, cancel = context.WithDeadline(ctx, deadline.Add(-margin))
	}
	defer cancel()
	if _, err := Run(runCtx, bundle, p.Cluster, opts); err != nil {
		// Out of time, not failed: the margin's deadline passed, and the
		// function's own context is still live. Errors from cloud calls
		// cut short by the deadline land here too.
		if runCtx.Err() != nil && ctx.Err() == nil {
			opts.Log.Info("out of time; the hub will invoke the seed again", "cluster", p.Cluster, "error", err.Error())
			return FunctionResult{Done: false}, nil
		}
		return FunctionResult{}, err
	}
	return FunctionResult{Done: true}, nil
}
