package seed

import (
	"context"
	"sync"

	"github.com/go-logr/logr"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
)

// LocalLauncher runs seeds in-process, in a goroutine. It is the Fake
// provider's launcher: with the fake cloud it exercises the hub's whole
// Seed lifecycle without a cloud.
type LocalLauncher struct {
	Options Options

	mu   sync.Mutex
	runs map[string]*localRun
}

type localRun struct {
	done chan struct{}
	err  error
}

func init() {
	RegisterLauncher(v1alpha1.ProviderFake,
		func(context.Context, *v1alpha1.ProviderConfig, provider.Credentials) (Launcher, error) {
			return DefaultLocal, nil
		})
}

// DefaultLocal is the launcher the Fake provider uses.
var DefaultLocal = &LocalLauncher{}

func id(s *v1alpha1.Seed) string { return string(LaunchKey(s)) }

// Launch implements Launcher.
func (l *LocalLauncher) Launch(ctx context.Context, s *v1alpha1.Seed, p Payload) (string, error) {
	_, bundle, err := UnmarshalPayload(mustMarshal(p))
	if err != nil {
		return "", err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.runs == nil {
		l.runs = map[string]*localRun{}
	}
	if _, ok := l.runs[id(s)]; ok {
		return id(s), nil
	}
	run := &localRun{done: make(chan struct{})}
	l.runs[id(s)] = run
	go func() {
		defer close(run.done)
		// Like a seed in the cloud, it fails as a run, not a launch: the
		// payload is only opened once the seed runs.
		opts, err := p.RunOptions(l.Options)
		if err != nil {
			run.err = err
			return
		}
		if opts.Log.GetSink() == nil {
			opts.Log = logr.Discard()
		}
		// The seed outlives the reconcile that launched it.
		_, run.err = Run(context.WithoutCancel(ctx), bundle, p.Cluster, opts)
	}()
	return id(s), nil
}

// Poll implements Launcher.
func (l *LocalLauncher) Poll(_ context.Context, s *v1alpha1.Seed) (LaunchState, string, error) {
	l.mu.Lock()
	run, ok := l.runs[id(s)]
	l.mu.Unlock()
	if !ok {
		return LaunchLost, "", nil
	}
	select {
	case <-run.done:
		if run.err != nil {
			return LaunchFailed, run.err.Error(), nil
		}
		return LaunchSucceeded, "", nil
	default:
		return LaunchRunning, "", nil
	}
}

// Cleanup implements Launcher.
func (l *LocalLauncher) Cleanup(_ context.Context, s *v1alpha1.Seed) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.runs, id(s))
	return nil
}

func mustMarshal(p Payload) []byte {
	b, err := p.Marshal()
	if err != nil {
		panic(err)
	}
	return b
}
