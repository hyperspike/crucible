package integration

import (
	"os"
	"path/filepath"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// envtestAssets finds the API server binaries `make setup-envtest`
// downloads, for runs outside make (which sets KUBEBUILDER_ASSETS).
func envtestAssets() string {
	if dir := os.Getenv("KUBEBUILDER_ASSETS"); dir != "" {
		return dir
	}
	entries, err := os.ReadDir(filepath.Join("..", "..", "bin", "k8s"))
	if err != nil {
		return ""
	}
	for _, e := range entries {
		if e.IsDir() {
			return filepath.Join("..", "..", "bin", "k8s", e.Name())
		}
	}
	return ""
}

func metaNow() metav1.Time { return metav1.Now() }

// panicT is a seedtest.T outside a test, for TestMain.
type panicT struct{}

func (panicT) Helper()           {}
func (panicT) Fatal(args ...any) { panic(args) }
