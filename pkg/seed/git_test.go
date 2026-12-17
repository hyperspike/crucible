package seed

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
)

const testGitToken = "t0ken-for-prod"

func testGit() *GitAccess {
	return &GitAccess{
		URL: "https://workloads.example.com:8443/workloads/prod.git", Username: "workload-prod",
		Token: []byte(testGitToken), CA: []byte("CA"),
	}
}

// TestGitSealOpen: only the seed of the cluster the token was sealed for
// can read it, and the payload doesn't show it.
func TestGitSealOpen(t *testing.T) {
	key, err := GenerateSeedKey()
	if err != nil {
		t.Fatal(err)
	}
	p, err := testGit().Seal("prod", key.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(Payload{Cluster: "prod", Git: p})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(testGitToken)) {
		t.Error("the payload holds the token in the clear")
	}
	opts, err := Payload{Cluster: "prod", Git: p}.RunOptions(Options{SeedKey: key})
	if err != nil {
		t.Fatal(err)
	}
	if opts.Git == nil || string(opts.Git.Token) != testGitToken || opts.Git.Username != "workload-prod" || string(opts.Git.CA) != "CA" {
		t.Errorf("opened %+v", opts.Git)
	}

	if _, err := p.Open("other", key); err == nil {
		t.Error("opened for another cluster")
	}
	if _, err := p.Open("prod", nil); err == nil {
		t.Error("opened without a key")
	}
	other, err := GenerateSeedKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Open("prod", other); err == nil {
		t.Error("opened with another seed's key")
	}
	// A sealed agent key isn't a git token, though both are for prod.
	creds, err := testIssuer(t).Issue("prod")
	if err != nil {
		t.Fatal(err)
	}
	agent, err := creds.Seal("prod", key.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	p.SealedToken = agent.SealedKey
	if _, err := p.Open("prod", key); err == nil {
		t.Error("took the agent's key for a git token")
	}
}

func TestGitInTheClear(t *testing.T) {
	p, err := testGit().Seal("prod", "")
	if err != nil {
		t.Fatal(err)
	}
	if g, err := p.Open("prod", nil); err != nil || string(g.Token) != testGitToken {
		t.Errorf("opened %+v, %v", g, err)
	}
	p.Token = ""
	if _, err := p.Open("prod", nil); err == nil {
		t.Error("opened without a token")
	}
}

func TestGitURLs(t *testing.T) {
	for _, u := range []string{"", "http://git.example.com/a.git", "git@example.com:a.git", "https:///a.git", "https://u:hunter2@example.com/a.git", "https://u:hunter2@exa mple.com/a"} {
		g := testGit()
		g.URL = u
		_, err := g.Seal("prod", "")
		if err == nil {
			t.Errorf("%q: want an error", u)
		} else if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("the error shows the URL's password: %v", err)
		}
	}
}

func TestGitObjects(t *testing.T) {
	objs, err := testGit().objects()
	if err != nil {
		t.Fatal(err)
	}
	if len(objs) != 2 {
		t.Fatalf("%d objects", len(objs))
	}
	// Argo CD looks a CA up by host, without the port.
	if cm, ok := objs[0].(*corev1.ConfigMap); !ok || cm.Data["workloads.example.com"] != "CA" {
		t.Errorf("CA: %+v", objs[0])
	}
	if s, ok := objs[1].(*corev1.Secret); !ok || string(s.Data["password"]) != testGitToken || s.Labels[repoSecretLabel] != "repository" {
		t.Errorf("repository Secret: %+v", objs[1])
	}
	g := testGit()
	g.CA = nil
	if objs, err := g.objects(); err != nil || len(objs) != 1 {
		t.Errorf("without a CA: %d objects, %v", len(objs), err)
	}
}
