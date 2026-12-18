package backup

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// TestAgainstAStore runs against an S3-compatible store when $BACKUP_TEST_S3
// is its URL, with $AWS_ACCESS_KEY_ID and $AWS_SECRET_ACCESS_KEY. It makes a
// bucket of its own. `make test-s3` runs it against SeaweedFS.
func TestAgainstAStore(t *testing.T) {
	endpoint := os.Getenv("BACKUP_TEST_S3")
	if endpoint == "" {
		t.Skip("BACKUP_TEST_S3 isn't set")
	}
	ctx := context.Background()
	b := &Bucket{
		Endpoint: endpoint, Name: "crucible-test-" + time.Now().Format("20060102150405"), Prefix: "hub/",
		Credentials: aws.Credentials{
			AccessKeyID: os.Getenv("AWS_ACCESS_KEY_ID"), SecretAccessKey: os.Getenv("AWS_SECRET_ACCESS_KEY"),
		},
	}
	c, err := b.client()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: &b.Name}); err != nil {
		t.Fatal(err)
	}

	key := testKey(t, 7)
	var sealed bytes.Buffer
	w, err := Seal(&sealed, key.PublicKey(), &Header{Cluster: testCluster, Node: testNode, ID: "20270101T000000Z"})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write(bytes.Repeat([]byte("etcd"), Chunk))
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	// As the agent does: a PUT with the URL, and nothing else.
	url, err := b.PresignPut(ctx, b.Key("20270101T000000Z"), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPut, url, bytes.NewReader(sealed.Bytes()))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("the presigned PUT: %s", resp.Status)
	}
	// The URL is for that key only.
	other := bytes.Replace([]byte(url), []byte("20270101T000000Z"), []byte("20270101T000001Z"), 1)
	req, _ = http.NewRequestWithContext(ctx, http.MethodPut, string(other), bytes.NewReader([]byte("x")))
	if resp, err := http.DefaultClient.Do(req); err == nil {
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Error("the URL uploaded another key")
		}
	}

	objects, err := b.List(ctx)
	if err != nil || len(objects) != 1 || objects[0].Key != "hub/20270101T000000Z.backup" {
		t.Fatalf("%v, %v", objects, err)
	}
	h, err := b.Header(ctx, objects[0].Key)
	if err != nil || h.Node != testNode {
		t.Fatalf("%+v, %v", h, err)
	}
	r, err := b.Get(ctx, objects[0].Key)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	_, plain, err := Open(r, key)
	if err != nil {
		t.Fatal(err)
	}
	n, err := io.Copy(io.Discard, plain)
	if err != nil || n != 4*Chunk {
		t.Fatalf("%d bytes, %v", n, err)
	}
}
