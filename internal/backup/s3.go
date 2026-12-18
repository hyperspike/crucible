package backup

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// Suffix ends every snapshot's key.
const Suffix = ".backup"

// Bucket is where an S3 target keeps snapshots.
type Bucket struct {
	// Endpoint is empty for AWS's S3. Otherwise buckets are addressed by
	// path, as MinIO and most others want.
	Endpoint string
	Region   string
	Name     string
	Prefix   string
	// CABundle, PEM, is what the store's certificate is checked against,
	// instead of the system's.
	CABundle    []byte
	Credentials aws.Credentials
}

func (b *Bucket) client() (*s3.Client, error) {
	httpClient := &http.Client{Timeout: 10 * time.Minute}
	if len(b.CABundle) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(b.CABundle) {
			return nil, errors.New("the CA bundle has no certificate")
		}
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
		httpClient.Transport = transport
	}
	region := b.Region
	if region == "" {
		region = "us-east-1"
	}
	return s3.New(s3.Options{
		Region: region,
		Credentials: credentials.NewStaticCredentialsProvider(
			b.Credentials.AccessKeyID, b.Credentials.SecretAccessKey, b.Credentials.SessionToken),
		BaseEndpoint: nilIfEmpty(b.Endpoint),
		UsePathStyle: b.Endpoint != "",
		HTTPClient:   httpClient,
	}), nil
}

func nilIfEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// Key is where the snapshot with this ID goes.
func (b *Bucket) Key(id string) string { return b.Prefix + id + Suffix }

// Location names a snapshot in the bucket, as status and people see it.
func (b *Bucket) Location(key string) string { return "s3://" + b.Name + "/" + key }

// PresignPut returns a URL that uploads one snapshot, and nothing else,
// until it runs out. The node that takes the snapshot gets only that. It
// needs no connection to the store.
func (b *Bucket) PresignPut(ctx context.Context, key string, lasts time.Duration) (string, error) {
	c, err := b.client()
	if err != nil {
		return "", err
	}
	req, err := s3.NewPresignClient(c, s3.WithPresignExpires(lasts)).PresignPutObject(ctx, &s3.PutObjectInput{
		Bucket: &b.Name, Key: &key,
	})
	if err != nil {
		return "", err
	}
	return req.URL, nil
}

// Object is one snapshot in a bucket.
type Object struct {
	Key  string
	Size int64
}

// List returns the snapshots under the prefix, oldest first: their IDs are
// times.
func (b *Bucket) List(ctx context.Context) ([]Object, error) {
	c, err := b.client()
	if err != nil {
		return nil, err
	}
	var found []Object
	pages := s3.NewListObjectsV2Paginator(c, &s3.ListObjectsV2Input{Bucket: &b.Name, Prefix: &b.Prefix})
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, o := range page.Contents {
			if strings.HasSuffix(aws.ToString(o.Key), Suffix) {
				found = append(found, Object{Key: aws.ToString(o.Key), Size: aws.ToInt64(o.Size)})
			}
		}
	}
	slices.SortFunc(found, func(a, b Object) int { return strings.Compare(a.Key, b.Key) })
	return found, nil
}

// Header reads only the header of a snapshot in the bucket.
func (b *Bucket) Header(ctx context.Context, key string) (*Header, error) {
	r, err := b.get(ctx, key, aws.String(fmt.Sprintf("bytes=0-%d", len(magic)+4+MaxHeader+32)))
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	h, _, err := ReadHeader(r)
	return h, err
}

// Get reads a snapshot. Close it.
func (b *Bucket) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	return b.get(ctx, key, nil)
}

func (b *Bucket) get(ctx context.Context, key string, byteRange *string) (io.ReadCloser, error) {
	c, err := b.client()
	if err != nil {
		return nil, err
	}
	out, err := c.GetObject(ctx, &s3.GetObjectInput{Bucket: &b.Name, Key: &key, Range: byteRange})
	if err != nil {
		return nil, err
	}
	return out.Body, nil
}

// ParseLocation splits s3://bucket/key.
func ParseLocation(location string) (bucket, key string, err error) {
	rest, ok := strings.CutPrefix(location, "s3://")
	bucket, key, found := strings.Cut(rest, "/")
	if !ok || !found || bucket == "" || key == "" {
		return "", "", fmt.Errorf("%q isn't s3://bucket/key", location)
	}
	return bucket, key, nil
}
