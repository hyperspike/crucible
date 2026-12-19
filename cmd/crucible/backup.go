package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"

	"hyperspike.io/crucible/internal/backup"
	"hyperspike.io/crucible/pkg/seed"
)

func runBackup(ctx context.Context, args []string, out io.Writer) error {
	if len(args) > 0 {
		switch args[0] {
		case "list":
			return runBackupList(ctx, args[1:], out)
		case "open":
			return runBackupOpen(ctx, args[1:], out)
		case "serve":
			return runBackupServe(ctx, args[1:])
		}
	}
	return errors.New("usage: crucible backup list|open|serve [flags]")
}

// bucketFlags are how a bucket is reached. Its credentials are the person's
// own, from the environment, as the AWS CLI reads them.
type bucketFlags struct {
	endpoint, region, ca *string
}

func addBucketFlags(fs *flag.FlagSet) bucketFlags {
	return bucketFlags{
		endpoint: fs.String("endpoint", "", "the store's URL, unless it's AWS's S3, as in the Cluster's target"),
		region:   fs.String("region", "us-east-1", "the bucket's region"),
		ca: fs.String("ca-bundle", "", "a file of PEM certificates the store's is checked against, "+
			"instead of the system's"),
	}
}

func (f bucketFlags) bucket(name, prefix string) (*backup.Bucket, error) {
	b := &backup.Bucket{
		Endpoint: *f.endpoint, Region: *f.region, Name: name, Prefix: prefix,
		Credentials: aws.Credentials{
			AccessKeyID:     os.Getenv("AWS_ACCESS_KEY_ID"),
			SecretAccessKey: os.Getenv("AWS_SECRET_ACCESS_KEY"),
			SessionToken:    os.Getenv("AWS_SESSION_TOKEN"),
		},
	}
	if b.Credentials.AccessKeyID == "" || b.Credentials.SecretAccessKey == "" {
		return nil, errors.New("set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY to credentials that can read the bucket")
	}
	if *f.ca != "" {
		pem, err := os.ReadFile(*f.ca)
		if err != nil {
			return nil, err
		}
		b.CABundle = pem
	}
	return b, nil
}

func runBackupList(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("backup list", flag.ExitOnError)
	where := fs.String("bucket", "", "s3://bucket/prefix, as the Cluster's target names it")
	dir := fs.String("dir", "", "instead of a bucket, a cluster's directory on a site server: <serve --dir>/<cluster>")
	flags := addBucketFlags(fs)
	_ = fs.Parse(args)
	if (*where == "") == (*dir == "") {
		return errors.New("backup list needs --bucket or --dir")
	}
	if *dir != "" {
		return listDir(*dir, out)
	}
	name, prefix, found := strings.Cut(strings.TrimPrefix(*where, "s3://"), "/")
	if !strings.HasPrefix(*where, "s3://") || name == "" {
		return errors.New("--bucket must be s3://bucket or s3://bucket/prefix")
	}
	if found && prefix != "" && !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}
	b, err := flags.bucket(name, prefix)
	if err != nil {
		return err
	}
	objects, err := b.List(ctx)
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "TIME\tCLUSTER\tNODE\tREVISION\tSIZE\tCA\tLOCATION")
	for _, o := range objects {
		h, err := b.Header(ctx, o.Key)
		if err != nil {
			_, _ = fmt.Fprintf(w, "?\t?\t?\t?\t%d\t%v\t%s\n", o.Size, err, b.Location(o.Key))
			continue
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%d\t%s\t%s\n", h.Time.UTC().Format(time.RFC3339), h.Cluster, h.Node,
			h.Revision, o.Size, h.CAHash, b.Location(o.Key))
	}
	return w.Flush()
}

func runBackupOpen(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("backup open", flag.ExitOnError)
	private := fs.String("private-key", "", "the site's recovery private key (required)")
	to := fs.String("to", "", "the public key of the seed that restores it, crucible-seed-public-1:... (required)")
	dest := fs.String("out", "", "write the snapshot, sealed to the seed, here (required)")
	flags := addBucketFlags(fs)
	_ = fs.Parse(args)
	if *private == "" || *to == "" || *dest == "" || fs.NArg() != 1 {
		return errors.New("usage: crucible backup open --private-key <file> --to <seed public key> --out <file> " +
			"<s3://bucket/key or file>")
	}
	key, err := readRecoveryKey(*private)
	if err != nil {
		return err
	}
	seedKey, err := seed.ParsePublicKey(*to)
	if err != nil {
		return err
	}
	var in io.ReadCloser
	if source := fs.Arg(0); strings.HasPrefix(source, "s3://") {
		name, objectKey, err := backup.ParseLocation(source)
		if err != nil {
			return err
		}
		b, err := flags.bucket(name, "")
		if err != nil {
			return err
		}
		if in, err = b.Get(ctx, objectKey); err != nil {
			return err
		}
	} else if in, err = os.Open(source); err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	f, err := os.OpenFile(*dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	h, err := backup.Reseal(f, in, key.HPKE(), seedKey)
	if err == nil {
		err = f.Close()
	} else {
		_ = f.Close()
	}
	if err != nil {
		_ = os.Remove(*dest)
		return fmt.Errorf("%s: %w", fs.Arg(0), err)
	}
	_, err = fmt.Fprintf(out, "Sealed snapshot %s of cluster %s, from node %s at revision %d, to the seed, in %s.\n"+
		"Only that seed can open it. Give it to `crucible seed` with the restore action.\n",
		h.ID, h.Cluster, h.Node, h.Revision, *dest)
	return err
}

// listDir lists the snapshots that a site server keeps of a cluster.
func listDir(dir string, out io.Writer) error {
	files, err := filepath.Glob(filepath.Join(dir, "*.backup"))
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "TIME\tCLUSTER\tNODE\tREVISION\tSIZE\tCA\tLOCATION")
	for _, path := range files {
		size, h, err := fileHeader(path)
		if err != nil {
			_, _ = fmt.Fprintf(w, "?\t?\t?\t?\t%d\t%v\t%s\n", size, err, path)
			continue
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%d\t%s\t%s\n", h.Time.UTC().Format(time.RFC3339), h.Cluster, h.Node,
			h.Revision, size, h.CAHash, path)
	}
	return w.Flush()
}

func fileHeader(path string) (int64, *backup.Header, error) {
	f, err := os.Open(path) //nolint:gosec // a person's own file
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return 0, nil, err
	}
	h, _, err := backup.ReadHeader(f)
	return info.Size(), h, err
}
