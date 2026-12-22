package aws

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/feature/ec2/imds"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	smithyhttp "github.com/aws/smithy-go/transport/http"

	"hyperspike.io/crucible/pkg/seed"
)

// imdsAPI is the part of the instance metadata service a seed instance
// reads.
type imdsAPI interface {
	GetUserData(context.Context, *imds.GetUserDataInput, ...func(*imds.Options)) (*imds.GetUserDataOutput, error)
	GetInstanceIdentityDocument(context.Context, *imds.GetInstanceIdentityDocumentInput, ...func(*imds.Options)) (*imds.GetInstanceIdentityDocumentOutput, error)
}

// selfEC2API is what a seed instance calls on itself.
type selfEC2API interface {
	DescribeInstances(context.Context, *ec2.DescribeInstancesInput, ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error)
	CreateTags(context.Context, *ec2.CreateTagsInput, ...func(*ec2.Options)) (*ec2.CreateTagsOutput, error)
	DeleteTags(context.Context, *ec2.DeleteTagsInput, ...func(*ec2.Options)) (*ec2.DeleteTagsOutput, error)
}

type ssmAPI interface {
	GetParameter(context.Context, *ssm.GetParameterInput, ...func(*ssm.Options)) (*ssm.GetParameterOutput, error)
}

// SeedInstance runs a seed inside a seed instance: it reads the payload
// the launcher put in the instance's user data, opens it with the seed
// key from SSM, runs the seed with the instance's role, and tags the
// instance with the outcome for the hub to read.
//
// The user data is only ever parsed as a payload, never run: the seed
// AMI must not run user data (no cloud-init user scripts), or whoever can
// launch the seed AMI could run their own code with the seed's role.
type SeedInstance struct {
	// The clients; nil builds them from the instance's own credentials and
	// region. Tests replace them.
	IMDS imdsAPI
	EC2  selfEC2API
	SSM  ssmAPI
}

// Run runs the seed. An instance without user data, such as the one a
// seed AMI is built on, has nothing to do. An instance that already
// succeeded, as after a reboot, isn't run again; one that failed is.
func (si *SeedInstance) Run(ctx context.Context, opts seed.Options) error {
	if si.IMDS == nil {
		si.IMDS = imds.New(imds.Options{})
	}
	doc, err := si.IMDS.GetInstanceIdentityDocument(ctx, &imds.GetInstanceIdentityDocumentInput{})
	if err != nil {
		return fmt.Errorf("instance identity: %w", err)
	}
	raw, err := si.userData(ctx)
	if err != nil {
		return err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		opts.Log.Info("no seed in this instance's user data; nothing to do")
		return nil
	}
	if si.EC2 == nil || si.SSM == nil {
		cfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(doc.Region))
		if err != nil {
			return fmt.Errorf("aws config: %w", err)
		}
		if si.EC2 == nil {
			si.EC2 = ec2.NewFromConfig(cfg)
		}
		if si.SSM == nil {
			si.SSM = ssm.NewFromConfig(cfg)
		}
	}
	id := doc.InstanceID
	out, err := si.EC2.DescribeInstances(ctx, &ec2.DescribeInstancesInput{InstanceIds: []string{id}})
	if err != nil {
		return fmt.Errorf("seed instance %s: %w", id, err)
	}
	tags := map[string]string{}
	for _, r := range out.Reservations {
		for _, i := range r.Instances {
			tags = ec2TagMap(i.Tags)
		}
	}
	switch tags[tagSeedOutcome] {
	case outcomeSucceeded:
		opts.Log.Info("this seed already succeeded; nothing to do")
		return nil
	case outcomeFailed:
		// Running again: the hub sees it running until it reports again.
		if _, err := si.EC2.DeleteTags(ctx, &ec2.DeleteTagsInput{
			Resources: []string{id},
			Tags:      ec2Tags(map[string]string{tagSeedOutcome: outcomeFailed, tagSeedError: tags[tagSeedError]}),
		}); err != nil {
			return fmt.Errorf("clear the seed's earlier failure: %w", err)
		}
	}

	runErr := si.run(ctx, raw, opts)

	// Report even when ctx was cancelled, as by the instance shutting down:
	// a seed that stops early has failed.
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	outcome := map[string]string{tagSeedOutcome: outcomeSucceeded}
	if runErr != nil {
		outcome = map[string]string{tagSeedOutcome: outcomeFailed, tagSeedError: tagValue(runErr.Error())}
	}
	if _, err := si.EC2.CreateTags(rctx, &ec2.CreateTagsInput{Resources: []string{id}, Tags: ec2Tags(outcome)}); err != nil {
		return errors.Join(runErr, fmt.Errorf("report the seed's outcome: %w", err))
	}
	return runErr
}

func (si *SeedInstance) run(ctx context.Context, raw []byte, opts seed.Options) error {
	if opts.SeedKey == nil {
		key, err := si.seedKey(ctx)
		if err != nil {
			return err
		}
		opts.SeedKey = key
	}
	p, bundle, err := seed.UnmarshalPayload(raw)
	if err != nil {
		return err
	}
	if opts, err = p.RunOptions(opts); err != nil {
		return err
	}
	_, err = seed.Run(ctx, bundle, p.Cluster, opts)
	return err
}

// userData reads and unpacks the instance's user data, retrying while
// the metadata service can't be reached, as early in boot.
func (si *SeedInstance) userData(ctx context.Context) ([]byte, error) {
	var last error
	for range 10 {
		out, err := si.IMDS.GetUserData(ctx, &imds.GetUserDataInput{})
		if err == nil {
			b, err := io.ReadAll(io.LimitReader(out.Content, 1<<20))
			_ = out.Content.Close()
			if err != nil {
				return nil, fmt.Errorf("user data: %w", err)
			}
			return readUserData(b)
		}
		if isNotFoundUserData(err) {
			return nil, nil
		}
		last = err
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(3 * time.Second):
		}
	}
	return nil, fmt.Errorf("user data: %w", last)
}

// isNotFoundUserData: IMDS answers 404 for an instance launched without
// user data.
func isNotFoundUserData(err error) bool {
	re, ok := errors.AsType[*smithyhttp.ResponseError](err)
	return ok && re.HTTPStatusCode() == http.StatusNotFound
}

// seedKey reads the seed's private key from SSM.
func (si *SeedInstance) seedKey(ctx context.Context) (*seed.SeedKey, error) {
	out, err := si.SSM.GetParameter(ctx, &ssm.GetParameterInput{
		Name: aws.String(SeedKeyParameter), WithDecryption: aws.Bool(true),
	})
	if err != nil {
		return nil, fmt.Errorf("the seed key, %s: %w", SeedKeyParameter, err)
	}
	if out.Parameter == nil {
		return nil, fmt.Errorf("the seed key, %s, is empty", SeedKeyParameter)
	}
	return seed.ParseSeedKey(aws.ToString(out.Parameter.Value))
}

// tagValue fits s into an EC2 tag value: 256 Unicode characters.
func tagValue(s string) string {
	const max = 256
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	r := []rune(s)
	return string(r[:max-1]) + "…"
}
