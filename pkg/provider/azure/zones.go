package azure

import (
	"context"
	"fmt"
	"slices"
	"strings"
)

// regionZones is the region's availability zones, such as ["1", "2",
// "3"], or none where the region has no zones. They are the zones Azure
// offers virtual machines in, which is what spreading agent pools needs,
// and a region with them has zones for networking too.
func (p *Provider) regionZones(ctx context.Context, region string) ([]string, error) {
	zones, err := p.groups.RegionZones(ctx, region)
	if err != nil {
		return nil, fmt.Errorf("availability zones of %s: %w", region, err)
	}
	slices.Sort(zones)
	return slices.Compact(zones), nil
}

// normalRegion is a region as ARM names it in a resource's location,
// "eastus2", from either that or its display name, "East US 2".
func normalRegion(r string) string {
	return strings.ToLower(strings.ReplaceAll(r, " ", ""))
}

// zonePointers is zones as the SDK takes them.
func zonePointers(zones []string) []*string {
	if len(zones) == 0 {
		return nil
	}
	out := make([]*string, len(zones))
	for i, z := range zones {
		out[i] = new(z)
	}
	return out
}

// zoneStrings is the SDK's zones, sorted.
func zoneStrings(zones []*string) []string {
	var out []string
	for _, z := range zones {
		if z != nil {
			out = append(out, *z)
		}
	}
	slices.Sort(out)
	return out
}
