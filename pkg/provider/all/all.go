// Package all registers every provider built into crucible. Import it for
// its side effect:
//
//	import _ "hyperspike.io/crucible/pkg/provider/all"
//
// crucible's binaries, and programs that embed crucible such as pivot, get
// every cloud this way. Providers are compiled in rather than loaded as
// plugins: the dependency savings of splitting them out were judged too
// small to be worth the machinery.
package all

import (
	// Each provider registers itself with provider.Register in init.
	_ "hyperspike.io/crucible/pkg/provider/aws"
	_ "hyperspike.io/crucible/pkg/provider/azure"
	_ "hyperspike.io/crucible/pkg/provider/baremetal"
	_ "hyperspike.io/crucible/pkg/provider/digitalocean"
	_ "hyperspike.io/crucible/pkg/provider/fake"
	_ "hyperspike.io/crucible/pkg/provider/gcp"
)
