package routeros

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// Script is a RouterOS script that makes the router's entries of the owner's
// what they should be: it adds the missing ones, sets the rest, and removes
// those the owner has that it doesn't want. It finds them by their tags, so
// running it twice changes nothing, and it touches nothing without them.
func Script(o Owner, w Want, entries []Entry) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# crucible: DHCP and DNS entries of cluster %s, %s.\n", o.Cluster, o.Resource)
	b.WriteString("# Entries are found by the tags in their comments; nothing without them is changed.\n")
	// One block, so its locals last from line to line when it's pasted into
	// a terminal as well as when it's imported.
	b.WriteString(":do {\n")
	fmt.Fprintf(&b, ":local prefix %s\n", quote(o.prefix()))
	if slices.ContainsFunc(entries, func(e Entry) bool { return e.Fields["address-pool"] == serverPool }) {
		fmt.Fprintf(&b, ":local pool [/ip dhcp-server get [find where name=%s] address-pool]\n", quote(w.Server))
	}

	// Removed first, in the reverse order, so nothing still names an option
	// that goes.
	keep := map[string][]string{}
	for _, e := range entries {
		keep[e.Path] = append(keep[e.Path], quote(o.comment(e.Key)))
	}
	for _, path := range slices.Backward(paths) {
		menu := menu(path)
		// RouterOS reads {} as a syntax error, not an empty array.
		array := `[:toarray ""]`
		if len(keep[path]) > 0 {
			array = "{" + strings.Join(keep[path], ";") + "}"
		}
		fmt.Fprintf(&b, "\n:do {\n  :local keep %s\n", array)
		fmt.Fprintf(&b, "  :foreach i in=[%s find] do={\n", menu)
		fmt.Fprintf(&b, "    :local c [%s get $i comment]\n", menu)
		b.WriteString("    :if (([:typeof $c] = \"str\") && ([:pick $c 0 [:len $prefix]] = $prefix) && " +
			"([:typeof [:find $keep $c]] = \"nil\")) do={\n")
		fmt.Fprintf(&b, "      %s remove $i\n    }\n  }\n}\n", menu)
	}

	for _, e := range entries {
		menu := menu(e.Path)
		args := arguments(e.Fields)
		fmt.Fprintf(&b, "\n:do {\n  :local c %s\n", quote(o.comment(e.Key)))
		fmt.Fprintf(&b, "  :local id [%s find where comment=$c]\n", menu)
		fmt.Fprintf(&b, "  :if ([:len $id] = 0) do={ %s add %s comment=$c } else={ %s set $id %s }\n}\n",
			menu, args, menu, args)
	}
	b.WriteString("}\n")
	return b.String()
}

// menu is a path as a script writes it: /ip/dns/static is /ip dns static.
func menu(path string) string {
	return "/" + strings.ReplaceAll(strings.TrimPrefix(path, "/"), "/", " ")
}

func arguments(fields map[string]string) string {
	args := make([]string, 0, len(fields))
	for _, k := range slices.Sorted(maps.Keys(fields)) {
		v := quote(fields[k])
		if fields[k] == serverPool {
			v = "$pool"
		}
		args = append(args, k+"="+v)
	}
	return strings.Join(args, " ")
}

// quote is a RouterOS string. Values are checked before they get here, but
// everything a script would read as anything else is escaped anyway.
func quote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\' || r == '$' || r == '?':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, "\\%02X", r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}
