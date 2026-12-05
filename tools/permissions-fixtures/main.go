// Command permissions-differential writes fixtures/permissions/differential.json: what the Go
// permissions package answers to a large, deterministic set of generated and mutated inputs, so the
// TypeScript twin can be tested against the live Go implementation and not only against
// vectors.json. See README.md next to this file.
package main

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"unicode/utf8"

	"go.g3deon.com/pkgs/fault"
	"go.g3deon.com/pkgs/permissions"
)

// The pools every generated document draws from, so documents collide often enough to exercise
// merging, denials and the catalog.
var (
	permissionPool = []string{
		"atta:jobs.retry", "atta:jobs.retry.all",
		"atta:agents.edit.all", "atta:agents.edit.own", "atta:agents.edit.selected", "atta:agents.edit.teams",
		"atta:agents.read", "atta:agents.read.all", "atta:agents.read.own", "atta:agents.read.selected",
		"atta:teams.edit.all", "atta:teams.edit.selected",
		"godeye:x.y", "godeye:x.y.all",
	}
	resourcePool = []string{"12", "7", "8", "3", "1", "007", "a-b"}
	// queryResources are the resources every requirement is asked about, one of them in no grant.
	queryResources = []string{"12", "7", "8", "1", "zz-stranger"}
)

type outcome struct {
	OK     bool   `json:"ok"`
	Error  string `json:"error,omitempty"`
	Reason string `json:"reason,omitempty"`
	// The locating pairs, -1 when absent.
	Grant         *int   `json:"grant,omitempty"`
	ResourceIndex *int   `json:"resourceIndex,omitempty"`
	Field         string `json:"field,omitempty"`
	Index         *int   `json:"index,omitempty"`
	Permission    string `json:"permission,omitempty"`
	Name          string `json:"name,omitempty"`
}

type textCase struct {
	Text    string  `json:"text"`
	Out     outcome `json:"out"`
	Service string  `json:"service,omitempty"`
	Name    string  `json:"name,omitempty"`
	Scope   string  `json:"scope,omitempty"`
}

type requirementCase struct {
	Permission string  `json:"permission"`
	Resource   string  `json:"resource"`
	Out        outcome `json:"out"`
}

// doc is a document as text, or as hex when it is not valid UTF-8 (a JSON file cannot carry it).
type doc struct {
	Text string `json:"doc,omitempty"`
	Hex  string `json:"docHex,omitempty"`
}

func newDoc(b []byte) doc {
	if utf8.Valid(b) {
		return doc{Text: string(b)}
	}
	return doc{Hex: hex.EncodeToString(b)}
}

type setCase struct {
	doc
	Out       outcome `json:"out"`
	Canonical string  `json:"canonical,omitempty"`
	Len       int     `json:"len,omitempty"`
	// Answers is one character per (query, owned) pair, in the order of queries: bit 0 is Allows, bit 1
	// is Denies. Cans is one 0 or 1 per entry of cans. Coverages and Denied hold one answer per entry
	// of scopes. Only valid sets that were picked for it carry them.
	Answers   string   `json:"answers,omitempty"`
	Cans      string   `json:"cans,omitempty"`
	Coverages []string `json:"coverages,omitempty"`
	Denied    []string `json:"denied,omitempty"`
	Admits    []admit  `json:"admits,omitempty"`
}

type admit struct {
	CheckSet outcome  `json:"checkSet"`
	Admitted string   `json:"admitted,omitempty"`
	Refused  []string `json:"refused,omitempty"`
}

type catalogCase struct {
	doc
	Out         outcome      `json:"out"`
	Service     string       `json:"service,omitempty"`
	Permissions []definition `json:"permissions,omitempty"`
}

type definition struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Scopes      []string `json:"scopes,omitempty"`
}

type output struct {
	Description string            `json:"description"`
	GoVersion   string            `json:"goVersion"`
	PkgsCommit  string            `json:"pkgsCommit"`
	Seed        [2]uint64         `json:"seed"`
	Queries     [][2]string       `json:"queries"`
	Cans        []string          `json:"cans"`
	Scopes      []string          `json:"scopes"`
	Catalogs    []json.RawMessage `json:"catalogs"`
	Texts       []textCase        `json:"texts"`
	Requirement []requirementCase `json:"requirements"`
	Sets        []setCase         `json:"sets"`
	CatalogDocs []catalogCase     `json:"catalogDocs"`
}

func main() {
	out := flag.String("out", "differential.json", "the file to write")
	corpus := flag.String("corpus", "", "the Go fuzz corpus of the permissions tests (tests/units/permissions/testdata/fuzz)")
	vectors := flag.String("vectors", "", "permissions/vectors.json")
	commit := flag.String("commit", "", "the commit of g3deon/pkgs the answers come from, recorded in the file")
	flag.Parse()

	g := &gen{rng: rand.New(rand.NewPCG(20261204, 918))}
	seeds := loadSeeds(*corpus, *vectors)
	res := output{
		Description: "Go's answers (go.g3deon.com/pkgs/permissions) to generated and mutated inputs. Regenerate with tools/fixtures/permissions-differential. A text or document is given as 'doc' or, when it is not valid UTF-8, as 'docHex'.",
		GoVersion:   runtime.Version(),
		PkgsCommit:  *commit,
		Seed:        [2]uint64{20261204, 918},
		Scopes:      scopeTexts(),
	}

	// Requirements to ask every picked set about, and the texts Can is asked.
	var queries [][2]string
	for _, p := range permissionPool {
		for _, r := range append([]string{""}, queryResources...) {
			if _, err := permissions.NewRequirement(p, r); err == nil {
				queries = append(queries, [2]string{p, r})
			}
		}
	}
	res.Queries = queries
	res.Cans = append(append([]string{}, permissionPool...), "atta:agents.edit.selected", "atta:jobs.*", "", "atta:agents.edit.ALL")

	catalogs := fixedCatalogs()
	for _, c := range catalogs {
		res.Catalogs = append(res.Catalogs, json.RawMessage(c))
	}

	// 1. Permission texts.
	texts := g.permissionTexts(seeds.texts)
	for _, t := range texts {
		res.Texts = append(res.Texts, textOf(t))
	}
	// 2. Requirements: pool texts and generated ones against valid and invalid resources.
	resources := append([]string{"", "x", "a b", "-", "_", strings.Repeat("a", 64), strings.Repeat("a", 65), "\u00e9", "a/b", "*"}, queryResources...)
	reqTexts := append(append([]string{}, permissionPool...), texts[:min(120, len(texts))]...)
	for _, t := range reqTexts {
		for _, r := range resources {
			res.Requirement = append(res.Requirement, requirementOf(t, r))
		}
	}
	// 3. Sets.
	docs := g.setDocs(seeds.sets, 3200)
	picked := 0
	for _, d := range docs {
		c := setOf(d)
		if c.Out.OK && picked < 1500 && g.rng.IntN(4) > 0 {
			picked++
			set, _ := permissions.ParseSet(d)
			c.Answers, c.Cans, c.Coverages, c.Denied = answers(set, queries, res.Cans, res.Scopes)
			if picked <= 500 {
				for _, cat := range catalogs {
					c.Admits = append(c.Admits, admitOf(cat, set))
				}
			}
		}
		res.Sets = append(res.Sets, c)
	}
	// 4. Catalog documents.
	for _, d := range g.catalogDocs(seeds.catalogs, 1300, catalogs) {
		res.CatalogDocs = append(res.CatalogDocs, catalogOf(d))
	}

	data, err := json.Marshal(res)
	if err != nil {
		fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(*out), 0o755); err != nil {
		fatal(err)
	}
	if err := os.WriteFile(*out, append(data, '\n'), 0o644); err != nil {
		fatal(err)
	}
	fmt.Printf("wrote %s: %d bytes, %d texts, %d requirements, %d sets (%d with answers), %d catalog documents\n",
		*out, len(data), len(res.Texts), len(res.Requirement), len(res.Sets), picked, len(res.CatalogDocs))
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}

// outcomeOf reads a fault the only way fault offers: through its log value.
func outcomeOf(err error) outcome {
	if err == nil {
		return outcome{OK: true}
	}
	o := outcome{}
	switch {
	case fault.Is(err, permissions.ErrInvalidPermission):
		o.Error = "invalid_permission"
	case fault.Is(err, permissions.ErrInvalidGrant):
		o.Error = "invalid_grant"
	case fault.Is(err, permissions.ErrInvalidSet):
		o.Error = "invalid_set"
	case fault.Is(err, permissions.ErrInvalidRequirement):
		o.Error = "invalid_requirement"
	case fault.Is(err, permissions.ErrInvalidCatalog):
		o.Error = "invalid_catalog"
	case fault.Is(err, permissions.ErrNotInCatalog):
		o.Error = "not_in_catalog"
	default:
		o.Error = "unknown: " + err.Error()
	}
	lv, ok := err.(slog.LogValuer)
	if !ok {
		return o
	}
	for _, attr := range lv.LogValue().Group() {
		v := attr.Value.String()
		toInt := func() *int { n, _ := strconv.Atoi(v); return &n }
		switch attr.Key {
		case "reason":
			o.Reason = v
		case "grant":
			o.Grant = toInt()
		case "resourceIndex":
			o.ResourceIndex = toInt()
		case "index":
			o.Index = toInt()
		case "field":
			o.Field = v
		case "permission":
			o.Permission = v
		case "name":
			o.Name = v
		}
	}
	return o
}

func textOf(text string) textCase {
	p, err := permissions.Parse(text)
	c := textCase{Text: text, Out: outcomeOf(err)}
	if err == nil {
		c.Service, c.Name, c.Scope = p.Service(), p.Name(), p.Scope()
	}
	return c
}

func requirementOf(permission, resource string) requirementCase {
	_, err := permissions.NewRequirement(permission, resource)
	return requirementCase{Permission: permission, Resource: resource, Out: outcomeOf(err)}
}

func setOf(d []byte) setCase {
	c := setCase{doc: newDoc(d)}
	set, err := permissions.ParseSet(d)
	c.Out = outcomeOf(err)
	if err == nil {
		b, _ := json.Marshal(set)
		c.Canonical = string(b)
		c.Len = set.Len()
	}
	return c
}

func scopeTexts() []string {
	return []string{
		"atta:agents.edit.selected", "atta:agents.edit.teams", "atta:agents.edit.own",
		"atta:agents.read.selected", "atta:agents.read.own", "atta:teams.edit.selected",
		"atta:agents.edit.all", "atta:jobs.retry", "atta:jobs.*",
	}
}

// answers records what the set says of every query, can text and scope.
func answers(set permissions.Set, queries [][2]string, cans, scopes []string) (string, string, []string, []string) {
	var a strings.Builder
	for _, q := range queries {
		req, err := permissions.NewRequirement(q[0], q[1])
		if err != nil {
			panic(err)
		}
		for _, owned := range []bool{false, true} {
			r := req.Owned(owned)
			n := 0
			if permissions.Allows(set, r) {
				n |= 1
			}
			if permissions.Denies(set, r) {
				n |= 2
			}
			a.WriteByte(byte('0' + n))
		}
	}
	var c strings.Builder
	for _, t := range cans {
		if set.Can(t) {
			c.WriteByte('1')
		} else {
			c.WriteByte('0')
		}
	}
	var cov, den []string
	for _, s := range scopes {
		cv := set.Coverage(s)
		cov = append(cov, fmt.Sprintf("%s|%s|%s", cv.Extent(), strings.Join(cv.Resources(), ","), strings.Join(cv.Except(), ",")))
		d := set.Denied(s)
		den = append(den, fmt.Sprintf("%v|%s", d.All(), strings.Join(d.Resources(), ",")))
		// Covers is Allows on the same text, for every probe: recorded in one string.
		var probes strings.Builder
		for _, r := range queryResources {
			for _, owned := range []bool{false, true} {
				if cv.Covers(r, owned) {
					probes.WriteByte('1')
				} else {
					probes.WriteByte('0')
				}
			}
			if d.Covers(r) {
				probes.WriteByte('1')
			} else {
				probes.WriteByte('0')
			}
		}
		cov[len(cov)-1] += "|" + probes.String()
	}
	return a.String(), c.String(), cov, den
}

func catalogJSON() []string {
	return []string{
		`{"service":"atta","permissions":[{"name":"jobs.retry","description":"Retry a failed job"},{"name":"agents.edit","description":"Edit an agent","scopes":["all","own","selected"]},{"name":"agents.read","description":"Read agents","scopes":["all","own","selected"]},{"name":"teams.edit","description":"Edit teams","scopes":["all","selected"]}]}`,
		`{"service":"atta","permissions":[{"name":"jobs.retry","description":"Retry"},{"name":"agents.edit","description":"Edit","scopes":["selected"]},{"name":"agents.read","description":"Read"}]}`,
	}
}

func fixedCatalogs() []string { return catalogJSON() }

func admitOf(catalogDoc string, set permissions.Set) admit {
	cat, err := permissions.ParseCatalog([]byte(catalogDoc))
	if err != nil {
		panic(err)
	}
	a := admit{CheckSet: outcomeOf(cat.CheckSet(set))}
	admitted, refused, err := cat.Admit(set)
	if err != nil {
		panic(err)
	}
	b, _ := json.Marshal(admitted)
	a.Admitted = string(b)
	for _, r := range refused {
		a.Refused = append(a.Refused, r.Permission+"|"+r.Reason)
	}
	return a
}

func catalogOf(d []byte) catalogCase {
	c := catalogCase{doc: newDoc(d)}
	cat, err := permissions.ParseCatalog(d)
	c.Out = outcomeOf(err)
	if err == nil {
		c.Service = cat.Service()
		for _, p := range cat.Permissions() {
			c.Permissions = append(c.Permissions, definition{Name: p.Name, Description: p.Description, Scopes: p.Scopes})
		}
	}
	return c
}

// seeds are the inputs the Go tests already know to be interesting.
type seeds struct {
	texts, sets, catalogs [][]byte
}

func loadSeeds(corpus, vectors string) seeds {
	var s seeds
	if corpus != "" {
		read := func(name string) [][]string {
			var out [][]string
			files, _ := filepath.Glob(filepath.Join(corpus, name, "*"))
			for _, f := range files {
				b, err := os.ReadFile(f)
				if err != nil {
					fatal(err)
				}
				var args []string
				for _, line := range strings.Split(string(b), "\n") {
					for _, prefix := range []string{"string(", "[]byte("} {
						if strings.HasPrefix(line, prefix) && strings.HasSuffix(line, ")") {
							v, err := strconv.Unquote(line[len(prefix) : len(line)-1])
							if err == nil {
								args = append(args, v)
							}
						}
					}
				}
				out = append(out, args)
			}
			return out
		}
		for _, a := range read("FuzzParse") {
			s.texts = append(s.texts, []byte(a[0]))
		}
		for _, a := range read("FuzzParseSet") {
			s.sets = append(s.sets, []byte(a[0]))
		}
		for _, a := range read("FuzzParseCatalog") {
			s.catalogs = append(s.catalogs, []byte(a[0]))
		}
		for _, a := range read("FuzzAllows") {
			s.sets = append(s.sets, []byte(a[0]))
			for _, t := range a[1:] {
				s.texts = append(s.texts, []byte(t))
			}
		}
	}
	if vectors != "" {
		b, err := os.ReadFile(vectors)
		if err != nil {
			fatal(err)
		}
		var file map[string]json.RawMessage
		if err := json.Unmarshal(b, &file); err != nil {
			fatal(err)
		}
		type v struct {
			Text string          `json:"text"`
			JSON json.RawMessage `json:"json"`
			Raw  *string         `json:"raw"`
		}
		for name, dst := range map[string]*[][]byte{"permission": &s.texts, "set": &s.sets, "catalog": &s.catalogs} {
			var group []v
			if err := json.Unmarshal(file[name], &group); err != nil {
				fatal(err)
			}
			for _, e := range group {
				switch {
				case name == "permission":
					*dst = append(*dst, []byte(e.Text))
				case e.Raw != nil:
					*dst = append(*dst, []byte(*e.Raw))
				case len(e.JSON) > 0:
					*dst = append(*dst, e.JSON)
				}
			}
		}
	}
	return s
}

type gen struct{ rng *rand.Rand }

func (g *gen) pick(list []string) string { return list[g.rng.IntN(len(list))] }

var junk = []string{
	"A", "*", "-", " ", ":", ".", "..", "::", "\u00e9", "\u212a", "\x00", "\U0001F600", "\xff", "\t", "\n", "_", "9", "all", "own",
	"\\", "\"", "\\u0041", "\\ud83d", "\\ude00", "\\ud83d\\ude00", "\\u0000", "null", "1", "true", "false", "[", "]", "{", "}", ",", "\ufeff",
}

// mutate applies one to three edits: insert, delete, replace, duplicate or truncate.
func (g *gen) mutate(b []byte) []byte {
	b = append([]byte(nil), b...)
	for n := 1 + g.rng.IntN(3); n > 0; n-- {
		switch g.rng.IntN(6) {
		case 0, 1:
			at := g.rng.IntN(len(b) + 1)
			ins := []byte(g.pick(junk))
			b = append(b[:at], append(ins, b[at:]...)...)
		case 2:
			if len(b) > 0 {
				at := g.rng.IntN(len(b))
				b = append(b[:at], b[at+1:]...)
			}
		case 3:
			if len(b) > 0 {
				b[g.rng.IntN(len(b))] = byte(g.rng.IntN(256))
			}
		case 4:
			if len(b) > 0 {
				at, to := g.rng.IntN(len(b)), g.rng.IntN(len(b))
				if at > to {
					at, to = to, at
				}
				b = append(b[:to], append(append([]byte(nil), b[at:to]...), b[to:]...)...)
			}
		case 5:
			if len(b) > 0 {
				b = b[:g.rng.IntN(len(b))]
			}
		}
	}
	return b
}

func (g *gen) segment() string {
	n := []int{1, 2, 3, 5, 30, 31, 32}[g.rng.IntN(7)]
	var b strings.Builder
	const first, rest = "abcdefghijklmnopqrstuvwxyz", "abcdefghijklmnopqrstuvwxyz0123456789_"
	b.WriteByte(first[g.rng.IntN(len(first))])
	for i := 1; i < n; i++ {
		b.WriteByte(rest[g.rng.IntN(len(rest))])
	}
	return b.String()
}

func (g *gen) permissionText() string {
	scope := ""
	switch g.rng.IntN(5) {
	case 0:
		scope = ".all"
	case 1:
		scope = ".own"
	case 2:
		scope = "." + g.segment()
	}
	return g.segment() + ":" + g.segment() + "." + g.segment() + scope
}

func (g *gen) permissionTexts(seeds [][]byte) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if utf8.ValidString(s) && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, s := range seeds {
		add(string(s))
	}
	for _, p := range permissionPool {
		add(p)
	}
	// Edge lengths: the longest valid text, one byte over, and multi-byte text around the limit.
	long := strings.Repeat("a", 31)
	add(long + ":" + long + "." + long + "." + long)
	add(long + ":" + long + "." + long + "." + long + "x")
	add(strings.Repeat("\u00e9", 43))
	add(strings.Repeat("\u00e9", 100))
	add("atta:" + strings.Repeat("\u00e9", 60) + ".x")
	for len(out) < 5000 {
		base := []byte(g.permissionText())
		if g.rng.IntN(5) > 0 {
			base = g.mutate(base)
		}
		add(string(base))
	}
	return out
}

func (g *gen) entry(deny bool) string {
	p := g.pick(permissionPool)
	parsed, _ := permissions.Parse(p)
	hasList := parsed.Scope() != "" && parsed.Scope() != "all" && parsed.Scope() != "own"
	var resources []string
	if hasList || g.rng.IntN(25) == 0 {
		for n := g.rng.IntN(5); n > 0; n-- {
			resources = append(resources, `"`+g.pick(resourcePool)+`"`)
		}
		if g.rng.IntN(30) == 0 {
			resources = append(resources, `"`+g.pick([]string{"", "a b", "*", strings.Repeat("a", 65)})+`"`)
		}
	}
	if !deny && len(resources) == 0 && g.rng.IntN(4) > 0 && !(g.rng.IntN(6) == 0) {
		return `"` + p + `"`
	}
	parts := []string{`"permission":"` + p + `"`}
	if len(resources) > 0 || g.rng.IntN(40) == 0 {
		parts = append(parts, `"resources":[`+strings.Join(resources, ",")+`]`)
	}
	if deny {
		parts = append(parts, `"deny":true`)
	} else if g.rng.IntN(30) == 0 {
		parts = append(parts, `"deny":false`)
	}
	g.rng.Shuffle(len(parts), func(i, j int) { parts[i], parts[j] = parts[j], parts[i] })
	sep := []string{",", ", ", ",\n  "}[g.rng.IntN(3)]
	return "{" + strings.Join(parts, sep) + "}"
}

func (g *gen) setDocument() []byte {
	var entries []string
	for n := g.rng.IntN(9); n > 0; n-- {
		entries = append(entries, g.entry(g.rng.IntN(100) < 30))
	}
	sep := []string{",", ", ", ",\n"}[g.rng.IntN(3)]
	text := "[" + strings.Join(entries, sep) + "]"
	if g.rng.IntN(8) == 0 {
		text = " \n" + text + "\t\r\n"
	}
	return []byte(text)
}

func (g *gen) setDocs(seeds [][]byte, n int) [][]byte {
	var out [][]byte
	out = append(out, seeds...)
	for _, s := range seeds {
		out = append(out, g.mutate(s), g.mutate(s))
	}
	out = append(out, []byte("\xef\xbb\xbf[]"), []byte(`[`+strings.Repeat(`"atta:d.p",`, 1025)+`"atta:d.p"]`))
	for len(out) < n {
		d := g.setDocument()
		if g.rng.IntN(5) == 0 {
			d = g.mutate(d)
		}
		out = append(out, d)
	}
	return out
}

func (g *gen) catalogDocument(fixed []string) []byte {
	if g.rng.IntN(4) == 0 {
		return []byte(g.pick(fixed))
	}
	var defs []string
	for n := g.rng.IntN(5); n > 0; n-- {
		name := g.pick([]string{"jobs.retry", "agents.edit", "agents.read", "teams.edit", "a.b", "all.x", "x.all", "a.b.c", "A.b", "agents", ""})
		desc := g.pick([]string{"Retry a job", "x", "", "tab\there", "c1\u0085x", "\u00e9", strings.Repeat("x", 256), strings.Repeat("x", 257), strings.Repeat("\u00e9", 129)})
		parts := []string{`"name":` + quote(name), `"description":` + quote(desc)}
		if g.rng.IntN(2) == 0 {
			var scopes []string
			for k := g.rng.IntN(4); k > 0; k-- {
				scopes = append(scopes, quote(g.pick([]string{"all", "own", "selected", "teams", "Bad", "", "a-b"})))
			}
			parts = append(parts, `"scopes":[`+strings.Join(scopes, ",")+`]`)
		}
		g.rng.Shuffle(len(parts), func(i, j int) { parts[i], parts[j] = parts[j], parts[i] })
		defs = append(defs, "{"+strings.Join(parts, ",")+"}")
	}
	service := quote(g.pick([]string{"atta", "godeye", "all", "", "Atta", "a.b", strings.Repeat("a", 32)}))
	parts := []string{`"service":` + service, `"permissions":[` + strings.Join(defs, ",") + `]`}
	g.rng.Shuffle(len(parts), func(i, j int) { parts[i], parts[j] = parts[j], parts[i] })
	return []byte("{" + strings.Join(parts, ",") + "}")
}

func quote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func (g *gen) catalogDocs(seeds [][]byte, n int, fixed []string) [][]byte {
	var out [][]byte
	out = append(out, seeds...)
	for _, s := range seeds {
		out = append(out, g.mutate(s), g.mutate(s))
	}
	for len(out) < n {
		d := g.catalogDocument(fixed)
		if g.rng.IntN(3) == 0 {
			d = g.mutate(d)
		}
		out = append(out, d)
	}
	return out
}
